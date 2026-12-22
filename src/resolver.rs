//! DNS-over-HTTPS (RFC 8484) wire-format forwarder (WinHTTP HTTP/2),
//! SWR/negative-aware DNS cache, singleflight coalescing & local-domain detector

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, WINHTTP_OPTION_MAX_CONNS_PER_SERVER,
    WINHTTP_PROTOCOL_FLAG_HTTP2, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

use crate::config::DnsMode;
use crate::packet;

const DNS_CACHE_MAX_ENTRIES: usize = 2048;
const NEGATIVE_TTL_SECS: u64 = 30;
const SWR_GRACE_SECS: u64 = 300;
const MAX_CONCURRENT_HEDGES: usize = 6;
const HEDGE_DELAY_MS: u64 = 220;
const SINGLEFLIGHT_WAIT_MS: u64 = 2000;

pub const DOH_ENDPOINTS: [(&str, &str); 5] = [
    ("8.8.8.8", "Google"),
    ("8.8.4.4", "Google"),
    ("1.1.1.1", "Cloudflare"),
    ("1.0.0.1", "Cloudflare"),
    ("9.9.9.9", "Quad9"),
];
const DOH_COOLDOWN_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    Fresh(Vec<u8>),
    Stale(Vec<u8>),
}

#[derive(Clone)]
struct CacheEntry {
    wire: Vec<u8>,
    fresh_until: Instant,
    stale_until: Instant,
    is_negative: bool,
}

type InFlightResult = Result<Vec<u8>, String>;

static START_INSTANT: OnceLock<Instant> = OnceLock::new();
static DOH_SESSION: OnceLock<usize> = OnceLock::new();
static DOH_CONNECT_SLOTS: [OnceLock<usize>; 5] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];
static PREFERRED_DOH_IDX: AtomicUsize = AtomicUsize::new(0);
static ENDPOINT_COOLDOWN_UNTIL: [AtomicU64; 5] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static AUTO_RANKED: OnceLock<Mutex<Vec<usize>>> = OnceLock::new();
static AUTO_SELECTED_INFO: OnceLock<Mutex<Option<String>>> = OnceLock::new();
static DNS_CACHE: OnceLock<Mutex<HashMap<Vec<u8>, CacheEntry>>> = OnceLock::new();
static IN_FLIGHT: OnceLock<Mutex<HashMap<Vec<u8>, watch::Receiver<Option<InFlightResult>>>>> =
    OnceLock::new();
static HEDGE_SEM: OnceLock<Semaphore> = OnceLock::new();

pub fn clear_dns_cache() {
    if let Some(cache) = DNS_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

pub fn get_auto_dns_summary() -> Option<String> {
    AUTO_SELECTED_INFO
        .get_or_init(|| Mutex::new(None))
        .lock()
        .ok()
        .and_then(|g| g.clone())
}

fn monotonic_ms() -> u64 {
    START_INSTANT
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

fn mark_endpoint_failed(idx: usize) {
    if idx < DOH_ENDPOINTS.len() {
        ENDPOINT_COOLDOWN_UNTIL[idx].store(monotonic_ms() + DOH_COOLDOWN_MS, Ordering::Relaxed);
    }
}

fn pick_endpoint_pair_for_mode(mode: DnsMode) -> (usize, usize) {
    match mode {
        DnsMode::Google => (0, 1),
        DnsMode::Cloudflare => (2, 3),
        DnsMode::Auto | DnsMode::System => {
            let now = monotonic_ms();
            let ranked = AUTO_RANKED
                .get_or_init(|| Mutex::new(vec![0, 1, 2, 3, 4]))
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| vec![0, 1, 2, 3, 4]);

            let pref = PREFERRED_DOH_IDX.load(Ordering::Relaxed) % DOH_ENDPOINTS.len();
            let mut order = Vec::with_capacity(DOH_ENDPOINTS.len());
            order.push(pref);
            for idx in ranked {
                if idx < DOH_ENDPOINTS.len() && !order.contains(&idx) {
                    order.push(idx);
                }
            }

            let mut healthy: Vec<usize> = order
                .into_iter()
                .filter(|&idx| ENDPOINT_COOLDOWN_UNTIL[idx].load(Ordering::Relaxed) <= now)
                .collect();

            if healthy.len() >= 2 {
                (healthy[0], healthy[1])
            } else if healthy.len() == 1 {
                let p = healthy.remove(0);
                let s = if p == 0 { 1 } else { 0 };
                (p, s)
            } else {
                (0, 1)
            }
        }
    }
}

const DOH_LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".localhost",
    ".localdomain",
    ".internal",
    ".intranet",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".private",
    ".test",
    ".example",
    ".invalid",
];

pub fn is_local_domain(hostname: &str) -> bool {
    let host = hostname.trim_end_matches('.');
    if host.is_empty() {
        return true;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if !host.contains('.') {
        return true;
    }
    let lower = host.to_ascii_lowercase();
    for suffix in DOH_LOCAL_SUFFIXES {
        if lower == &suffix[1..] || lower.ends_with(suffix) {
            return true;
        }
    }
    false
}

pub fn validate_dns_wire_response(query: &[u8], resp: &[u8]) -> Result<(), String> {
    if query.len() < 12 || resp.len() < 12 {
        return Err("DNS packet too short".to_string());
    }
    if resp[0..2] != query[0..2] {
        return Err("DNS transaction ID mismatch".to_string());
    }
    if (resp[2] & 0x80) == 0 {
        return Err("DNS packet is not a response".to_string());
    }
    Ok(())
}

/// Builds a case-normalized DNS cache key (skipping the 2-byte TXID and lowercasing Question #1's QNAME).
pub fn canonical_dns_cache_key(dns_query: &[u8]) -> Option<Vec<u8>> {
    if dns_query.len() < 12 || dns_query.len() > 512 {
        return None;
    }
    let mut key = dns_query[2..].to_vec();
    let qdcount = u16::from_be_bytes([dns_query[4], dns_query[5]]);
    if qdcount >= 1 {
        let mut pos = 10usize;
        let mut steps = 0usize;
        while pos < key.len() && steps < 64 {
            steps += 1;
            let len = key[pos];
            if len == 0 {
                break;
            }
            if (len & 0xC0) != 0 || pos + 1 + (len as usize) > key.len() {
                break;
            }
            for b in &mut key[pos + 1..pos + 1 + (len as usize)] {
                *b = b.to_ascii_lowercase();
            }
            pos += 1 + (len as usize);
        }
    }
    Some(key)
}

#[inline]
fn patch_txid(wire: &[u8], txid: &[u8]) -> Vec<u8> {
    let mut out = wire.to_vec();
    if out.len() >= 2 && txid.len() >= 2 {
        out[0] = txid[0];
        out[1] = txid[1];
    }
    out
}

fn cache_lookup_at(dns_query: &[u8], now: Instant) -> Option<CacheLookup> {
    let key = canonical_dns_cache_key(dns_query)?;
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    if let Some(entry) = guard.get(&key) {
        if entry.wire.len() >= 12 {
            if now <= entry.fresh_until {
                return Some(CacheLookup::Fresh(patch_txid(&entry.wire, dns_query)));
            }
            if now <= entry.stale_until {
                return Some(CacheLookup::Stale(patch_txid(&entry.wire, dns_query)));
            }
        }
        guard.remove(&key);
    }
    None
}

/// Synchronous cache lookup supporting Stale-While-Revalidate (SWR).
pub fn cache_lookup_wire(dns_query: &[u8]) -> Option<CacheLookup> {
    cache_lookup_at(dns_query, Instant::now())
}

fn cache_store_at(dns_query: &[u8], resp: &[u8], now: Instant) {
    if resp.len() < 12 || resp.len() > 4096 {
        return;
    }
    let Some(key) = canonical_dns_cache_key(dns_query) else {
        return;
    };
    let rcode = resp[3] & 0x0F;
    let tc = resp[2] & 0x02;
    if (rcode != 0 && rcode != 3) || tc != 0 {
        return;
    }
    let is_negative = rcode == 3;
    let (fresh_until, stale_until) = if is_negative {
        let exp = now + Duration::from_secs(NEGATIVE_TTL_SECS);
        (exp, exp)
    } else {
        let ttl_secs = packet::extract_dns_min_ttl(resp)
            .map(|t| t.clamp(60, 600) as u64)
            .unwrap_or(120);
        let fresh = now + Duration::from_secs(ttl_secs);
        (fresh, fresh + Duration::from_secs(SWR_GRACE_SECS))
    };

    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= DNS_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, e| e.stale_until > now);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.retain(|_, e| !e.is_negative);
            }
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            key,
            CacheEntry {
                wire: resp.to_vec(),
                fresh_until,
                stale_until,
                is_negative,
            },
        );
    }
}

fn cache_store(dns_query: &[u8], resp: &[u8]) {
    cache_store_at(dns_query, resp, Instant::now());
}

fn get_doh_session() -> Result<*mut core::ffi::c_void, String> {
    let raw = *DOH_SESSION.get_or_init(|| {
        let agent_w: Vec<u16> = format!("overt/{}\0", env!("CARGO_PKG_VERSION"))
            .encode_utf16()
            .collect();
        unsafe {
            let h_session = WinHttpOpen(
                agent_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            if !h_session.is_null() {
                let _ = WinHttpSetTimeouts(h_session, 1500, 1500, 1500, 1500);
                let http2_flag: u32 = WINHTTP_PROTOCOL_FLAG_HTTP2;
                let _ = WinHttpSetOption(
                    h_session,
                    WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL,
                    &http2_flag as *const u32 as *const core::ffi::c_void,
                    4,
                );
                let max_conns: u32 = 16;
                let _ = WinHttpSetOption(
                    h_session,
                    WINHTTP_OPTION_MAX_CONNS_PER_SERVER,
                    &max_conns as *const u32 as *const core::ffi::c_void,
                    4,
                );
            }
            h_session as usize
        }
    });
    if raw == 0 {
        Err("WinHttpOpen failed".to_string())
    } else {
        Ok(raw as *mut core::ffi::c_void)
    }
}

fn get_doh_connect(idx: usize) -> Result<*mut core::ffi::c_void, String> {
    let clamped = idx % DOH_ENDPOINTS.len();
    let (host_ip, _) = DOH_ENDPOINTS[clamped];
    let slot = &DOH_CONNECT_SLOTS[clamped];
    let h_session = get_doh_session()?;
    let raw = *slot.get_or_init(|| {
        let host_w: Vec<u16> = host_ip.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe { WinHttpConnect(h_session, host_w.as_ptr(), 443, 0) as usize }
    });
    if raw == 0 {
        Err("WinHttpConnect failed".to_string())
    } else {
        Ok(raw as *mut core::ffi::c_void)
    }
}

fn build_probe_query() -> Vec<u8> {
    let mut query = vec![
        0x4F, 0x56, // TXID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    query.extend_from_slice(&[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        0x00, 0x01, 0x00, 0x01,
    ]);
    query
}

/// Benchmarks all 5 DoH endpoints in parallel, picks the fastest healthy winner,
/// cools down failing endpoints, and returns a human-readable summary string.
pub async fn benchmark_auto_dns() -> Option<String> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(usize, Result<u64, ()>)>();
    let probe = build_probe_query();

    for idx in 0..DOH_ENDPOINTS.len() {
        ENDPOINT_COOLDOWN_UNTIL[idx].store(0, Ordering::Relaxed);
        let q = probe.clone();
        let tx_c = tx.clone();
        tokio::task::spawn_blocking(move || {
            let t0 = Instant::now();
            let res = post_doh_endpoint(idx, &q)
                .map(|_| t0.elapsed().as_millis() as u64)
                .map_err(|_| ());
            let _ = tx_c.send((idx, res));
        });
    }
    drop(tx);

    let mut successes: Vec<(usize, u64)> = Vec::new();
    let mut failed = [false; 5];
    let mut seen = 0usize;
    let overall_deadline = tokio::time::Instant::now() + Duration::from_millis(1600);
    let mut post_first_deadline: Option<tokio::time::Instant> = None;

    while seen < DOH_ENDPOINTS.len() {
        let deadline = post_first_deadline.unwrap_or(overall_deadline);
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some((idx, Ok(rtt_ms)))) => {
                seen += 1;
                successes.push((idx, rtt_ms));
                if post_first_deadline.is_none() {
                    let quick = tokio::time::Instant::now() + Duration::from_millis(250);
                    post_first_deadline = Some(quick.min(overall_deadline));
                }
            }
            Ok(Some((idx, Err(())))) => {
                seen += 1;
                failed[idx] = true;
            }
            Ok(None) | Err(_) => break,
        }
    }

    for (idx, was_err) in failed.iter().enumerate() {
        if *was_err || !successes.iter().any(|(s_idx, _)| *s_idx == idx) {
            mark_endpoint_failed(idx);
        }
    }

    if successes.is_empty() {
        return None;
    }

    successes.sort_by_key(|&(_, rtt)| rtt);
    let best_idx = successes[0].0;
    let best_rtt = successes[0].1;
    PREFERRED_DOH_IDX.store(best_idx, Ordering::Relaxed);

    let mut ranked: Vec<usize> = successes.iter().map(|&(i, _)| i).collect();
    for i in 0..DOH_ENDPOINTS.len() {
        if !ranked.contains(&i) {
            ranked.push(i);
        }
    }
    if let Ok(mut g) = AUTO_RANKED
        .get_or_init(|| Mutex::new(vec![0, 1, 2, 3, 4]))
        .lock()
    {
        *g = ranked;
    }

    let (ip, provider) = DOH_ENDPOINTS[best_idx];
    let summary = format!("{} ({}) · {}ms", ip, provider, best_rtt);
    if let Ok(mut g) = AUTO_SELECTED_INFO.get_or_init(|| Mutex::new(None)).lock() {
        *g = Some(summary.clone());
    }
    Some(summary)
}

struct InFlightGuard {
    key: Vec<u8>,
    tx: Option<watch::Sender<Option<InFlightResult>>>,
}

impl InFlightGuard {
    fn complete(mut self, res: InFlightResult) {
        {
            let map = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
            if let Ok(mut g) = map.lock() {
                g.remove(&self.key);
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(res));
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let map = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
                if let Ok(mut g) = map.lock() {
                    g.remove(&self.key);
                }
            }
            let _ = tx.send(Some(Err("in-flight query cancelled".to_string())));
        }
    }
}

async fn resolve_singleflight_with<F, Fut>(
    dns_query: &[u8],
    fetcher: F,
) -> Result<Vec<u8>, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    let Some(key) = canonical_dns_cache_key(dns_query) else {
        return fetcher().await;
    };

    enum Role {
        Leader(InFlightGuard),
        Follower(watch::Receiver<Option<InFlightResult>>),
    }

    let role = {
        let map = IN_FLIGHT.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = map.lock().map_err(|_| "IN_FLIGHT mutex poisoned".to_string())?;
        if let Some(rx) = guard.get(&key) {
            Role::Follower(rx.clone())
        } else {
            let (tx, rx) = watch::channel(None);
            guard.insert(key.clone(), rx);
            Role::Leader(InFlightGuard {
                key,
                tx: Some(tx),
            })
        }
    };

    match role {
        Role::Follower(mut rx) => {
            let wait_res = tokio::time::timeout(
                Duration::from_millis(SINGLEFLIGHT_WAIT_MS),
                rx.wait_for(|v| v.is_some()),
            )
            .await
            .map_err(|_| "Singleflight wait timed out".to_string())?
            .map_err(|_| "Singleflight channel closed".to_string())?;
            let res = wait_res
                .as_ref()
                .ok_or_else(|| "Singleflight empty result".to_string())?
                .clone()?;
            Ok(patch_txid(&res, dns_query))
        }
        Role::Leader(guard) => {
            let res = fetcher().await;
            if let Ok(ref resp) = res {
                cache_store(dns_query, resp);
            }
            guard.complete(res.clone());
            res
        }
    }
}

async fn fetch_doh_hedged_raw(q_orig: Vec<u8>, mode: DnsMode) -> Result<Vec<u8>, String> {
    let (primary, secondary) = pick_endpoint_pair_for_mode(mode);
    let q1 = q_orig.clone();
    let primary_fut = tokio::task::spawn_blocking(move || post_doh_endpoint(primary, &q1));
    tokio::pin!(primary_fut);

    let hedge_timer = tokio::time::sleep(Duration::from_millis(HEDGE_DELAY_MS));
    tokio::pin!(hedge_timer);

    tokio::select! {
        res = &mut primary_fut => {
            match res {
                Ok(Ok(r)) => Ok(r),
                _ => {
                    if mode == DnsMode::Auto {
                        mark_endpoint_failed(primary);
                    }
                    let q2 = q_orig;
                    let r = tokio::task::spawn_blocking(move || post_doh_endpoint(secondary, &q2))
                        .await
                        .map_err(|e| e.to_string())??;
                    if mode == DnsMode::Auto {
                        PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                    }
                    Ok(r)
                }
            }
        }
        _ = &mut hedge_timer => {
            let hedge_sem = HEDGE_SEM.get_or_init(|| Semaphore::new(MAX_CONCURRENT_HEDGES));
            if let Ok(_hedge_permit) = hedge_sem.try_acquire() {
                let q2 = q_orig;
                let secondary_fut = tokio::task::spawn_blocking(move || post_doh_endpoint(secondary, &q2));
                tokio::pin!(secondary_fut);

                tokio::select! {
                    res1 = &mut primary_fut => {
                        match res1 {
                            Ok(Ok(r)) => Ok(r),
                            _ => {
                                if mode == DnsMode::Auto {
                                    mark_endpoint_failed(primary);
                                }
                                let r = secondary_fut.await.map_err(|e| e.to_string())??;
                                if mode == DnsMode::Auto {
                                    PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                                }
                                Ok(r)
                            }
                        }
                    }
                    res2 = &mut secondary_fut => {
                        match res2 {
                            Ok(Ok(r)) => {
                                if mode == DnsMode::Auto {
                                    PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                                }
                                Ok(r)
                            }
                            _ => {
                                if mode == DnsMode::Auto {
                                    mark_endpoint_failed(secondary);
                                }
                                primary_fut.await.map_err(|e| e.to_string())?
                            }
                        }
                    }
                }
            } else {
                // Hedge budget saturated: wait for primary first without spawning extra blocking threads
                match primary_fut.await {
                    Ok(Ok(r)) => Ok(r),
                    _ => {
                        if mode == DnsMode::Auto {
                            mark_endpoint_failed(primary);
                        }
                        let q2 = q_orig;
                        let r = tokio::task::spawn_blocking(move || post_doh_endpoint(secondary, &q2))
                            .await
                            .map_err(|e| e.to_string())??;
                        if mode == DnsMode::Auto {
                            PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                        }
                        Ok(r)
                    }
                }
            }
        }
    }
}

/// Sends a raw DNS wire query over HTTPS (RFC 8484) using the configured DnsMode.
#[allow(dead_code)]
pub fn forward_doh_wire(dns_query: &[u8]) -> Result<Vec<u8>, String> {
    if dns_query.len() < 12 {
        return Err("DNS query too short".to_string());
    }
    if let Some(CacheLookup::Fresh(cached)) = cache_lookup_wire(dns_query) {
        return Ok(cached);
    }
    let (primary, secondary) = pick_endpoint_pair_for_mode(DnsMode::Auto);
    let resp = match post_doh_endpoint(primary, dns_query) {
        Ok(r) => r,
        Err(_) => {
            mark_endpoint_failed(primary);
            let r = post_doh_endpoint(secondary, dns_query).map_err(|e| {
                mark_endpoint_failed(secondary);
                e
            })?;
            PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
            r
        }
    };
    cache_store(dns_query, &resp);
    Ok(resp)
}

/// Async singleflight + bounded-hedged DoH forwarder.
pub async fn forward_doh_wire_hedged(dns_query: &[u8], mode: DnsMode) -> Result<Vec<u8>, String> {
    if dns_query.len() < 12 {
        return Err("DNS query too short".to_string());
    }
    if let Some(CacheLookup::Fresh(cached)) = cache_lookup_wire(dns_query) {
        return Ok(cached);
    }
    let q_owned = dns_query.to_vec();
    resolve_singleflight_with(dns_query, move || fetch_doh_hedged_raw(q_owned, mode)).await
}

/// Background SWR cache refresh, deduplicated via singleflight.
pub async fn refresh_doh_cache_bg(dns_query: Vec<u8>, mode: DnsMode) {
    if dns_query.len() < 12 {
        return;
    }
    let q_clone = dns_query.clone();
    let _ = resolve_singleflight_with(&dns_query, move || fetch_doh_hedged_raw(q_clone, mode)).await;
}

/// Pre-warms the Keep-Alive DoH TLS/HTTP2 connection asynchronously for the selected DnsMode.
pub fn prewarm_doh_async(rt: &tokio::runtime::Handle, mode: DnsMode) {
    if mode == DnsMode::System {
        return;
    }
    rt.spawn(async move {
        if mode == DnsMode::Auto {
            let _ = benchmark_auto_dns().await;
        } else {
            let query = build_probe_query();
            let _ = forward_doh_wire_hedged(&query, mode).await;
        }
    });
}

fn post_doh_endpoint(idx: usize, dns_query: &[u8]) -> Result<Vec<u8>, String> {
    let h_connect = get_doh_connect(idx)?;
    let verb_w: Vec<u16> = "POST\0".encode_utf16().collect();
    let path_w: Vec<u16> = "/dns-query\0".encode_utf16().collect();
    let headers_w: Vec<u16> =
        "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n\0"
            .encode_utf16()
            .collect();

    unsafe {
        let h_req = WinHttpOpenRequest(
            h_connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if h_req.is_null() {
            return Err("WinHttpOpenRequest failed".to_string());
        }

        let send_ok = WinHttpSendRequest(
            h_req,
            headers_w.as_ptr(),
            (headers_w.len().saturating_sub(1)) as u32,
            dns_query.as_ptr() as *const core::ffi::c_void,
            dns_query.len() as u32,
            dns_query.len() as u32,
            0,
        );
        if send_ok == 0 {
            WinHttpCloseHandle(h_req);
            return Err("WinHttpSendRequest failed".to_string());
        }

        if WinHttpReceiveResponse(h_req, std::ptr::null_mut()) == 0 {
            WinHttpCloseHandle(h_req);
            return Err("WinHttpReceiveResponse failed".to_string());
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = 4;
        let q_ok = WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status_code as *mut u32 as *mut core::ffi::c_void,
            &mut status_len,
            std::ptr::null_mut(),
        );
        if q_ok == 0 || status_code != 200 {
            WinHttpCloseHandle(h_req);
            return Err(format!("DoH HTTP status {}", status_code));
        }

        let mut resp = Vec::with_capacity(512);
        let mut buf = [0u8; 2048];
        let mut read_len: u32 = 0;
        loop {
            let r = WinHttpReadData(
                h_req,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut read_len,
            );
            if r == 0 || read_len == 0 {
                break;
            }
            resp.extend_from_slice(&buf[..read_len as usize]);
            if resp.len() >= 16384 {
                break;
            }
        }

        WinHttpCloseHandle(h_req);

        validate_dns_wire_response(dns_query, &resp)?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn build_query_with_name(txid: [u8; 2], labels: &[&[u8]]) -> Vec<u8> {
        let mut q = vec![
            txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for lbl in labels {
            q.push(lbl.len() as u8);
            q.extend_from_slice(lbl);
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        q
    }

    #[test]
    fn test_is_local_domain() {
        assert!(is_local_domain("localhost"));
        assert!(is_local_domain("localhost."));
        assert!(is_local_domain("intranet.local."));
        assert!(is_local_domain("printer.localdomain"));
        assert!(is_local_domain("router.home.arpa."));
        assert!(is_local_domain("192.168.0.1"));
        assert!(!is_local_domain("example.com"));
        assert!(!is_local_domain("www.google.com."));
    }

    #[test]
    fn test_dns_wire_validation_and_cache_txid() {
        clear_dns_cache();
        let q = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let valid_resp = [0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0, 1, 0, 0, 0, 0];
        assert!(validate_dns_wire_response(&q, &valid_resp).is_ok());

        let wrong_txid = [0x99, 0x99, 0x81, 0x80, 0x00, 0x01, 0, 1, 0, 0, 0, 0];
        assert!(validate_dns_wire_response(&q, &wrong_txid).is_err());

        let not_response = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        assert!(validate_dns_wire_response(&q, &not_response).is_err());

        let html_err = b"<html>403 Forbidden</html>";
        assert!(validate_dns_wire_response(&q, html_err).is_err());

        cache_store(&q, &valid_resp);
        let q2 = [0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        match cache_lookup_wire(&q2) {
            Some(CacheLookup::Fresh(hit)) => {
                assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
                assert_eq!(&hit[2..], &valid_resp[2..]);
            }
            other => panic!("expected Fresh cache hit, got {:?}", other),
        }
    }

    #[test]
    fn test_canonical_dns_cache_key_case_insensitive() {
        let q_lower = build_query_with_name([0x11, 0x22], &[b"www", b"Google", b"COM"]);
        let q_upper = build_query_with_name([0x99, 0x88], &[b"WWW", b"gOOGLE", b"com"]);
        assert_eq!(
            canonical_dns_cache_key(&q_lower),
            canonical_dns_cache_key(&q_upper)
        );
    }

    #[test]
    fn test_negative_cache_ttl_and_swr_states() {
        clear_dns_cache();
        let now = Instant::now();
        let q_pos = build_query_with_name([0x10, 0x01], &[b"pos", b"example", b"com"]);
        let resp_pos = [0x10, 0x01, 0x81, 0x80, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        cache_store_at(&q_pos, &resp_pos, now);

        assert!(matches!(
            cache_lookup_at(&q_pos, now + Duration::from_secs(60)),
            Some(CacheLookup::Fresh(_))
        ));
        assert!(matches!(
            cache_lookup_at(&q_pos, now + Duration::from_secs(150)),
            Some(CacheLookup::Stale(_))
        ));
        assert!(cache_lookup_at(&q_pos, now + Duration::from_secs(500)).is_none());

        let q_neg = build_query_with_name([0x10, 0x02], &[b"nx", b"example", b"com"]);
        let resp_neg = [0x10, 0x02, 0x81, 0x83, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        cache_store_at(&q_neg, &resp_neg, now);
        assert!(matches!(
            cache_lookup_at(&q_neg, now + Duration::from_secs(20)),
            Some(CacheLookup::Fresh(_))
        ));
        assert!(cache_lookup_at(&q_neg, now + Duration::from_secs(35)).is_none());
    }

    #[test]
    fn test_singleflight_coalesces_concurrent_queries() {
        clear_dns_cache();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio test rt");

        let fetch_count = Arc::new(AtomicUsize::new(0));
        rt.block_on(async {
            let mut handles = Vec::new();
            for i in 0..8u8 {
                let fc = fetch_count.clone();
                handles.push(tokio::spawn(async move {
                    let q = build_query_with_name([0xA0 + i, 0x10 + i], &[b"sf", b"test", b"org"]);
                    let q_for_closure = q.clone();
                    resolve_singleflight_with(&q, move || {
                        let fc_inner = fc.clone();
                        let q_inner = q_for_closure;
                        async move {
                            fc_inner.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            let mut resp = q_inner;
                            resp[2] = 0x81;
                            resp[3] = 0x80;
                            Ok(resp)
                        }
                    })
                    .await
                    .map(|r| (i, r))
                }));
            }

            for h in handles {
                let (i, resp) = h.await.unwrap().unwrap();
                assert_eq!(resp[0], 0xA0 + i);
                assert_eq!(resp[1], 0x10 + i);
            }
            assert_eq!(fetch_count.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn test_pick_endpoint_pair_for_mode() {
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Google), (0, 1));
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Cloudflare), (2, 3));
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Auto), (0, 1));
    }

    #[test]
    #[ignore]
    fn test_live_winhttp_doh_probe() {
        let q = build_probe_query();
        for (idx, name) in [(0usize, "Google 8.8.8.8"), (1usize, "Google 8.8.4.4")] {
            let t0 = Instant::now();
            let resp = post_doh_endpoint(idx, &q).expect("WinHTTP DoH probe should succeed");
            assert!(resp.len() >= 12);
            println!(
                "WinHTTP HTTP/2 DoH {} OK: {} bytes in {} ms",
                name,
                resp.len(),
                t0.elapsed().as_millis()
            );
        }
    }
}
