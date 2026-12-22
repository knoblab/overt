//! DNS-over-HTTPS (RFC 8484) wire-format forwarder & local-domain detector

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinInet::{
    HttpOpenRequestW, HttpQueryInfoW, HttpSendRequestW, InternetCloseHandle, InternetConnectW,
    InternetOpenW, InternetReadFile, InternetSetOptionW, HTTP_QUERY_FLAG_NUMBER,
    HTTP_QUERY_STATUS_CODE, INTERNET_FLAG_KEEP_CONNECTION, INTERNET_FLAG_NO_CACHE_WRITE,
    INTERNET_FLAG_RELOAD, INTERNET_FLAG_SECURE, INTERNET_OPEN_TYPE_DIRECT,
    INTERNET_OPTION_CONNECT_TIMEOUT, INTERNET_OPTION_RECEIVE_TIMEOUT, INTERNET_SERVICE_HTTP,
};

use crate::config::DnsMode;
use crate::packet;

const DNS_CACHE_MAX_ENTRIES: usize = 2048;
const INTERNET_OPTION_MAX_CONNS_PER_SERVER: u32 = 73;
const INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER: u32 = 74;
pub const DOH_ENDPOINTS: [(&str, &str); 5] = [
    ("8.8.8.8", "Google"),
    ("8.8.4.4", "Google"),
    ("1.1.1.1", "Cloudflare"),
    ("1.0.0.1", "Cloudflare"),
    ("9.9.9.9", "Quad9"),
];
const DOH_COOLDOWN_MS: u64 = 300_000;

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
static DNS_CACHE: OnceLock<Mutex<HashMap<Vec<u8>, (Vec<u8>, Instant)>>> = OnceLock::new();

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

fn cache_lookup(dns_query: &[u8]) -> Option<Vec<u8>> {
    if dns_query.len() < 12 || dns_query.len() > 512 {
        return None;
    }
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().ok()?;
    let key = &dns_query[2..];
    let now = Instant::now();
    if let Some((cached, expires_at)) = guard.get(key) {
        if *expires_at > now && cached.len() >= 12 {
            let mut out = cached.clone();
            out[0] = dns_query[0];
            out[1] = dns_query[1];
            return Some(out);
        }
        guard.remove(key);
    }
    None
}

fn cache_store(dns_query: &[u8], resp: &[u8]) {
    if dns_query.len() < 12 || dns_query.len() > 512 || resp.len() < 12 || resp.len() > 4096 {
        return;
    }
    let rcode = resp[3] & 0x0F;
    let tc = resp[2] & 0x02;
    if (rcode != 0 && rcode != 3) || tc != 0 {
        return;
    }
    let ttl_secs = packet::extract_dns_min_ttl(resp)
        .map(|t| t.clamp(60, 600) as u64)
        .unwrap_or(120);
    let cache = DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        let now = Instant::now();
        if guard.len() >= DNS_CACHE_MAX_ENTRIES {
            guard.retain(|_, (_, exp)| *exp > now);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            dns_query[2..].to_vec(),
            (resp.to_vec(), now + Duration::from_secs(ttl_secs)),
        );
    }
}

fn get_doh_session() -> Result<*mut core::ffi::c_void, String> {
    let raw = *DOH_SESSION.get_or_init(|| {
        let agent_w: Vec<u16> = format!("overt/{}\0", env!("CARGO_PKG_VERSION"))
            .encode_utf16()
            .collect();
        unsafe {
            let h_internet = InternetOpenW(
                agent_w.as_ptr(),
                INTERNET_OPEN_TYPE_DIRECT,
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            if !h_internet.is_null() {
                let mut timeout_ms: u32 = 1500;
                let _ = InternetSetOptionW(
                    h_internet,
                    INTERNET_OPTION_CONNECT_TIMEOUT,
                    &mut timeout_ms as *mut u32 as *mut core::ffi::c_void,
                    4,
                );
                let _ = InternetSetOptionW(
                    h_internet,
                    INTERNET_OPTION_RECEIVE_TIMEOUT,
                    &mut timeout_ms as *mut u32 as *mut core::ffi::c_void,
                    4,
                );
                let mut max_conns: u32 = 16;
                let _ = InternetSetOptionW(
                    h_internet,
                    INTERNET_OPTION_MAX_CONNS_PER_SERVER,
                    &mut max_conns as *mut u32 as *mut core::ffi::c_void,
                    4,
                );
                let _ = InternetSetOptionW(
                    h_internet,
                    INTERNET_OPTION_MAX_CONNS_PER_1_0_SERVER,
                    &mut max_conns as *mut u32 as *mut core::ffi::c_void,
                    4,
                );
            }
            h_internet as usize
        }
    });
    if raw == 0 {
        Err("InternetOpenW failed".to_string())
    } else {
        Ok(raw as *mut core::ffi::c_void)
    }
}

fn get_doh_connect(idx: usize) -> Result<*mut core::ffi::c_void, String> {
    let clamped = idx % DOH_ENDPOINTS.len();
    let (host_ip, _) = DOH_ENDPOINTS[clamped];
    let slot = &DOH_CONNECT_SLOTS[clamped];
    let h_internet = get_doh_session()?;
    let raw = *slot.get_or_init(|| {
        let host_w: Vec<u16> = host_ip.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            InternetConnectW(
                h_internet,
                host_w.as_ptr(),
                443,
                std::ptr::null(),
                std::ptr::null(),
                INTERNET_SERVICE_HTTP,
                0,
                0,
            ) as usize
        }
    });
    if raw == 0 {
        Err("InternetConnectW failed".to_string())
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

/// Sends a raw DNS wire query over HTTPS (RFC 8484) using the configured DnsMode.
#[allow(dead_code)]
pub fn forward_doh_wire(dns_query: &[u8]) -> Result<Vec<u8>, String> {
    if dns_query.len() < 12 {
        return Err("DNS query too short".to_string());
    }
    if let Some(cached) = cache_lookup(dns_query) {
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

/// Async hedged DoH forwarder: races primary endpoint against a 300ms timer,
/// launching the secondary endpoint in parallel if primary stalls past 300ms.
pub async fn forward_doh_wire_hedged(dns_query: &[u8], mode: DnsMode) -> Result<Vec<u8>, String> {
    if dns_query.len() < 12 {
        return Err("DNS query too short".to_string());
    }
    if let Some(cached) = cache_lookup(dns_query) {
        return Ok(cached);
    }

    let (primary, secondary) = pick_endpoint_pair_for_mode(mode);
    let q_orig = dns_query.to_vec();
    let q1 = q_orig.clone();
    let primary_fut = tokio::task::spawn_blocking(move || post_doh_endpoint(primary, &q1));
    tokio::pin!(primary_fut);

    let hedge_timer = tokio::time::sleep(Duration::from_millis(300));
    tokio::pin!(hedge_timer);

    let resp = tokio::select! {
        res = &mut primary_fut => {
            match res {
                Ok(Ok(r)) => r,
                _ => {
                    if mode == DnsMode::Auto {
                        mark_endpoint_failed(primary);
                    }
                    let q2 = q_orig.clone();
                    let r = tokio::task::spawn_blocking(move || post_doh_endpoint(secondary, &q2))
                        .await
                        .map_err(|e| e.to_string())??;
                    if mode == DnsMode::Auto {
                        PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                    }
                    r
                }
            }
        }
        _ = &mut hedge_timer => {
            let q2 = q_orig.clone();
            let secondary_fut = tokio::task::spawn_blocking(move || post_doh_endpoint(secondary, &q2));
            tokio::pin!(secondary_fut);

            tokio::select! {
                res1 = &mut primary_fut => {
                    match res1 {
                        Ok(Ok(r)) => r,
                        _ => {
                            if mode == DnsMode::Auto {
                                mark_endpoint_failed(primary);
                            }
                            let r = secondary_fut.await.map_err(|e| e.to_string())??;
                            if mode == DnsMode::Auto {
                                PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                            }
                            r
                        }
                    }
                }
                res2 = &mut secondary_fut => {
                    match res2 {
                        Ok(Ok(r)) => {
                            if mode == DnsMode::Auto {
                                PREFERRED_DOH_IDX.store(secondary, Ordering::Relaxed);
                            }
                            r
                        }
                        _ => {
                            if mode == DnsMode::Auto {
                                mark_endpoint_failed(secondary);
                            }
                            primary_fut.await.map_err(|e| e.to_string())??
                        }
                    }
                }
            }
        }
    };

    cache_store(&q_orig, &resp);
    Ok(resp)
}

/// Pre-warms the Keep-Alive DoH TLS connection asynchronously for the selected DnsMode.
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
        let h_req = HttpOpenRequestW(
            h_connect,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            INTERNET_FLAG_SECURE
                | INTERNET_FLAG_RELOAD
                | INTERNET_FLAG_NO_CACHE_WRITE
                | INTERNET_FLAG_KEEP_CONNECTION,
            0,
        );
        if h_req.is_null() {
            return Err("HttpOpenRequestW failed".to_string());
        }

        let ok = HttpSendRequestW(
            h_req,
            headers_w.as_ptr(),
            (headers_w.len().saturating_sub(1)) as u32,
            dns_query.as_ptr() as *mut core::ffi::c_void,
            dns_query.len() as u32,
        );
        if ok == 0 {
            InternetCloseHandle(h_req);
            return Err("HttpSendRequestW failed".to_string());
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = 4;
        let q_ok = HttpQueryInfoW(
            h_req,
            HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
            &mut status_code as *mut u32 as *mut core::ffi::c_void,
            &mut status_len,
            std::ptr::null_mut(),
        );
        if q_ok == 0 || status_code != 200 {
            InternetCloseHandle(h_req);
            return Err(format!("DoH HTTP status {}", status_code));
        }

        let mut resp = Vec::with_capacity(512);
        let mut buf = [0u8; 2048];
        let mut read_len: u32 = 0;
        loop {
            let r = InternetReadFile(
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

        InternetCloseHandle(h_req);

        validate_dns_wire_response(dns_query, &resp)?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let hit = cache_lookup(&q2).expect("cache should hit with new TXID");
        assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
        assert_eq!(&hit[2..], &valid_resp[2..]);
    }

    #[test]
    fn test_pick_endpoint_pair_for_mode() {
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Google), (0, 1));
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Cloudflare), (2, 3));
        assert_eq!(pick_endpoint_pair_for_mode(DnsMode::Auto), (0, 1));
    }
}
