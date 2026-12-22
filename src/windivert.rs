//! Dynamic WinDivert 2.2.2 FFI, SCM driver status inspection, and packet engine

use std::collections::VecDeque;
use std::ffi::{c_void, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::Semaphore;
use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};

use crate::config::{AppConfig, DesyncMode, DnsMode, EngineConfig};
use crate::guard::get_app_dir;
use crate::logging::{add_debug_log, add_log};
use crate::packet;
use crate::resolver;
use crate::tls;

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
const WINDIVERT_FLAG_DROP: u64 = 0x0002;
const WINDIVERT_HELPER_TCP_ONLY: u64 = 0x01 | 0x02 | 0x04 | 0x10;
const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const MAX_PACKET_SIZE: usize = 65535;
const BATCH_MAX_PKTS: usize = 64;
const BATCH_BUF_SIZE: usize = 128 * 1024;
const MAX_CONCURRENT_DOH: usize = 32;
const MAX_ESCALATED_IPS: usize = 48;
const MAX_LEARNED_DOMAINS: usize = 64;
const MAX_IPS_PER_DOMAIN: usize = 4;
const LEARNED_FRAG_TTL_SECS: u64 = 14 * 24 * 3600;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
}

impl WinDivertAddress {
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= 1 << 17;
        } else {
            self.flags &= !(1 << 17);
        }
    }

    pub fn set_impostor(&mut self, impostor: bool) {
        if impostor {
            self.flags |= 1 << 19;
        } else {
            self.flags &= !(1 << 19);
        }
    }

    pub fn set_ip_checksum_valid(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 21;
        } else {
            self.flags &= !(1 << 21);
        }
    }

    pub fn is_tcp_checksum_valid(&self) -> bool {
        (self.flags & (1 << 22)) != 0
    }

    pub fn set_tcp_checksum_valid(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 22;
        } else {
            self.flags &= !(1 << 22);
        }
    }

    #[allow(dead_code)]
    pub fn set_udp_checksum_valid(&mut self, valid: bool) {
        if valid {
            self.flags |= 1 << 23;
        } else {
            self.flags &= !(1 << 23);
        }
    }
}

type FnWinDivertOpen = unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize;
type FnWinDivertRecv =
    unsafe extern "system" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnWinDivertSend =
    unsafe extern "system" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnWinDivertRecvEx = unsafe extern "system" fn(
    isize,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
type FnWinDivertSendEx = unsafe extern "system" fn(
    isize,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
type FnWinDivertShutdown = unsafe extern "system" fn(isize, i32) -> i32;
type FnWinDivertClose = unsafe extern "system" fn(isize) -> i32;
type FnWinDivertSetParam = unsafe extern "system" fn(isize, i32, u64) -> i32;
type FnWinDivertHelperCalcChecksums =
    unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

struct WinDivertApi {
    open: FnWinDivertOpen,
    recv: FnWinDivertRecv,
    send: FnWinDivertSend,
    recv_ex: Option<FnWinDivertRecvEx>,
    send_ex: Option<FnWinDivertSendEx>,
    shutdown: FnWinDivertShutdown,
    close: FnWinDivertClose,
    set_param: Option<FnWinDivertSetParam>,
    calc_checksums: FnWinDivertHelperCalcChecksums,
}

static WD_API: OnceLock<Result<WinDivertApi, String>> = OnceLock::new();
static ENGINE_START_INSTANT: OnceLock<Instant> = OnceLock::new();

#[inline]
fn coarse_secs() -> u32 {
    ENGINE_START_INSTANT
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs() as u32
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn load_api() -> Result<&'static WinDivertApi, String> {
    let res = WD_API.get_or_init(|| unsafe {
        let dll_path = exe_dir().join("WinDivert.dll");
        let path_w: Vec<u16> = if dll_path.exists() {
            dll_path
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        } else {
            "WinDivert.dll\0".encode_utf16().collect()
        };

        let h_mod = LoadLibraryW(path_w.as_ptr());
        if h_mod.is_null() {
            return Err(format!(
                "Failed to load WinDivert.dll (code {})",
                GetLastError()
            ));
        }

        macro_rules! load_sym {
            ($name:literal, $ty:ty) => {{
                let ptr = GetProcAddress(h_mod, $name.as_ptr())
                    .ok_or_else(|| format!("Missing symbol in WinDivert.dll"))?;
                std::mem::transmute::<_, $ty>(ptr)
            }};
        }

        let set_param = GetProcAddress(h_mod, b"WinDivertSetParam\0".as_ptr())
            .map(|ptr| std::mem::transmute::<_, FnWinDivertSetParam>(ptr));
        let recv_ex = GetProcAddress(h_mod, b"WinDivertRecvEx\0".as_ptr())
            .map(|ptr| std::mem::transmute::<_, FnWinDivertRecvEx>(ptr));
        let send_ex = GetProcAddress(h_mod, b"WinDivertSendEx\0".as_ptr())
            .map(|ptr| std::mem::transmute::<_, FnWinDivertSendEx>(ptr));

        Ok(WinDivertApi {
            open: load_sym!(b"WinDivertOpen\0", FnWinDivertOpen),
            recv: load_sym!(b"WinDivertRecv\0", FnWinDivertRecv),
            send: load_sym!(b"WinDivertSend\0", FnWinDivertSend),
            recv_ex,
            send_ex,
            shutdown: load_sym!(b"WinDivertShutdown\0", FnWinDivertShutdown),
            close: load_sym!(b"WinDivertClose\0", FnWinDivertClose),
            set_param,
            calc_checksums: load_sym!(
                b"WinDivertHelperCalcChecksums\0",
                FnWinDivertHelperCalcChecksums
            ),
        })
    });

    match res {
        Ok(api) => Ok(api),
        Err(e) => Err(e.clone()),
    }
}

#[derive(Debug, Clone, Default)]
pub struct DriverStatus {
    pub dll_present: bool,
    pub sys_present: bool,
    pub service_registered: bool,
    pub service_running: bool,
}

pub fn query_driver_status() -> DriverStatus {
    let dir = exe_dir();
    let dll_present = dir.join("WinDivert.dll").exists();
    let sys_present = dir.join("WinDivert64.sys").exists();

    let mut service_registered = false;
    let mut service_running = false;

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if !scm.is_null() {
            let svc_name: Vec<u16> = "WinDivert\0".encode_utf16().collect();
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
            if !svc.is_null() {
                service_registered = true;
                let mut status: SERVICE_STATUS = std::mem::zeroed();
                if QueryServiceStatus(svc, &mut status) != 0 {
                    service_running = status.dwCurrentState == SERVICE_RUNNING;
                }
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
        }
    }

    DriverStatus {
        dll_present,
        sys_present,
        service_registered,
        service_running,
    }
}

#[derive(Clone, Default)]
pub struct EngineStats {
    pub packets_desynced: Arc<AtomicU64>,
    pub quic_blocked: Arc<AtomicU64>,
    pub doh_resolved: Arc<AtomicU64>,
}

const FLOW_TABLE_SLOTS: usize = 4096;
const FLOW_PROBE_LIMIT: usize = 16;
const FLOW_SIG_EMPTY: u64 = 0;
const FLOW_SIG_TOMBSTONE: u64 = u64::MAX;
const FLOW_IDLE_EXPIRY_SECS: u32 = 120;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    client_port: u16,
    server_port: u16,
    server_ip_hash: u64,
}

struct FlowSlot {
    sig: AtomicU64,
    val: AtomicU64,
}

impl FlowSlot {
    fn empty() -> Self {
        Self {
            sig: AtomicU64::new(FLOW_SIG_EMPTY),
            val: AtomicU64::new(0),
        }
    }
}

/// Lock-free fixed-size atomic flow table for `TlsRecordFrag` `seq`/`ack` delta tracking.
/// Eliminates `Mutex`, `SipHash`, heap allocations, and `Instant::now()` calls on packet hot paths.
struct FlowSeqTable {
    active_hint: AtomicUsize,
    slots: Box<[FlowSlot]>,
}

impl FlowSeqTable {
    fn new() -> Self {
        let mut vec = Vec::with_capacity(FLOW_TABLE_SLOTS);
        for _ in 0..FLOW_TABLE_SLOTS {
            vec.push(FlowSlot::empty());
        }
        Self {
            active_hint: AtomicUsize::new(0),
            slots: vec.into_boxed_slice(),
        }
    }

    #[inline]
    fn hash_ip_v4(ip: [u8; 4]) -> u64 {
        u32::from_be_bytes(ip) as u64
    }

    #[inline]
    fn hash_ip_v6(ip: [u8; 16]) -> u64 {
        let lo = u64::from_be_bytes([ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]]);
        let hi = u64::from_be_bytes([ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]]);
        lo ^ hi.rotate_left(13)
    }

    #[inline]
    fn key_outbound(tcp: &packet::ParsedTcp) -> FlowKey {
        let server_ip_hash = if let Some(v4) = tcp.dst_ip_v4 {
            Self::hash_ip_v4(v4)
        } else if let Some(v6) = tcp.dst_ip_v6 {
            Self::hash_ip_v6(v6)
        } else {
            0
        };
        FlowKey {
            client_port: tcp.src_port,
            server_port: tcp.dst_port,
            server_ip_hash,
        }
    }

    #[inline]
    fn key_inbound(pkt: &[u8], tcp: &packet::ParsedTcp) -> FlowKey {
        let server_ip_hash = if tcp.is_ipv6 && pkt.len() >= 24 {
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(&pkt[8..24]);
            Self::hash_ip_v6(v6)
        } else if !tcp.is_ipv6 && pkt.len() >= 16 {
            Self::hash_ip_v4([pkt[12], pkt[13], pkt[14], pkt[15]])
        } else {
            0
        };
        FlowKey {
            client_port: tcp.dst_port,
            server_port: tcp.src_port,
            server_ip_hash,
        }
    }

    #[inline]
    fn key_sig(key: FlowKey) -> u64 {
        let ports = ((key.client_port as u64) << 16) | (key.server_port as u64);
        let mut z = key.server_ip_hash ^ ports.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        if z == FLOW_SIG_EMPTY || z == FLOW_SIG_TOMBSTONE {
            1
        } else {
            z
        }
    }

    #[inline]
    fn pack_val(delta: i32, sec: u32) -> u64 {
        (delta as u32 as u64) | ((sec as u64) << 32)
    }

    #[inline]
    fn unpack_delta(packed: u64) -> i32 {
        (packed & 0xFFFF_FFFF) as u32 as i32
    }

    #[inline]
    fn unpack_sec(packed: u64) -> u32 {
        (packed >> 32) as u32
    }

    fn insert(&self, key: FlowKey, delta: i32) {
        let sig = Self::key_sig(key);
        let start = (sig as usize) & (FLOW_TABLE_SLOTS - 1);
        let now_sec = coarse_secs();
        let packed = Self::pack_val(delta, now_sec);
        let mut first_free: Option<usize> = None;

        for step in 0..FLOW_PROBE_LIMIT {
            let idx = (start + step) & (FLOW_TABLE_SLOTS - 1);
            let s = self.slots[idx].sig.load(Ordering::Relaxed);
            if s == sig {
                self.slots[idx].val.store(packed, Ordering::Relaxed);
                return;
            }
            if s == FLOW_SIG_EMPTY {
                let target = first_free.unwrap_or(idx);
                self.slots[target].val.store(packed, Ordering::Relaxed);
                self.slots[target].sig.store(sig, Ordering::Release);
                self.active_hint.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if first_free.is_none() {
                if s == FLOW_SIG_TOMBSTONE {
                    first_free = Some(idx);
                } else {
                    let prev_sec = Self::unpack_sec(self.slots[idx].val.load(Ordering::Relaxed));
                    if now_sec.saturating_sub(prev_sec) > FLOW_IDLE_EXPIRY_SECS {
                        first_free = Some(idx);
                    }
                }
            }
        }

        let target = first_free.unwrap_or(start);
        let was_empty_or_tomb = matches!(
            self.slots[target].sig.load(Ordering::Relaxed),
            FLOW_SIG_EMPTY | FLOW_SIG_TOMBSTONE
        );
        self.slots[target].val.store(packed, Ordering::Relaxed);
        self.slots[target].sig.store(sig, Ordering::Release);
        if was_empty_or_tomb {
            self.active_hint.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn lookup(&self, key: FlowKey) -> Option<i32> {
        if self.active_hint.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let sig = Self::key_sig(key);
        let start = (sig as usize) & (FLOW_TABLE_SLOTS - 1);

        for step in 0..FLOW_PROBE_LIMIT {
            let idx = (start + step) & (FLOW_TABLE_SLOTS - 1);
            let s = self.slots[idx].sig.load(Ordering::Acquire);
            if s == sig {
                let v = self.slots[idx].val.load(Ordering::Relaxed);
                return Some(Self::unpack_delta(v));
            }
            if s == FLOW_SIG_EMPTY {
                return None;
            }
        }
        None
    }

    #[inline]
    fn clear(&self, key: FlowKey) {
        if self.active_hint.load(Ordering::Relaxed) == 0 {
            return;
        }
        let sig = Self::key_sig(key);
        let start = (sig as usize) & (FLOW_TABLE_SLOTS - 1);

        for step in 0..FLOW_PROBE_LIMIT {
            let idx = (start + step) & (FLOW_TABLE_SLOTS - 1);
            let s = self.slots[idx].sig.load(Ordering::Acquire);
            if s == sig {
                self.slots[idx].sig.store(FLOW_SIG_TOMBSTONE, Ordering::Release);
                let _ = self
                    .active_hint
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_sub(1))
                    });
                return;
            }
            if s == FLOW_SIG_EMPTY {
                return;
            }
        }
    }
}

#[derive(Clone)]
struct RecentHandshake {
    client_port: u16,
    server_ip: IpAddr,
    expected_server_seq: u32,
    sni: Option<String>,
    created_at: Instant,
}

struct RecentHandshakes {
    entries: Mutex<VecDeque<RecentHandshake>>,
}

impl RecentHandshakes {
    fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(64)),
        }
    }

    fn record(
        &self,
        client_port: u16,
        server_ip: IpAddr,
        expected_server_seq: u32,
        sni: Option<String>,
    ) {
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(front) = g.front() {
            if now.duration_since(front.created_at) > Duration::from_secs(3) || g.len() >= 128 {
                g.pop_front();
            } else {
                break;
            }
        }
        g.push_back(RecentHandshake {
            client_port,
            server_ip,
            expected_server_seq,
            sni,
            created_at: now,
        });
    }

    fn match_early_block(
        &self,
        client_port: u16,
        server_ip: IpAddr,
        inbound_seq: u32,
    ) -> Option<Option<String>> {
        let now = Instant::now();
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(front) = g.front() {
            if now.duration_since(front.created_at) > Duration::from_secs(3) {
                g.pop_front();
            } else {
                break;
            }
        }
        let pos = g.iter().rposition(|e| {
            e.client_port == client_port
                && e.server_ip == server_ip
                && now.duration_since(e.created_at) <= Duration::from_millis(2000)
                && inbound_seq.wrapping_sub(e.expected_server_seq) <= 32
        })?;
        g.remove(pos).map(|e| e.sni)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LearnedDomainEntry {
    domain: String,
    last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LearnedIpEntry {
    ip: String,
    last_seen: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedFragList {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    domain_entries: Vec<LearnedDomainEntry>,
    #[serde(default)]
    ip_entries: Vec<LearnedIpEntry>,
}

#[inline]
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn cap_resolved_ips(domain: &str, max_per_domain: usize) -> Vec<IpAddr> {
    let Ok(addrs) = (domain, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(max_per_domain);
    for sa in addrs {
        let ip = sa.ip();
        if is_escalatable_ip(ip) && !out.contains(&ip) {
            out.push(ip);
            if out.len() >= max_per_domain {
                break;
            }
        }
    }
    out
}

fn is_escalatable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
            {
                return false;
            }
            !packet::is_doh_server_v4(v4.octets())
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
            {
                return false;
            }
            !packet::is_doh_server_v6(v6.octets())
        }
    }
}

fn build_ip_filter(ips: &[IpAddr], outbound: bool) -> Option<String> {
    if ips.is_empty() {
        return None;
    }
    let mut terms = Vec::with_capacity(ips.len());
    for ip in ips {
        match ip {
            IpAddr::V4(v4) => {
                if outbound {
                    terms.push(format!("ip.DstAddr == {}", v4));
                } else {
                    terms.push(format!("ip.SrcAddr == {}", v4));
                }
            }
            IpAddr::V6(v6) => {
                if outbound {
                    terms.push(format!("ipv6.DstAddr == {}", v6));
                } else {
                    terms.push(format!("ipv6.SrcAddr == {}", v6));
                }
            }
        }
    }
    let joined = terms.join(" or ");
    if outbound {
        Some(format!(
            "outbound and !impostor and !loopback and tcp and tcp.DstPort == 443 and ({})",
            joined
        ))
    } else {
        Some(format!(
            "inbound and !impostor and !loopback and tcp and tcp.SrcPort == 443 and ({})",
            joined
        ))
    }
}

struct EscalatedFragStore {
    active_count: AtomicUsize,
    active_ips: RwLock<Vec<(IpAddr, u64)>>,
    domains: Mutex<Vec<(String, u64)>>,
}

impl EscalatedFragStore {
    fn from_persisted(parsed: PersistedFragList, now: u64) -> Self {
        let mut ips: Vec<(IpAddr, u64)> = Vec::new();
        let mut domains: Vec<(String, u64)> = Vec::new();

        for ent in parsed.ip_entries {
            if now.saturating_sub(ent.last_seen) > LEARNED_FRAG_TTL_SECS {
                continue;
            }
            if let Ok(ip) = ent.ip.trim().parse::<IpAddr>() {
                if is_escalatable_ip(ip)
                    && !ips.iter().any(|(x, _)| *x == ip)
                    && ips.len() < MAX_ESCALATED_IPS
                {
                    ips.push((ip, ent.last_seen));
                }
            }
        }
        for raw_ip in parsed.ips {
            if let Ok(ip) = raw_ip.trim().parse::<IpAddr>() {
                if is_escalatable_ip(ip)
                    && !ips.iter().any(|(x, _)| *x == ip)
                    && ips.len() < MAX_ESCALATED_IPS
                {
                    ips.push((ip, now));
                }
            }
        }

        for ent in parsed.domain_entries {
            if now.saturating_sub(ent.last_seen) > LEARNED_FRAG_TTL_SECS {
                continue;
            }
            let clean = ent.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty()
                && !domains.iter().any(|(d, _)| d == &clean)
                && domains.len() < MAX_LEARNED_DOMAINS
            {
                domains.push((clean, ent.last_seen));
            }
        }
        for raw_dom in parsed.domains {
            let clean = raw_dom.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty()
                && !domains.iter().any(|(d, _)| d == &clean)
                && domains.len() < MAX_LEARNED_DOMAINS
            {
                domains.push((clean, now));
            }
        }

        Self {
            active_count: AtomicUsize::new(ips.len()),
            active_ips: RwLock::new(ips),
            domains: Mutex::new(domains),
        }
    }

    fn load() -> Self {
        let path = get_app_dir().join("learned_frag.json");
        let now = unix_now_secs();
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<PersistedFragList>(&content) {
                return Self::from_persisted(parsed, now);
            }
        }
        Self {
            active_count: AtomicUsize::new(0),
            active_ips: RwLock::new(Vec::new()),
            domains: Mutex::new(Vec::new()),
        }
    }

    fn save(&self) {
        let ip_entries: Vec<LearnedIpEntry> = self
            .active_ips
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(ip, ts)| LearnedIpEntry {
                ip: ip.to_string(),
                last_seen: *ts,
            })
            .collect();
        let domain_entries: Vec<LearnedDomainEntry> = self
            .domains
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(d, ts)| LearnedDomainEntry {
                domain: d.clone(),
                last_seen: *ts,
            })
            .collect();
        let payload = PersistedFragList {
            domains: Vec::new(),
            ips: Vec::new(),
            domain_entries,
            ip_entries,
        };
        let path = get_app_dir().join("learned_frag.json");
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = std::fs::write(path, text);
        }
    }

    fn counts(&self) -> (usize, usize) {
        let dom_cnt = self.domains.lock().unwrap_or_else(|e| e.into_inner()).len();
        let ip_cnt = self.active_count.load(Ordering::Relaxed);
        (dom_cnt, ip_cnt)
    }

    fn clear_all(&self) {
        self.domains.lock().unwrap_or_else(|e| e.into_inner()).clear();
        {
            let mut ig = self.active_ips.write().unwrap_or_else(|e| e.into_inner());
            ig.clear();
            self.active_count.store(0, Ordering::Relaxed);
        }
        let path = get_app_dir().join("learned_frag.json");
        let _ = std::fs::remove_file(path);
    }

    #[inline]
    fn is_ip_active(&self, ip: IpAddr) -> bool {
        if self.active_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let g = self.active_ips.read().unwrap_or_else(|e| e.into_inner());
        g.iter().any(|(x, _)| *x == ip)
    }

    fn is_domain_learned(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        let g = self.domains.lock().unwrap_or_else(|e| e.into_inner());
        g.iter().any(|(d, _)| d == &clean)
    }

    fn snapshot_ips(&self) -> Vec<IpAddr> {
        self.active_ips
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(ip, _)| *ip)
            .collect()
    }

    fn snapshot_domains(&self) -> Vec<String> {
        self.domains
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(d, _)| d.clone())
            .collect()
    }

    /// Records `ips` and optional `domain`. Returns `Some(updated_ips)` if `active_ips` changed.
    fn record_escalation(&self, new_ips: &[IpAddr], domain: Option<&str>) -> Option<Vec<IpAddr>> {
        let now = unix_now_secs();
        let mut domain_changed = false;
        if let Some(raw) = domain {
            let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                let mut dg = self.domains.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(pos) = dg.iter().position(|(d, _)| d == &clean) {
                    dg[pos].1 = now;
                } else {
                    if dg.len() >= MAX_LEARNED_DOMAINS {
                        dg.remove(0);
                    }
                    dg.push((clean, now));
                    domain_changed = true;
                }
            }
        }

        let mut ip_changed = false;
        let snapshot = {
            let mut ig = self.active_ips.write().unwrap_or_else(|e| e.into_inner());
            for &ip in new_ips {
                if !is_escalatable_ip(ip) {
                    continue;
                }
                if let Some(pos) = ig.iter().position(|(x, _)| *x == ip) {
                    ig[pos].1 = now;
                } else {
                    if ig.len() >= MAX_ESCALATED_IPS {
                        ig.pop();
                    }
                    ig.insert(0, (ip, now));
                    ip_changed = true;
                }
            }
            self.active_count.store(ig.len(), Ordering::Relaxed);
            if ip_changed {
                Some(ig.iter().map(|(x, _)| *x).collect())
            } else {
                None
            }
        };

        if domain_changed || ip_changed {
            self.save();
        }
        snapshot
    }
}

pub fn query_persisted_auto_frag_counts() -> (usize, usize) {
    EscalatedFragStore::load().counts()
}

pub fn clear_persisted_auto_frag() {
    let path = get_app_dir().join("learned_frag.json");
    let _ = std::fs::remove_file(path);
}

struct DynamicFragWorkers {
    gen_stop: Option<Arc<AtomicBool>>,
    frag_out_handle: isize,
    frag_in_handle: isize,
    threads: Vec<JoinHandle<()>>,
}

impl DynamicFragWorkers {
    fn new() -> Self {
        Self {
            gen_stop: None,
            frag_out_handle: 0,
            frag_in_handle: 0,
            threads: Vec::new(),
        }
    }

    fn stop_current(&mut self, api: &WinDivertApi) {
        if let Some(flag) = self.gen_stop.take() {
            flag.store(true, Ordering::SeqCst);
        }
        let out_h = self.frag_out_handle;
        self.frag_out_handle = 0;
        let in_h = self.frag_in_handle;
        self.frag_in_handle = 0;
        if out_h != 0 {
            unsafe {
                (api.shutdown)(out_h, WINDIVERT_SHUTDOWN_BOTH);
            }
        }
        if in_h != 0 {
            unsafe {
                (api.shutdown)(in_h, WINDIVERT_SHUTDOWN_BOTH);
            }
        }
        for jh in self.threads.drain(..) {
            let _ = jh.join();
        }
        if out_h != 0 {
            unsafe {
                (api.close)(out_h);
            }
        }
        if in_h != 0 {
            unsafe {
                (api.close)(in_h);
            }
        }
    }

    fn rebuild(
        &mut self,
        api: &'static WinDivertApi,
        engine_stopping: &Arc<AtomicBool>,
        ips: &[IpAddr],
        cfg: &AppConfig,
        stats: &EngineStats,
        flow_table: &Arc<FlowSeqTable>,
    ) {
        self.stop_current(api);
        if ips.is_empty() || engine_stopping.load(Ordering::SeqCst) {
            return;
        }
        let Some(out_filter) = build_ip_filter(ips, true) else {
            return;
        };
        let Some(in_filter) = build_ip_filter(ips, false) else {
            return;
        };
        let Ok(out_c) = CString::new(out_filter) else {
            return;
        };
        let Ok(in_c) = CString::new(in_filter) else {
            return;
        };

        let out_h = unsafe { (api.open)(out_c.as_ptr(), WINDIVERT_LAYER_NETWORK, -10, 0) };
        if out_h == 0 || out_h == INVALID_HANDLE_VALUE as isize {
            add_debug_log(&format!(
                "[auto-frag] WinDivertOpen(out) failed (code {})",
                unsafe { GetLastError() }
            ));
            return;
        }
        tune_windivert_queue(api, out_h);

        let in_h = unsafe { (api.open)(in_c.as_ptr(), WINDIVERT_LAYER_NETWORK, -11, 0) };
        if in_h == 0 || in_h == INVALID_HANDLE_VALUE as isize {
            add_debug_log(&format!(
                "[auto-frag] WinDivertOpen(in) failed (code {})",
                unsafe { GetLastError() }
            ));
            unsafe {
                (api.close)(out_h);
            }
            return;
        }
        tune_windivert_queue(api, in_h);

        let gen_stop = Arc::new(AtomicBool::new(false));
        self.gen_stop = Some(gen_stop.clone());
        self.frag_out_handle = out_h;
        self.frag_in_handle = in_h;

        let cfg_clone = cfg.clone();
        let stats_clone = stats.clone();
        let flow_out = flow_table.clone();
        let stop_out = gen_stop.clone();
        self.threads.push(thread::spawn(move || {
            run_frag_outbound_batch_loop(
                api,
                out_h,
                stop_out,
                cfg_clone,
                stats_clone,
                flow_out,
            );
        }));

        let flow_in = flow_table.clone();
        self.threads.push(thread::spawn(move || {
            run_inbound_ack_loop(api, in_h, gen_stop, flow_in);
        }));

        add_log(&format!(
            "[auto-frag] Active on {} escalated IP(s).",
            ips.len()
        ));
    }
}

pub struct WinDivertEngine {
    stopping: Arc<AtomicBool>,
    tls_send_guard: Arc<Mutex<isize>>,
    dns_send_guard: Arc<Mutex<isize>>,
    inbound_handle: isize,
    sniff_handle: isize,
    quic_drop_handle: isize,
    escalated_store: Arc<EscalatedFragStore>,
    frag_workers: Arc<Mutex<DynamicFragWorkers>>,
    threads: Vec<JoinHandle<()>>,
    pub stats: EngineStats,
}

unsafe impl Send for WinDivertEngine {}

fn tune_windivert_queue(api: &WinDivertApi, handle: isize) {
    if let Some(set_param) = api.set_param {
        unsafe {
            let _ = set_param(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
            let _ = set_param(handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
            let _ = set_param(handle, WINDIVERT_PARAM_QUEUE_SIZE, 16 * 1024 * 1024);
        }
    }
}

impl WinDivertEngine {
    pub fn start(cfg: &AppConfig, rt: TokioHandle) -> Result<Self, String> {
        let api = load_api()?;
        let engine_cfg = cfg.effective_engine_config();
        let stopping = Arc::new(AtomicBool::new(false));
        let stats = EngineStats::default();

        let use_tls_rec_frag = engine_cfg.desync_mode == DesyncMode::TlsRecordFrag;
        let flow_table = Arc::new(FlowSeqTable::new());
        let recent_handshakes = Arc::new(RecentHandshakes::new());
        let escalated_store = Arc::new(EscalatedFragStore::load());
        let frag_workers = Arc::new(Mutex::new(DynamicFragWorkers::new()));

        // Kernel-level payload filter:
        // - If Custom explicitly selects `TlsRecordFrag`, intercept all outbound TCP:443.
        // - For Standard & Restricted (`auto_tls_frag = true`), intercept ONLY ClientHello,
        //   non-0x17 PSH Seg-2, and HTTP GET/POST/HEAD. Escalated IPs are handled cleanly by
        //   the priority -10/-11 IP-scoped handles so bulk traffic stays 100% in the kernel.
        let http_clause = "(tcp and tcp.DstPort == 80 and tcp.PayloadLength >= 16 and ((tcp.Payload[0] == 0x47 and tcp.Payload[1] == 0x45 and tcp.Payload[2] == 0x54 and tcp.Payload[3] == 0x20) or (tcp.Payload[0] == 0x50 and tcp.Payload[1] == 0x4F and tcp.Payload[2] == 0x53 and tcp.Payload[3] == 0x54) or (tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x45 and tcp.Payload[2] == 0x41 and tcp.Payload[3] == 0x44)))";
        let tls_clause = if use_tls_rec_frag {
            "(tcp and tcp.DstPort == 443)"
        } else {
            "(tcp and tcp.DstPort == 443 and ((tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or (tcp.Psh and tcp.PayloadLength >= 16 and tcp.PayloadLength <= 1200 and tcp.Payload[0] != 0x17)))"
        };
        let tls_filter = format!(
            "outbound and !impostor and !loopback and ({} or {})",
            tls_clause, http_clause
        );
        let tls_filter_c = CString::new(tls_filter).map_err(|e| e.to_string())?;

        let tls_handle = unsafe { (api.open)(tls_filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if tls_handle == 0 || tls_handle == INVALID_HANDLE_VALUE as isize {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "WinDivertOpen failed (code {}). Ensure Administrator privileges & WinDivert64.sys.",
                err
            ));
        }
        tune_windivert_queue(api, tls_handle);

        let inbound_handle = if use_tls_rec_frag {
            let in_filter_c = CString::new(
                "inbound and !impostor and !loopback and tcp and tcp.SrcPort == 443",
            )
            .map_err(|e| e.to_string())?;
            let h = unsafe { (api.open)(in_filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 3, 0) };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
                    (api.close)(tls_handle);
                }
                return Err(format!("WinDivertOpen (inbound ACK) failed (code {})", err));
            }
            tune_windivert_queue(api, h);
            h
        } else {
            0
        };

        let sniff_handle = if engine_cfg.auto_tls_frag {
            let sniff_c = CString::new(
                "inbound and !impostor and !loopback and tcp and tcp.SrcPort == 443 and (tcp.Rst or (tcp.Fin and tcp.PayloadLength == 0))",
            )
            .map_err(|e| e.to_string())?;
            let h = unsafe {
                (api.open)(
                    sniff_c.as_ptr(),
                    WINDIVERT_LAYER_NETWORK,
                    2,
                    WINDIVERT_FLAG_SNIFF,
                )
            };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
                    if inbound_handle != 0 {
                        (api.close)(inbound_handle);
                    }
                    (api.close)(tls_handle);
                }
                return Err(format!("WinDivertOpen (sniff) failed (code {})", err));
            }
            h
        } else {
            0
        };

        let quic_drop_handle = if engine_cfg.block_quic {
            let quic_filter_c = CString::new(
                "outbound and !impostor and !loopback and udp and udp.DstPort == 443",
            )
            .map_err(|e| e.to_string())?;
            let h = unsafe {
                (api.open)(
                    quic_filter_c.as_ptr(),
                    WINDIVERT_LAYER_NETWORK,
                    5,
                    WINDIVERT_FLAG_DROP,
                )
            };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
                    if sniff_handle != 0 {
                        (api.close)(sniff_handle);
                    }
                    if inbound_handle != 0 {
                        (api.close)(inbound_handle);
                    }
                    (api.close)(tls_handle);
                }
                return Err(format!("WinDivertOpen (QUIC drop) failed (code {})", err));
            }
            h
        } else {
            0
        };

        let dns_handle = if engine_cfg.dns_mode != DnsMode::System {
            let dns_filter_c = CString::new(
                "outbound and !impostor and !loopback and udp and udp.DstPort == 53 and udp.PayloadLength >= 12",
            )
            .map_err(|e| e.to_string())?;
            let h = unsafe { (api.open)(dns_filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 4, 0) };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
                    if quic_drop_handle != 0 {
                        (api.close)(quic_drop_handle);
                    }
                    if sniff_handle != 0 {
                        (api.close)(sniff_handle);
                    }
                    if inbound_handle != 0 {
                        (api.close)(inbound_handle);
                    }
                    (api.close)(tls_handle);
                }
                return Err(format!("WinDivertOpen (DNS) failed (code {})", err));
            }
            tune_windivert_queue(api, h);
            h
        } else {
            0
        };

        let tls_send_guard = Arc::new(Mutex::new(tls_handle));
        let dns_send_guard = Arc::new(Mutex::new(dns_handle));
        let mut threads = Vec::new();

        // Thread 1: TLS ClientHello + HTTP:80 Desync
        {
            let stop_flag = stopping.clone();
            let cfg_clone = cfg.clone();
            let stats_clone = stats.clone();
            let tls_guard_clone = tls_send_guard.clone();
            let flow_clone = flow_table.clone();
            let recent_clone = recent_handshakes.clone();
            let esc_clone = escalated_store.clone();
            let fw_clone = frag_workers.clone();
            let rt_clone = rt.clone();
            let jh = thread::spawn(move || {
                run_tls_quic_loop(
                    api,
                    tls_handle,
                    tls_guard_clone,
                    stop_flag,
                    cfg_clone,
                    engine_cfg,
                    stats_clone,
                    flow_clone,
                    recent_clone,
                    esc_clone,
                    fw_clone,
                    rt_clone,
                );
            });
            threads.push(jh);
        }

        // Thread 1b: Inbound TCP:443 ACK adjustment for full Custom TlsRecordFrag mode
        if inbound_handle != 0 {
            let stop_flag = stopping.clone();
            let flow_clone = flow_table.clone();
            let jh = thread::spawn(move || {
                run_inbound_ack_loop(api, inbound_handle, stop_flag, flow_clone);
            });
            threads.push(jh);
        }

        // Thread 1c: Read-only sniff loop for auto-escalating blocked sites to IP-scoped TlsRecordFrag
        if sniff_handle != 0 {
            let stop_flag = stopping.clone();
            let recent_clone = recent_handshakes.clone();
            let esc_clone = escalated_store.clone();
            let fw_clone = frag_workers.clone();
            let cfg_clone = cfg.clone();
            let stats_clone = stats.clone();
            let flow_clone = flow_table.clone();
            let rt_clone = rt.clone();
            let jh = thread::spawn(move || {
                run_block_sniff_loop(
                    api,
                    sniff_handle,
                    stop_flag,
                    recent_clone,
                    esc_clone,
                    fw_clone,
                    cfg_clone,
                    stats_clone,
                    flow_clone,
                    rt_clone,
                );
            });
            threads.push(jh);
        }

        // If auto_tls_frag is enabled and we have persisted IPs/domains, start IP-scoped workers now
        if engine_cfg.auto_tls_frag {
            let saved_ips = escalated_store.snapshot_ips();
            if !saved_ips.is_empty() {
                let mut fw = frag_workers.lock().unwrap_or_else(|e| e.into_inner());
                fw.rebuild(api, &stopping, &saved_ips, cfg, &stats, &flow_table);
            }
            let saved_domains = escalated_store.snapshot_domains();
            if !saved_domains.is_empty() {
                let stop_clone = stopping.clone();
                let esc_clone = escalated_store.clone();
                let fw_clone = frag_workers.clone();
                let cfg_clone = cfg.clone();
                let stats_clone = stats.clone();
                let flow_clone = flow_table.clone();
                rt.spawn_blocking(move || {
                    for dom in saved_domains {
                        if stop_clone.load(Ordering::SeqCst) {
                            return;
                        }
                        let resolved = cap_resolved_ips(&dom, MAX_IPS_PER_DOMAIN);
                        if !resolved.is_empty() {
                            if let Some(updated_ips) =
                                esc_clone.record_escalation(&resolved, Some(&dom))
                            {
                                if !stop_clone.load(Ordering::SeqCst) {
                                    let mut fw = fw_clone.lock().unwrap_or_else(|e| e.into_inner());
                                    fw.rebuild(
                                        api,
                                        &stop_clone,
                                        &updated_ips,
                                        &cfg_clone,
                                        &stats_clone,
                                        &flow_clone,
                                    );
                                }
                            }
                        }
                    }
                });
            }
        }

        // Thread 2: UDP:53 DNS-to-DoH interception + pre-warm Keep-Alive TLS
        if dns_handle != 0 {
            let dns_mode = engine_cfg.dns_mode;
            resolver::prewarm_doh_async(&rt, dns_mode);
            let stop_flag = stopping.clone();
            let cfg_clone = cfg.clone();
            let stats_clone = stats.clone();
            let guard_clone = dns_send_guard.clone();
            let jh = thread::spawn(move || {
                run_dns_loop(
                    api,
                    dns_handle,
                    guard_clone,
                    stop_flag,
                    cfg_clone,
                    dns_mode,
                    stats_clone,
                    rt,
                );
            });
            threads.push(jh);
        }

        Ok(Self {
            stopping,
            tls_send_guard,
            dns_send_guard,
            inbound_handle,
            sniff_handle,
            quic_drop_handle,
            escalated_store,
            frag_workers,
            threads,
            stats,
        })
    }

    pub fn auto_frag_counts(&self) -> (usize, usize) {
        self.escalated_store.counts()
    }

    pub fn reset_auto_frag(&self) {
        self.escalated_store.clear_all();
        if let Ok(api) = load_api() {
            let mut fw = self.frag_workers.lock().unwrap_or_else(|e| e.into_inner());
            fw.stop_current(api);
        }
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Ok(api) = load_api() {
            {
                let mut fw = self.frag_workers.lock().unwrap_or_else(|e| e.into_inner());
                fw.stop_current(api);
            }
            let tls_h = {
                let mut g = self.tls_send_guard.lock().unwrap_or_else(|e| e.into_inner());
                let h = *g;
                *g = 0;
                h
            };
            if tls_h != 0 {
                unsafe {
                    (api.shutdown)(tls_h, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            let dns_h = {
                let mut g = self.dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
                let h = *g;
                *g = 0;
                h
            };
            if dns_h != 0 {
                unsafe {
                    (api.shutdown)(dns_h, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            let in_h = self.inbound_handle;
            self.inbound_handle = 0;
            if in_h != 0 {
                unsafe {
                    (api.shutdown)(in_h, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            let sn_h = self.sniff_handle;
            self.sniff_handle = 0;
            if sn_h != 0 {
                unsafe {
                    (api.shutdown)(sn_h, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            let quic_h = self.quic_drop_handle;
            self.quic_drop_handle = 0;
            if quic_h != 0 {
                unsafe {
                    (api.shutdown)(quic_h, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
            for jh in self.threads.drain(..) {
                let _ = jh.join();
            }
            if tls_h != 0 {
                unsafe {
                    (api.close)(tls_h);
                }
            }
            if dns_h != 0 {
                unsafe {
                    (api.close)(dns_h);
                }
            }
            if in_h != 0 {
                unsafe {
                    (api.close)(in_h);
                }
            }
            if sn_h != 0 {
                unsafe {
                    (api.close)(sn_h);
                }
            }
            if quic_h != 0 {
                unsafe {
                    (api.close)(quic_h);
                }
            }
        }
    }
}

impl Drop for WinDivertEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn send_packet_with_checksum(
    api: &WinDivertApi,
    handle: isize,
    pkt: &mut [u8],
    addr: &WinDivertAddress,
) {
    let mut addr_copy = *addr;
    unsafe {
        (api.calc_checksums)(
            pkt.as_mut_ptr() as *mut c_void,
            pkt.len() as u32,
            &mut addr_copy,
            0,
        );
        let mut send_len: u32 = 0;
        let ok = (api.send)(
            handle,
            pkt.as_ptr() as *const c_void,
            pkt.len() as u32,
            &mut send_len,
            &addr_copy,
        );
        if ok == 0 {
            add_debug_log(&format!(
                "[windivert send err] code={} len={}",
                GetLastError(),
                pkt.len()
            ));
        }
    }
}

fn send_packet_bad_tcp_checksum(
    api: &WinDivertApi,
    handle: isize,
    pkt: &mut [u8],
    addr: &WinDivertAddress,
) {
    // Apply badseq (Ack shift) BEFORE checksum calc so both badseq + badsum protect against
    // real-server acceptance even if a NIC/driver recalculates TCP checksum.
    let _ = packet::apply_bad_tcp_ack(pkt);
    let mut addr_copy = *addr;
    unsafe {
        (api.calc_checksums)(
            pkt.as_mut_ptr() as *mut c_void,
            pkt.len() as u32,
            &mut addr_copy,
            0,
        );
    }
    if packet::corrupt_tcp_checksum(pkt) {
        // Tell WinDivert/NIC the TCP checksum is already handled so offload won't fix it
        addr_copy.set_ip_checksum_valid(true);
        addr_copy.set_tcp_checksum_valid(true);
    }
    unsafe {
        let mut send_len: u32 = 0;
        let ok = (api.send)(
            handle,
            pkt.as_ptr() as *const c_void,
            pkt.len() as u32,
            &mut send_len,
            &addr_copy,
        );
        if ok == 0 {
            add_debug_log(&format!(
                "[windivert fake send err] code={} len={}",
                GetLastError(),
                pkt.len()
            ));
        }
    }
}

fn schedule_delayed_sequence(
    api: &'static WinDivertApi,
    tls_send_guard: &Arc<Mutex<isize>>,
    stopping: &Arc<AtomicBool>,
    rt: &TokioHandle,
    segs: Vec<Vec<u8>>,
    addr: WinDivertAddress,
    delay_ms: u64,
) {
    if segs.is_empty() {
        return;
    }
    let guard_clone = tls_send_guard.clone();
    let stop_clone = stopping.clone();
    rt.spawn(async move {
        for mut seg in segs {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            if stop_clone.load(Ordering::SeqCst) {
                return;
            }
            let guard = guard_clone.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == 0 {
                return;
            }
            send_packet_with_checksum(api, *guard, &mut seg, &addr);
        }
    });
}

fn send_raw_passthrough(
    api: &WinDivertApi,
    handle: isize,
    pkt: &[u8],
    addr: &WinDivertAddress,
) {
    unsafe {
        let mut sent = 0u32;
        let ok = (api.send)(
            handle,
            pkt.as_ptr() as *const c_void,
            pkt.len() as u32,
            &mut sent,
            addr,
        );
        if ok == 0 {
            add_debug_log(&format!(
                "[windivert passthrough err] code={} len={}",
                GetLastError(),
                pkt.len()
            ));
        }
    }
}

#[derive(Clone, Copy)]
struct PendingClientHelloEntry {
    active: bool,
    src_port: u16,
    dst_port: u16,
    dst_ip_hash: u64,
    expected_seq: u32,
    skip_in_next_seg: usize,
    remaining_ext_bytes: usize,
    partial_hdr: [u8; 4],
    partial_hdr_len: usize,
    expires_at: Instant,
}

impl Default for PendingClientHelloEntry {
    fn default() -> Self {
        Self {
            active: false,
            src_port: 0,
            dst_port: 0,
            dst_ip_hash: 0,
            expected_seq: 0,
            skip_in_next_seg: 0,
            remaining_ext_bytes: 0,
            partial_hdr: [0; 4],
            partial_hdr_len: 0,
            expires_at: Instant::now(),
        }
    }
}

struct PendingClientHelloTable {
    slots: Vec<PendingClientHelloEntry>,
    next_idx: usize,
    active_count: usize,
}

impl PendingClientHelloTable {
    fn new() -> Self {
        Self {
            slots: vec![PendingClientHelloEntry::default(); 64],
            next_idx: 0,
            active_count: 0,
        }
    }

    fn hash_ip(tcp: &packet::ParsedTcp) -> u64 {
        if let Some(v4) = tcp.dst_ip_v4 {
            u32::from_be_bytes(v4) as u64
        } else if let Some(v6) = tcp.dst_ip_v6 {
            let lo = u64::from_be_bytes([
                v6[0], v6[1], v6[2], v6[3], v6[4], v6[5], v6[6], v6[7],
            ]);
            let hi = u64::from_be_bytes([
                v6[8], v6[9], v6[10], v6[11], v6[12], v6[13], v6[14], v6[15],
            ]);
            lo ^ hi.rotate_left(13)
        } else {
            0
        }
    }

    fn insert(
        &mut self,
        tcp: &packet::ParsedTcp,
        expected_seq: u32,
        skip_in_next_seg: usize,
        remaining_ext_bytes: usize,
        partial_hdr: [u8; 4],
        partial_hdr_len: usize,
    ) {
        let now = Instant::now();
        let ip_hash = Self::hash_ip(tcp);
        let idx = self
            .slots
            .iter()
            .position(|e| !e.active || e.expires_at <= now)
            .unwrap_or_else(|| {
                let i = self.next_idx;
                self.next_idx = (self.next_idx + 1) % self.slots.len();
                i
            });
        if !self.slots[idx].active {
            self.active_count += 1;
        }
        self.slots[idx] = PendingClientHelloEntry {
            active: true,
            src_port: tcp.src_port,
            dst_port: tcp.dst_port,
            dst_ip_hash: ip_hash,
            expected_seq,
            skip_in_next_seg,
            remaining_ext_bytes,
            partial_hdr,
            partial_hdr_len,
            expires_at: now + Duration::from_secs(3),
        };
    }

    fn take(&mut self, tcp: &packet::ParsedTcp) -> Option<PendingClientHelloEntry> {
        if self.active_count == 0 {
            return None;
        }
        let now = Instant::now();
        let ip_hash = Self::hash_ip(tcp);
        for slot in &mut self.slots {
            if slot.active {
                if slot.expires_at <= now {
                    slot.active = false;
                    self.active_count = self.active_count.saturating_sub(1);
                    continue;
                }
                if slot.src_port == tcp.src_port
                    && slot.dst_port == tcp.dst_port
                    && slot.dst_ip_hash == ip_hash
                    && slot.expected_seq == tcp.seq
                {
                    let found = *slot;
                    slot.active = false;
                    self.active_count = self.active_count.saturating_sub(1);
                    return Some(found);
                }
            }
        }
        None
    }
}

#[inline]
fn next_ip_packet_len(slice: &[u8]) -> Option<usize> {
    if slice.is_empty() {
        return None;
    }
    let ver = slice[0] >> 4;
    let pkt_len = match ver {
        4 => {
            if slice.len() < 20 {
                return None;
            }
            u16::from_be_bytes([slice[2], slice[3]]) as usize
        }
        6 => {
            if slice.len() < 40 {
                return None;
            }
            40 + (u16::from_be_bytes([slice[4], slice[5]]) as usize)
        }
        _ => return None,
    };
    if pkt_len == 0 || pkt_len > slice.len() {
        None
    } else {
        Some(pkt_len)
    }
}

#[inline]
fn adjust_packet_seq_or_ack_fast(
    api: &WinDivertApi,
    pkt: &mut [u8],
    tcp: &packet::ParsedTcp,
    addr: &mut WinDivertAddress,
    delta: i32,
    is_ack: bool,
) {
    let can_incremental =
        addr.is_tcp_checksum_valid() && packet::tcp_checksum_value(pkt, tcp) != 0;
    if is_ack {
        packet::adjust_tcp_ack_incremental(pkt, tcp, delta, can_incremental);
    } else {
        packet::adjust_tcp_seq_incremental(pkt, tcp, delta, can_incremental);
    }
    if !can_incremental {
        unsafe {
            (api.calc_checksums)(
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len() as u32,
                addr as *mut WinDivertAddress,
                WINDIVERT_HELPER_TCP_ONLY,
            );
        }
    }
}

fn flush_batch_slice(
    send_ex: FnWinDivertSendEx,
    handle: isize,
    pkt_slice: &[u8],
    addr_slice: &[WinDivertAddress],
) {
    if pkt_slice.is_empty() || addr_slice.is_empty() {
        return;
    }
    let addr_bytes = std::mem::size_of_val(addr_slice) as u32;
    let mut sent_len: u32 = 0;
    unsafe {
        let ok = send_ex(
            handle,
            pkt_slice.as_ptr() as *const c_void,
            pkt_slice.len() as u32,
            &mut sent_len,
            0,
            addr_slice.as_ptr(),
            addr_bytes,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            add_debug_log(&format!(
                "[windivert send_ex err] code={} bytes={} pkts={}",
                GetLastError(),
                pkt_slice.len(),
                addr_slice.len()
            ));
        }
    }
}

fn run_inbound_ack_loop(
    api: &'static WinDivertApi,
    handle: isize,
    stopping: Arc<AtomicBool>,
    flow_table: Arc<FlowSeqTable>,
) {
    if let (Some(recv_ex), Some(send_ex)) = (api.recv_ex, api.send_ex) {
        let mut buf = vec![0u8; BATCH_BUF_SIZE];
        let mut addrs = [WinDivertAddress::default(); BATCH_MAX_PKTS];
        let max_addr_bytes = std::mem::size_of_val(&addrs) as u32;

        while !stopping.load(Ordering::SeqCst) {
            let mut recv_len: u32 = 0;
            let mut addr_len: u32 = max_addr_bytes;
            let ok = unsafe {
                recv_ex(
                    handle,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut recv_len,
                    0,
                    addrs.as_mut_ptr(),
                    &mut addr_len,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            }
            let total_bytes = (recv_len as usize).min(buf.len());
            let total_addrs =
                ((addr_len as usize) / std::mem::size_of::<WinDivertAddress>()).min(BATCH_MAX_PKTS);
            if total_bytes == 0 || total_addrs == 0 {
                continue;
            }

            if flow_table.active_hint.load(Ordering::Relaxed) > 0 {
                let mut off = 0usize;
                let mut idx = 0usize;
                while off < total_bytes && idx < total_addrs {
                    let Some(pkt_len) = next_ip_packet_len(&buf[off..total_bytes]) else {
                        break;
                    };
                    let pkt = &mut buf[off..off + pkt_len];
                    if let Some(tcp) = packet::parse_tcp_packet(pkt) {
                        let key = FlowSeqTable::key_inbound(pkt, &tcp);
                        if let Some(delta) = flow_table.lookup(key) {
                            adjust_packet_seq_or_ack_fast(
                                api,
                                pkt,
                                &tcp,
                                &mut addrs[idx],
                                -delta,
                                true,
                            );
                        }
                    }
                    off += pkt_len;
                    idx += 1;
                }
            }

            flush_batch_slice(
                send_ex,
                handle,
                &buf[..total_bytes],
                &addrs[..total_addrs],
            );
        }
        add_log("WinDivert inbound ACK worker stopped.");
        return;
    }

    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    while !stopping.load(Ordering::SeqCst) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            continue;
        }
        let len = recv_len as usize;
        if len == 0 || len > buf.len() {
            continue;
        }
        let pkt = &mut buf[..len];
        if let Some(tcp) = packet::parse_tcp_packet(pkt) {
            let key = FlowSeqTable::key_inbound(pkt, &tcp);
            if let Some(delta) = flow_table.lookup(key) {
                adjust_packet_seq_or_ack_fast(api, pkt, &tcp, &mut addr, -delta, true);
                send_raw_passthrough(api, handle, pkt, &addr);
                continue;
            }
        }
        send_raw_passthrough(api, handle, pkt, &addr);
    }
    add_log("WinDivert inbound ACK worker stopped.");
}

enum PacketAction {
    Passthrough,
    Handled,
}

fn extract_tcp_dst_ip(tcp: &packet::ParsedTcp) -> Option<IpAddr> {
    if let Some(v4) = tcp.dst_ip_v4 {
        Some(IpAddr::V4(Ipv4Addr::from(v4)))
    } else {
        tcp.dst_ip_v6.map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
    }
}

fn extract_tcp_src_ip(pkt: &[u8], tcp: &packet::ParsedTcp) -> Option<IpAddr> {
    if tcp.is_ipv6 && pkt.len() >= 24 {
        let mut v6 = [0u8; 16];
        v6.copy_from_slice(&pkt[8..24]);
        Some(IpAddr::V6(Ipv6Addr::from(v6)))
    } else if !tcp.is_ipv6 && pkt.len() >= 16 {
        Some(IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn run_block_sniff_loop(
    api: &'static WinDivertApi,
    handle: isize,
    stopping: Arc<AtomicBool>,
    recent_handshakes: Arc<RecentHandshakes>,
    escalated_store: Arc<EscalatedFragStore>,
    frag_workers: Arc<Mutex<DynamicFragWorkers>>,
    cfg: AppConfig,
    stats: EngineStats,
    flow_table: Arc<FlowSeqTable>,
    rt: TokioHandle,
) {
    let mut buf = vec![0u8; 2048];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    while !stopping.load(Ordering::SeqCst) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            continue;
        }
        let len = recv_len as usize;
        if len == 0 || len > buf.len() {
            continue;
        }
        let pkt = &buf[..len];
        let Some(tcp) = packet::parse_tcp_packet(pkt) else {
            continue;
        };
        let Some(server_ip) = extract_tcp_src_ip(pkt, &tcp) else {
            continue;
        };
        let Some(sni_opt) = recent_handshakes.match_early_block(tcp.dst_port, server_ip, tcp.seq)
        else {
            continue;
        };
        if let Some(ref dom) = sni_opt {
            if !cfg.should_desync_host(Some(dom)) {
                continue;
            }
        }

        if let Some(updated_ips) = escalated_store.record_escalation(&[server_ip], sni_opt.as_deref())
        {
            if !stopping.load(Ordering::SeqCst) {
                let mut fw = frag_workers.lock().unwrap_or_else(|e| e.into_inner());
                fw.rebuild(api, &stopping, &updated_ips, &cfg, &stats, &flow_table);
            }
            add_log(&format!(
                "[auto-frag] Detected early DPI block on {} ({}); escalated to IP-scoped TlsRecordFrag.",
                sni_opt.as_deref().unwrap_or("<unknown>"),
                server_ip
            ));
        }

        if let Some(domain) = sni_opt {
            let stop_c = stopping.clone();
            let esc_c = escalated_store.clone();
            let fw_c = frag_workers.clone();
            let cfg_c = cfg.clone();
            let stats_c = stats.clone();
            let flow_c = flow_table.clone();
            rt.spawn_blocking(move || {
                if stop_c.load(Ordering::SeqCst) {
                    return;
                }
                let capped_ips = cap_resolved_ips(&domain, MAX_IPS_PER_DOMAIN);
                if !capped_ips.is_empty() {
                    if let Some(updated_ips) = esc_c.record_escalation(&capped_ips, Some(&domain)) {
                        if !stop_c.load(Ordering::SeqCst) {
                            let mut fw = fw_c.lock().unwrap_or_else(|e| e.into_inner());
                            fw.rebuild(api, &stop_c, &updated_ips, &cfg_c, &stats_c, &flow_c);
                        }
                    }
                }
            });
        }
    }
    add_log("WinDivert DPI block sniff worker stopped.");
}

fn run_frag_outbound_batch_loop(
    api: &'static WinDivertApi,
    handle: isize,
    stopping: Arc<AtomicBool>,
    cfg: AppConfig,
    stats: EngineStats,
    flow_table: Arc<FlowSeqTable>,
) {
    if let (Some(recv_ex), Some(send_ex)) = (api.recv_ex, api.send_ex) {
        let mut buf = vec![0u8; BATCH_BUF_SIZE];
        let mut addrs = [WinDivertAddress::default(); BATCH_MAX_PKTS];
        let max_addr_bytes = std::mem::size_of_val(&addrs) as u32;

        while !stopping.load(Ordering::SeqCst) {
            let mut recv_len: u32 = 0;
            let mut addr_len: u32 = max_addr_bytes;
            let ok = unsafe {
                recv_ex(
                    handle,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut recv_len,
                    0,
                    addrs.as_mut_ptr(),
                    &mut addr_len,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                continue;
            }
            let total_bytes = (recv_len as usize).min(buf.len());
            let total_addrs =
                ((addr_len as usize) / std::mem::size_of::<WinDivertAddress>()).min(BATCH_MAX_PKTS);
            if total_bytes == 0 || total_addrs == 0 {
                continue;
            }

            let mut flush_byte_start = 0usize;
            let mut flush_addr_start = 0usize;
            let mut off = 0usize;
            let mut idx = 0usize;

            while off < total_bytes && idx < total_addrs {
                let Some(pkt_len) = next_ip_packet_len(&buf[off..total_bytes]) else {
                    break;
                };
                let pkt = &mut buf[off..off + pkt_len];
                let mut handled = false;
                if let Some(tcp) = packet::parse_tcp_packet(pkt) {
                    let flow_key = FlowSeqTable::key_outbound(&tcp);
                    if tcp.ip_hdr_len + 13 < pkt.len() && (pkt[tcp.ip_hdr_len + 13] & 0x02) != 0 {
                        flow_table.clear(flow_key);
                    } else if let Some(delta) = flow_table.lookup(flow_key) {
                        adjust_packet_seq_or_ack_fast(
                            api,
                            pkt,
                            &tcp,
                            &mut addrs[idx],
                            delta,
                            false,
                        );
                    } else {
                        let payload = &pkt[tcp.payload_offset..];
                        if tls::is_client_hello(payload) {
                            let sni_pos = tls::find_sni_range(payload);
                            let sni = sni_pos.and_then(|(o, l)| tls::extract_sni_from_range(payload, o, l));
                            if cfg.should_desync_host(sni.as_deref()) {
                                let sni_cut = sni_pos.and_then(|(o, l)| if l > 1 { Some(o + l / 2) } else { None });
                                if let Some((mut segs, delta)) = packet::build_tls_record_frag_packets(pkt, sni_cut) {
                                    flush_batch_slice(
                                        send_ex,
                                        handle,
                                        &buf[flush_byte_start..off],
                                        &addrs[flush_addr_start..idx],
                                    );
                                    flow_table.insert(flow_key, delta);
                                    for seg in &mut segs {
                                        send_packet_with_checksum(api, handle, seg, &addrs[idx]);
                                    }
                                    stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                                    flush_byte_start = off + pkt_len;
                                    flush_addr_start = idx + 1;
                                    handled = true;
                                }
                            }
                        }
                    }
                }
                let _ = handled;
                off += pkt_len;
                idx += 1;
            }

            flush_batch_slice(
                send_ex,
                handle,
                &buf[flush_byte_start..off],
                &addrs[flush_addr_start..idx],
            );
        }
        return;
    }

    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;
    while !stopping.load(Ordering::SeqCst) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            continue;
        }
        let len = recv_len as usize;
        if len == 0 || len > buf.len() {
            continue;
        }
        let pkt = &mut buf[..len];
        if let Some(tcp) = packet::parse_tcp_packet(pkt) {
            let flow_key = FlowSeqTable::key_outbound(&tcp);
            if tcp.ip_hdr_len + 13 < pkt.len() && (pkt[tcp.ip_hdr_len + 13] & 0x02) != 0 {
                flow_table.clear(flow_key);
            } else if let Some(delta) = flow_table.lookup(flow_key) {
                adjust_packet_seq_or_ack_fast(api, pkt, &tcp, &mut addr, delta, false);
            } else {
                let payload = &pkt[tcp.payload_offset..];
                if tls::is_client_hello(payload) {
                    let sni_pos = tls::find_sni_range(payload);
                    let sni = sni_pos.and_then(|(o, l)| tls::extract_sni_from_range(payload, o, l));
                    if cfg.should_desync_host(sni.as_deref()) {
                        let sni_cut = sni_pos.and_then(|(o, l)| if l > 1 { Some(o + l / 2) } else { None });
                        if let Some((mut segs, delta)) = packet::build_tls_record_frag_packets(pkt, sni_cut) {
                            flow_table.insert(flow_key, delta);
                            for seg in &mut segs {
                                send_packet_with_checksum(api, handle, seg, &addr);
                            }
                            stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                }
            }
        }
        send_raw_passthrough(api, handle, pkt, &addr);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_desync_packet(
    api: &'static WinDivertApi,
    handle: isize,
    tls_send_guard: &Arc<Mutex<isize>>,
    stopping: &Arc<AtomicBool>,
    cfg: &AppConfig,
    engine_cfg: EngineConfig,
    stats: &EngineStats,
    flow_table: &Arc<FlowSeqTable>,
    recent_handshakes: &RecentHandshakes,
    escalated_store: &Arc<EscalatedFragStore>,
    frag_workers: &Arc<Mutex<DynamicFragWorkers>>,
    pending_hellos: &mut PendingClientHelloTable,
    rt: &TokioHandle,
    pkt: &mut [u8],
    addr: &mut WinDivertAddress,
) -> PacketAction {
    // UDP:443 -> drop QUIC cleanly when block_quic is enabled
    if let Some(udp) = packet::parse_udp_packet(pkt) {
        if engine_cfg.block_quic && udp.dst_port == 443 {
            stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
            return PacketAction::Handled;
        }
        return PacketAction::Passthrough;
    }

    let Some(tcp) = packet::parse_tcp_packet(pkt) else {
        return PacketAction::Passthrough;
    };

    // HTTP Port 80 Host: split (MTU-safe)
    if tcp.dst_port == 80 {
        if let Some((mut pkt1, mut pkt2, host)) = packet::split_http_host_packet(pkt) {
            if cfg.should_desync_host(Some(&host)) {
                let is_disorder = matches!(
                    engine_cfg.desync_mode,
                    DesyncMode::Disorder | DesyncMode::FakeDisorder
                );
                if is_disorder {
                    send_packet_with_checksum(api, handle, &mut pkt2, addr);
                    send_packet_with_checksum(api, handle, &mut pkt1, addr);
                } else {
                    send_packet_with_checksum(api, handle, &mut pkt1, addr);
                    if engine_cfg.delay_ms > 0 {
                        schedule_delayed_sequence(
                            api,
                            tls_send_guard,
                            stopping,
                            rt,
                            vec![pkt2],
                            *addr,
                            engine_cfg.delay_ms,
                        );
                    } else {
                        send_packet_with_checksum(api, handle, &mut pkt2, addr);
                    }
                }
                stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                add_debug_log(&format!("[desync] http://{}:80", host));
                return PacketAction::Handled;
            }
        }
        return PacketAction::Passthrough;
    }

    let is_doh_dest = tcp.dst_ip_v4.map(packet::is_doh_server_v4).unwrap_or(false)
        || tcp.dst_ip_v6.map(packet::is_doh_server_v6).unwrap_or(false);
    if is_doh_dest {
        return PacketAction::Passthrough;
    }

    if engine_cfg.desync_mode == DesyncMode::TlsRecordFrag {
        let flow_key = FlowSeqTable::key_outbound(&tcp);
        if tcp.ip_hdr_len + 13 < pkt.len() && (pkt[tcp.ip_hdr_len + 13] & 0x02) != 0 {
            flow_table.clear(flow_key);
            return PacketAction::Passthrough;
        }
        if let Some(delta) = flow_table.lookup(flow_key) {
            adjust_packet_seq_or_ack_fast(api, pkt, &tcp, addr, delta, false);
            return PacketAction::Passthrough;
        }
    }

    let payload = &pkt[tcp.payload_offset..];
    if !tls::is_client_hello(payload) {
        if tcp.dst_port == 443 {
            if let Some(cont) = pending_hellos.take(&tcp) {
                let sni_pos = tls::find_sni_in_continuation(
                    payload,
                    cont.skip_in_next_seg,
                    cont.remaining_ext_bytes,
                    cont.partial_hdr,
                    cont.partial_hdr_len,
                );
                let sni = sni_pos.and_then(|(off, slen)| {
                    tls::extract_sni_from_range(payload, off, slen)
                });
                if cfg.should_desync_host(sni.as_deref()) {
                    let cut = sni_pos
                        .filter(|&(_, slen)| slen > 1)
                        .map(|(off, slen)| off + (slen / 2))
                        .unwrap_or_else(|| (payload.len() / 2).max(1));
                    if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, &[cut]) {
                        let is_disorder = matches!(
                            engine_cfg.desync_mode,
                            DesyncMode::Disorder | DesyncMode::FakeDisorder
                        );
                        if is_disorder {
                            for seg in segs.iter_mut().rev() {
                                send_packet_with_checksum(api, handle, seg, addr);
                            }
                        } else {
                            send_packet_with_checksum(api, handle, &mut segs[0], addr);
                            let rest = segs.split_off(1);
                            if engine_cfg.delay_ms > 0 {
                                schedule_delayed_sequence(
                                    api,
                                    tls_send_guard,
                                    stopping,
                                    rt,
                                    rest,
                                    *addr,
                                    engine_cfg.delay_ms,
                                );
                            } else {
                                for mut seg in rest {
                                    send_packet_with_checksum(api, handle, &mut seg, addr);
                                }
                            }
                        }
                        stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                        if let Some(host) = sni {
                            add_debug_log(&format!("[desync-seg2] {} (cut={})", host, cut));
                        }
                        return PacketAction::Handled;
                    }
                }
            }
        }
        return PacketAction::Passthrough;
    }

    let parse_state = tls::find_sni_or_continuation(payload);
    let (sni, sni_cut) = match parse_state {
        tls::SniParseState::Found(off, slen) => (
            tls::extract_sni_from_range(payload, off, slen),
            if slen > 1 { Some(off + (slen / 2)) } else { None },
        ),
        tls::SniParseState::Truncated {
            skip_in_next_seg,
            remaining_ext_bytes,
            partial_hdr,
            partial_hdr_len,
        } => {
            if engine_cfg.desync_mode != DesyncMode::TlsRecordFrag {
                let next_seq = tcp.seq.wrapping_add(payload.len() as u32);
                pending_hellos.insert(
                    &tcp,
                    next_seq,
                    skip_in_next_seg,
                    remaining_ext_bytes,
                    partial_hdr,
                    partial_hdr_len,
                );
            }
            (None, None)
        }
        tls::SniParseState::NotFound => (None, None),
    };

    if !cfg.should_desync_host(sni.as_deref()) {
        return PacketAction::Passthrough;
    }

    let dst_ip = extract_tcp_dst_ip(&tcp);
    if engine_cfg.auto_tls_frag {
        if let Some(ip) = dst_ip {
            if escalated_store.is_ip_active(ip) {
                // Priority -10 IP-scoped TlsRecordFrag handle will intercept and fragment this flow
                return PacketAction::Passthrough;
            }
            if let Some(ref host) = sni {
                if escalated_store.is_domain_learned(host) {
                    if let Some(updated_ips) = escalated_store.record_escalation(&[ip], Some(host))
                    {
                        let stop_c = stopping.clone();
                        let fw_c = frag_workers.clone();
                        let cfg_c = cfg.clone();
                        let stats_c = stats.clone();
                        let flow_c = flow_table.clone();
                        rt.spawn_blocking(move || {
                            if !stop_c.load(Ordering::SeqCst) {
                                let mut fw = fw_c.lock().unwrap_or_else(|e| e.into_inner());
                                fw.rebuild(api, &stop_c, &updated_ips, &cfg_c, &stats_c, &flow_c);
                            }
                        });
                    }
                }
            }
        }
    }

    let split_cut = match engine_cfg.desync_mode {
        DesyncMode::HeaderSplit => engine_cfg.split_pos.min(payload.len().saturating_sub(1)),
        DesyncMode::FakeDisorder
        | DesyncMode::SniSplit
        | DesyncMode::Disorder
        | DesyncMode::FakeSplit
        | DesyncMode::TlsRecordFrag => {
            sni_cut.unwrap_or_else(|| engine_cfg.split_pos.min(payload.len().saturating_sub(1)))
        }
    };

    let mut handled = false;
    let cuts_storage = [engine_cfg.split_pos, split_cut];
    let cuts: &[usize] = if engine_cfg.multi_split {
        &cuts_storage
    } else {
        &cuts_storage[1..2]
    };

    match engine_cfg.desync_mode {
        DesyncMode::FakeDisorder => {
            if let Some(mut fake) =
                packet::build_fake_client_hello_packet(pkt, engine_cfg.fake_ttl)
            {
                if engine_cfg.use_badsum {
                    send_packet_bad_tcp_checksum(api, handle, &mut fake, addr);
                } else {
                    send_packet_with_checksum(api, handle, &mut fake, addr);
                }
            }
            if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                for seg in segs.iter_mut().rev() {
                    send_packet_with_checksum(api, handle, seg, addr);
                }
                handled = true;
            }
        }
        DesyncMode::SniSplit | DesyncMode::HeaderSplit => {
            if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                send_packet_with_checksum(api, handle, &mut segs[0], addr);
                let rest = segs.split_off(1);
                if engine_cfg.delay_ms > 0 {
                    schedule_delayed_sequence(
                        api,
                        tls_send_guard,
                        stopping,
                        rt,
                        rest,
                        *addr,
                        engine_cfg.delay_ms,
                    );
                } else {
                    for mut seg in rest {
                        send_packet_with_checksum(api, handle, &mut seg, addr);
                    }
                }
                handled = true;
            }
        }
        DesyncMode::Disorder => {
            if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                for seg in segs.iter_mut().rev() {
                    send_packet_with_checksum(api, handle, seg, addr);
                }
                handled = true;
            }
        }
        DesyncMode::TlsRecordFrag => {
            if let Some((mut segs, delta)) = packet::build_tls_record_frag_packets(pkt, sni_cut) {
                if delta != 0 {
                    let flow_key = FlowSeqTable::key_outbound(&tcp);
                    flow_table.insert(flow_key, delta);
                }
                for seg in &mut segs {
                    send_packet_with_checksum(api, handle, seg, addr);
                }
                handled = true;
            }
        }
        DesyncMode::FakeSplit => {
            if let Some(mut fake) =
                packet::build_fake_client_hello_packet(pkt, engine_cfg.fake_ttl)
            {
                if engine_cfg.use_badsum {
                    send_packet_bad_tcp_checksum(api, handle, &mut fake, addr);
                } else {
                    send_packet_with_checksum(api, handle, &mut fake, addr);
                }
            }
            if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                send_packet_with_checksum(api, handle, &mut segs[0], addr);
                let rest = segs.split_off(1);
                if engine_cfg.delay_ms > 0 {
                    schedule_delayed_sequence(
                        api,
                        tls_send_guard,
                        stopping,
                        rt,
                        rest,
                        *addr,
                        engine_cfg.delay_ms,
                    );
                } else {
                    for mut seg in rest {
                        send_packet_with_checksum(api, handle, &mut seg, addr);
                    }
                }
                handled = true;
            }
        }
    }

    if handled {
        stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
        if engine_cfg.auto_tls_frag {
            if let Some(ip) = dst_ip {
                recent_handshakes.record(tcp.src_port, ip, tcp.ack, sni.clone());
            }
        }
        if let Some(host) = sni {
            add_debug_log(&format!(
                "[desync] {} ({:?}, cut={})",
                host, engine_cfg.desync_mode, split_cut
            ));
        }
        PacketAction::Handled
    } else {
        PacketAction::Passthrough
    }
}

#[allow(clippy::too_many_arguments)]
fn run_tls_quic_loop(
    api: &'static WinDivertApi,
    handle: isize,
    tls_send_guard: Arc<Mutex<isize>>,
    stopping: Arc<AtomicBool>,
    cfg: AppConfig,
    engine_cfg: EngineConfig,
    stats: EngineStats,
    flow_table: Arc<FlowSeqTable>,
    recent_handshakes: Arc<RecentHandshakes>,
    escalated_store: Arc<EscalatedFragStore>,
    frag_workers: Arc<Mutex<DynamicFragWorkers>>,
    rt: TokioHandle,
) {
    let mut pending_hellos = PendingClientHelloTable::new();

    if engine_cfg.desync_mode == DesyncMode::TlsRecordFrag {
        if let (Some(recv_ex), Some(send_ex)) = (api.recv_ex, api.send_ex) {
            let mut buf = vec![0u8; BATCH_BUF_SIZE];
            let mut addrs = [WinDivertAddress::default(); BATCH_MAX_PKTS];
            let max_addr_bytes = std::mem::size_of_val(&addrs) as u32;

            while !stopping.load(Ordering::SeqCst) {
                let mut recv_len: u32 = 0;
                let mut addr_len: u32 = max_addr_bytes;
                let ok = unsafe {
                    recv_ex(
                        handle,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len() as u32,
                        &mut recv_len,
                        0,
                        addrs.as_mut_ptr(),
                        &mut addr_len,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    continue;
                }
                let total_bytes = (recv_len as usize).min(buf.len());
                let total_addrs =
                    ((addr_len as usize) / std::mem::size_of::<WinDivertAddress>())
                        .min(BATCH_MAX_PKTS);
                if total_bytes == 0 || total_addrs == 0 {
                    continue;
                }

                let mut flush_byte_start = 0usize;
                let mut flush_addr_start = 0usize;
                let mut off = 0usize;
                let mut idx = 0usize;

                while off < total_bytes && idx < total_addrs {
                    let Some(pkt_len) = next_ip_packet_len(&buf[off..total_bytes]) else {
                        break;
                    };
                    let mut addr_copy = addrs[idx];
                    let action = handle_desync_packet(
                        api,
                        handle,
                        &tls_send_guard,
                        &stopping,
                        &cfg,
                        engine_cfg,
                        &stats,
                        &flow_table,
                        &recent_handshakes,
                        &escalated_store,
                        &frag_workers,
                        &mut pending_hellos,
                        &rt,
                        &mut buf[off..off + pkt_len],
                        &mut addr_copy,
                    );
                    addrs[idx] = addr_copy;

                    if matches!(action, PacketAction::Handled) {
                        flush_batch_slice(
                            send_ex,
                            handle,
                            &buf[flush_byte_start..off],
                            &addrs[flush_addr_start..idx],
                        );
                        flush_byte_start = off + pkt_len;
                        flush_addr_start = idx + 1;
                    }
                    off += pkt_len;
                    idx += 1;
                }

                flush_batch_slice(
                    send_ex,
                    handle,
                    &buf[flush_byte_start..off],
                    &addrs[flush_addr_start..idx],
                );
            }
            add_log("WinDivert TLS/QUIC batch worker stopped.");
            return;
        }
    }

    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;

    while !stopping.load(Ordering::SeqCst) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            continue;
        }

        let len = recv_len as usize;
        if len == 0 || len > buf.len() {
            continue;
        }
        let pkt = &mut buf[..len];
        if matches!(
            handle_desync_packet(
                api,
                handle,
                &tls_send_guard,
                &stopping,
                &cfg,
                engine_cfg,
                &stats,
                &flow_table,
                &recent_handshakes,
                &escalated_store,
                &frag_workers,
                &mut pending_hellos,
                &rt,
                pkt,
                &mut addr,
            ),
            PacketAction::Passthrough
        ) {
            send_raw_passthrough(api, handle, pkt, &addr);
        }
    }
    add_log("WinDivert TLS/QUIC worker stopped.");
}

fn run_dns_loop(
    api: &'static WinDivertApi,
    handle: isize,
    dns_send_guard: Arc<Mutex<isize>>,
    stopping: Arc<AtomicBool>,
    cfg: AppConfig,
    dns_mode: DnsMode,
    stats: EngineStats,
    rt: TokioHandle,
) {
    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DOH));

    while !stopping.load(Ordering::SeqCst) {
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if stopping.load(Ordering::SeqCst) {
                break;
            }
            continue;
        }

        let len = recv_len as usize;
        if len == 0 || len > buf.len() {
            continue;
        }
        let pkt_slice = &buf[..len];
        let orig_addr = addr;

        let Some(udp) = packet::parse_udp_packet(pkt_slice) else {
            let guard = dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
            if *guard != 0 {
                unsafe {
                    let mut sent = 0u32;
                    (api.send)(
                        *guard,
                        pkt_slice.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
                }
            }
            continue;
        };

        let dns_query_slice = &pkt_slice[udp.payload_offset..];
        let qname = packet::extract_dns_qname(dns_query_slice);
        let bypass_doh = match qname.as_deref() {
            Some(name) => {
                resolver::is_local_domain(name) || !cfg.should_desync_host(Some(name))
            }
            None => true,
        };

        if bypass_doh {
            let guard = dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
            if *guard != 0 {
                unsafe {
                    let mut sent = 0u32;
                    (api.send)(
                        *guard,
                        pkt_slice.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
                }
            }
            continue;
        }

        // Synchronous DNS cache fast-path (Fresh or SWR Stale) BEFORE semaphore / rt.spawn
        if let Some(lookup) = resolver::cache_lookup_wire(dns_query_slice) {
            let (resp_wire, needs_bg_refresh) = match lookup {
                resolver::CacheLookup::Fresh(w) => (w, false),
                resolver::CacheLookup::Stale(w) => (w, true),
            };
            if let Some(mut resp_pkt) = packet::build_udp_response_packet(pkt_slice, &resp_wire) {
                let mut resp_addr = orig_addr;
                resp_addr.set_outbound(false);
                resp_addr.set_impostor(true);
                let guard = dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
                if *guard != 0 {
                    send_packet_with_checksum(api, *guard, &mut resp_pkt, &resp_addr);
                    stats.doh_resolved.fetch_add(1, Ordering::Relaxed);
                }
            }
            if needs_bg_refresh {
                if let Ok(permit) = sem.clone().try_acquire_owned() {
                    let query_vec = dns_query_slice.to_vec();
                    let stop_clone = stopping.clone();
                    rt.spawn(async move {
                        let _permit = permit;
                        if stop_clone.load(Ordering::SeqCst) {
                            return;
                        }
                        resolver::refresh_doh_cache_bg(query_vec, dns_mode).await;
                    });
                }
            }
            continue;
        }

        let Ok(permit) = sem.clone().try_acquire_owned() else {
            // Saturated: fall back to normal OS DNS
            let guard = dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
            if *guard != 0 {
                unsafe {
                    let mut sent = 0u32;
                    (api.send)(
                        *guard,
                        pkt_slice.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
                }
            }
            continue;
        };

        let orig_pkt = pkt_slice.to_vec();

        let guard_clone = dns_send_guard.clone();
        let stats_clone = stats.clone();
        let stop_clone = stopping.clone();
        let payload_offset = udp.payload_offset;

        rt.spawn(async move {
            let _permit = permit;
            if stop_clone.load(Ordering::SeqCst) {
                return;
            }
            let dns_query = &orig_pkt[payload_offset..];
            match resolver::forward_doh_wire_hedged(dns_query, dns_mode).await {
                Ok(resp_wire) => {
                    if let Some(mut resp_pkt) =
                        packet::build_udp_response_packet(&orig_pkt, &resp_wire)
                    {
                        let mut resp_addr = orig_addr;
                        resp_addr.set_outbound(false);
                        resp_addr.set_impostor(true);
                        let guard = guard_clone.lock().unwrap_or_else(|e| e.into_inner());
                        if *guard != 0 {
                            send_packet_with_checksum(api, *guard, &mut resp_pkt, &resp_addr);
                            stats_clone.doh_resolved.fetch_add(1, Ordering::Relaxed);
                            if let Some(ref name) = qname {
                                add_debug_log(&format!("[doh] {}", name));
                            }
                        }
                    }
                }
                Err(_) => {
                    // Fallback: re-inject original outbound UDP:53 packet
                    let guard = guard_clone.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard != 0 {
                        unsafe {
                            let mut sent = 0u32;
                            (api.send)(
                                *guard,
                                orig_pkt.as_ptr() as *const c_void,
                                orig_pkt.len() as u32,
                                &mut sent,
                                &orig_addr,
                            );
                        }
                    }
                }
            }
        });
    }
    add_log("WinDivert DoH worker stopped.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windivert_address_layout() {
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
        let mut addr = WinDivertAddress::default();
        addr.set_outbound(true);
        assert_ne!(addr.flags & (1 << 17), 0);
        addr.set_outbound(false);
        assert_eq!(addr.flags & (1 << 17), 0);
        addr.set_impostor(true);
        assert_ne!(addr.flags & (1 << 19), 0);
        addr.set_ip_checksum_valid(true);
        addr.set_tcp_checksum_valid(true);
        addr.set_udp_checksum_valid(true);
        assert_ne!(addr.flags & (1 << 21), 0);
        assert_ne!(addr.flags & (1 << 22), 0);
        assert!(addr.is_tcp_checksum_valid());
        assert_ne!(addr.flags & (1 << 23), 0);
    }

    #[test]
    fn test_lock_free_flow_seq_table() {
        let table = FlowSeqTable::new();
        let k1 = FlowKey {
            client_port: 51000,
            server_port: 443,
            server_ip_hash: 0x03A8_B20F,
        };
        let k2 = FlowKey {
            client_port: 51001,
            server_port: 443,
            server_ip_hash: 0x03A8_B20F,
        };
        assert_eq!(table.lookup(k1), None);
        table.insert(k1, 5);
        assert_eq!(table.lookup(k1), Some(5));
        assert_eq!(table.lookup(k2), None);

        table.insert(k2, 5);
        table.clear(k1);
        assert_eq!(table.lookup(k1), None);
        assert_eq!(table.lookup(k2), Some(5));

        table.insert(k1, 5);
        assert_eq!(table.lookup(k1), Some(5));
    }

    #[test]
    fn test_recent_handshakes_early_block_rejects_data_bearing_fin() {
        let rh = RecentHandshakes::new();
        let ip = IpAddr::V4(Ipv4Addr::new(3, 168, 178, 15));
        rh.record(50123, ip, 1000, Some("laftel.net".to_string()));
        // Data-bearing FIN from a normal completed HTTPS session must NOT trigger escalation
        assert_eq!(rh.match_early_block(50123, ip, 3500), None);
        // Immediate RST/FIN at server_seq == expected_server_seq MUST trigger escalation
        assert_eq!(
            rh.match_early_block(50123, ip, 1000),
            Some(Some("laftel.net".to_string()))
        );
        // Entry was consumed
        assert_eq!(rh.match_early_block(50123, ip, 1000), None);
    }

    #[test]
    fn test_build_ip_filter_v4_and_v6() {
        let ips = vec![
            IpAddr::V4(Ipv4Addr::new(3, 168, 178, 15)),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)),
        ];
        let out_f = build_ip_filter(&ips, true).unwrap();
        assert!(out_f.contains("ip.DstAddr == 3.168.178.15"));
        assert!(out_f.contains("ipv6.DstAddr == 2606:4700::1"));
        assert!(out_f.starts_with("outbound and !impostor and !loopback and tcp and tcp.DstPort == 443"));

        let in_f = build_ip_filter(&ips, false).unwrap();
        assert!(in_f.contains("ip.SrcAddr == 3.168.178.15"));
        assert!(in_f.contains("ipv6.SrcAddr == 2606:4700::1"));
        assert!(in_f.starts_with("inbound and !impostor and !loopback and tcp and tcp.SrcPort == 443"));
        assert!(build_ip_filter(&[], true).is_none());
    }

    #[test]
    fn test_learned_frag_ttl_and_per_domain_cap() {
        let now = 2_000_000_000u64;
        let stale = now - LEARNED_FRAG_TTL_SECS - 10;
        let fresh = now - 60;
        let persisted = PersistedFragList {
            domains: Vec::new(),
            ips: Vec::new(),
            domain_entries: vec![
                LearnedDomainEntry {
                    domain: "stale.example".to_string(),
                    last_seen: stale,
                },
                LearnedDomainEntry {
                    domain: "laftel.net".to_string(),
                    last_seen: fresh,
                },
            ],
            ip_entries: vec![
                LearnedIpEntry {
                    ip: "3.168.178.1".to_string(),
                    last_seen: stale,
                },
                LearnedIpEntry {
                    ip: "3.168.178.15".to_string(),
                    last_seen: fresh,
                },
            ],
        };
        let store = EscalatedFragStore::from_persisted(persisted, now);
        assert_eq!(store.counts(), (1, 1));
        assert!(store.is_domain_learned("laftel.net"));
        assert!(!store.is_domain_learned("stale.example"));
        assert!(store.is_ip_active(IpAddr::V4(Ipv4Addr::new(3, 168, 178, 15))));
        assert!(!store.is_ip_active(IpAddr::V4(Ipv4Addr::new(3, 168, 178, 1))));
        assert_eq!(MAX_IPS_PER_DOMAIN, 4);
        assert_eq!(MAX_ESCALATED_IPS, 48);
    }
}
