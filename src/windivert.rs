//! Dynamic WinDivert 2.2.2 FFI, SCM driver status inspection, and packet engine

use std::ffi::{c_void, CString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::runtime::Handle as TokioHandle;
use tokio::sync::Semaphore;
use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};

use crate::config::{AppConfig, DesyncMode, DnsMode, EngineConfig};
use crate::logging::{add_debug_log, add_log};
use crate::packet;
use crate::resolver;
use crate::tls;

const WINDIVERT_LAYER_NETWORK: i32 = 0;
const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
const WINDIVERT_FLAG_DROP: u64 = 0x0002;
const WINDIVERT_PARAM_QUEUE_LENGTH: i32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: i32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: i32 = 2;
const MAX_PACKET_SIZE: usize = 65535;
const MAX_CONCURRENT_DOH: usize = 32;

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
type FnWinDivertShutdown = unsafe extern "system" fn(isize, i32) -> i32;
type FnWinDivertClose = unsafe extern "system" fn(isize) -> i32;
type FnWinDivertSetParam = unsafe extern "system" fn(isize, i32, u64) -> i32;
type FnWinDivertHelperCalcChecksums =
    unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

struct WinDivertApi {
    open: FnWinDivertOpen,
    recv: FnWinDivertRecv,
    send: FnWinDivertSend,
    shutdown: FnWinDivertShutdown,
    close: FnWinDivertClose,
    set_param: Option<FnWinDivertSetParam>,
    calc_checksums: FnWinDivertHelperCalcChecksums,
}

static WD_API: OnceLock<Result<WinDivertApi, String>> = OnceLock::new();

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

        Ok(WinDivertApi {
            open: load_sym!(b"WinDivertOpen\0", FnWinDivertOpen),
            recv: load_sym!(b"WinDivertRecv\0", FnWinDivertRecv),
            send: load_sym!(b"WinDivertSend\0", FnWinDivertSend),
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

pub struct WinDivertEngine {
    stopping: Arc<AtomicBool>,
    tls_send_guard: Arc<Mutex<isize>>,
    dns_send_guard: Arc<Mutex<isize>>,
    quic_drop_handle: isize,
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

        // Kernel-level payload filter:
        // - TLS ClientHello (0x16 0x03 ... 0x01)
        // - PSH Seg-2 continuation (16..=1200B, excluding TLS Application Data 0x17 so normal
        //   HTTPS GET/POST/keep-alive traffic never leaves the kernel)
        // - HTTP GET/POST/HEAD on port 80
        // QUIC UDP:443 is dropped purely in-kernel via a separate WINDIVERT_FLAG_DROP handle.
        let tls_clause = "(tcp and tcp.DstPort == 443 and ((tcp.PayloadLength >= 6 and tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 and tcp.Payload[5] == 0x01) or (tcp.Psh and tcp.PayloadLength >= 16 and tcp.PayloadLength <= 1200 and tcp.Payload[0] != 0x17)))";
        let http_clause = "(tcp and tcp.DstPort == 80 and tcp.PayloadLength >= 16 and ((tcp.Payload[0] == 0x47 and tcp.Payload[1] == 0x45 and tcp.Payload[2] == 0x54 and tcp.Payload[3] == 0x20) or (tcp.Payload[0] == 0x50 and tcp.Payload[1] == 0x4F and tcp.Payload[2] == 0x53 and tcp.Payload[3] == 0x54) or (tcp.Payload[0] == 0x48 and tcp.Payload[1] == 0x45 and tcp.Payload[2] == 0x41 and tcp.Payload[3] == 0x44)))";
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

        let quic_drop_handle = if engine_cfg.block_quic {
            let quic_filter_c = CString::new(
                "outbound and !impostor and !loopback and udp and udp.DstPort == 443",
            )
            .map_err(|e| e.to_string())?;
            let h = unsafe {
                (api.open)(
                    quic_filter_c.as_ptr(),
                    WINDIVERT_LAYER_NETWORK,
                    2,
                    WINDIVERT_FLAG_DROP,
                )
            };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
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
            let h = unsafe { (api.open)(dns_filter_c.as_ptr(), WINDIVERT_LAYER_NETWORK, 1, 0) };
            if h == 0 || h == INVALID_HANDLE_VALUE as isize {
                let err = unsafe { GetLastError() };
                unsafe {
                    if quic_drop_handle != 0 {
                        (api.close)(quic_drop_handle);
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

        // Thread 1: TLS ClientHello + HTTP:80 Desync + QUIC Fast Failover
        {
            let stop_flag = stopping.clone();
            let cfg_clone = cfg.clone();
            let stats_clone = stats.clone();
            let tls_guard_clone = tls_send_guard.clone();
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
                    rt_clone,
                );
            });
            threads.push(jh);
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
            quic_drop_handle,
            threads,
            stats,
        })
    }

    pub fn stop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Ok(api) = load_api() {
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
}

impl PendingClientHelloTable {
    fn new() -> Self {
        Self {
            slots: vec![PendingClientHelloEntry::default(); 64],
            next_idx: 0,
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
        let now = Instant::now();
        let ip_hash = Self::hash_ip(tcp);
        for slot in &mut self.slots {
            if slot.active
                && slot.expires_at > now
                && slot.src_port == tcp.src_port
                && slot.dst_port == tcp.dst_port
                && slot.dst_ip_hash == ip_hash
                && slot.expected_seq == tcp.seq
            {
                let found = *slot;
                slot.active = false;
                return Some(found);
            }
        }
        None
    }
}

fn run_tls_quic_loop(
    api: &'static WinDivertApi,
    handle: isize,
    tls_send_guard: Arc<Mutex<isize>>,
    stopping: Arc<AtomicBool>,
    cfg: AppConfig,
    engine_cfg: EngineConfig,
    stats: EngineStats,
    rt: TokioHandle,
) {
    let mut buf = vec![0u8; MAX_PACKET_SIZE];
    let mut addr = WinDivertAddress::default();
    let mut recv_len: u32 = 0;
    let mut pending_hellos = PendingClientHelloTable::new();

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

        // UDP:443 -> drop QUIC cleanly when block_quic is enabled
        if let Some(udp) = packet::parse_udp_packet(pkt) {
            if engine_cfg.block_quic && udp.dst_port == 443 {
                stats.quic_blocked.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
        }

        let Some(tcp) = packet::parse_tcp_packet(pkt) else {
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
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
                        send_packet_with_checksum(api, handle, &mut pkt2, &addr);
                        send_packet_with_checksum(api, handle, &mut pkt1, &addr);
                    } else {
                        send_packet_with_checksum(api, handle, &mut pkt1, &addr);
                        if engine_cfg.delay_ms > 0 {
                            schedule_delayed_sequence(
                                api,
                                &tls_send_guard,
                                &stopping,
                                &rt,
                                vec![pkt2],
                                addr,
                                engine_cfg.delay_ms,
                            );
                        } else {
                            send_packet_with_checksum(api, handle, &mut pkt2, &addr);
                        }
                    }
                    stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                    add_debug_log(&format!("[desync] http://{}:80", host));
                    continue;
                }
            }
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
        }

        let is_doh_dest = tcp.dst_ip_v4.map(packet::is_doh_server_v4).unwrap_or(false)
            || tcp.dst_ip_v6.map(packet::is_doh_server_v6).unwrap_or(false);
        let payload = &pkt[tcp.payload_offset..];

        if is_doh_dest {
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
        }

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
                                    send_packet_with_checksum(api, handle, seg, &addr);
                                }
                            } else {
                                send_packet_with_checksum(api, handle, &mut segs[0], &addr);
                                let rest = segs.split_off(1);
                                if engine_cfg.delay_ms > 0 {
                                    schedule_delayed_sequence(
                                        api,
                                        &tls_send_guard,
                                        &stopping,
                                        &rt,
                                        rest,
                                        addr,
                                        engine_cfg.delay_ms,
                                    );
                                } else {
                                    for mut seg in rest {
                                        send_packet_with_checksum(api, handle, &mut seg, &addr);
                                    }
                                }
                            }
                            stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
                            if let Some(host) = sni {
                                add_debug_log(&format!("[desync-seg2] {} (cut={})", host, cut));
                            }
                            continue;
                        }
                    }
                }
            }
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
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
                let next_seq = tcp.seq.wrapping_add(payload.len() as u32);
                pending_hellos.insert(
                    &tcp,
                    next_seq,
                    skip_in_next_seg,
                    remaining_ext_bytes,
                    partial_hdr,
                    partial_hdr_len,
                );
                (None, None)
            }
            tls::SniParseState::NotFound => (None, None),
        };

        if !cfg.should_desync_host(sni.as_deref()) {
            send_raw_passthrough(api, handle, pkt, &addr);
            continue;
        }

        let split_cut = match engine_cfg.desync_mode {
            DesyncMode::HeaderSplit => engine_cfg.split_pos.min(payload.len().saturating_sub(1)),
            DesyncMode::FakeDisorder
            | DesyncMode::SniSplit
            | DesyncMode::Disorder
            | DesyncMode::FakeSplit => {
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
                        send_packet_bad_tcp_checksum(api, handle, &mut fake, &addr);
                    } else {
                        send_packet_with_checksum(api, handle, &mut fake, &addr);
                    }
                }
                if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                    for seg in segs.iter_mut().rev() {
                        send_packet_with_checksum(api, handle, seg, &addr);
                    }
                    handled = true;
                }
            }
            DesyncMode::SniSplit | DesyncMode::HeaderSplit => {
                if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                    send_packet_with_checksum(api, handle, &mut segs[0], &addr);
                    let rest = segs.split_off(1);
                    if engine_cfg.delay_ms > 0 {
                        schedule_delayed_sequence(
                            api,
                            &tls_send_guard,
                            &stopping,
                            &rt,
                            rest,
                            addr,
                            engine_cfg.delay_ms,
                        );
                    } else {
                        for mut seg in rest {
                            send_packet_with_checksum(api, handle, &mut seg, &addr);
                        }
                    }
                    handled = true;
                }
            }
            DesyncMode::Disorder => {
                if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                    for seg in segs.iter_mut().rev() {
                        send_packet_with_checksum(api, handle, seg, &addr);
                    }
                    handled = true;
                }
            }
            DesyncMode::FakeSplit => {
                if let Some(mut fake) =
                    packet::build_fake_client_hello_packet(pkt, engine_cfg.fake_ttl)
                {
                    if engine_cfg.use_badsum {
                        send_packet_bad_tcp_checksum(api, handle, &mut fake, &addr);
                    } else {
                        send_packet_with_checksum(api, handle, &mut fake, &addr);
                    }
                }
                if let Some(mut segs) = packet::split_tcp_packet_multi(pkt, cuts) {
                    send_packet_with_checksum(api, handle, &mut segs[0], &addr);
                    let rest = segs.split_off(1);
                    if engine_cfg.delay_ms > 0 {
                        schedule_delayed_sequence(
                            api,
                            &tls_send_guard,
                            &stopping,
                            &rt,
                            rest,
                            addr,
                            engine_cfg.delay_ms,
                        );
                    } else {
                        for mut seg in rest {
                            send_packet_with_checksum(api, handle, &mut seg, &addr);
                        }
                    }
                    handled = true;
                }
            }
        }

        if handled {
            stats.packets_desynced.fetch_add(1, Ordering::Relaxed);
            if let Some(host) = sni {
                add_debug_log(&format!(
                    "[desync] {} ({:?}, cut={})",
                    host, engine_cfg.desync_mode, split_cut
                ));
            }
        } else {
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
        let orig_pkt = buf[..len].to_vec();
        let orig_addr = addr;

        let Some(udp) = packet::parse_udp_packet(&orig_pkt) else {
            let guard = dns_send_guard.lock().unwrap_or_else(|e| e.into_inner());
            if *guard != 0 {
                unsafe {
                    let mut sent = 0u32;
                    (api.send)(
                        *guard,
                        orig_pkt.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
                }
            }
            continue;
        };

        let qname = packet::extract_dns_qname(&orig_pkt[udp.payload_offset..]);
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
                        orig_pkt.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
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
                        orig_pkt.as_ptr() as *const c_void,
                        len as u32,
                        &mut sent,
                        &orig_addr,
                    );
                }
            }
            continue;
        };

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
        assert_ne!(addr.flags & (1 << 23), 0);
    }
}
