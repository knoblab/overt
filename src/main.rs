#![windows_subsystem = "windows"]

mod autostart;
mod config;
mod controller;
mod guard;
mod logging;
mod packet;
mod resolver;
mod sysproxy;
mod tls;
mod windivert;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use serde::Serialize;
use tauri::{
    image::Image,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Listener, Manager, State, WebviewWindowBuilder, WindowEvent,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, SetConsoleCtrlHandler, ATTACH_PARENT_PROCESS,
};

use config::{AppConfig, UiScaleMode};
use controller::{AppSettingsDto, Controller, DiagnosticsDto, SettingsPatch, StatusPayload};
use guard::{register_panic_hook, startup_self_heal};
use logging::{add_log, flush_logs, init_logger, set_app_handle};

const GITHUB_REPO_URL: &str = "https://github.com/knoblab/overt";
const GITHUB_RELEASES_URL: &str = "https://github.com/knoblab/overt/releases";
const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/knoblab/overt/releases?per_page=20";
const BUY_ME_A_COFFEE_URL: &str = "https://buymeacoffee.com/knoblab";

const BASE_WIN_W: f64 = 384.0;
const BASE_WIN_H: f64 = 274.0;

static IS_CREATING_WINDOW: AtomicBool = AtomicBool::new(false);
static IS_APPLYING_SCALE: AtomicBool = AtomicBool::new(false);
static WINDOW_WAS_FOCUSED: AtomicBool = AtomicBool::new(false);
static LAST_WINDOW_OPEN_MS: AtomicU64 = AtomicU64::new(0);
static BLUR_SEQ: AtomicU64 = AtomicU64::new(0);
static LAST_BLUR_CLOSE_MS: AtomicU64 = AtomicU64::new(0);
static HEADLESS_STOP: AtomicBool = AtomicBool::new(false);
static START_INSTANT: OnceLock<Instant> = OnceLock::new();
static WEBVIEW2_MODULE: OnceLock<usize> = OnceLock::new();

const WEBVIEW2_LOADER_BYTES: &[u8] = include_bytes!("../WebView2Loader.dll");
const TRAY_ON_PNG: &[u8] = include_bytes!("../icons/tray-on.png");
const TRAY_OFF_PNG: &[u8] = include_bytes!("../icons/tray-off.png");
const E_FAIL_HRESULT: i32 = 0x8000_4005u32 as i32;

fn get_webview2_module() -> isize {
    *WEBVIEW2_MODULE.get_or_init(|| {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

        let local_name: Vec<u16> = "WebView2Loader.dll\0".encode_utf16().collect();
        let h_local = unsafe { LoadLibraryW(local_name.as_ptr()) };
        if !h_local.is_null() {
            return h_local as usize;
        }

        let dll_path = guard::get_app_dir().join("WebView2Loader.dll");
        let needs_write = std::fs::metadata(&dll_path)
            .map(|m| m.len() != WEBVIEW2_LOADER_BYTES.len() as u64)
            .unwrap_or(true);
        if needs_write {
            let _ = std::fs::write(&dll_path, WEBVIEW2_LOADER_BYTES);
        }

        let path_w: Vec<u16> = dll_path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h_app = unsafe { LoadLibraryW(path_w.as_ptr()) };
        h_app as usize
    }) as isize
}

unsafe fn resolve_webview2_proc(name: &[u8]) -> Option<*const core::ffi::c_void> {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

    let h_mod = get_webview2_module();
    if h_mod == 0 {
        return None;
    }
    GetProcAddress(h_mod as _, name.as_ptr()).map(|f| f as *const core::ffi::c_void)
}

#[no_mangle]
pub unsafe extern "system" fn CreateCoreWebView2EnvironmentWithOptions(
    browser_executable_folder: *const u16,
    user_data_folder: *const u16,
    environment_options: *mut core::ffi::c_void,
    environment_created_handler: *mut core::ffi::c_void,
) -> i32 {
    type FnType = unsafe extern "system" fn(
        *const u16,
        *const u16,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> i32;
    match resolve_webview2_proc(b"CreateCoreWebView2EnvironmentWithOptions\0") {
        Some(p) => {
            let f: FnType = std::mem::transmute(p);
            f(
                browser_executable_folder,
                user_data_folder,
                environment_options,
                environment_created_handler,
            )
        }
        None => E_FAIL_HRESULT,
    }
}

#[no_mangle]
pub unsafe extern "system" fn CreateCoreWebView2Environment(
    environment_created_handler: *mut core::ffi::c_void,
) -> i32 {
    type FnType = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
    match resolve_webview2_proc(b"CreateCoreWebView2Environment\0") {
        Some(p) => {
            let f: FnType = std::mem::transmute(p);
            f(environment_created_handler)
        }
        None => E_FAIL_HRESULT,
    }
}

#[no_mangle]
pub unsafe extern "system" fn GetAvailableCoreWebView2BrowserVersionString(
    browser_executable_folder: *const u16,
    version_info: *mut *mut u16,
) -> i32 {
    type FnType = unsafe extern "system" fn(*const u16, *mut *mut u16) -> i32;
    match resolve_webview2_proc(b"GetAvailableCoreWebView2BrowserVersionString\0") {
        Some(p) => {
            let f: FnType = std::mem::transmute(p);
            f(browser_executable_folder, version_info)
        }
        None => E_FAIL_HRESULT,
    }
}

#[no_mangle]
pub unsafe extern "system" fn GetAvailableCoreWebView2BrowserVersionStringWithOptions(
    browser_executable_folder: *const u16,
    environment_options: *mut core::ffi::c_void,
    version_info: *mut *mut u16,
) -> i32 {
    type FnType =
        unsafe extern "system" fn(*const u16, *mut core::ffi::c_void, *mut *mut u16) -> i32;
    match resolve_webview2_proc(b"GetAvailableCoreWebView2BrowserVersionStringWithOptions\0") {
        Some(p) => {
            let f: FnType = std::mem::transmute(p);
            f(browser_executable_folder, environment_options, version_info)
        }
        None => E_FAIL_HRESULT,
    }
}

#[no_mangle]
pub unsafe extern "system" fn CompareBrowserVersions(
    version1: *const u16,
    version2: *const u16,
    result: *mut i32,
) -> i32 {
    type FnType = unsafe extern "system" fn(*const u16, *const u16, *mut i32) -> i32;
    match resolve_webview2_proc(b"CompareBrowserVersions\0") {
        Some(p) => {
            let f: FnType = std::mem::transmute(p);
            f(version1, version2, result)
        }
        None => E_FAIL_HRESULT,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InitialState {
    pub is_running: bool,
    pub version: String,
    pub settings: AppSettingsDto,
    pub startup_error: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub status: String,
    pub latest_version: Option<String>,
    pub release_url: Option<String>,
    pub setup_url: Option<String>,
    pub setup_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUpdateCheckResponse {
    pub result: UpdateCheckResult,
    pub should_show_popup: bool,
}

const UPDATE_CACHE_TTL_SECS: u64 = 1800;

pub struct AppState {
    pub controller: Arc<Mutex<Controller>>,
    pub startup_error: Mutex<Option<String>>,
    pub cached_update: Mutex<Option<(Instant, UpdateCheckResult)>>,
    pub dismissed_update_tag: Mutex<Option<String>>,
}

pub struct TrayMenuState {
    pub status_item: MenuItem<tauri::Wry>,
    pub toggle_item: MenuItem<tauri::Wry>,
    pub autostart_item: CheckMenuItem<tauri::Wry>,
    pub debug_logs_item: CheckMenuItem<tauri::Wry>,
}

struct CreatingWindowGuard;
impl Drop for CreatingWindowGuard {
    fn drop(&mut self) {
        IS_CREATING_WINDOW.store(false, Ordering::SeqCst);
    }
}

fn monotonic_ms() -> u64 {
    START_INSTANT
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

fn shell_open(target: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let file: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn parse_semver_tuple(ver: &str) -> Option<(u32, u32, u32)> {
    let clean = ver.trim().trim_start_matches(['v', 'V']);
    let core = clean.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver_tuple(latest), parse_semver_tuple(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

#[derive(Debug, Clone)]
struct OvertReleaseInfo {
    tag: String,
    html_url: String,
    setup_url: Option<String>,
    setup_name: Option<String>,
}

fn find_setup_asset(rel: &serde_json::Value) -> (Option<String>, Option<String>) {
    let Some(assets) = rel.get("assets").and_then(|v| v.as_array()) else {
        return (None, None);
    };
    for asset in assets {
        let Some(name) = asset.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".exe") || !lower.contains("setup") {
            continue;
        }
        let Some(url) = asset.get("browser_download_url").and_then(|v| v.as_str()) else {
            continue;
        };
        if url.starts_with("https://github.com/knoblab/overt/releases/download/") {
            return (Some(url.to_string()), Some(name.to_string()));
        }
    }
    (None, None)
}

fn find_latest_overt_release(releases: &[serde_json::Value]) -> Option<OvertReleaseInfo> {
    let mut best: Option<((u32, u32, u32), OvertReleaseInfo)> = None;
    for rel in releases {
        if rel.get("draft").and_then(|v| v.as_bool()).unwrap_or(false)
            || rel
                .get("prerelease")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            continue;
        }
        let Some(tag) = rel.get("tag_name").and_then(|v| v.as_str()) else {
            continue;
        };
        let lower = tag.trim().to_ascii_lowercase();
        let ver_part = lower.strip_prefix("overt-").unwrap_or(&lower);
        let Some(semver) = parse_semver_tuple(ver_part) else {
            continue;
        };
        let url = rel
            .get("html_url")
            .and_then(|v| v.as_str())
            .unwrap_or(GITHUB_RELEASES_URL)
            .to_string();
        let (setup_url, setup_name) = find_setup_asset(rel);
        let display = tag
            .trim()
            .strip_prefix("overt-")
            .or_else(|| tag.trim().strip_prefix("OVERT-"))
            .unwrap_or(tag.trim())
            .to_string();
        if best
            .as_ref()
            .map(|(best_sv, _)| semver > *best_sv)
            .unwrap_or(true)
        {
            best = Some((
                semver,
                OvertReleaseInfo {
                    tag: display,
                    html_url: url,
                    setup_url,
                    setup_name,
                },
            ));
        }
    }
    best.map(|(_, info)| info)
}

unsafe fn query_monitor_dpi(hmon: windows_sys::Win32::Graphics::Gdi::HMONITOR) -> u32 {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    if !hmon.is_null() {
        let shcore_w: Vec<u16> = "shcore.dll\0".encode_utf16().collect();
        let h_shcore = LoadLibraryW(shcore_w.as_ptr());
        if !h_shcore.is_null() {
            if let Some(f) = GetProcAddress(h_shcore, b"GetDpiForMonitor\0".as_ptr()) {
                type FnGetDpiForMonitor = unsafe extern "system" fn(
                    windows_sys::Win32::Graphics::Gdi::HMONITOR,
                    i32,
                    *mut u32,
                    *mut u32,
                ) -> i32;
                let get_dpi: FnGetDpiForMonitor = std::mem::transmute(f);
                let mut dx = 0u32;
                let mut dy = 0u32;
                if get_dpi(hmon, 0, &mut dx, &mut dy) == 0 && dx > 0 {
                    return dx;
                }
            }
        }
    }
    96
}

fn query_monitor_work_and_dpi_from_handle(
    hmon: windows_sys::Win32::Graphics::Gdi::HMONITOR,
) -> (i32, i32, i32, i32, u32) {
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITORINFO};

    unsafe {
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if !hmon.is_null() && GetMonitorInfoW(hmon, &mut mi) != 0 {
            let dpi = query_monitor_dpi(hmon);
            return (
                mi.rcWork.left,
                mi.rcWork.top,
                mi.rcWork.right,
                mi.rcWork.bottom,
                dpi,
            );
        }
    }
    (0, 0, 1920, 1080, 96)
}

fn query_cursor_monitor_metrics() -> (i32, i32, i32, i32, u32) {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::Graphics::Gdi::{MonitorFromPoint, MONITOR_DEFAULTTONEAREST};
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;

    unsafe {
        let mut pt = POINT { x: 0, y: 0 };
        let _ = GetCursorPos(&mut pt);
        let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        query_monitor_work_and_dpi_from_handle(hmon)
    }
}

fn query_window_monitor_metrics(
    hwnd: windows_sys::Win32::Foundation::HWND,
) -> (i32, i32, i32, i32, u32) {
    use windows_sys::Win32::Graphics::Gdi::{MonitorFromWindow, MONITOR_DEFAULTTONEAREST};

    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        query_monitor_work_and_dpi_from_handle(hmon)
    }
}

fn compute_window_layout(
    work_rect: (i32, i32, i32, i32),
    monitor_dpi: u32,
    mode: UiScaleMode,
) -> (f64, u32, u32, i32, i32) {
    let (left, top, right, bottom) = work_rect;
    let os_scale = (monitor_dpi as f64 / 96.0).max(1.0);
    let work_w = (right - left).max(320) as f64;
    let work_h = (bottom - top).max(240) as f64;
    let logical_work_w = work_w / os_scale;

    let desired_zoom: f64 = match mode {
        UiScaleMode::Scale100 => 1.0,
        UiScaleMode::Scale125 => 1.25,
        UiScaleMode::Scale150 => 1.5,
        UiScaleMode::Auto => {
            if logical_work_w >= 2200.0 && monitor_dpi <= 120 {
                1.25
            } else {
                1.0
            }
        }
    };

    let max_zoom_w = (work_w * 0.85) / (BASE_WIN_W * os_scale);
    let max_zoom_h = (work_h * 0.85) / (BASE_WIN_H * os_scale);
    let zoom = desired_zoom.min(max_zoom_w).min(max_zoom_h).clamp(0.75, 1.75);

    let phys_w = (BASE_WIN_W * os_scale * zoom).round().max(260.0) as u32;
    let phys_h = (BASE_WIN_H * os_scale * zoom).round().max(190.0) as u32;

    let max_x = (right - phys_w as i32).max(left);
    let max_y = (bottom - phys_h as i32).max(top);
    let pos_x = (left + ((right - left - phys_w as i32) / 2)).clamp(left, max_x);
    let pos_y = (top + ((bottom - top - phys_h as i32) / 2)).clamp(top, max_y);

    (zoom, phys_w, phys_h, pos_x, pos_y)
}

fn apply_window_scale_and_position(
    app: &AppHandle,
    win: &tauri::WebviewWindow,
    reposition_to_cursor_monitor: bool,
) {
    if IS_APPLYING_SCALE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    struct ScaleGuard;
    impl Drop for ScaleGuard {
        fn drop(&mut self) {
            IS_APPLYING_SCALE.store(false, Ordering::SeqCst);
        }
    }
    let _guard = ScaleGuard;

    let mode = app
        .try_state::<AppState>()
        .and_then(|s| s.controller.lock().ok().map(|c| c.ui_scale()))
        .unwrap_or_default();

    let (left, top, right, bottom, dpi) = if reposition_to_cursor_monitor {
        query_cursor_monitor_metrics()
    } else if let Ok(hwnd) = win.hwnd() {
        query_window_monitor_metrics(hwnd.0 as _)
    } else {
        query_cursor_monitor_metrics()
    };

    let (zoom, phys_w, phys_h, centered_x, centered_y) =
        compute_window_layout((left, top, right, bottom), dpi, mode);

    let (pos_x, pos_y) = if reposition_to_cursor_monitor {
        (centered_x, centered_y)
    } else if let (Ok(cur_pos), Ok(cur_size)) = (win.outer_position(), win.outer_size()) {
        let cx = cur_pos.x + (cur_size.width as i32) / 2;
        let cy = cur_pos.y + (cur_size.height as i32) / 2;
        let max_x = (right - phys_w as i32).max(left);
        let max_y = (bottom - phys_h as i32).max(top);
        (
            (cx - (phys_w as i32) / 2).clamp(left, max_x),
            (cy - (phys_h as i32) / 2).clamp(top, max_y),
        )
    } else {
        (centered_x, centered_y)
    };

    let _ = win.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(
        phys_w, phys_h,
    )));
    let _ = win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(
        pos_x, pos_y,
    )));
    let _ = win.set_zoom(zoom);
}

fn fetch_https_body(url: &str) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Networking::WinInet::{
        InternetCloseHandle, InternetOpenUrlW, InternetOpenW, InternetReadFile, InternetSetOptionW,
        INTERNET_FLAG_RELOAD, INTERNET_FLAG_SECURE, INTERNET_OPEN_TYPE_PRECONFIG,
        INTERNET_OPTION_CONNECT_TIMEOUT, INTERNET_OPTION_RECEIVE_TIMEOUT,
    };

    let agent_w: Vec<u16> = format!("overt/{}\0", env!("CARGO_PKG_VERSION"))
        .encode_utf16()
        .collect();
    let url_w: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    let headers_w: Vec<u16> = "Accept: application/vnd.github+json\r\n"
        .encode_utf16()
        .collect();

    unsafe {
        let h_internet = InternetOpenW(
            agent_w.as_ptr(),
            INTERNET_OPEN_TYPE_PRECONFIG,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if h_internet.is_null() {
            return Err("InternetOpenW failed".to_string());
        }

        let mut timeout_ms: u32 = 4000;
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

        let h_url = InternetOpenUrlW(
            h_internet,
            url_w.as_ptr(),
            headers_w.as_ptr(),
            headers_w.len() as u32,
            INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE,
            0,
        );
        if h_url.is_null() {
            InternetCloseHandle(h_internet);
            return Err("InternetOpenUrlW failed".to_string());
        }

        let mut body = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut bytes_read: u32 = 0;

        loop {
            let ok = InternetReadFile(
                h_url,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut bytes_read,
            );
            if ok == 0 || bytes_read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..bytes_read as usize]);
            if body.len() >= 128 * 1024 {
                break;
            }
        }

        InternetCloseHandle(h_url);
        InternetCloseHandle(h_internet);

        if body.is_empty() {
            return Err("Empty response".to_string());
        }
        Ok(body)
    }
}

pub fn open_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        LAST_WINDOW_OPEN_MS.store(monotonic_ms(), Ordering::SeqCst);
        BLUR_SEQ.fetch_add(1, Ordering::SeqCst);
        apply_window_scale_and_position(app, &win, true);
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }

    if IS_CREATING_WINDOW
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let handle = app.clone();
    std::thread::spawn(move || {
        let _guard = CreatingWindowGuard;

        if let Some(win) = handle.get_webview_window("main") {
            LAST_WINDOW_OPEN_MS.store(monotonic_ms(), Ordering::SeqCst);
            BLUR_SEQ.fetch_add(1, Ordering::SeqCst);
            apply_window_scale_and_position(&handle, &win, true);
            let _ = win.show();
            let _ = win.set_focus();
            return;
        }

        let Some(win_cfg) = handle.config().app.windows.first().cloned() else {
            return;
        };

        WINDOW_WAS_FOCUSED.store(false, Ordering::SeqCst);
        LAST_WINDOW_OPEN_MS.store(monotonic_ms(), Ordering::SeqCst);
        BLUR_SEQ.fetch_add(1, Ordering::SeqCst);
        match WebviewWindowBuilder::from_config(&handle, &win_cfg) {
            Ok(builder) => match builder.build() {
                Ok(win) => {
                    LAST_WINDOW_OPEN_MS.store(monotonic_ms(), Ordering::SeqCst);
                    apply_window_scale_and_position(&handle, &win, true);
                    let _ = win.show();
                    let _ = win.set_focus();
                }
                Err(e) => add_log(&format!("[UI error] Failed to create window: {}", e)),
            },
            Err(e) => add_log(&format!("[UI error] Failed to load window config: {}", e)),
        }
    });
}

pub fn update_tray_state(app: &AppHandle, is_running: bool) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        let tooltip = if is_running {
            "overt — Protected"
        } else {
            "overt — Off"
        };
        let _ = tray.set_tooltip(Some(tooltip));
        let icon_bytes = if is_running { TRAY_ON_PNG } else { TRAY_OFF_PNG };
        if let Ok(img) = Image::from_bytes(icon_bytes) {
            let _ = tray.set_icon(Some(img));
        }
    }
    if let Some(tray_state) = app.try_state::<TrayMenuState>() {
        let (status_text, toggle_text) = if is_running {
            ("● Protected", "Disable protection")
        } else {
            ("○ Off", "Enable protection")
        };
        let _ = tray_state.status_item.set_text(status_text);
        let _ = tray_state.toggle_item.set_text(toggle_text);
    }
}

#[tauri::command]
async fn toggle_service(state: State<'_, AppState>) -> Result<StatusPayload, String> {
    let ctrl_arc = state.controller.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if let Ok(mut ctrl) = ctrl_arc.lock() {
            ctrl.toggle_service()
        } else {
            StatusPayload {
                is_running: false,
                error: Some("Controller lock failed".to_string()),
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_initial_state(state: State<'_, AppState>) -> InitialState {
    let (is_running, settings) = if let Ok(ctrl) = state.controller.lock() {
        (ctrl.is_running(), ctrl.get_settings_dto())
    } else {
        (
            false,
            AppSettingsDto {
                preset: config::PresetKind::Standard,
                desync_mode: config::DesyncMode::SniSplit,
                split_pos: 2,
                delay_ms: 0,
                fake_ttl: 3,
                block_quic: true,
                dns_mode: config::DnsMode::Auto,
                auto_dns_info: None,
                doh_enabled: true,
                domain_rule_mode: config::DomainRuleMode::ExcludeListed,
                domain_rules: Vec::new(),
                launch_at_startup: false,
                enable_on_launch: true,
                theme: config::ThemeMode::Light,
                ui_scale: config::UiScaleMode::Auto,
                debug_logs: false,
                auto_check_update: true,
            },
        )
    };
    let startup_error = state
        .startup_error
        .lock()
        .ok()
        .and_then(|mut g| g.take());

    InitialState {
        is_running,
        version: env!("CARGO_PKG_VERSION").to_string(),
        settings,
        startup_error,
    }
}

#[tauri::command]
async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: SettingsPatch,
) -> Result<AppSettingsDto, String> {
    let scale_changed = patch.ui_scale.is_some();
    let ctrl_arc = state.controller.clone();
    let dto = tauri::async_runtime::spawn_blocking(move || {
        let mut ctrl = ctrl_arc
            .lock()
            .map_err(|_| "Controller lock failed".to_string())?;
        ctrl.update_settings(patch)
    })
    .await
    .map_err(|e| e.to_string())??;

    if let Some(tray_state) = app.try_state::<TrayMenuState>() {
        let _ = tray_state.autostart_item.set_checked(dto.launch_at_startup);
        let _ = tray_state.debug_logs_item.set_checked(dto.debug_logs);
    }

    if scale_changed {
        if let Some(win) = app.get_webview_window("main") {
            apply_window_scale_and_position(&app, &win, false);
        }
    }

    Ok(dto)
}

#[tauri::command]
fn get_diagnostics(state: State<'_, AppState>) -> Result<DiagnosticsDto, String> {
    let ctrl = state
        .controller
        .lock()
        .map_err(|_| "Controller lock failed".to_string())?;
    Ok(ctrl.get_diagnostics())
}

#[tauri::command]
fn open_log_file() {
    flush_logs();
    let log_path = guard::get_app_dir().join("app.log");
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path);
    shell_open(&log_path.to_string_lossy());
}

#[tauri::command]
fn open_data_dir() {
    let dir = guard::get_app_dir();
    shell_open(&dir.to_string_lossy());
}

#[tauri::command]
fn reset_system_proxy() -> Result<(), String> {
    sysproxy::restore_proxy(None).map_err(|e| e.to_string())
}

#[tauri::command]
fn reset_auto_frag(state: State<'_, AppState>) {
    if let Ok(ctrl) = state.controller.lock() {
        ctrl.reset_auto_frag();
    }
}

#[tauri::command]
fn open_github() {
    shell_open(GITHUB_REPO_URL);
}

#[tauri::command]
fn open_support() {
    shell_open(BUY_ME_A_COFFEE_URL);
}

#[tauri::command]
fn quit_app(app: AppHandle) {
    app.exit(0);
}

fn download_https_to_file(
    url: &str,
    dest: &std::path::Path,
    max_bytes: usize,
) -> Result<(), String> {
    use std::io::Write;
    use windows_sys::Win32::Networking::WinInet::{
        InternetCloseHandle, InternetOpenUrlW, InternetOpenW, InternetReadFile, InternetSetOptionW,
        INTERNET_FLAG_RELOAD, INTERNET_FLAG_SECURE, INTERNET_OPEN_TYPE_PRECONFIG,
        INTERNET_OPTION_CONNECT_TIMEOUT, INTERNET_OPTION_RECEIVE_TIMEOUT,
    };

    if !url.starts_with("https://github.com/knoblab/overt/releases/download/") {
        return Err("Invalid update URL".to_string());
    }

    let agent_w: Vec<u16> = format!("overt/{}\0", env!("CARGO_PKG_VERSION"))
        .encode_utf16()
        .collect();
    let url_w: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    let headers_w: Vec<u16> = "Accept: application/octet-stream\r\n"
        .encode_utf16()
        .collect();

    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    unsafe {
        let h_internet = InternetOpenW(
            agent_w.as_ptr(),
            INTERNET_OPEN_TYPE_PRECONFIG,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if h_internet.is_null() {
            return Err("InternetOpenW failed".to_string());
        }

        let mut connect_ms: u32 = 10_000;
        let mut recv_ms: u32 = 60_000;
        let _ = InternetSetOptionW(
            h_internet,
            INTERNET_OPTION_CONNECT_TIMEOUT,
            &mut connect_ms as *mut u32 as *mut core::ffi::c_void,
            4,
        );
        let _ = InternetSetOptionW(
            h_internet,
            INTERNET_OPTION_RECEIVE_TIMEOUT,
            &mut recv_ms as *mut u32 as *mut core::ffi::c_void,
            4,
        );

        let h_url = InternetOpenUrlW(
            h_internet,
            url_w.as_ptr(),
            headers_w.as_ptr(),
            headers_w.len() as u32,
            INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE,
            0,
        );
        if h_url.is_null() {
            InternetCloseHandle(h_internet);
            return Err("Download connection failed".to_string());
        }

        let mut file = match std::fs::File::create(dest) {
            Ok(f) => f,
            Err(e) => {
                InternetCloseHandle(h_url);
                InternetCloseHandle(h_internet);
                return Err(format!("Failed to create installer file: {}", e));
            }
        };

        let mut chunk = vec![0u8; 64 * 1024];
        let mut bytes_read: u32 = 0;
        let mut total: usize = 0;
        let mut first_two = [0u8; 2];

        loop {
            let ok = InternetReadFile(
                h_url,
                chunk.as_mut_ptr() as *mut core::ffi::c_void,
                chunk.len() as u32,
                &mut bytes_read,
            );
            if ok == 0 || bytes_read == 0 {
                break;
            }
            let n = bytes_read as usize;
            if total == 0 && n >= 2 {
                first_two = [chunk[0], chunk[1]];
            }
            total += n;
            if total > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(dest);
                InternetCloseHandle(h_url);
                InternetCloseHandle(h_internet);
                return Err("Installer exceeds maximum allowed size".to_string());
            }
            if let Err(e) = file.write_all(&chunk[..n]) {
                drop(file);
                let _ = std::fs::remove_file(dest);
                InternetCloseHandle(h_url);
                InternetCloseHandle(h_internet);
                return Err(format!("Failed to write installer: {}", e));
            }
        }

        InternetCloseHandle(h_url);
        InternetCloseHandle(h_internet);

        if total < 1024 * 64 || &first_two != b"MZ" {
            let _ = std::fs::remove_file(dest);
            return Err("Downloaded file is not a valid installer executable".to_string());
        }
    }

    Ok(())
}

async fn perform_update_check() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION");
    match tauri::async_runtime::spawn_blocking(|| fetch_https_body(GITHUB_RELEASES_API_URL)).await {
        Ok(Ok(bytes)) => {
            if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(releases) = json.as_array() {
                    if let Some(info) = find_latest_overt_release(releases) {
                        if is_newer_version(&info.tag, current) {
                            return UpdateCheckResult {
                                status: "update_available".to_string(),
                                latest_version: Some(info.tag),
                                release_url: Some(info.html_url),
                                setup_url: info.setup_url,
                                setup_name: info.setup_name,
                            };
                        }
                        return UpdateCheckResult {
                            status: "up_to_date".to_string(),
                            latest_version: Some(info.tag),
                            release_url: Some(info.html_url),
                            setup_url: None,
                            setup_name: None,
                        };
                    }
                    return UpdateCheckResult {
                        status: "up_to_date".to_string(),
                        latest_version: None,
                        release_url: None,
                        setup_url: None,
                        setup_name: None,
                    };
                }
                if json.get("message").and_then(|v| v.as_str()) == Some("Not Found") {
                    return UpdateCheckResult {
                        status: "up_to_date".to_string(),
                        latest_version: None,
                        release_url: None,
                        setup_url: None,
                        setup_name: None,
                    };
                }
            }
            UpdateCheckResult {
                status: "error".to_string(),
                latest_version: None,
                release_url: None,
                setup_url: None,
                setup_name: None,
            }
        }
        _ => UpdateCheckResult {
            status: "error".to_string(),
            latest_version: None,
            release_url: None,
            setup_url: None,
            setup_name: None,
        },
    }
}

#[tauri::command]
async fn check_update(state: State<'_, AppState>) -> Result<UpdateCheckResult, String> {
    let res = perform_update_check().await;
    if res.status != "error" {
        if let Ok(mut g) = state.cached_update.lock() {
            *g = Some((Instant::now(), res.clone()));
        }
    }
    Ok(res)
}

#[tauri::command]
async fn check_update_auto(state: State<'_, AppState>) -> Result<AutoUpdateCheckResponse, String> {
    let cached = state.cached_update.lock().ok().and_then(|g| {
        g.as_ref().and_then(|(ts, res)| {
            if ts.elapsed().as_secs() < UPDATE_CACHE_TTL_SECS {
                Some(res.clone())
            } else {
                None
            }
        })
    });

    let result = if let Some(res) = cached {
        res
    } else {
        let res = perform_update_check().await;
        if res.status != "error" {
            if let Ok(mut g) = state.cached_update.lock() {
                *g = Some((Instant::now(), res.clone()));
            }
        }
        res
    };

    let should_show_popup = if result.status == "update_available" {
        let dismissed = state
            .dismissed_update_tag
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let tag_key = result
            .latest_version
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        dismissed.as_deref() != Some(tag_key.as_str())
    } else {
        false
    };

    Ok(AutoUpdateCheckResponse {
        result,
        should_show_popup,
    })
}

#[tauri::command]
fn dismiss_update_popup(state: State<'_, AppState>, latest_version: Option<String>) {
    if let Ok(mut g) = state.dismissed_update_tag.lock() {
        *g = Some(latest_version.unwrap_or_else(|| "unknown".to_string()));
    }
}

#[tauri::command]
async fn install_update(
    app: AppHandle,
    setup_url: Option<String>,
    setup_name: Option<String>,
    release_url: Option<String>,
) -> Result<String, String> {
    let Some(url) = setup_url.filter(|u| !u.is_empty()) else {
        let fallback = release_url.unwrap_or_else(|| GITHUB_RELEASES_URL.to_string());
        shell_open(&fallback);
        return Ok("opened_browser".to_string());
    };

    let raw_name = setup_name.unwrap_or_else(|| "overt-setup-update.exe".to_string());
    let safe_name: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let file_name = if safe_name.to_ascii_lowercase().ends_with(".exe") {
        safe_name
    } else {
        "overt-setup-update.exe".to_string()
    };

    let dest = std::env::temp_dir().join("overt-update").join(file_name);
    let dest_clone = dest.clone();
    let url_clone = url.clone();

    let dl_res = tauri::async_runtime::spawn_blocking(move || {
        download_https_to_file(&url_clone, &dest_clone, 100 * 1024 * 1024)
    })
    .await
    .map_err(|e| format!("Download task error: {}", e))?;

    if let Err(err) = dl_res {
        add_log(&format!("Update download failed: {}", err));
        return Err(err);
    }

    let dest_str = dest.to_string_lossy().to_string();
    add_log(&format!("Launching update installer: {}", dest_str));
    shell_open(&dest_str);

    // Give IPC a brief moment to respond before exiting so Setup can overwrite overt.exe cleanly
    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        app_clone.exit(0);
    });

    Ok("launched".to_string())
}

unsafe extern "system" fn headless_ctrl_handler(_ctrl_type: u32) -> i32 {
    HEADLESS_STOP.store(true, Ordering::SeqCst);
    1
}

fn run_headless(config: AppConfig) {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        let _ = SetConsoleCtrlHandler(Some(headless_ctrl_handler), 1);
    }

    println!(
        "overt {} headless mode (Ctrl+C to stop)",
        env!("CARGO_PKG_VERSION")
    );
    let mut ctrl = Controller::new_headless(config);
    match ctrl.start_service() {
        Ok(()) => {
            println!("WinDivert protection active.");
            while !HEADLESS_STOP.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            ctrl.stop_service();
        }
        Err(e) => {
            eprintln!("Failed to start WinDivert engine: {}", e);
        }
    }
    flush_logs();
    println!("overt headless mode stopped.");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Emergency WinINet proxy cleanup CLI
    if args.iter().any(|arg| arg == "--restore") {
        let _ = sysproxy::restore_proxy(None);
        return;
    }

    register_panic_hook();
    init_logger();

    if startup_self_heal() {
        add_log("Cleaned up stale system proxy settings on startup.");
    } else {
        add_log(&format!("overt {} initialized.", env!("CARGO_PKG_VERSION")));
    }

    let config = AppConfig::load();
    let is_startup = args.iter().any(|arg| arg == "--startup");
    let is_headless = args.iter().any(|arg| arg == "--headless");

    if is_headless {
        run_headless(config);
        return;
    }

    let initial_debug_logs = config.debug_logs;
    let enable_on_launch = config.enable_on_launch;
    let rt_handle = tauri::async_runtime::handle().inner().clone();
    let controller = Controller::new_with_handle(config, rt_handle);
    let app_state = AppState {
        controller: Arc::new(Mutex::new(controller)),
        startup_error: Mutex::new(None),
        cached_update: Mutex::new(None),
        dismissed_update_tag: Mutex::new(None),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            open_main_window(app);
        }))
        .on_window_event(|window, event| match event {
            WindowEvent::Focused(true) => {
                WINDOW_WAS_FOCUSED.store(true, Ordering::SeqCst);
                BLUR_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            WindowEvent::Focused(false) => {
                if !WINDOW_WAS_FOCUSED.load(Ordering::SeqCst) {
                    return;
                }
                if monotonic_ms().saturating_sub(LAST_WINDOW_OPEN_MS.load(Ordering::SeqCst)) < 450 {
                    return;
                }
                let seq = BLUR_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
                let win_clone = window.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                    if BLUR_SEQ.load(Ordering::SeqCst) == seq
                        && !win_clone.is_focused().unwrap_or(false)
                    {
                        WINDOW_WAS_FOCUSED.store(false, Ordering::SeqCst);
                        LAST_BLUR_CLOSE_MS.store(monotonic_ms(), Ordering::SeqCst);
                        let _ = win_clone.close();
                    }
                });
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                let app_handle = window.app_handle().clone();
                if let Some(win) = app_handle.get_webview_window("main") {
                    apply_window_scale_and_position(&app_handle, &win, false);
                }
            }
            WindowEvent::Destroyed => {
                WINDOW_WAS_FOCUSED.store(false, Ordering::SeqCst);
                BLUR_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        })
        .manage(app_state)
        .setup(move |app| {
            let handle = app.handle().clone();
            set_app_handle(handle.clone());

            let mut startup_err: Option<String> = None;
            if let Some(state) = app.try_state::<AppState>() {
                if let Ok(mut ctrl) = state.controller.lock() {
                    ctrl.set_app_handle(handle.clone());
                    if enable_on_launch {
                        if let Err(e) = ctrl.start_service() {
                            add_log(&format!("[startup error] {}", e));
                            startup_err = Some(e);
                        }
                    }
                }
                if let Some(e) = startup_err {
                    if let Ok(mut g) = state.startup_error.lock() {
                        *g = Some(e);
                    }
                }
            }

            setup_tray(&handle, initial_debug_logs)?;

            let handle_for_listener = handle.clone();
            handle.listen("status-update", move |event| {
                if let Ok(payload) = serde_json::from_str::<StatusPayload>(event.payload()) {
                    update_tray_state(&handle_for_listener, payload.is_running);
                }
            });

            let initial_running = if let Some(state) = app.try_state::<AppState>() {
                if let Ok(ctrl) = state.controller.lock() {
                    ctrl.is_running()
                } else {
                    false
                }
            } else {
                false
            };
            update_tray_state(&handle, initial_running);

            if !is_startup {
                open_main_window(&handle);
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            toggle_service,
            get_initial_state,
            update_settings,
            get_diagnostics,
            open_log_file,
            open_data_dir,
            reset_system_proxy,
            reset_auto_frag,
            open_github,
            open_support,
            check_update,
            check_update_auto,
            dismiss_update_popup,
            install_update,
            quit_app
        ])
        .build(tauri::generate_context!())
        .expect("Tauri application build failed")
        .run(|app_handle, event| match event {
            tauri::RunEvent::ExitRequested { code, api, .. } => {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
            tauri::RunEvent::Exit => {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    if let Ok(mut ctrl) = state.controller.lock() {
                        ctrl.stop_service();
                    }
                }
                flush_logs();
            }
            _ => {}
        });
}

fn setup_tray(app: &AppHandle, initial_debug_logs: bool) -> Result<(), Box<dyn std::error::Error>> {
    let title_item = MenuItem::with_id(
        app,
        "title",
        format!("overt {}", env!("CARGO_PKG_VERSION")),
        false,
        None::<&str>,
    )?;
    let status_item = MenuItem::with_id(app, "status", "○ Off", false, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let open_item = MenuItem::with_id(app, "open", "Open overt", true, None::<&str>)?;
    let toggle_item =
        MenuItem::with_id(app, "toggle", "Enable protection", true, None::<&str>)?;
    let autostart_enabled = autostart::is_autostart_enabled();
    let autostart_item = CheckMenuItem::with_id(
        app,
        "autostart",
        "Launch at startup",
        true,
        autostart_enabled,
        None::<&str>,
    )?;
    let debug_logs_item = CheckMenuItem::with_id(
        app,
        "debug_logs",
        "Verbose logs",
        true,
        initial_debug_logs,
        None::<&str>,
    )?;
    let logs_item = MenuItem::with_id(app, "logs", "Open data folder", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let exit_item = MenuItem::with_id(app, "exit", "Quit overt", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &title_item,
            &status_item,
            &sep1,
            &open_item,
            &toggle_item,
            &autostart_item,
            &debug_logs_item,
            &logs_item,
            &sep2,
            &exit_item,
        ],
    )?;

    let icon = Image::from_bytes(TRAY_OFF_PNG)?;
    let autostart_item_ref = autostart_item.clone();
    let debug_logs_item_ref = debug_logs_item.clone();

    let _tray = TrayIconBuilder::with_id("main-tray")
        .icon(icon)
        .menu(&menu)
        .tooltip("overt — Off")
        .on_menu_event(move |app, event| {
            let id = event.id().as_ref();
            match id {
                "open" => {
                    open_main_window(app);
                }
                "toggle" => {
                    if let Some(state) = app.try_state::<AppState>() {
                        let ctrl_arc = state.controller.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            if let Ok(mut ctrl) = ctrl_arc.lock() {
                                ctrl.toggle_service();
                            }
                        });
                    }
                }
                "autostart" => {
                    if let Some(state) = app.try_state::<AppState>() {
                        let ctrl_arc = state.controller.clone();
                        let item_ref = autostart_item_ref.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            let target = !autostart::is_autostart_enabled();
                            if let Ok(mut ctrl) = ctrl_arc.lock() {
                                if let Ok(enabled) = ctrl.set_launch_at_startup(target) {
                                    let _ = item_ref.set_checked(enabled);
                                }
                            }
                        });
                    }
                }
                "debug_logs" => {
                    if let Some(state) = app.try_state::<AppState>() {
                        if let Ok(mut ctrl) = state.controller.lock() {
                            let next = !ctrl.is_debug_logs();
                            ctrl.set_debug_logs(next);
                            let _ = debug_logs_item_ref.set_checked(next);
                        }
                    }
                }
                "logs" => {
                    let dir = guard::get_app_dir();
                    shell_open(&dir.to_string_lossy());
                }
                "exit" => {
                    app.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let since_blur =
                    monotonic_ms().saturating_sub(LAST_BLUR_CLOSE_MS.load(Ordering::SeqCst));
                if since_blur < 350 {
                    return;
                }

                let app = tray.app_handle();
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.close();
                } else {
                    open_main_window(app);
                }
            }
        })
        .build(app)?;

    app.manage(TrayMenuState {
        status_item,
        toggle_item,
        autostart_item,
        debug_logs_item,
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{compute_window_layout, find_latest_overt_release, is_newer_version, UiScaleMode};

    #[test]
    fn test_version_comparison() {
        assert!(is_newer_version("v1.1.0", "1.0.0"));
        assert!(is_newer_version("2.0.0", "1.9.9"));
        assert!(!is_newer_version("v1.0.0", "1.0.0"));
        assert!(!is_newer_version("0.9.9", "1.0.0"));
    }

    #[test]
    fn test_find_latest_overt_release_parses_semver_and_prefixed_tags() {
        let releases = vec![
            serde_json::json!({ "tag_name": "nightly", "html_url": "https://example.com/nightly" }),
            serde_json::json!({
                "tag_name": "overt-v1.0.1",
                "html_url": "https://example.com/101",
                "assets": [
                    { "name": "overt.Setup.1.0.1.exe", "browser_download_url": "https://github.com/knoblab/overt/releases/download/overt-v1.0.1/overt.Setup.1.0.1.exe" }
                ]
            }),
            serde_json::json!({
                "tag_name": "v1.1.0",
                "html_url": "https://example.com/110",
                "assets": [
                    { "name": "overt.Portable.1.1.0.zip", "browser_download_url": "https://github.com/knoblab/overt/releases/download/v1.1.0/overt.Portable.1.1.0.zip" },
                    { "name": "overt.Setup.1.1.0.exe", "browser_download_url": "https://github.com/knoblab/overt/releases/download/v1.1.0/overt.Setup.1.1.0.exe" }
                ]
            }),
            serde_json::json!({ "tag_name": "v2.0.0-draft", "draft": true, "html_url": "https://example.com/draft" }),
            serde_json::json!({ "tag_name": "overt-v2.0.0-beta", "prerelease": true, "html_url": "https://example.com/beta" }),
        ];
        let found = find_latest_overt_release(&releases).expect("should find overt release");
        assert_eq!(found.tag, "v1.1.0");
        assert_eq!(found.html_url, "https://example.com/110");
        assert_eq!(found.setup_name.as_deref(), Some("overt.Setup.1.1.0.exe"));
        assert_eq!(
            found.setup_url.as_deref(),
            Some("https://github.com/knoblab/overt/releases/download/v1.1.0/overt.Setup.1.1.0.exe")
        );

        let only_non_semver = vec![serde_json::json!({ "tag_name": "nightly", "html_url": "https://example.com/nightly" })];
        assert!(find_latest_overt_release(&only_non_semver).is_none());
    }

    #[test]
    fn test_compute_window_layout_hidpi_and_small_screens() {
        // 1. Standard 1080p @ 96 DPI -> 1.0x
        let (z, w, h, _, _) = compute_window_layout((0, 0, 1920, 1040), 96, UiScaleMode::Auto);
        assert!((z - 1.0).abs() < 1e-6);
        assert_eq!((w, h), (384, 274));

        // 2. 4K @ 96 DPI -> Auto boosts to 1.25x
        let (z4k, w4k, h4k, _, _) = compute_window_layout((0, 0, 3840, 2110), 96, UiScaleMode::Auto);
        assert!((z4k - 1.25).abs() < 1e-6);
        assert_eq!((w4k, h4k), (480, 343));

        // 3. 13" 4K @ 300% (288 DPI, logical 1280x700) -> 1.0x fits <= 85%
        let (z13, w13, h13, _, _) = compute_window_layout((0, 0, 3840, 2100), 288, UiScaleMode::Auto);
        assert!((z13 - 1.0).abs() < 1e-6);
        assert!(w13 as f64 <= 3840.0 * 0.85);
        assert!(h13 as f64 <= 2100.0 * 0.85);

        // 4. Tight small screen 1366x768 @ 144 DPI with Scale150 -> clamped <= 85%
        let (_, w_tight, h_tight, _, _) =
            compute_window_layout((0, 0, 1366, 728), 144, UiScaleMode::Scale150);
        assert!(w_tight as f64 <= 1366.0 * 0.85 + 1.0);
        assert!(h_tight as f64 <= 728.0 * 0.85 + 1.0);

        // 5. Secondary monitor offset
        let (_, _, _, px, py) =
            compute_window_layout((1920, 0, 3840, 1040), 96, UiScaleMode::Scale100);
        assert!(px >= 1920 && px < 3840);
        assert!(py >= 0 && py < 1040);
    }
}
