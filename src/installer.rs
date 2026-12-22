#![windows_subsystem = "windows"]

use std::cell::UnsafeCell;
use std::ffi::{c_void, CString};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Instant;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

use windows_sys::Win32::Foundation::{BOOL, FreeLibrary, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    AddFontMemResourceEx, BeginPaint, CreateCompatibleDC, CreateDIBSection, CreateFontW,
    CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, EnumFontFamiliesExW, GdiFlush,
    GetDC, GetDeviceCaps, GetMonitorInfoW, GetTextExtentPoint32W, GetTextMetricsW,
    MonitorFromPoint, MonitorFromWindow, ReleaseDC, RemoveFontMemResourceEx, ScreenToClient,
    SelectObject, SetBkMode, SetTextCharacterExtra, SetTextColor, AC_SRC_ALPHA, AC_SRC_OVER,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BLENDFUNCTION, DIB_RGB_COLORS, HBITMAP, HDC, HFONT,
    HMONITOR, LOGFONTW, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, TEXTMETRICW,
};
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW, SC_MANAGER_ALL_ACCESS,
    SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
    SERVICE_KERNEL_DRIVER, SERVICE_STATUS, SERVICE_STOPPED,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{ReleaseCapture, SetCapture};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetKnownFolderPath, SHGetPathFromIDListW, ShellExecuteW, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetWindowRect, KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW,
    SetCursor, SetTimer, SetWindowPos, ShowWindow, TranslateMessage, UpdateLayeredWindow,
    CS_HREDRAW, CS_VREDRAW, HTCAPTION, HTCLIENT, IDC_ARROW, IDC_HAND, MSG, SWP_NOACTIVATE,
    SWP_NOZORDER, SW_SHOW, ULW_ALPHA, WM_APP, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCHITTEST, WM_PAINT, WM_TIMER, WNDCLASSEXW,
    WS_EX_LAYERED, WS_POPUP, WS_SYSMENU,
};

#[link(name = "gdiplus")]
extern "system" {
    fn GdiplusStartup(token: *mut usize, input: *const GdiplusStartupInput, output: *mut c_void) -> i32;
    fn GdiplusShutdown(token: usize);
    fn GdipCreateBitmapFromScan0(
        width: i32,
        height: i32,
        stride: i32,
        format: i32,
        scan0: *mut u8,
        bitmap: *mut *mut c_void,
    ) -> i32;
    fn GdipGetImageGraphicsContext(image: *mut c_void, graphics: *mut *mut c_void) -> i32;
    fn GdipDisposeImage(image: *mut c_void) -> i32;
    fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
    fn GdipSetSmoothingMode(graphics: *mut c_void, mode: i32) -> i32;
    fn GdipCreatePath(fill_mode: i32, path: *mut *mut c_void) -> i32;
    fn GdipDeletePath(path: *mut c_void) -> i32;
    fn GdipAddPathArc(
        path: *mut c_void,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        start_angle: f32,
        sweep_angle: f32,
    ) -> i32;
    fn GdipClosePathFigure(path: *mut c_void) -> i32;
    fn GdipCreateSolidFill(color: u32, brush: *mut *mut c_void) -> i32;
    fn GdipDeleteBrush(brush: *mut c_void) -> i32;
    fn GdipFillPath(graphics: *mut c_void, brush: *mut c_void, path: *mut c_void) -> i32;
    fn GdipCreatePen1(color: u32, width: f32, unit: i32, pen: *mut *mut c_void) -> i32;
    fn GdipDeletePen(pen: *mut c_void) -> i32;
    fn GdipDrawPath(graphics: *mut c_void, pen: *mut c_void, path: *mut c_void) -> i32;
    fn GdipDrawEllipse(
        graphics: *mut c_void,
        pen: *mut c_void,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    ) -> i32;
    fn GdipDrawArc(
        graphics: *mut c_void,
        pen: *mut c_void,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        start_angle: f32,
        sweep_angle: f32,
    ) -> i32;
    fn GdipDrawLines(
        graphics: *mut c_void,
        pen: *mut c_void,
        points: *const GpPointF,
        count: i32,
    ) -> i32;
    fn GdipSetPenStartCap(pen: *mut c_void, cap: i32) -> i32;
    fn GdipSetPenEndCap(pen: *mut c_void, cap: i32) -> i32;
    fn GdipSetPenLineJoin(pen: *mut c_void, join: i32) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn TrackMouseEvent(lpEventTrack: *mut TrackMouseEventData) -> BOOL;
}

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: usize,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpPointF {
    x: f32,
    y: f32,
}

#[repr(C)]
struct TrackMouseEventData {
    cb_size: u32,
    dw_flags: u32,
    hwnd_track: HWND,
    dw_hover_time: u32,
}

const CARD_W: f32 = 380.0;
const CARD_H: f32 = 270.0;
const WIN_BLEED: f32 = 2.0;
const HEADER_H: f32 = 52.0;
const RADIUS_CARD: f32 = 4.0;
const RADIUS_BTN: f32 = 6.0;
const RADIUS_INNER: f32 = 2.0;
const PIXEL_FORMAT_32BPP_PARGB: i32 = 0x000E_200B;
const WM_DPICHANGED: u32 = 0x02E0;

// Header rects
const R_CLOSE: RectF = RectF::new(338.0, 12.0, 28.0, 28.0);

// Welcome (Install overt) rects — Figma 22:95
const R_WEL_TITLE: RectF = RectF::new(32.0, 72.0, 120.0, 20.0);
const R_WEL_SUB: RectF = RectF::new(150.0, 72.0, 198.0, 20.0);
const R_WEL_LOC_LBL: RectF = RectF::new(32.0, 108.0, 110.0, 20.0);
const R_WEL_PATH_BOX: RectF = RectF::new(32.0, 133.0, 316.0, 36.0);
const R_WEL_FOLDER: RectF = RectF::new(316.0, 137.0, 28.0, 28.0);
const R_WEL_AUTO_ROW: RectF = RectF::new(32.0, 174.0, 220.0, 16.0);
const R_WEL_AUTO_CB: RectF = RectF::new(35.0, 177.0, 10.0, 10.0);
const R_WEL_SHORT_ROW: RectF = RectF::new(32.0, 192.0, 220.0, 16.0);
const R_WEL_SHORT_CB: RectF = RectF::new(35.0, 195.0, 10.0, 10.0);
const R_FOOTER_LEFT: RectF = RectF::new(32.0, 220.0, 160.0, 30.0);
const R_FOOTER_LEFT_BTN: RectF = RectF::new(32.0, 220.0, 69.0, 30.0);
const R_FOOTER_RIGHT_BTN: RectF = RectF::new(279.0, 220.0, 69.0, 30.0);

// Maintenance rects — Figma 22:374
const R_MNT_UPD_LBL: RectF = RectF::new(32.0, 74.0, 200.0, 22.0);
const R_MNT_UPD_BTN: RectF = RectF::new(279.0, 69.0, 69.0, 30.0);
const R_MNT_UNINST_LBL: RectF = RectF::new(32.0, 182.0, 200.0, 22.0);
const R_MNT_UNINST_BTN: RectF = RectF::new(279.0, 177.0, 69.0, 30.0);

// Progress & Done rects — Figma 22:217 / 22:336
const R_PROG_TITLE: RectF = RectF::new(32.0, 74.0, 280.0, 20.0);
const R_DONE_ERR: RectF = RectF::new(32.0, 108.0, 316.0, 60.0);

const DT_LEFT: u32 = 0x0000_0000;
const DT_RIGHT: u32 = 0x0000_0002;
const DT_CENTER: u32 = 0x0000_0001;
const DT_VCENTER: u32 = 0x0000_0004;
const DT_BOTTOM: u32 = 0x0000_0008;
const DT_SINGLELINE: u32 = 0x0000_0020;
const DT_WORDBREAK: u32 = 0x0000_0010;
const DT_PATH_ELLIPSIS: u32 = 0x0000_4000;
const DT_NOPREFIX: u32 = 0x0000_0800;

const WM_MOUSELEAVE: u32 = 0x02A3;
const TME_LEAVE: u32 = 0x0000_0002;
const VK_ESCAPE: usize = 0x1B;

const WM_WORKER_STEP: u32 = WM_APP + 1;
const WM_WORKER_DONE: u32 = WM_APP + 2;
const WM_WORKER_CANCELLED: u32 = WM_APP + 3;
const TIMER_PROGRESS_ANIM: usize = 1;
const RING_ANIM_DURATION_SECS: f32 = 0.38;
const RING_CASCADE_THRESHOLD: f32 = 0.55;

const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;

const OVERT_EXE_BYTES: &[u8] = include_bytes!("../target/release/overt.exe");
const WEBVIEW2_LOADER_BYTES: &[u8] = include_bytes!("../WebView2Loader.dll");
const WINDIVERT_DLL_BYTES: &[u8] = include_bytes!("../vendor/windivert/WinDivert.dll");
const WINDIVERT_SYS_BYTES: &[u8] = include_bytes!("../vendor/windivert/WinDivert64.sys");
const LOGO_ICO_BYTES: &[u8] = include_bytes!("../logo.ico");
const IBM_PLEX_SANS_TTF: &[u8] = include_bytes!("../vendor/fonts/IBMPlexSans-Regular.ttf");

const APP_VERSION: &str = "1.0.5";
const TASK_NAME: &str = "overt";
const UNINSTALL_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\overt";
const APP_PATHS_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\App Paths\overt.exe";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// GDI+ ARGB Colors (0xAARRGGBB)
const ARGB_BG: u32 = 0xFFF4_F7FA;
const ARGB_CARD_BORDER: u32 = 0x1414_1923;
const ARGB_SURFACE: u32 = 0xFFD6_E1F7;
const ARGB_SURFACE_HOVER: u32 = 0xFFC6_D5F4;
const ARGB_SURFACE_DOWN: u32 = 0xFFB5_C7EF;
const ARGB_SURFACE_ACTIVE: u32 = 0xFFF4_F7FA;
const ARGB_SURFACE_ACTIVE_HOVER: u32 = 0xFFE9_EEF7;
const ARGB_ACCENT: u32 = 0xFF0B_30A8;
const ARGB_ACCENT_HOVER: u32 = 0xFF09_278B;
const ARGB_ACCENT_DOWN: u32 = 0xFF07_1F70;
const ARGB_PRIMARY: u32 = 0xFF14_1923;
const ARGB_MUTED: u32 = 0xFF5C_667D;
const ARGB_RING_1: u32 = 0xFF5C_667D;
const ARGB_RING_2: u32 = 0xFF34_4B93;
const ARGB_RING_3: u32 = 0xFF0B_30A8;

// Win32 GDI COLORREFs (0x00BBGGRR)
const CREF_BG: u32 = 0x00FA_F7F4;
const CREF_PRIMARY: u32 = 0x0023_1914;
const CREF_SEC: u32 = 0x005C_4E46;
const CREF_MUTED: u32 = 0x007D_665C;
const CREF_LIGHT: u32 = 0x00FA_F7F4;
const CREF_DISABLED: u32 = 0x00F7_E1D6;
const CREF_DANGER: u32 = 0x0028_28C6;

struct UiThreadCell<T>(UnsafeCell<Option<T>>);
unsafe impl<T> Sync for UiThreadCell<T> {}

impl<T> UiThreadCell<T> {
    const fn new() -> Self {
        Self(UnsafeCell::new(None))
    }
    unsafe fn set(&self, val: T) {
        *self.0.get() = Some(val);
    }
    unsafe fn as_ref(&self) -> Option<&T> {
        (*self.0.get()).as_ref()
    }
    unsafe fn as_mut(&self) -> Option<&mut T> {
        (*self.0.get()).as_mut()
    }
    unsafe fn take(&self) -> Option<T> {
        (*self.0.get()).take()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowKind {
    Install,
    Update,
    Uninstall,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WizardScreen {
    Welcome,
    Maintenance,
    Progress,
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HitId {
    None,
    Close,
    BrowseFolder,
    OptAutostart,
    OptDesktopShortcut,
    InstallBtn,
    MaintUpdateBtn,
    MaintUninstallBtn,
    ProgCancelBtn,
    ProgNextBtn,
    DoneLeftBtn,
    DoneRightBtn,
}

#[derive(Clone, Copy)]
struct RectF {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl RectF {
    const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }
    fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
    fn to_rect(&self) -> RECT {
        RECT {
            left: self.x.round() as i32,
            top: self.y.round() as i32,
            right: (self.x + self.w).round() as i32,
            bottom: (self.y + self.h).round() as i32,
        }
    }
}

struct WizardState {
    screen: WizardScreen,
    flow: FlowKind,
    install_dir: PathBuf,
    installed_version: Option<String>,
    opt_autostart: bool,
    opt_desktop: bool,
    step_idx: u32, // 1, 2, 3
    ring_progress: [f32; 3],
    anim_last_tick: Option<Instant>,
    anim_timer_active: bool,
    worker_finished: bool,
    cancelling: bool,
    scale: f32,
    error_msg: Option<String>,
    hover: HitId,
    pressed: HitId,
    tracking_leave: bool,
}

struct WizardFonts {
    scale_key: u32,
    family: String,
    font_10: HFONT,
    font_13: HFONT,
    font_16: HFONT,
    font_26: HFONT,
}

static STATE: UiThreadCell<WizardState> = UiThreadCell::new();
static FONTS: UiThreadCell<WizardFonts> = UiThreadCell::new();
static FONT_MEM_LOADED: AtomicBool = AtomicBool::new(false);
static WORKER_OK: AtomicBool = AtomicBool::new(false);
static WORKER_STEP: AtomicU32 = AtomicU32::new(1);
static CANCEL_REQ: AtomicBool = AtomicBool::new(false);
static WORKER_ERR: UiThreadCell<String> = UiThreadCell::new();

fn main() {
    enable_dpi_awareness();
    let args: Vec<String> = std::env::args().collect();
    let is_uninstall = args.iter().any(|a| a == "--uninstall");
    run_wizard(is_uninstall);
}

fn enable_dpi_awareness() {
    unsafe {
        let user32_name = to_wide_null("user32.dll");
        let h_user32 = GetModuleHandleW(user32_name.as_ptr());
        if !h_user32.is_null() {
            if let Some(f) = GetProcAddress(h_user32, b"SetProcessDpiAwarenessContext\0".as_ptr()) {
                type FnSetDpiCtx = unsafe extern "system" fn(isize) -> BOOL;
                let set_ctx: FnSetDpiCtx = std::mem::transmute(f);
                if set_ctx(-4) != 0 || set_ctx(-2) != 0 {
                    return;
                }
            }
            if let Some(f) = GetProcAddress(h_user32, b"SetProcessDPIAware\0".as_ptr()) {
                type FnLegacy = unsafe extern "system" fn() -> BOOL;
                let set_legacy: FnLegacy = std::mem::transmute(f);
                let _ = set_legacy();
            }
        }
    }
}

unsafe fn get_window_dpi(hwnd: HWND) -> u32 {
    let user32_name = to_wide_null("user32.dll");
    let h_user32 = GetModuleHandleW(user32_name.as_ptr());
    if !h_user32.is_null() && !hwnd.is_null() {
        if let Some(f) = GetProcAddress(h_user32, b"GetDpiForWindow\0".as_ptr()) {
            type FnGetDpi = unsafe extern "system" fn(HWND) -> u32;
            let get_dpi: FnGetDpi = std::mem::transmute(f);
            let dpi = get_dpi(hwnd);
            if dpi > 0 {
                return dpi;
            }
        }
    }
    let hdc = GetDC(hwnd);
    let dpi = GetDeviceCaps(hdc, 88) as u32;
    ReleaseDC(hwnd, hdc);
    if dpi > 0 { dpi } else { 96 }
}

unsafe fn query_monitor_dpi(hmon: HMONITOR) -> u32 {
    if !hmon.is_null() {
        let shcore_name = to_wide_null("shcore.dll");
        let h_shcore = LoadLibraryW(shcore_name.as_ptr());
        if !h_shcore.is_null() {
            let res = if let Some(f) = GetProcAddress(h_shcore, b"GetDpiForMonitor\0".as_ptr()) {
                type FnGetDpiForMonitor =
                    unsafe extern "system" fn(HMONITOR, i32, *mut u32, *mut u32) -> i32;
                let get_dpi: FnGetDpiForMonitor = std::mem::transmute(f);
                let mut dx = 0u32;
                let mut dy = 0u32;
                if get_dpi(hmon, 0, &mut dx, &mut dy) == 0 && dx > 0 {
                    Some(dx)
                } else {
                    None
                }
            } else {
                None
            };
            FreeLibrary(h_shcore);
            if let Some(dpi) = res {
                return dpi;
            }
        }
    }
    get_window_dpi(std::ptr::null_mut())
}

unsafe fn query_monitor_metrics_from_handle(hmon: HMONITOR) -> (RECT, u32) {
    let mut mi: MONITORINFO = std::mem::zeroed();
    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
    if !hmon.is_null() && GetMonitorInfoW(hmon, &mut mi) != 0 {
        let dpi = query_monitor_dpi(hmon);
        return (mi.rcWork, dpi);
    }
    (
        RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        },
        get_window_dpi(std::ptr::null_mut()),
    )
}

unsafe fn query_monitor_metrics_at_cursor() -> (RECT, u32) {
    let mut pt = POINT { x: 0, y: 0 };
    let _ = GetCursorPos(&mut pt);
    let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
    query_monitor_metrics_from_handle(hmon)
}

unsafe fn query_monitor_metrics_for_hwnd(hwnd: HWND) -> (RECT, u32) {
    let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    query_monitor_metrics_from_handle(hmon)
}

fn compute_effective_scale(dpi: u32, work_rect: RECT) -> f32 {
    let mut s = (dpi as f32 / 96.0).max(1.0);
    let work_w = (work_rect.right - work_rect.left).max(320) as f32;
    let work_h = (work_rect.bottom - work_rect.top).max(240) as f32;
    if work_w / s >= 2200.0 && dpi <= 120 {
        s *= 1.25;
    }
    let max_s_w = (work_w * 0.85) / (CARD_W + WIN_BLEED * 2.0);
    let max_s_h = (work_h * 0.85) / (CARD_H + WIN_BLEED * 2.0);
    s.min(max_s_w).min(max_s_h).max(0.75)
}

fn center_in_work_rect(work_rect: RECT, phys_w: i32, phys_h: i32) -> (i32, i32) {
    let max_x = (work_rect.right - phys_w).max(work_rect.left);
    let max_y = (work_rect.bottom - phys_h).max(work_rect.top);
    let x = (work_rect.left + (work_rect.right - work_rect.left - phys_w) / 2)
        .clamp(work_rect.left, max_x);
    let y = (work_rect.top + (work_rect.bottom - work_rect.top - phys_h) / 2)
        .clamp(work_rect.top, max_y);
    (x, y)
}

fn scale_rect(r: RectF, s: f32) -> RectF {
    RectF::new((r.x + WIN_BLEED) * s, (r.y + WIN_BLEED) * s, r.w * s, r.h * s)
}

fn phys_win_size(s: f32) -> (i32, i32) {
    (
        ((CARD_W + WIN_BLEED * 2.0) * s).ceil() as i32,
        ((CARD_H + WIN_BLEED * 2.0) * s).ceil() as i32,
    )
}

unsafe fn rebuild_fonts_for_scale(s: f32) {
    let scale_key = (s * 100.0).round() as u32;
    let family = if let Some(prev) = FONTS.take() {
        DeleteObject(prev.font_10);
        DeleteObject(prev.font_13);
        DeleteObject(prev.font_16);
        DeleteObject(prev.font_26);
        prev.family
    } else {
        let hdc = GetDC(std::ptr::null_mut());
        let name = if FONT_MEM_LOADED.load(Ordering::SeqCst) || is_font_installed(hdc, "IBM Plex Sans") {
            "IBM Plex Sans"
        } else if is_font_installed(hdc, "IBM Plex Sans KR") {
            "IBM Plex Sans KR"
        } else {
            "Malgun Gothic"
        };
        ReleaseDC(std::ptr::null_mut(), hdc);
        name.to_string()
    };
    FONTS.set(WizardFonts {
        scale_key,
        font_10: create_font((10.5 * s).round() as i32, 400, &family),
        font_13: create_font((13.0 * s).round() as i32, 400, &family),
        font_16: create_font((16.0 * s).round() as i32, 400, &family),
        font_26: create_font((26.0 * s).round() as i32, 400, &family),
        family,
    });
}

unsafe extern "system" fn font_enum_proc(
    _lpelfe: *const LOGFONTW,
    _lpntme: *const c_void,
    _font_type: u32,
    lparam: LPARAM,
) -> i32 {
    let found = &mut *(lparam as *mut bool);
    *found = true;
    0
}

unsafe fn is_font_installed(hdc: HDC, name: &str) -> bool {
    let mut lf: LOGFONTW = std::mem::zeroed();
    lf.lfCharSet = 1;
    let wide = to_wide_null(name);
    let copy_len = wide.len().min(lf.lfFaceName.len());
    lf.lfFaceName[..copy_len].copy_from_slice(&wide[..copy_len]);
    let mut found = false;
    EnumFontFamiliesExW(
        hdc,
        &lf,
        Some(std::mem::transmute(font_enum_proc as *const ())),
        &mut found as *mut bool as LPARAM,
        0,
    );
    found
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

fn get_installed_version() -> Option<String> {
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(hive);
        if let Ok(key) = root.open_subkey_with_flags(UNINSTALL_KEY_PATH, KEY_READ) {
            if let Ok(ver) = key.get_value::<String, _>("DisplayVersion") {
                let t = ver.trim().to_string();
                if !t.is_empty() {
                    return Some(t);
                }
            }
        }
    }
    None
}

fn has_desktop_shortcut() -> bool {
    get_known_folder(&FOLDERID_DESKTOP)
        .map(|d| d.join("overt.lnk").exists())
        .unwrap_or(false)
}

fn detect_existing_install() -> Option<PathBuf> {
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(hive);
        if let Ok(key) = root.open_subkey_with_flags(UNINSTALL_KEY_PATH, KEY_READ) {
            if let Ok(loc) = key.get_value::<String, _>("InstallLocation") {
                let p = PathBuf::from(loc.trim());
                if p.join("overt.exe").exists() {
                    return Some(p);
                }
            }
        }
    }
    let default_dir = get_default_install_dir();
    if default_dir.join("overt.exe").exists() {
        return Some(default_dir);
    }
    None
}

fn run_wizard(is_uninstall: bool) {
    unsafe {
        let mut font_count: u32 = 0;
        let font_mem_handle = AddFontMemResourceEx(
            IBM_PLEX_SANS_TTF.as_ptr() as *const c_void,
            IBM_PLEX_SANS_TTF.len() as u32,
            std::ptr::null(),
            &mut font_count,
        );
        if !font_mem_handle.is_null() {
            FONT_MEM_LOADED.store(true, Ordering::SeqCst);
        }

        let mut gdiplus_token: usize = 0;
        let startup = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: 0,
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        let _ = GdiplusStartup(&mut gdiplus_token, &startup, std::ptr::null_mut());

        let h_instance = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide_null("OvertSetupWindow");
        let title = to_wide_null("overt setup");
        let brush_bg = CreateSolidBrush(CREF_BG);

        let wnd_class = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wizard_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: h_instance,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: brush_bg,
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&wnd_class);

        let (work_rect, initial_dpi) = query_monitor_metrics_at_cursor();
        let initial_scale = compute_effective_scale(initial_dpi, work_rect);
        let (init_w, init_h) = phys_win_size(initial_scale);
        let (pos_x, pos_y) = center_in_work_rect(work_rect, init_w, init_h);

        let existing = detect_existing_install();
        let installed_version = if existing.is_some() {
            get_installed_version()
        } else {
            None
        };
        let (screen, flow, install_dir) = if is_uninstall {
            let dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .or(existing)
                .unwrap_or_else(get_default_install_dir);
            (WizardScreen::Progress, FlowKind::Uninstall, dir)
        } else if let Some(dir) = existing {
            (WizardScreen::Maintenance, FlowKind::Update, dir)
        } else {
            (WizardScreen::Welcome, FlowKind::Install, get_default_install_dir())
        };

        STATE.set(WizardState {
            screen,
            flow,
            install_dir: install_dir.clone(),
            installed_version,
            opt_autostart: true,
            opt_desktop: false,
            step_idx: 1,
            ring_progress: [0.0; 3],
            anim_last_tick: None,
            anim_timer_active: false,
            worker_finished: false,
            cancelling: false,
            scale: initial_scale,
            error_msg: None,
            hover: HitId::None,
            pressed: HitId::None,
            tracking_leave: false,
        });

        let hwnd = CreateWindowExW(
            WS_EX_LAYERED,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_SYSMENU,
            pos_x,
            pos_y,
            init_w,
            init_h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            h_instance,
            std::ptr::null(),
        );

        let (win_work, win_dpi) = query_monitor_metrics_for_hwnd(hwnd);
        let win_scale = compute_effective_scale(win_dpi, win_work);
        if let Some(st) = STATE.as_mut() {
            st.scale = win_scale;
        }
        let (phys_w, phys_h) = phys_win_size(win_scale);
        if phys_w != init_w || phys_h != init_h {
            let (cx, cy) = center_in_work_rect(win_work, phys_w, phys_h);
            SetWindowPos(hwnd, std::ptr::null_mut(), cx, cy, phys_w, phys_h, SWP_NOZORDER | SWP_NOACTIVATE);
        }

        rebuild_fonts_for_scale(win_scale);
        render_layered(hwnd);
        ShowWindow(hwnd, SW_SHOW);

        if is_uninstall {
            start_progress_anim(hwnd);
            let hwnd_val = hwnd as usize;
            std::thread::spawn(move || {
                perform_uninstall_worker(hwnd_val as HWND, install_dir);
            });
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if let Some(f) = FONTS.take() {
            DeleteObject(f.font_10);
            DeleteObject(f.font_13);
            DeleteObject(f.font_16);
            DeleteObject(f.font_26);
        }
        let _ = STATE.take();
        DeleteObject(brush_bg);
        if gdiplus_token != 0 {
            GdiplusShutdown(gdiplus_token);
        }
        if !font_mem_handle.is_null() {
            RemoveFontMemResourceEx(font_mem_handle);
        }
    }
}

unsafe fn create_font(size: i32, weight: i32, name: &str) -> HFONT {
    CreateFontW(
        -size,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        1,
        4,
        0,
        5,
        0,
        to_wide_null(name).as_ptr(),
    )
}

fn hit_test_control(state: &WizardState, x: f32, y: f32) -> HitId {
    let can_close = !(state.screen == WizardScreen::Progress && !state.worker_finished);
    if can_close && R_CLOSE.contains(x, y) {
        return HitId::Close;
    }

    match state.screen {
        WizardScreen::Welcome => {
            if R_WEL_FOLDER.contains(x, y) || R_WEL_PATH_BOX.contains(x, y) {
                HitId::BrowseFolder
            } else if R_WEL_AUTO_ROW.contains(x, y) {
                HitId::OptAutostart
            } else if R_WEL_SHORT_ROW.contains(x, y) {
                HitId::OptDesktopShortcut
            } else if R_FOOTER_RIGHT_BTN.contains(x, y) {
                HitId::InstallBtn
            } else {
                HitId::None
            }
        }
        WizardScreen::Maintenance => {
            if R_MNT_UPD_BTN.contains(x, y) {
                HitId::MaintUpdateBtn
            } else if R_MNT_UNINST_BTN.contains(x, y) {
                HitId::MaintUninstallBtn
            } else {
                HitId::None
            }
        }
        WizardScreen::Progress => {
            let can_next = state.worker_finished && state.ring_progress[2] >= 0.999;
            if !can_next {
                if !state.worker_finished && !state.cancelling && R_FOOTER_LEFT_BTN.contains(x, y) {
                    HitId::ProgCancelBtn
                } else {
                    HitId::None
                }
            } else if R_FOOTER_RIGHT_BTN.contains(x, y) {
                HitId::ProgNextBtn
            } else {
                HitId::None
            }
        }
        WizardScreen::Done => {
            if state.flow == FlowKind::Uninstall && state.error_msg.is_none() {
                if R_FOOTER_RIGHT_BTN.contains(x, y) {
                    HitId::DoneRightBtn
                } else {
                    HitId::None
                }
            } else if R_FOOTER_LEFT_BTN.contains(x, y) {
                HitId::DoneLeftBtn
            } else if R_FOOTER_RIGHT_BTN.contains(x, y) {
                HitId::DoneRightBtn
            } else {
                HitId::None
            }
        }
    }
}

unsafe fn create_rounded_rect_path(r: RectF, radius: f32) -> *mut c_void {
    let mut path: *mut c_void = std::ptr::null_mut();
    GdipCreatePath(0, &mut path);
    let d = (radius * 2.0).min(r.w).min(r.h);
    if d <= 0.5 {
        return path;
    }
    GdipAddPathArc(path, r.x, r.y, d, d, 180.0, 90.0);
    GdipAddPathArc(path, r.x + r.w - d, r.y, d, d, 270.0, 90.0);
    GdipAddPathArc(path, r.x + r.w - d, r.y + r.h - d, d, d, 0.0, 90.0);
    GdipAddPathArc(path, r.x, r.y + r.h - d, d, d, 90.0, 90.0);
    GdipClosePathFigure(path);
    path
}

unsafe fn fill_round_rect(g: *mut c_void, r: RectF, radius: f32, argb: u32) {
    let path = create_rounded_rect_path(r, radius);
    let mut brush: *mut c_void = std::ptr::null_mut();
    GdipCreateSolidFill(argb, &mut brush);
    GdipFillPath(g, brush, path);
    GdipDeleteBrush(brush);
    GdipDeletePath(path);
}

unsafe fn stroke_round_rect(g: *mut c_void, r: RectF, radius: f32, argb: u32, width: f32) {
    let path = create_rounded_rect_path(r, radius);
    let mut pen: *mut c_void = std::ptr::null_mut();
    GdipCreatePen1(argb, width, 2, &mut pen);
    GdipDrawPath(g, pen, path);
    GdipDeletePen(pen);
    GdipDeletePath(path);
}

unsafe fn draw_header_symbol(g: *mut c_void, s: f32) {
    // 28x20 symbol at x=20, y=17 -> three 18x18 circles (cx=10, 14, 18; cy=10; r=9; stroke=2)
    let ox = (20.0 + WIN_BLEED) * s;
    let oy = (17.0 + WIN_BLEED) * s;
    let r = 9.0 * s;
    let colors = [ARGB_RING_1, ARGB_RING_2, ARGB_RING_3];
    let cxs = [10.0, 14.0, 18.0];
    for i in 0..3 {
        let mut pen: *mut c_void = std::ptr::null_mut();
        GdipCreatePen1(colors[i], 2.0 * s, 2, &mut pen);
        GdipDrawEllipse(
            g,
            pen,
            ox + cxs[i] * s - r,
            oy + 10.0 * s - r,
            r * 2.0,
            r * 2.0,
        );
        GdipDeletePen(pen);
    }
}

fn ease_out_cubic(t: f32) -> f32 {
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

unsafe fn start_progress_anim(hwnd: HWND) {
    if let Some(st) = STATE.as_mut() {
        st.ring_progress = [0.0; 3];
        st.anim_last_tick = Some(Instant::now());
        if !st.anim_timer_active {
            SetTimer(hwnd, TIMER_PROGRESS_ANIM, 16, None);
            st.anim_timer_active = true;
        }
    }
}

unsafe fn stop_progress_anim(hwnd: HWND) {
    if let Some(st) = STATE.as_mut() {
        if st.anim_timer_active {
            KillTimer(hwnd, TIMER_PROGRESS_ANIM);
            st.anim_timer_active = false;
        }
        st.anim_last_tick = None;
    }
}

unsafe fn draw_progress_rings(g: *mut c_void, ring_progress: &[f32; 3], s: f32) {
    // Figma 22:261/22:575/22:321 at x=32, y=105; r=43, stroke=10, cy=48, cx=48, 67, 86
    let ox = (32.0 + WIN_BLEED) * s;
    let oy = (105.0 + WIN_BLEED) * s;
    let r = 43.0 * s;
    let colors = [ARGB_RING_1, ARGB_RING_2, ARGB_RING_3];
    let cxs = [48.0, 67.0, 86.0];
    for i in 0..3 {
        let p = ring_progress[i];
        if p <= 0.005 {
            continue;
        }
        let mut pen: *mut c_void = std::ptr::null_mut();
        GdipCreatePen1(colors[i], 10.0 * s, 2, &mut pen);
        let x = ox + cxs[i] * s - r;
        let y = oy + 48.0 * s - r;
        let d = r * 2.0;
        if p >= 0.999 {
            GdipDrawEllipse(g, pen, x, y, d, d);
        } else {
            let sweep = ease_out_cubic(p) * 360.0;
            GdipDrawArc(g, pen, x, y, d, d, -90.0, sweep);
        }
        GdipDeletePen(pen);
    }
}

unsafe fn draw_close_x(g: *mut c_void, rect: RectF, s: f32, enabled: bool) {
    let cx = rect.x + rect.w * 0.5;
    let cy = rect.y + rect.h * 0.5;
    let d = 5.0 * s;
    let color = if enabled { ARGB_PRIMARY } else { ARGB_SURFACE };
    let mut pen: *mut c_void = std::ptr::null_mut();
    GdipCreatePen1(color, 1.8 * s, 2, &mut pen);
    GdipSetPenStartCap(pen, 2);
    GdipSetPenEndCap(pen, 2);
    let p1 = [GpPointF { x: cx - d, y: cy - d }, GpPointF { x: cx + d, y: cy + d }];
    let p2 = [GpPointF { x: cx + d, y: cy - d }, GpPointF { x: cx - d, y: cy + d }];
    GdipDrawLines(g, pen, p1.as_ptr(), 2);
    GdipDrawLines(g, pen, p2.as_ptr(), 2);
    GdipDeletePen(pen);
}

unsafe fn draw_folder_icon(g: *mut c_void, btn_rect: RectF, s: f32) {
    let cx = btn_rect.x + btn_rect.w * 0.5;
    let cy = btn_rect.y + btn_rect.h * 0.5;
    let mut pen: *mut c_void = std::ptr::null_mut();
    GdipCreatePen1(ARGB_RING_1, 1.4 * s, 2, &mut pen);
    GdipSetPenStartCap(pen, 2);
    GdipSetPenEndCap(pen, 2);
    GdipSetPenLineJoin(pen, 2);
    let pts = [
        GpPointF { x: cx - 5.5 * s, y: cy - 4.0 * s },
        GpPointF { x: cx - 1.6 * s, y: cy - 4.0 * s },
        GpPointF { x: cx - 0.2 * s, y: cy - 2.3 * s },
        GpPointF { x: cx + 5.5 * s, y: cy - 2.3 * s },
        GpPointF { x: cx + 5.5 * s, y: cy + 4.2 * s },
        GpPointF { x: cx - 5.5 * s, y: cy + 4.2 * s },
        GpPointF { x: cx - 5.5 * s, y: cy - 4.0 * s },
    ];
    GdipDrawLines(g, pen, pts.as_ptr(), pts.len() as i32);
    GdipDeletePen(pen);
}

unsafe fn draw_checkbox(g: *mut c_void, box_rect: RectF, checked: bool, s: f32) {
    let border_col = if checked { ARGB_PRIMARY } else { ARGB_MUTED };
    stroke_round_rect(g, box_rect, 2.0 * s, border_col, 1.0 * s);
    if checked {
        let mut pen: *mut c_void = std::ptr::null_mut();
        GdipCreatePen1(ARGB_PRIMARY, 1.3 * s, 2, &mut pen);
        GdipSetPenStartCap(pen, 2);
        GdipSetPenEndCap(pen, 2);
        GdipSetPenLineJoin(pen, 2);
        let pts = [
            GpPointF { x: box_rect.x + box_rect.w * 0.20, y: box_rect.y + box_rect.h * 0.52 },
            GpPointF { x: box_rect.x + box_rect.w * 0.43, y: box_rect.y + box_rect.h * 0.74 },
            GpPointF { x: box_rect.x + box_rect.w * 0.80, y: box_rect.y + box_rect.h * 0.28 },
        ];
        GdipDrawLines(g, pen, pts.as_ptr(), 3);
        GdipDeletePen(pen);
    }
}

struct PendingText<'a> {
    font: HFONT,
    color: u32,
    rect: RectF,
    text: &'a str,
    flags: u32,
}

unsafe fn draw_gdi_text_with_alpha_extra(
    hdc: HDC,
    bits: *mut u32,
    w: i32,
    h: i32,
    item: &PendingText<'_>,
    char_extra: i32,
) {
    let old_font = SelectObject(hdc, item.font as _);
    let prev_extra = if char_extra != 0 {
        SetTextCharacterExtra(hdc, char_extra)
    } else {
        0
    };
    SetTextColor(hdc, item.color);
    let mut rc = item.rect.to_rect();
    let wide = to_wide_null(item.text);
    DrawTextW(hdc, wide.as_ptr(), -1, &mut rc, item.flags | DT_NOPREFIX);
    GdiFlush();
    if char_extra != 0 {
        SetTextCharacterExtra(hdc, prev_extra);
    }
    SelectObject(hdc, old_font);

    let x0 = rc.left.max(0);
    let x1 = rc.right.min(w);
    let y0 = rc.top.max(0);
    let y1 = rc.bottom.min(h);
    for y in y0..y1 {
        let row = bits.add((y * w) as usize);
        for x in x0..x1 {
            *row.add(x as usize) |= 0xFF00_0000;
        }
    }
}

unsafe fn draw_gdi_text_with_alpha(
    hdc: HDC,
    bits: *mut u32,
    w: i32,
    h: i32,
    item: &PendingText<'_>,
) {
    draw_gdi_text_with_alpha_extra(hdc, bits, w, h, item, 0);
}

fn pick_bg(state: &WizardState, id: HitId, base: u32, hover: u32, down: u32) -> u32 {
    if state.pressed == id && state.hover == id {
        down
    } else if state.hover == id {
        hover
    } else {
        base
    }
}

unsafe fn render_layered(hwnd: HWND) {
    let Some(state) = STATE.as_ref() else { return; };
    let Some(fonts) = FONTS.as_ref() else { return; };

    let s = state.scale;
    let (w, h) = phys_win_size(s);

    let hdc_screen = GetDC(std::ptr::null_mut());
    let mem_dc = CreateCompatibleDC(hdc_screen);
    let mut bmi: BITMAPINFO = std::mem::zeroed();
    bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    let mut bits_raw: *mut c_void = std::ptr::null_mut();
    let mem_bmp: HBITMAP = CreateDIBSection(
        hdc_screen,
        &bmi,
        DIB_RGB_COLORS,
        &mut bits_raw,
        std::ptr::null_mut(),
        0,
    );
    if mem_bmp.is_null() || bits_raw.is_null() {
        if !mem_bmp.is_null() {
            DeleteObject(mem_bmp as _);
        }
        DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), hdc_screen);
        return;
    }

    std::ptr::write_bytes(bits_raw, 0, (w * h) as usize * 4);

    // Stage 1: GDI+ Anti-aliased Shapes
    let mut gp_bmp: *mut c_void = std::ptr::null_mut();
    let mut g: *mut c_void = std::ptr::null_mut();
    if GdipCreateBitmapFromScan0(w, h, w * 4, PIXEL_FORMAT_32BPP_PARGB, bits_raw as *mut u8, &mut gp_bmp) == 0
        && GdipGetImageGraphicsContext(gp_bmp, &mut g) == 0
    {
        GdipSetSmoothingMode(g, 4);

        let card = scale_rect(RectF::new(0.0, 0.0, CARD_W, CARD_H), s);
        fill_round_rect(g, card, RADIUS_CARD * s, ARGB_BG);
        stroke_round_rect(
            g,
            RectF::new(card.x + 0.5 * s, card.y + 0.5 * s, card.w - 1.0 * s, card.h - 1.0 * s),
            (RADIUS_CARD - 0.5) * s,
            ARGB_CARD_BORDER,
            1.0 * s,
        );

        draw_header_symbol(g, s);
        let can_close = !(state.screen == WizardScreen::Progress && !state.worker_finished);
        if can_close && state.hover == HitId::Close {
            fill_round_rect(g, scale_rect(R_CLOSE, s), RADIUS_BTN * s, ARGB_SURFACE);
        }
        draw_close_x(g, scale_rect(R_CLOSE, s), s, can_close);

        let btn_r = RADIUS_BTN * s;
        match state.screen {
            WizardScreen::Welcome => {
                fill_round_rect(g, scale_rect(R_WEL_PATH_BOX, s), btn_r, ARGB_SURFACE);
                let folder_bg = pick_bg(
                    state,
                    HitId::BrowseFolder,
                    ARGB_SURFACE_ACTIVE,
                    ARGB_SURFACE_ACTIVE_HOVER,
                    ARGB_SURFACE,
                );
                let r_folder = scale_rect(R_WEL_FOLDER, s);
                fill_round_rect(g, r_folder, RADIUS_INNER * s, folder_bg);
                draw_folder_icon(g, r_folder, s);

                draw_checkbox(g, scale_rect(R_WEL_AUTO_CB, s), state.opt_autostart, s);
                draw_checkbox(g, scale_rect(R_WEL_SHORT_CB, s), state.opt_desktop, s);

                let inst_bg = pick_bg(state, HitId::InstallBtn, ARGB_ACCENT, ARGB_ACCENT_HOVER, ARGB_ACCENT_DOWN);
                fill_round_rect(g, scale_rect(R_FOOTER_RIGHT_BTN, s), btn_r, inst_bg);
            }
            WizardScreen::Maintenance => {
                let upd_bg = pick_bg(state, HitId::MaintUpdateBtn, ARGB_ACCENT, ARGB_ACCENT_HOVER, ARGB_ACCENT_DOWN);
                fill_round_rect(g, scale_rect(R_MNT_UPD_BTN, s), btn_r, upd_bg);

                let uninst_bg = pick_bg(state, HitId::MaintUninstallBtn, ARGB_SURFACE, ARGB_SURFACE_HOVER, ARGB_SURFACE_DOWN);
                fill_round_rect(g, scale_rect(R_MNT_UNINST_BTN, s), btn_r, uninst_bg);
            }
            WizardScreen::Progress => {
                draw_progress_rings(g, &state.ring_progress, s);

                let can_next = state.worker_finished && state.ring_progress[2] >= 0.999;
                if !can_next {
                    let cancel_bg = if !state.worker_finished {
                        pick_bg(state, HitId::ProgCancelBtn, ARGB_SURFACE, ARGB_SURFACE_HOVER, ARGB_SURFACE_DOWN)
                    } else {
                        ARGB_BG
                    };
                    if !state.worker_finished {
                        fill_round_rect(g, scale_rect(R_FOOTER_LEFT_BTN, s), btn_r, cancel_bg);
                    } else {
                        stroke_round_rect(g, scale_rect(R_FOOTER_LEFT_BTN, s), btn_r, ARGB_SURFACE, 1.0 * s);
                    }
                    stroke_round_rect(g, scale_rect(R_FOOTER_RIGHT_BTN, s), btn_r, ARGB_SURFACE, 1.0 * s);
                } else {
                    stroke_round_rect(g, scale_rect(R_FOOTER_LEFT_BTN, s), btn_r, ARGB_SURFACE, 1.0 * s);
                    let next_bg = pick_bg(state, HitId::ProgNextBtn, ARGB_ACCENT, ARGB_ACCENT_HOVER, ARGB_ACCENT_DOWN);
                    fill_round_rect(g, scale_rect(R_FOOTER_RIGHT_BTN, s), btn_r, next_bg);
                }
            }
            WizardScreen::Done => {
                if state.flow == FlowKind::Uninstall && state.error_msg.is_none() {
                    let exit_bg = pick_bg(state, HitId::DoneRightBtn, ARGB_SURFACE, ARGB_SURFACE_HOVER, ARGB_SURFACE_DOWN);
                    fill_round_rect(g, scale_rect(R_FOOTER_RIGHT_BTN, s), btn_r, exit_bg);
                } else {
                    let left_bg = pick_bg(state, HitId::DoneLeftBtn, ARGB_SURFACE, ARGB_SURFACE_HOVER, ARGB_SURFACE_DOWN);
                    fill_round_rect(g, scale_rect(R_FOOTER_LEFT_BTN, s), btn_r, left_bg);

                    let right_bg = pick_bg(state, HitId::DoneRightBtn, ARGB_ACCENT, ARGB_ACCENT_HOVER, ARGB_ACCENT_DOWN);
                    fill_round_rect(g, scale_rect(R_FOOTER_RIGHT_BTN, s), btn_r, right_bg);
                }
            }
        }
    }
    if !g.is_null() {
        GdipDeleteGraphics(g);
    }
    if !gp_bmp.is_null() {
        GdipDisposeImage(gp_bmp);
    }

    // Stage 2: ClearType GDI Text
    let old_bmp = SelectObject(mem_dc, mem_bmp as _);
    SetBkMode(mem_dc, 1);
    let bits_u32 = bits_raw as *mut u32;

    // Measure and baseline-align "overt" + "setup" next to the 28x20 3-ring symbol (y=17..37)
    let baseline_y = (37.0 + WIN_BLEED) * s;
    let overt_x = (50.0 + WIN_BLEED) * s;
    let overt_extra = (-0.04 * 26.0 * s).round() as i32;

    let mut overt_tm: TEXTMETRICW = std::mem::zeroed();
    let mut overt_sz = SIZE { cx: (56.0 * s) as i32, cy: (26.0 * s) as i32 };
    let old_f = SelectObject(mem_dc, fonts.font_26 as _);
    let prev_ex = SetTextCharacterExtra(mem_dc, overt_extra);
    let _ = GetTextMetricsW(mem_dc, &mut overt_tm);
    let overt_w_str = to_wide_null("overt");
    let _ = GetTextExtentPoint32W(mem_dc, overt_w_str.as_ptr(), 5, &mut overt_sz);
    SetTextCharacterExtra(mem_dc, prev_ex);
    SelectObject(mem_dc, old_f);

    let overt_top = baseline_y - overt_tm.tmAscent as f32;
    let overt_rect = RectF::new(
        overt_x,
        overt_top,
        (overt_sz.cx as f32) + 8.0 * s,
        (overt_tm.tmHeight as f32) + 2.0 * s,
    );
    draw_gdi_text_with_alpha_extra(
        mem_dc,
        bits_u32,
        w,
        h,
        &PendingText {
            font: fonts.font_26,
            color: CREF_PRIMARY,
            rect: overt_rect,
            text: "overt",
            flags: DT_LEFT | DT_SINGLELINE,
        },
        overt_extra,
    );

    let mut setup_tm: TEXTMETRICW = std::mem::zeroed();
    let old_f2 = SelectObject(mem_dc, fonts.font_10 as _);
    let _ = GetTextMetricsW(mem_dc, &mut setup_tm);
    SelectObject(mem_dc, old_f2);

    let setup_x = overt_x + (overt_sz.cx as f32) + 3.0 * s;
    let setup_top = baseline_y - setup_tm.tmAscent as f32;
    let setup_rect = RectF::new(
        setup_x,
        setup_top,
        60.0 * s,
        (setup_tm.tmHeight as f32) + 2.0 * s,
    );
    draw_gdi_text_with_alpha(
        mem_dc,
        bits_u32,
        w,
        h,
        &PendingText {
            font: fonts.font_10,
            color: CREF_MUTED,
            rect: setup_rect,
            text: "setup",
            flags: DT_LEFT | DT_SINGLELINE,
        },
    );

    match state.screen {
        WizardScreen::Welcome => {
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_16,
                color: CREF_PRIMARY,
                rect: scale_rect(R_WEL_TITLE, s),
                text: "Install overt",
                flags: DT_LEFT | DT_BOTTOM | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_10,
                color: CREF_SEC,
                rect: scale_rect(R_WEL_SUB, s),
                text: "Packet filter driver (WinDivert) included.",
                flags: DT_RIGHT | DT_BOTTOM | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_16,
                color: CREF_PRIMARY,
                rect: scale_rect(R_WEL_LOC_LBL, s),
                text: "Location",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            let path_str = format!(
                "{}\\",
                state.install_dir.to_string_lossy().trim_end_matches('\\')
            );
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: CREF_SEC,
                rect: scale_rect(RectF::new(44.0, 133.0, 266.0, 36.0), s),
                text: &path_str,
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_10,
                color: if state.opt_autostart { CREF_PRIMARY } else { CREF_MUTED },
                rect: scale_rect(RectF::new(50.0, 174.0, 190.0, 16.0), s),
                text: "Launch at startup",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_10,
                color: if state.opt_desktop { CREF_PRIMARY } else { CREF_MUTED },
                rect: scale_rect(RectF::new(50.0, 192.0, 190.0, 16.0), s),
                text: "Create desktop shortcut",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_10,
                color: CREF_MUTED,
                rect: scale_rect(R_FOOTER_LEFT, s),
                text: "AGPL-3.0 License",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: CREF_LIGHT,
                rect: scale_rect(R_FOOTER_RIGHT_BTN, s),
                text: "Install",
                flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            });
        }
        WizardScreen::Maintenance => {
            let is_upgrade = state
                .installed_version
                .as_deref()
                .map(|v| is_newer_version(APP_VERSION, v))
                .unwrap_or(false);
            let maint_title = if is_upgrade {
                "New version is ready".to_string()
            } else if let Some(ref v) = state.installed_version {
                format!("overt {} is installed", v)
            } else {
                "overt is installed".to_string()
            };
            let maint_btn = if is_upgrade { "Update" } else { "Repair" };

            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_16,
                color: CREF_PRIMARY,
                rect: scale_rect(R_MNT_UPD_LBL, s),
                text: &maint_title,
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: CREF_LIGHT,
                rect: scale_rect(R_MNT_UPD_BTN, s),
                text: maint_btn,
                flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_16,
                color: CREF_PRIMARY,
                rect: scale_rect(R_MNT_UNINST_LBL, s),
                text: "Uninstall overt",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: CREF_SEC,
                rect: scale_rect(R_MNT_UNINST_BTN, s),
                text: "Uninstall",
                flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_10,
                color: CREF_MUTED,
                rect: scale_rect(R_FOOTER_LEFT, s),
                text: "AGPL-3.0 License",
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });
        }
        WizardScreen::Progress => {
            let title = match state.flow {
                FlowKind::Install => "Installing overt",
                FlowKind::Update => "Updating overt",
                FlowKind::Uninstall => "Uninstalling overt",
            };
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_16,
                color: CREF_PRIMARY,
                rect: scale_rect(R_PROG_TITLE, s),
                text: title,
                flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            });

            let steps = match state.flow {
                FlowKind::Install | FlowKind::Update => ["Extract files", "Register driver", "Create shortcuts"],
                FlowKind::Uninstall => ["Stop overt & driver", "Remove files", "Clean registry"],
            };
            for (idx, label) in steps.iter().enumerate() {
                let reached = state.step_idx >= (idx as u32 + 1);
                let y = 133.0 + (idx as f32) * 15.0;
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_10,
                    color: if reached { CREF_PRIMARY } else { CREF_DISABLED },
                    rect: scale_rect(RectF::new(225.0, y, 120.0, 14.0), s),
                    text: label,
                    flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                });
            }

            let can_next = state.worker_finished && state.ring_progress[2] >= 0.999;
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: if !state.worker_finished && !state.cancelling { CREF_SEC } else { CREF_DISABLED },
                rect: scale_rect(R_FOOTER_LEFT_BTN, s),
                text: if state.cancelling { "Cancelling..." } else { "Cancel" },
                flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            });
            draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                font: fonts.font_13,
                color: if can_next { CREF_LIGHT } else { CREF_DISABLED },
                rect: scale_rect(R_FOOTER_RIGHT_BTN, s),
                text: "Next",
                flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            });
        }
        WizardScreen::Done => {
            if let Some(ref err) = state.error_msg {
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_16,
                    color: CREF_DANGER,
                    rect: scale_rect(R_PROG_TITLE, s),
                    text: "Setup failed",
                    flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                });
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_10,
                    color: CREF_SEC,
                    rect: scale_rect(R_DONE_ERR, s),
                    text: err,
                    flags: DT_LEFT | DT_WORDBREAK,
                });
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_13,
                    color: CREF_SEC,
                    rect: scale_rect(R_FOOTER_LEFT_BTN, s),
                    text: "Exit",
                    flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                });
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_13,
                    color: CREF_LIGHT,
                    rect: scale_rect(R_FOOTER_RIGHT_BTN, s),
                    text: "Retry",
                    flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                });
            } else {
                let done_title = match state.flow {
                    FlowKind::Install => "overt is ready.",
                    FlowKind::Update => "overt is updated",
                    FlowKind::Uninstall => "successfully uninstalled.",
                };
                draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                    font: fonts.font_16,
                    color: CREF_PRIMARY,
                    rect: scale_rect(R_PROG_TITLE, s),
                    text: done_title,
                    flags: DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                });
                if state.flow == FlowKind::Uninstall {
                    draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                        font: fonts.font_13,
                        color: CREF_SEC,
                        rect: scale_rect(R_FOOTER_RIGHT_BTN, s),
                        text: "Exit",
                        flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    });
                } else {
                    draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                        font: fonts.font_13,
                        color: CREF_SEC,
                        rect: scale_rect(R_FOOTER_LEFT_BTN, s),
                        text: "Exit",
                        flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    });
                    draw_gdi_text_with_alpha(mem_dc, bits_u32, w, h, &PendingText {
                        font: fonts.font_13,
                        color: CREF_LIGHT,
                        rect: scale_rect(R_FOOTER_RIGHT_BTN, s),
                        text: "Launch",
                        flags: DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    });
                }
            }
        }
    }

    let mut rc_win: RECT = std::mem::zeroed();
    GetWindowRect(hwnd, &mut rc_win);
    let pt_dst = POINT { x: rc_win.left, y: rc_win.top };
    let size = SIZE { cx: w, cy: h };
    let pt_src = POINT { x: 0, y: 0 };
    let blend = BLENDFUNCTION {
        BlendOp: AC_SRC_OVER as u8,
        BlendFlags: 0,
        SourceConstantAlpha: 255,
        AlphaFormat: AC_SRC_ALPHA as u8,
    };
    UpdateLayeredWindow(
        hwnd,
        std::ptr::null_mut(),
        &pt_dst,
        &size,
        mem_dc,
        &pt_src,
        0,
        &blend,
        ULW_ALPHA,
    );

    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp as _);
    DeleteDC(mem_dc);
    ReleaseDC(std::ptr::null_mut(), hdc_screen);
}

unsafe fn phys_to_logical(px: i32, py: i32) -> (f32, f32) {
    let s = STATE.as_ref().map(|st| st.scale).unwrap_or(1.0);
    ((px as f32) / s - WIN_BLEED, (py as f32) / s - WIN_BLEED)
}

unsafe extern "system" fn wizard_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_ERASEBKGND => 1,

        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            BeginPaint(hwnd, &mut ps);
            EndPaint(hwnd, &ps);
            0
        }

        WM_DPICHANGED => {
            let new_dpi = ((wparam as u32) & 0xFFFF).max(96);
            let suggested = &*(lparam as *const RECT);
            let center_pt = POINT {
                x: (suggested.left + suggested.right) / 2,
                y: (suggested.top + suggested.bottom) / 2,
            };
            let hmon = MonitorFromPoint(center_pt, MONITOR_DEFAULTTONEAREST);
            let (work_rect, _) = query_monitor_metrics_from_handle(hmon);
            let new_scale = compute_effective_scale(new_dpi, work_rect);
            let new_key = (new_scale * 100.0).round() as u32;
            if let Some(st) = STATE.as_mut() {
                st.scale = new_scale;
            }
            if FONTS.as_ref().map(|f| f.scale_key != new_key).unwrap_or(true) {
                rebuild_fonts_for_scale(new_scale);
            }
            let (phys_w, phys_h) = phys_win_size(new_scale);
            let max_x = (work_rect.right - phys_w).max(work_rect.left);
            let max_y = (work_rect.bottom - phys_h).max(work_rect.top);
            let x = suggested.left.clamp(work_rect.left, max_x);
            let y = suggested.top.clamp(work_rect.top, max_y);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                x,
                y,
                phys_w,
                phys_h,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            render_layered(hwnd);
            0
        }

        WM_NCHITTEST => {
            let mut pt = POINT {
                x: (lparam as i32) as i16 as i32,
                y: ((lparam as i32) >> 16) as i16 as i32,
            };
            ScreenToClient(hwnd, &mut pt);
            let (lx, ly) = phys_to_logical(pt.x, pt.y);
            if ly >= -WIN_BLEED && ly < HEADER_H && !R_CLOSE.contains(lx, ly) {
                HTCAPTION as LRESULT
            } else {
                HTCLIENT as LRESULT
            }
        }

        WM_MOUSEMOVE => {
            let px = ((lparam as i32) & 0xFFFF) as i16 as i32;
            let py = (((lparam as i32) >> 16) & 0xFFFF) as i16 as i32;
            let (x, y) = phys_to_logical(px, py);
            if let Some(state) = STATE.as_mut() {
                if !state.tracking_leave {
                    let mut tme = TrackMouseEventData {
                        cb_size: std::mem::size_of::<TrackMouseEventData>() as u32,
                        dw_flags: TME_LEAVE,
                        hwnd_track: hwnd,
                        dw_hover_time: 0,
                    };
                    TrackMouseEvent(&mut tme);
                    state.tracking_leave = true;
                }
                let next_hover = hit_test_control(state, x, y);
                if next_hover != state.hover {
                    state.hover = next_hover;
                    render_layered(hwnd);
                }
                let cursor_id = if next_hover != HitId::None { IDC_HAND } else { IDC_ARROW };
                SetCursor(LoadCursorW(std::ptr::null_mut(), cursor_id));
            }
            0
        }

        WM_MOUSELEAVE => {
            if let Some(state) = STATE.as_mut() {
                state.tracking_leave = false;
                if state.hover != HitId::None {
                    state.hover = HitId::None;
                    render_layered(hwnd);
                }
            }
            0
        }

        WM_LBUTTONDOWN => {
            let px = ((lparam as i32) & 0xFFFF) as i16 as i32;
            let py = (((lparam as i32) >> 16) & 0xFFFF) as i16 as i32;
            let (x, y) = phys_to_logical(px, py);
            if let Some(state) = STATE.as_mut() {
                let hit = hit_test_control(state, x, y);
                if hit != HitId::None {
                    state.pressed = hit;
                    SetCapture(hwnd);
                    render_layered(hwnd);
                }
            }
            0
        }

        WM_LBUTTONUP => {
            let px = ((lparam as i32) & 0xFFFF) as i16 as i32;
            let py = (((lparam as i32) >> 16) & 0xFFFF) as i16 as i32;
            let (x, y) = phys_to_logical(px, py);
            ReleaseCapture();

            let mut action = HitId::None;
            if let Some(state) = STATE.as_mut() {
                let hit = hit_test_control(state, x, y);
                if state.pressed != HitId::None && state.pressed == hit {
                    action = hit;
                }
                state.pressed = HitId::None;
                state.hover = hit;
            }

            if action != HitId::None {
                handle_click(hwnd, action);
            }
            render_layered(hwnd);
            0
        }

        WM_KEYDOWN => {
            if wparam == VK_ESCAPE {
                if let Some(state) = STATE.as_ref() {
                    if !(state.screen == WizardScreen::Progress && !state.worker_finished) {
                        DestroyWindow(hwnd);
                    }
                }
            }
            0
        }

        WM_WORKER_STEP => {
            if let Some(state) = STATE.as_mut() {
                state.step_idx = WORKER_STEP.load(Ordering::SeqCst);
            }
            render_layered(hwnd);
            0
        }

        WM_TIMER => {
            if wparam == TIMER_PROGRESS_ANIM {
                let mut should_stop = false;
                if let Some(state) = STATE.as_mut() {
                    if state.screen == WizardScreen::Progress {
                        let now = Instant::now();
                        let dt = state
                            .anim_last_tick
                            .map(|prev| now.duration_since(prev).as_secs_f32().clamp(0.001, 0.05))
                            .unwrap_or(0.016);
                        state.anim_last_tick = Some(now);
                        let inc = dt / RING_ANIM_DURATION_SECS;

                        if state.step_idx >= 1 && state.ring_progress[0] < 1.0 {
                            state.ring_progress[0] = (state.ring_progress[0] + inc).min(1.0);
                        }
                        if state.step_idx >= 2
                            && state.ring_progress[0] >= RING_CASCADE_THRESHOLD
                            && state.ring_progress[1] < 1.0
                        {
                            state.ring_progress[1] = (state.ring_progress[1] + inc).min(1.0);
                        }
                        if state.step_idx >= 3
                            && state.ring_progress[1] >= RING_CASCADE_THRESHOLD
                            && state.ring_progress[2] < 1.0
                        {
                            state.ring_progress[2] = (state.ring_progress[2] + inc).min(1.0);
                        }

                        if state.worker_finished && state.ring_progress[2] >= 1.0 {
                            should_stop = true;
                            let mut pt = POINT { x: 0, y: 0 };
                            GetCursorPos(&mut pt);
                            ScreenToClient(hwnd, &mut pt);
                            let (lx, ly) = phys_to_logical(pt.x, pt.y);
                            state.hover = hit_test_control(state, lx, ly);
                        }
                    } else {
                        should_stop = true;
                    }
                }
                if should_stop {
                    stop_progress_anim(hwnd);
                }
                render_layered(hwnd);
            }
            0
        }

        WM_WORKER_DONE => {
            let mut failed = false;
            if let Some(state) = STATE.as_mut() {
                state.step_idx = 3;
                state.worker_finished = true;
                state.cancelling = false;
                if WORKER_OK.load(Ordering::SeqCst) {
                    state.error_msg = None;
                } else {
                    failed = true;
                    state.error_msg = Some(
                        WORKER_ERR
                            .take()
                            .unwrap_or_else(|| "Operation failed.".to_string()),
                    );
                    state.screen = WizardScreen::Done;
                }
                let mut pt = POINT { x: 0, y: 0 };
                GetCursorPos(&mut pt);
                ScreenToClient(hwnd, &mut pt);
                let (lx, ly) = phys_to_logical(pt.x, pt.y);
                state.hover = hit_test_control(state, lx, ly);
            }
            if failed {
                stop_progress_anim(hwnd);
            }
            render_layered(hwnd);
            0
        }

        WM_WORKER_CANCELLED => {
            stop_progress_anim(hwnd);
            DestroyWindow(hwnd);
            0
        }

        WM_CLOSE => {
            if let Some(state) = STATE.as_ref() {
                if state.screen == WizardScreen::Progress && !state.worker_finished {
                    return 0;
                }
            }
            DestroyWindow(hwnd);
            0
        }

        WM_DESTROY => {
            stop_progress_anim(hwnd);
            PostQuitMessage(0);
            0
        }

        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn handle_click(hwnd: HWND, id: HitId) {
    match id {
        HitId::Close => {
            DestroyWindow(hwnd);
        }
        HitId::BrowseFolder => {
            if let Some(chosen) = browse_for_folder(hwnd) {
                if let Some(state) = STATE.as_mut() {
                    state.install_dir = chosen;
                }
            }
        }
        HitId::OptAutostart => {
            if let Some(state) = STATE.as_mut() {
                state.opt_autostart = !state.opt_autostart;
            }
        }
        HitId::OptDesktopShortcut => {
            if let Some(state) = STATE.as_mut() {
                state.opt_desktop = !state.opt_desktop;
            }
        }
        HitId::InstallBtn => {
            let (dir, auto, desk) = if let Some(state) = STATE.as_mut() {
                state.flow = FlowKind::Install;
                state.screen = WizardScreen::Progress;
                state.step_idx = 1;
                state.worker_finished = false;
                state.cancelling = false;
                state.error_msg = None;
                state.hover = HitId::None;
                state.pressed = HitId::None;
                (state.install_dir.clone(), state.opt_autostart, state.opt_desktop)
            } else {
                return;
            };
            start_progress_anim(hwnd);
            CANCEL_REQ.store(false, Ordering::SeqCst);
            WORKER_STEP.store(1, Ordering::SeqCst);
            let hwnd_val = hwnd as usize;
            std::thread::spawn(move || {
                perform_install_worker(hwnd_val as HWND, dir, auto, desk, true);
            });
        }
        HitId::MaintUpdateBtn => {
            let dir = if let Some(state) = STATE.as_mut() {
                state.flow = FlowKind::Update;
                state.screen = WizardScreen::Progress;
                state.step_idx = 1;
                state.worker_finished = false;
                state.cancelling = false;
                state.error_msg = None;
                state.hover = HitId::None;
                state.pressed = HitId::None;
                state.install_dir.clone()
            } else {
                return;
            };
            start_progress_anim(hwnd);
            CANCEL_REQ.store(false, Ordering::SeqCst);
            WORKER_STEP.store(1, Ordering::SeqCst);
            let auto = is_task_registered();
            let desk = has_desktop_shortcut();
            let hwnd_val = hwnd as usize;
            std::thread::spawn(move || {
                perform_install_worker(hwnd_val as HWND, dir, auto, desk, false);
            });
        }
        HitId::MaintUninstallBtn => {
            let dir = if let Some(state) = STATE.as_mut() {
                state.flow = FlowKind::Uninstall;
                state.screen = WizardScreen::Progress;
                state.step_idx = 1;
                state.worker_finished = false;
                state.cancelling = false;
                state.error_msg = None;
                state.hover = HitId::None;
                state.pressed = HitId::None;
                state.install_dir.clone()
            } else {
                return;
            };
            start_progress_anim(hwnd);
            CANCEL_REQ.store(false, Ordering::SeqCst);
            WORKER_STEP.store(1, Ordering::SeqCst);
            let hwnd_val = hwnd as usize;
            std::thread::spawn(move || {
                perform_uninstall_worker(hwnd_val as HWND, dir);
            });
        }
        HitId::ProgCancelBtn => {
            if let Some(state) = STATE.as_mut() {
                if !state.worker_finished && !state.cancelling {
                    CANCEL_REQ.store(true, Ordering::SeqCst);
                    state.cancelling = true;
                    state.hover = HitId::None;
                    state.pressed = HitId::None;
                }
            }
        }
        HitId::ProgNextBtn => {
            if let Some(state) = STATE.as_mut() {
                if state.worker_finished && state.ring_progress[2] >= 0.999 {
                    state.screen = WizardScreen::Done;
                    state.hover = HitId::None;
                }
            }
        }
        HitId::DoneLeftBtn => {
            DestroyWindow(hwnd);
        }
        HitId::DoneRightBtn => {
            let (flow, is_err, install_dir) = if let Some(state) = STATE.as_ref() {
                (state.flow, state.error_msg.is_some(), state.install_dir.clone())
            } else {
                return;
            };
            if is_err {
                if let Some(state) = STATE.as_mut() {
                    state.error_msg = None;
                    state.screen = if flow == FlowKind::Install {
                        WizardScreen::Welcome
                    } else {
                        WizardScreen::Maintenance
                    };
                }
            } else if flow == FlowKind::Uninstall {
                DestroyWindow(hwnd);
            } else {
                let target_exe = install_dir.join("overt.exe");
                shell_open(&target_exe.to_string_lossy());
                DestroyWindow(hwnd);
            }
        }
        HitId::None => {}
    }
}

unsafe fn browse_for_folder(hwnd: HWND) -> Option<PathBuf> {
    let mut display = [0u16; 260];
    let title = to_wide_null("Select install folder for overt");
    let bi = BROWSEINFOW {
        hwndOwner: hwnd,
        pidlRoot: std::ptr::null_mut(),
        pszDisplayName: display.as_mut_ptr(),
        lpszTitle: title.as_ptr(),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: None,
        lParam: 0,
        iImage: 0,
    };
    let pidl = SHBrowseForFolderW(&bi);
    if pidl.is_null() {
        return None;
    }
    let mut path_buf = [0u16; 260];
    let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
    CoTaskMemFree(pidl as *const c_void);
    if ok != 0 {
        let len = path_buf.iter().position(|&c| c == 0).unwrap_or(path_buf.len());
        let p = PathBuf::from(String::from_utf16_lossy(&path_buf[..len]));
        let chosen = if p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.eq_ignore_ascii_case("overt"))
            .unwrap_or(false)
        {
            p
        } else {
            p.join("overt")
        };
        return Some(chosen);
    }
    None
}

fn post_step(hwnd: HWND, step: u32) {
    WORKER_STEP.store(step, Ordering::SeqCst);
    unsafe {
        PostMessageW(hwnd, WM_WORKER_STEP, 0, 0);
    }
}

fn post_done(hwnd: HWND, ok: bool, err: Option<String>) {
    WORKER_OK.store(ok, Ordering::SeqCst);
    if let Some(e) = err {
        unsafe {
            WORKER_ERR.set(e);
        }
    }
    unsafe {
        PostMessageW(hwnd, WM_WORKER_DONE, 0, 0);
    }
}

fn write_file_overwrite(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
    let old_del = path.with_extension("old_del");
    let _ = fs::remove_file(&old_del);

    let mut last_err = None;
    for _ in 0..20 {
        match fs::write(path, bytes) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if path.exists() && fs::rename(path, &old_del).is_ok() && fs::write(path, bytes).is_ok() {
                    let _ = fs::remove_file(&old_del);
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "Write failed")))
}

fn stop_running_processes_and_driver(install_dir: &Path) {
    let legacy_fv = get_legacy_freeview_exe();
    if let Some(fv) = legacy_fv {
        let _ = Command::new(&fv)
            .creation_flags(CREATE_NO_WINDOW)
            .arg("--restore")
            .output();
    }
    let target_exe = install_dir.join("overt.exe");
    if target_exe.exists() {
        let _ = Command::new(&target_exe)
            .creation_flags(CREATE_NO_WINDOW)
            .arg("--restore")
            .output();
    }

    for img in ["overt.exe", "freeview.exe", "uninstall.exe"] {
        let _ = Command::new("taskkill")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/F", "/T", "/IM", img])
            .output();
    }

    stop_windivert_service();
    std::thread::sleep(std::time::Duration::from_millis(250));
}

fn stop_windivert_service() {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return;
        }
        let svc_name = to_wide_null("WinDivert");
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
        if !svc.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            for _ in 0..20 {
                if QueryServiceStatus(svc, &mut status) == 0 || status.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}

fn register_and_verify_windivert(sys_path: &Path, dll_path: &Path) -> Result<(), String> {
    let sys_w = to_wide_null(&sys_path.to_string_lossy());
    let svc_name = to_wide_null("WinDivert");

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return Err(format!("OpenSCManagerW failed (code {})", GetLastError()));
        }

        let mut svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            svc = CreateServiceW(
                scm,
                svc_name.as_ptr(),
                svc_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                sys_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(format!("CreateServiceW(WinDivert) failed (code {})", err));
            }
        } else {
            let ok = ChangeServiceConfigW(
                svc,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                sys_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if ok == 0 {
                let err = GetLastError();
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!("ChangeServiceConfigW(WinDivert) failed (code {})", err));
            }
        }

        // Start service to verify signed kernel driver loads cleanly
        let started = StartServiceW(svc, 0, std::ptr::null());
        if started == 0 {
            let err = GetLastError();
            // ERROR_SERVICE_ALREADY_RUNNING = 1056
            if err != 1056 {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!("StartServiceW(WinDivert) failed (code {})", err));
            }
        }

        // Also test WinDivertOpen("false", ...) + WinDivertClose
        let dll_w = to_wide_null(&dll_path.to_string_lossy());
        let h_mod = LoadLibraryW(dll_w.as_ptr());
        if !h_mod.is_null() {
            type FnOpen = unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize;
            type FnClose = unsafe extern "system" fn(isize) -> i32;
            if let (Some(p_open), Some(p_close)) = (
                GetProcAddress(h_mod, b"WinDivertOpen\0".as_ptr()),
                GetProcAddress(h_mod, b"WinDivertClose\0".as_ptr()),
            ) {
                let wd_open: FnOpen = std::mem::transmute(p_open);
                let wd_close: FnClose = std::mem::transmute(p_close);
                let filter = CString::new("false").unwrap();
                let h = wd_open(filter.as_ptr(), 0, 0, 0);
                if h == 0 || h == -1 {
                    let err = GetLastError();
                    FreeLibrary(h_mod);
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Err(format!("WinDivertOpen verification failed (code {})", err));
                }
                wd_close(h);
            }
            FreeLibrary(h_mod);
        }

        // Leave driver stopped until user launches overt
        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

fn delete_windivert_service() {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if scm.is_null() {
            return;
        }
        let svc_name = to_wide_null("WinDivert");
        let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_ALL_ACCESS);
        if !svc.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            for _ in 0..20 {
                if QueryServiceStatus(svc, &mut status) == 0 || status.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let _ = DeleteService(svc);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}

fn post_cancelled(hwnd: HWND) {
    unsafe {
        PostMessageW(hwnd, WM_WORKER_CANCELLED, 0, 0);
    }
}

fn rollback_fresh_install(install_dir: &Path) {
    delete_windivert_service();
    let _ = set_autostart_task(&install_dir.join("overt.exe"), false);
    remove_all_shortcuts();
    for fname in [
        "overt.exe",
        "WebView2Loader.dll",
        "WinDivert.dll",
        "WinDivert64.sys",
        "uninstall.exe",
        "logo.ico",
    ] {
        let _ = fs::remove_file(install_dir.join(fname));
    }
    let _ = fs::remove_dir(install_dir);
}

fn perform_install_worker(
    hwnd: HWND,
    install_dir: PathBuf,
    opt_autostart: bool,
    opt_desktop: bool,
    is_fresh_install: bool,
) {
    let target_exe = install_dir.join("overt.exe");
    let target_loader = install_dir.join("WebView2Loader.dll");
    let target_wd_dll = install_dir.join("WinDivert.dll");
    let target_wd_sys = install_dir.join("WinDivert64.sys");
    let target_uninst = install_dir.join("uninstall.exe");
    let target_ico = install_dir.join("logo.ico");

    // Step 1: Extract files
    post_step(hwnd, 1);
    stop_running_processes_and_driver(&install_dir);
    if CANCEL_REQ.load(Ordering::SeqCst) {
        post_cancelled(hwnd);
        return;
    }

    if let Err(e) = fs::create_dir_all(&install_dir) {
        post_done(hwnd, false, Some(format!("Failed to create directory: {}", e)));
        return;
    }
    if let Err(e) = write_file_overwrite(&target_exe, OVERT_EXE_BYTES) {
        post_done(hwnd, false, Some(format!("Failed to write overt.exe: {}", e)));
        return;
    }
    if let Err(e) = write_file_overwrite(&target_loader, WEBVIEW2_LOADER_BYTES) {
        post_done(hwnd, false, Some(format!("Failed to write WebView2Loader.dll: {}", e)));
        return;
    }
    if let Err(e) = write_file_overwrite(&target_wd_dll, WINDIVERT_DLL_BYTES) {
        post_done(hwnd, false, Some(format!("Failed to write WinDivert.dll: {}", e)));
        return;
    }
    if let Err(e) = write_file_overwrite(&target_wd_sys, WINDIVERT_SYS_BYTES) {
        post_done(hwnd, false, Some(format!("Failed to write WinDivert64.sys: {}", e)));
        return;
    }
    let _ = write_file_overwrite(&target_ico, LOGO_ICO_BYTES);
    if let Ok(setup_exe) = std::env::current_exe() {
        if let Ok(setup_bytes) = fs::read(&setup_exe) {
            let _ = write_file_overwrite(&target_uninst, &setup_bytes);
        }
    }

    if CANCEL_REQ.load(Ordering::SeqCst) {
        if is_fresh_install {
            rollback_fresh_install(&install_dir);
        }
        post_cancelled(hwnd);
        return;
    }

    // Step 2: Register WinDivert driver & App Paths & Startup Task
    post_step(hwnd, 2);
    if let Err(e) = register_and_verify_windivert(&target_wd_sys, &target_wd_dll) {
        post_done(hwnd, false, Some(e));
        return;
    }
    if let Err(e) = set_autostart_task(&target_exe, opt_autostart) {
        post_done(hwnd, false, Some(format!("Startup task setup failed: {}", e)));
        return;
    }
    cleanup_legacy_freeview_entries();
    register_uninstaller_and_app_paths(&target_exe, &target_uninst, &target_ico);

    if CANCEL_REQ.load(Ordering::SeqCst) {
        if is_fresh_install {
            rollback_fresh_install(&install_dir);
        }
        post_cancelled(hwnd);
        return;
    }

    // Step 3: Create shortcuts (Start Menu ALWAYS, Desktop if checked)
    post_step(hwnd, 3);
    if let Err(e) = create_required_shortcuts(&target_exe, &target_ico, opt_desktop) {
        post_done(hwnd, false, Some(format!("Shortcut creation failed: {}", e)));
        return;
    }

    std::thread::sleep(std::time::Duration::from_millis(200));
    post_done(hwnd, true, None);
}

fn perform_uninstall_worker(hwnd: HWND, install_dir: PathBuf) {
    if CANCEL_REQ.load(Ordering::SeqCst) {
        post_cancelled(hwnd);
        return;
    }

    // Step 1: Stop overt & WinDivert driver
    post_step(hwnd, 1);
    stop_running_processes_and_driver(&install_dir);
    delete_windivert_service();

    // Step 2: Remove application files (except uninstall.exe which is running)
    post_step(hwnd, 2);
    for fname in ["overt.exe", "WebView2Loader.dll", "WinDivert.dll", "WinDivert64.sys", "logo.ico"] {
        let _ = fs::remove_file(install_dir.join(fname));
    }

    // Step 3: Clean shortcuts, Task Scheduler, App Paths, Uninstall registry
    post_step(hwnd, 3);
    remove_all_shortcuts();
    let _ = set_autostart_task(&install_dir.join("overt.exe"), false);

    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(hive);
        if let Ok(k) = root.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Uninstall", KEY_WRITE) {
            let _ = k.delete_subkey_all("overt");
        }
        if let Ok(k) = root.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\App Paths", KEY_WRITE) {
            let _ = k.delete_subkey_all("overt.exe");
        }
    }

    // Schedule silent cleanup of install_dir & %LOCALAPPDATA%\overt after exit
    let pid = std::process::id();
    let escaped_dir = install_dir.to_string_lossy().replace('\'', "''");
    let app_data_dir = std::env::var_os("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("overt"))
        .unwrap_or_default()
        .to_string_lossy()
        .replace('\'', "''");

    let delete_cmd = if app_data_dir.is_empty() {
        format!(
            "Wait-Process -Id {} -Timeout 15 -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 300; Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue",
            pid, escaped_dir
        )
    } else {
        format!(
            "Wait-Process -Id {} -Timeout 15 -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 300; Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue",
            pid, escaped_dir, app_data_dir
        )
    };

    let _ = Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", &delete_cmd])
        .spawn();

    std::thread::sleep(std::time::Duration::from_millis(200));
    post_done(hwnd, true, None);
}

fn is_task_registered() -> bool {
    Command::new("schtasks")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn set_autostart_task(target_exe: &Path, enable: bool) -> Result<(), String> {
    if enable {
        let cmd = format!("\"{}\" --startup", target_exe.to_string_lossy());
        let out = Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Create", "/TN", TASK_NAME, "/TR", &cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_msg.is_empty() {
                format!("schtasks exited with {}", out.status)
            } else {
                err_msg
            });
        }
    } else {
        let _ = Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output();
    }
    Ok(())
}

fn cleanup_legacy_freeview_entries() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(run_key) = hkcu.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_WRITE) {
        let _ = run_key.delete_value("FreeView");
        let _ = run_key.delete_value("overt");
    }
    if let Some(dir) = get_known_folder(&FOLDERID_PROGRAMS) {
        let _ = fs::remove_file(dir.join("FreeView.lnk"));
    }
    if let Some(dir) = get_known_folder(&FOLDERID_DESKTOP) {
        let _ = fs::remove_file(dir.join("FreeView.lnk"));
    }
}

fn get_legacy_freeview_exe() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("Programs").join("FreeView").join("freeview.exe"))
        .filter(|p| p.exists())
}

fn get_default_install_dir() -> PathBuf {
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(hive);
        if let Ok(key) = root.open_subkey_with_flags(UNINSTALL_KEY_PATH, KEY_READ) {
            if let Ok(loc) = key.get_value::<String, _>("InstallLocation") {
                let trimmed = loc.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed);
                }
            }
        }
    }
    let base = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    base.join("overt")
}

// Known Folder GUIDs
const FOLDERID_COMMON_PROGRAMS: windows_core::GUID =
    windows_core::GUID::from_u128(0x0139D44E_6AFE_49F2_8690_3DAFCAE6FFB8);
const FOLDERID_PROGRAMS: windows_core::GUID =
    windows_core::GUID::from_u128(0xA77F5D77_2E2B_44C3_A6A2_ABA601054A51);
const FOLDERID_DESKTOP: windows_core::GUID =
    windows_core::GUID::from_u128(0xB4BFCC3A_DB2C_424C_B029_7FE99A87C641);

fn get_known_folder(folder_id: &windows_core::GUID) -> Option<PathBuf> {
    unsafe {
        let mut pwstr: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(folder_id as *const _ as *const _, 0, std::ptr::null_mut(), &mut pwstr);
        if hr == 0 && !pwstr.is_null() {
            let mut len = 0usize;
            while *pwstr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(pwstr, len));
            CoTaskMemFree(pwstr as *const c_void);
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }
    None
}

// Native COM IShellLinkW + IPersistFile shortcut creation
const CLSID_SHELL_LINK: windows_core::GUID =
    windows_core::GUID::from_u128(0x00021401_0000_0000_C000_000000000046);
const IID_ISHELL_LINK_W: windows_core::GUID =
    windows_core::GUID::from_u128(0x000214F9_0000_0000_C000_000000000046);
const IID_IPERSIST_FILE: windows_core::GUID =
    windows_core::GUID::from_u128(0x0000010b_0000_0000_C000_000000000046);

#[repr(C)]
struct ComObject {
    vtbl: *const *const usize,
}

unsafe fn create_shortcut_com(
    target_exe: &Path,
    icon_path: &Path,
    workdir: &Path,
    lnk_path: &Path,
) -> Result<(), String> {
    let hr_init = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
    let need_uninit = hr_init == 0 || hr_init == 1; // S_OK or S_FALSE

    let res = (|| -> Result<(), String> {
        let mut psl_raw: *mut c_void = std::ptr::null_mut();
        let hr = CoCreateInstance(
            &CLSID_SHELL_LINK as *const _ as *const _,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISHELL_LINK_W as *const _ as *const _,
            &mut psl_raw,
        );
        if hr < 0 || psl_raw.is_null() {
            return Err(format!("CoCreateInstance(IShellLinkW) failed: 0x{:08X}", hr as u32));
        }
        let psl = psl_raw as *mut ComObject;
        let vtbl = (*psl).vtbl;

        type FnRelease = unsafe extern "system" fn(*mut ComObject) -> u32;
        type FnQueryInterface =
            unsafe extern "system" fn(*mut ComObject, *const windows_core::GUID, *mut *mut c_void) -> i32;
        type FnSetStr = unsafe extern "system" fn(*mut ComObject, *const u16) -> i32;
        type FnSetIconLoc = unsafe extern "system" fn(*mut ComObject, *const u16, i32) -> i32;

        let qi: FnQueryInterface = std::mem::transmute(*vtbl.add(0));
        let release_sl: FnRelease = std::mem::transmute(*vtbl.add(2));
        let set_workdir: FnSetStr = std::mem::transmute(*vtbl.add(9));
        let set_icon: FnSetIconLoc = std::mem::transmute(*vtbl.add(17));
        let set_path: FnSetStr = std::mem::transmute(*vtbl.add(20));

        let exe_w = to_wide_null(&target_exe.to_string_lossy());
        let dir_w = to_wide_null(&workdir.to_string_lossy());
        let ico_w = to_wide_null(&icon_path.to_string_lossy());

        let hr1 = set_path(psl, exe_w.as_ptr());
        let hr2 = set_workdir(psl, dir_w.as_ptr());
        let hr3 = set_icon(psl, ico_w.as_ptr(), 0);
        if hr1 < 0 || hr2 < 0 || hr3 < 0 {
            release_sl(psl);
            return Err("IShellLinkW property setter failed".to_string());
        }

        let mut ppf_raw: *mut c_void = std::ptr::null_mut();
        let hr_qi = qi(psl, &IID_IPERSIST_FILE, &mut ppf_raw);
        if hr_qi < 0 || ppf_raw.is_null() {
            release_sl(psl);
            return Err(format!("QueryInterface(IPersistFile) failed: 0x{:08X}", hr_qi as u32));
        }

        let ppf = ppf_raw as *mut ComObject;
        let pf_vtbl = (*ppf).vtbl;
        let release_pf: FnRelease = std::mem::transmute(*pf_vtbl.add(2));
        type FnSave = unsafe extern "system" fn(*mut ComObject, *const u16, i32) -> i32;
        let save_pf: FnSave = std::mem::transmute(*pf_vtbl.add(6));

        if let Some(parent) = lnk_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let lnk_w = to_wide_null(&lnk_path.to_string_lossy());
        let hr_save = save_pf(ppf, lnk_w.as_ptr(), 1);
        release_pf(ppf);
        release_sl(psl);

        if hr_save < 0 {
            return Err(format!("IPersistFile::Save failed: 0x{:08X}", hr_save as u32));
        }
        Ok(())
    })();

    if need_uninit {
        CoUninitialize();
    }
    res
}

fn create_required_shortcuts(
    target_exe: &Path,
    target_ico: &Path,
    create_desktop: bool,
) -> Result<(), String> {
    let workdir = target_exe.parent().unwrap_or(target_exe);

    // Always create Start Menu shortcut (All Users first, fallback Per-User)
    let start_menu_dir = get_known_folder(&FOLDERID_COMMON_PROGRAMS)
        .or_else(|| get_known_folder(&FOLDERID_PROGRAMS))
        .ok_or_else(|| "Could not resolve Start Menu Programs folder".to_string())?;
    unsafe {
        create_shortcut_com(target_exe, target_ico, workdir, &start_menu_dir.join("overt.lnk"))?;

        if create_desktop {
            if let Some(desktop_dir) = get_known_folder(&FOLDERID_DESKTOP) {
                create_shortcut_com(target_exe, target_ico, workdir, &desktop_dir.join("overt.lnk"))?;
            }
        }
    }
    Ok(())
}

fn remove_all_shortcuts() {
    for folder_id in [&FOLDERID_COMMON_PROGRAMS, &FOLDERID_PROGRAMS, &FOLDERID_DESKTOP] {
        if let Some(dir) = get_known_folder(folder_id) {
            let _ = fs::remove_file(dir.join("overt.lnk"));
            let _ = fs::remove_file(dir.join("FreeView.lnk"));
        }
    }
}

fn register_uninstaller_and_app_paths(target_exe: &Path, target_uninst: &Path, target_ico: &Path) {
    let install_loc = target_exe.parent().unwrap_or(target_exe).to_string_lossy().to_string();
    let exe_str = target_exe.to_string_lossy().to_string();
    let ico_str = target_ico.to_string_lossy().to_string();
    let uninst_cmd = format!("\"{}\" --uninstall", target_uninst.to_string_lossy());

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok((key, _)) = hklm.create_subkey(UNINSTALL_KEY_PATH) {
        let _ = key.set_value("DisplayName", &"overt");
        let _ = key.set_value("DisplayVersion", &APP_VERSION);
        let _ = key.set_value("Publisher", &"knoblab");
        let _ = key.set_value("DisplayIcon", &ico_str);
        let _ = key.set_value("UninstallString", &uninst_cmd);
        let _ = key.set_value("InstallLocation", &install_loc);
        let _ = key.set_value("NoModify", &1u32);
        let _ = key.set_value("NoRepair", &1u32);
    }

    if let Ok((key, _)) = hklm.create_subkey(APP_PATHS_KEY_PATH) {
        let _ = key.set_value("", &exe_str);
        let _ = key.set_value("Path", &install_loc);
    }
}

fn shell_open(target: &str) {
    let op = to_wide_null("open");
    let file = to_wide_null(target);
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOW,
        );
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
