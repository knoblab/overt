//! Crash Guard & Application Data Directory (%LOCALAPPDATA%\overt)

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use crate::sysproxy;

static APP_DIR: OnceLock<PathBuf> = OnceLock::new();

pub fn get_app_dir() -> PathBuf {
    APP_DIR
        .get_or_init(|| {
            let base = match std::env::var_os("LOCALAPPDATA") {
                Some(val) => PathBuf::from(val),
                None => std::env::temp_dir(),
            };
            let dir = base.join("overt");
            let _ = fs::create_dir_all(&dir);
            dir
        })
        .clone()
}

/// Cleans up any stale WinINet proxy left by legacy tools on startup.
pub fn startup_self_heal() -> bool {
    if let Ok(snap) = sysproxy::ProxySnapshot::capture() {
        if let Some(ref server) = snap.proxy_server {
            if sysproxy::is_freeview_proxy_server(server) {
                let _ = sysproxy::restore_proxy(None);
                return true;
            }
        }
    }
    false
}

pub fn register_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        let log_path = get_app_dir().join("app.log");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let _ = writeln!(f, "[PANIC] {}", info);
        }
        default_hook(info);
    }));
}
