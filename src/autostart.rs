//! Elevated startup task registration via Windows Task Scheduler (schtasks)

use std::io;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
use winreg::RegKey;

const TASK_NAME: &str = "overt";
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static AUTOSTART_INITIALIZED: AtomicBool = AtomicBool::new(false);
static AUTOSTART_CACHED: AtomicBool = AtomicBool::new(false);

fn cleanup_legacy_run_entries() {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_WRITE) {
        let _ = key.delete_value("FreeView");
        let _ = key.delete_value("overt");
    }
}

pub fn refresh_autostart_cache() -> bool {
    let enabled = Command::new("schtasks")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["/Query", "/TN", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    AUTOSTART_CACHED.store(enabled, Ordering::SeqCst);
    AUTOSTART_INITIALIZED.store(true, Ordering::SeqCst);
    enabled
}

pub fn is_autostart_enabled() -> bool {
    if AUTOSTART_INITIALIZED.load(Ordering::SeqCst) {
        return AUTOSTART_CACHED.load(Ordering::SeqCst);
    }
    refresh_autostart_cache()
}

pub fn set_autostart(enable: bool) -> io::Result<()> {
    cleanup_legacy_run_entries();
    if enable {
        let exe_path = std::env::current_exe()?;
        let cmd = format!("\"{}\" --startup", exe_path.to_string_lossy());
        let out = Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "/Create",
                "/TN",
                TASK_NAME,
                "/TR",
                &cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .output()?;
        if !out.status.success() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        AUTOSTART_CACHED.store(true, Ordering::SeqCst);
        AUTOSTART_INITIALIZED.store(true, Ordering::SeqCst);
    } else {
        let _ = Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output();
        AUTOSTART_CACHED.store(false, Ordering::SeqCst);
        AUTOSTART_INITIALIZED.store(true, Ordering::SeqCst);
    }
    Ok(())
}
