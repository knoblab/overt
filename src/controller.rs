//! Service lifecycle, settings management, and diagnostics controller

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::runtime::{Handle as TokioHandle, Runtime};

use crate::autostart;
use crate::config::{
    normalize_domain_rule, AppConfig, DesyncMode, DnsMode, DomainRuleMode, PresetKind, ThemeMode,
    UiScaleMode,
};
use crate::guard::get_app_dir;
use crate::logging::{add_log, set_debug_logs};
use crate::resolver;
use crate::windivert::{query_driver_status, EngineStats, WinDivertEngine};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusPayload {
    pub is_running: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsDto {
    pub preset: PresetKind,
    pub desync_mode: DesyncMode,
    pub split_pos: usize,
    pub delay_ms: u64,
    pub fake_ttl: u8,
    pub block_quic: bool,
    pub dns_mode: DnsMode,
    pub auto_dns_info: Option<String>,
    pub doh_enabled: bool,
    pub domain_rule_mode: DomainRuleMode,
    pub domain_rules: Vec<String>,
    pub launch_at_startup: bool,
    pub enable_on_launch: bool,
    pub theme: ThemeMode,
    pub ui_scale: UiScaleMode,
    pub debug_logs: bool,
    pub auto_check_update: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPatch {
    pub preset: Option<PresetKind>,
    pub desync_mode: Option<DesyncMode>,
    pub split_pos: Option<usize>,
    pub delay_ms: Option<u64>,
    pub fake_ttl: Option<u8>,
    pub block_quic: Option<bool>,
    pub dns_mode: Option<DnsMode>,
    pub doh_enabled: Option<bool>,
    pub domain_rule_mode: Option<DomainRuleMode>,
    pub domain_rules: Option<Vec<String>>,
    pub launch_at_startup: Option<bool>,
    pub enable_on_launch: Option<bool>,
    pub theme: Option<ThemeMode>,
    pub ui_scale: Option<UiScaleMode>,
    pub debug_logs: Option<bool>,
    pub auto_check_update: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsDto {
    pub version: String,
    pub is_running: bool,
    pub active_preset: PresetKind,
    pub driver_dll_present: bool,
    pub driver_sys_present: bool,
    pub driver_service_registered: bool,
    pub driver_service_running: bool,
    pub packets_desynced: u64,
    pub quic_blocked: u64,
    pub doh_resolved: u64,
    pub auto_frag_domains: usize,
    pub auto_frag_ips: usize,
    pub debug_logs: bool,
    pub data_dir: String,
}

pub struct Controller {
    config: AppConfig,
    is_running: Arc<AtomicBool>,
    runtime_handle: TokioHandle,
    _owned_runtime: Option<Runtime>,
    engine: Option<WinDivertEngine>,
    last_stats: EngineStats,
    app_handle: Option<AppHandle>,
}

impl Controller {
    /// GUI mode constructor: reuses Tauri's Tokio runtime handle instead of spawning
    /// a duplicate multi-threaded Tokio worker pool.
    pub fn new_with_handle(config: AppConfig, runtime_handle: TokioHandle) -> Self {
        set_debug_logs(config.debug_logs);

        Self {
            config,
            is_running: Arc::new(AtomicBool::new(false)),
            runtime_handle,
            _owned_runtime: None,
            engine: None,
            last_stats: EngineStats::default(),
            app_handle: None,
        }
    }

    /// Headless CLI constructor: owns a minimal single-worker Tokio runtime.
    pub fn new_headless(config: AppConfig) -> Self {
        set_debug_logs(config.debug_logs);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(1)
            .build()
            .expect("Tokio runtime creation failed");
        let handle = rt.handle().clone();

        Self {
            config,
            is_running: Arc::new(AtomicBool::new(false)),
            runtime_handle: handle,
            _owned_runtime: Some(rt),
            engine: None,
            last_stats: EngineStats::default(),
            app_handle: None,
        }
    }

    pub fn set_app_handle(&mut self, app_handle: AppHandle) {
        self.app_handle = Some(app_handle);
    }

    pub fn is_running(&self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }

    pub fn is_debug_logs(&self) -> bool {
        self.config.debug_logs
    }

    pub fn ui_scale(&self) -> UiScaleMode {
        self.config.ui_scale
    }

    pub fn emit_settings(&self) {
        if let Some(ref app) = self.app_handle {
            let _ = app.emit("settings-update", self.get_settings_dto());
        }
    }

    pub fn set_debug_logs(&mut self, enabled: bool) {
        self.config.debug_logs = enabled;
        set_debug_logs(enabled);
        self.config.save();
        if enabled {
            add_log("Verbose logging enabled.");
        } else {
            add_log("Verbose logging disabled.");
        }
        self.emit_settings();
    }

    pub fn set_launch_at_startup(&mut self, enabled: bool) -> Result<bool, String> {
        autostart::set_autostart(enabled).map_err(|e| e.to_string())?;
        self.emit_settings();
        Ok(autostart::is_autostart_enabled())
    }

    pub fn get_settings_dto(&self) -> AppSettingsDto {
        AppSettingsDto {
            preset: self.config.preset,
            desync_mode: self.config.desync_mode,
            split_pos: self.config.split_pos,
            delay_ms: self.config.delay_ms,
            fake_ttl: self.config.fake_ttl,
            block_quic: self.config.block_quic,
            dns_mode: self.config.dns_mode,
            auto_dns_info: resolver::get_auto_dns_summary(),
            doh_enabled: self.config.dns_mode != DnsMode::System,
            domain_rule_mode: self.config.domain_rule_mode,
            domain_rules: self.config.domain_rules.clone(),
            launch_at_startup: autostart::is_autostart_enabled(),
            enable_on_launch: self.config.enable_on_launch,
            theme: self.config.theme,
            ui_scale: self.config.ui_scale,
            debug_logs: self.config.debug_logs,
            auto_check_update: self.config.auto_check_update,
        }
    }

    pub fn get_diagnostics(&self) -> DiagnosticsDto {
        let drv = query_driver_status();
        let stats = self
            .engine
            .as_ref()
            .map(|e| &e.stats)
            .unwrap_or(&self.last_stats);
        let (auto_frag_domains, auto_frag_ips) = self
            .engine
            .as_ref()
            .map(|e| e.auto_frag_counts())
            .unwrap_or_else(crate::windivert::query_persisted_auto_frag_counts);
        DiagnosticsDto {
            version: env!("CARGO_PKG_VERSION").to_string(),
            is_running: self.is_running(),
            active_preset: self.config.preset,
            driver_dll_present: drv.dll_present,
            driver_sys_present: drv.sys_present,
            driver_service_registered: drv.service_registered,
            driver_service_running: drv.service_running,
            packets_desynced: stats.packets_desynced.load(Ordering::Relaxed),
            quic_blocked: stats.quic_blocked.load(Ordering::Relaxed),
            doh_resolved: stats.doh_resolved.load(Ordering::Relaxed),
            auto_frag_domains,
            auto_frag_ips,
            debug_logs: self.config.debug_logs,
            data_dir: get_app_dir().to_string_lossy().to_string(),
        }
    }

    pub fn reset_auto_frag(&self) {
        if let Some(ref engine) = self.engine {
            engine.reset_auto_frag();
        } else {
            crate::windivert::clear_persisted_auto_frag();
        }
        add_log("Cleared learned Auto-Frag entries.");
    }

    fn trigger_auto_dns_benchmark(&self) {
        let app_opt = self.app_handle.clone();
        self.runtime_handle.spawn(async move {
            let summary = resolver::benchmark_auto_dns().await;
            if let Some(ref s) = summary {
                add_log(&format!("[dns] Auto benchmark selected {}", s));
            }
            if let Some(ref app) = app_opt {
                let _ = app.emit("auto-dns-info", summary);
            }
        });
    }

    pub fn status_payload(&self, error: Option<String>) -> StatusPayload {
        StatusPayload {
            is_running: self.is_running(),
            error,
        }
    }

    fn emit_status(&self, error: Option<String>) {
        if let Some(ref app) = self.app_handle {
            let _ = app.emit("status-update", self.status_payload(error));
        }
    }

    pub fn start_service(&mut self) -> Result<(), String> {
        if self.is_running() {
            return Ok(());
        }

        add_log("Starting WinDivert protection engine...");
        let engine = WinDivertEngine::start(&self.config, self.runtime_handle.clone())?;
        self.last_stats = engine.stats.clone();
        self.engine = Some(engine);
        self.is_running.store(true, Ordering::SeqCst);

        add_log(&format!(
            "Protection active (preset={:?}, doh={}, quic_block={}).",
            self.config.preset,
            self.config.effective_engine_config().doh_enabled,
            self.config.effective_engine_config().block_quic
        ));
        if self.config.effective_engine_config().doh_enabled {
            self.runtime_handle.spawn_blocking(|| {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = std::process::Command::new("ipconfig")
                    .creation_flags(CREATE_NO_WINDOW)
                    .arg("/flushdns")
                    .output();
            });
        }
        if self.config.dns_mode == DnsMode::Auto {
            self.trigger_auto_dns_benchmark();
        }
        self.emit_status(None);
        Ok(())
    }

    pub fn stop_service(&mut self) {
        if !self.is_running() {
            return;
        }
        add_log("Stopping WinDivert protection engine...");
        if let Some(mut engine) = self.engine.take() {
            engine.stop();
        }
        self.is_running.store(false, Ordering::SeqCst);
        add_log("Protection stopped.");
        if self.config.dns_mode == DnsMode::Auto {
            self.trigger_auto_dns_benchmark();
        }
        self.emit_status(None);
    }

    pub fn toggle_service(&mut self) -> StatusPayload {
        if self.is_running() {
            self.stop_service();
            self.status_payload(None)
        } else {
            match self.start_service() {
                Ok(()) => self.status_payload(None),
                Err(err) => {
                    add_log(&format!("[error] {}", err));
                    self.emit_status(Some(err.clone()));
                    self.status_payload(Some(err))
                }
            }
        }
    }

    pub fn update_settings(&mut self, patch: SettingsPatch) -> Result<AppSettingsDto, String> {
        let mut needs_engine_restart = false;

        if let Some(preset) = patch.preset {
            if self.config.preset != preset {
                self.config.preset = preset;
                needs_engine_restart = true;
            }
        }
        if let Some(mode) = patch.desync_mode {
            if self.config.desync_mode != mode {
                self.config.desync_mode = mode;
                needs_engine_restart = true;
            }
        }
        if let Some(split_pos) = patch.split_pos {
            let clamped = split_pos.clamp(1, 5);
            if self.config.split_pos != clamped {
                self.config.split_pos = clamped;
                needs_engine_restart = true;
            }
        }
        if let Some(delay_ms) = patch.delay_ms {
            let clamped = delay_ms.clamp(0, 50);
            if self.config.delay_ms != clamped {
                self.config.delay_ms = clamped;
                needs_engine_restart = true;
            }
        }
        if let Some(fake_ttl) = patch.fake_ttl {
            let clamped = fake_ttl.clamp(0, 16);
            if self.config.fake_ttl != clamped {
                self.config.fake_ttl = clamped;
                needs_engine_restart = true;
            }
        }
        if let Some(block_quic) = patch.block_quic {
            if self.config.block_quic != block_quic {
                self.config.block_quic = block_quic;
                needs_engine_restart = true;
            }
        }
        if let Some(dns_mode) = patch.dns_mode {
            if self.config.dns_mode != dns_mode {
                self.config.dns_mode = dns_mode;
                self.config.doh_enabled = dns_mode != DnsMode::System;
                resolver::clear_dns_cache();
                needs_engine_restart = true;
            }
            if dns_mode == DnsMode::Auto {
                self.trigger_auto_dns_benchmark();
            }
        }
        if let Some(doh_enabled) = patch.doh_enabled {
            let next_mode = if doh_enabled {
                if self.config.dns_mode == DnsMode::System {
                    DnsMode::Auto
                } else {
                    self.config.dns_mode
                }
            } else {
                DnsMode::System
            };
            if self.config.dns_mode != next_mode {
                self.config.dns_mode = next_mode;
                self.config.doh_enabled = doh_enabled;
                resolver::clear_dns_cache();
                needs_engine_restart = true;
            }
        }
        if let Some(rule_mode) = patch.domain_rule_mode {
            if self.config.domain_rule_mode != rule_mode {
                self.config.domain_rule_mode = rule_mode;
                needs_engine_restart = true;
            }
        }
        if let Some(rules) = patch.domain_rules {
            let mut clean_rules = Vec::with_capacity(rules.len());
            for r in rules {
                if let Some(norm) = normalize_domain_rule(&r) {
                    if !clean_rules.contains(&norm) {
                        clean_rules.push(norm);
                    }
                }
            }
            if self.config.domain_rules != clean_rules {
                self.config.domain_rules = clean_rules;
                needs_engine_restart = true;
            }
        }
        if let Some(enable_on_launch) = patch.enable_on_launch {
            self.config.enable_on_launch = enable_on_launch;
        }
        if let Some(theme) = patch.theme {
            self.config.theme = theme;
        }
        if let Some(ui_scale) = patch.ui_scale {
            self.config.ui_scale = ui_scale;
        }
        if let Some(debug_logs) = patch.debug_logs {
            self.config.debug_logs = debug_logs;
            set_debug_logs(debug_logs);
        }
        if let Some(auto_check_update) = patch.auto_check_update {
            self.config.auto_check_update = auto_check_update;
        }
        if let Some(launch_at_startup) = patch.launch_at_startup {
            autostart::set_autostart(launch_at_startup).map_err(|e| e.to_string())?;
        }

        self.config.clamp_fields();
        self.config.save();

        if needs_engine_restart && self.is_running() {
            self.stop_service();
            if let Err(err) = self.start_service() {
                add_log(&format!("[error] Engine restart failed: {}", err));
                self.emit_status(Some(err.clone()));
                return Err(err);
            }
        }

        let dto = self.get_settings_dto();
        self.emit_settings();
        Ok(dto)
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if self.is_running() {
            self.stop_service();
        }
    }
}
