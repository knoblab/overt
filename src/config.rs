//! overt configuration module (%LOCALAPPDATA%\overt\config.json)

use std::fs;
use serde::{Deserialize, Serialize};
use crate::guard::get_app_dir;

const CURRENT_CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetKind {
    Standard,
    Restricted,
    Custom,
}

impl Default for PresetKind {
    fn default() -> Self {
        Self::Standard
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesyncMode {
    FakeDisorder,
    SniSplit,
    HeaderSplit,
    Disorder,
    FakeSplit,
    TlsRecordFrag,
}

impl Default for DesyncMode {
    fn default() -> Self {
        Self::FakeDisorder
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainRuleMode {
    ExcludeListed,
    IncludeOnly,
}

impl Default for DomainRuleMode {
    fn default() -> Self {
        Self::ExcludeListed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Light,
    Dark,
}

impl Default for ThemeMode {
    fn default() -> Self {
        Self::Light
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiScaleMode {
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "scale100")]
    Scale100,
    #[serde(rename = "scale125")]
    Scale125,
    #[serde(rename = "scale150")]
    Scale150,
}

impl Default for UiScaleMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    System,
    Auto,
    Google,
    Cloudflare,
}

impl Default for DnsMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    pub desync_mode: DesyncMode,
    pub split_pos: usize,
    pub delay_ms: u64,
    pub fake_ttl: u8,
    pub use_badsum: bool,
    pub multi_split: bool,
    pub auto_tls_frag: bool,
    pub block_quic: bool,
    pub dns_mode: DnsMode,
    pub doh_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub config_version: u32,
    pub preset: PresetKind,
    pub desync_mode: DesyncMode,
    pub split_pos: usize,
    pub delay_ms: u64,
    pub fake_ttl: u8,
    pub block_quic: bool,
    pub dns_mode: DnsMode,
    pub doh_enabled: bool,
    pub domain_rule_mode: DomainRuleMode,
    pub domain_rules: Vec<String>,
    pub enable_on_launch: bool,
    pub theme: ThemeMode,
    pub ui_scale: UiScaleMode,
    pub debug_logs: bool,
    pub auto_check_update: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            config_version: CURRENT_CONFIG_VERSION,
            preset: PresetKind::Standard,
            desync_mode: DesyncMode::FakeDisorder,
            split_pos: 2,
            delay_ms: 0,
            fake_ttl: 0,
            block_quic: true,
            dns_mode: DnsMode::Auto,
            doh_enabled: true,
            domain_rule_mode: DomainRuleMode::ExcludeListed,
            domain_rules: Vec::new(),
            enable_on_launch: true,
            theme: ThemeMode::Light,
            ui_scale: UiScaleMode::Auto,
            debug_logs: false,
            auto_check_update: true,
        }
    }
}

impl AppConfig {
    pub fn clamp_fields(&mut self) {
        self.split_pos = self.split_pos.clamp(1, 5);
        self.delay_ms = self.delay_ms.clamp(0, 50);
        self.fake_ttl = self.fake_ttl.clamp(0, 16);
        let mut normalized = Vec::with_capacity(self.domain_rules.len());
        for raw in &self.domain_rules {
            if let Some(clean) = normalize_domain_rule(raw) {
                if !normalized.contains(&clean) {
                    normalized.push(clean);
                }
            }
        }
        self.domain_rules = normalized;
    }

    pub fn effective_engine_config(&self) -> EngineConfig {
        let doh_enabled = self.dns_mode != DnsMode::System;
        match self.preset {
            PresetKind::Standard => EngineConfig {
                desync_mode: DesyncMode::SniSplit,
                split_pos: 2,
                delay_ms: 0,
                fake_ttl: 0,
                use_badsum: false,
                multi_split: true,
                auto_tls_frag: true,
                block_quic: true,
                dns_mode: self.dns_mode,
                doh_enabled,
            },
            PresetKind::Restricted => EngineConfig {
                desync_mode: DesyncMode::FakeDisorder,
                split_pos: 2,
                delay_ms: 0,
                fake_ttl: 0,
                use_badsum: true,
                multi_split: true,
                auto_tls_frag: true,
                block_quic: true,
                dns_mode: self.dns_mode,
                doh_enabled,
            },
            PresetKind::Custom => {
                let fake_ttl = self.fake_ttl.clamp(0, 16);
                EngineConfig {
                    desync_mode: self.desync_mode,
                    split_pos: self.split_pos.clamp(1, 5),
                    delay_ms: self.delay_ms.clamp(0, 50),
                    fake_ttl,
                    use_badsum: matches!(self.desync_mode, DesyncMode::FakeDisorder)
                        || fake_ttl == 0,
                    multi_split: false,
                    auto_tls_frag: false,
                    block_quic: self.block_quic,
                    dns_mode: self.dns_mode,
                    doh_enabled,
                }
            }
        }
    }

    pub fn should_desync_host(&self, host: Option<&str>) -> bool {
        let matched = match host {
            Some(h) => {
                let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean.is_empty() {
                    false
                } else {
                    self.domain_rules
                        .iter()
                        .any(|rule| clean == *rule || clean.ends_with(&format!(".{}", rule)))
                }
            }
            None => false,
        };

        match self.domain_rule_mode {
            DomainRuleMode::ExcludeListed => !matched,
            DomainRuleMode::IncludeOnly => matched,
        }
    }

    pub fn load() -> Self {
        let path = get_app_dir().join("config.json");
        if let Ok(content) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&content) {
                cfg.clamp_fields();
                return cfg;
            }
        }
        let default = Self::default();
        default.save();
        default
    }

    pub fn save(&self) {
        let path = get_app_dir().join("config.json");
        if let Ok(content) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, content);
        }
    }
}

pub fn normalize_domain_rule(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host_part, _)) = s.split_once('/') {
        s = host_part.to_string();
    }
    if let Some((host_part, _)) = s.split_once(':') {
        s = host_part.to_string();
    }
    while let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    }
    let s = s.trim_matches('.').trim();
    if s.is_empty() || s.len() > 253 || !s.is_ascii() {
        return None;
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        Some(s.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_preset_effective_configs() {
        let mut cfg = AppConfig::default();
        assert_eq!(cfg.effective_engine_config().desync_mode, DesyncMode::SniSplit);
        assert_eq!(cfg.effective_engine_config().delay_ms, 0);
        assert!(cfg.effective_engine_config().multi_split);
        assert!(cfg.effective_engine_config().auto_tls_frag);
        assert!(!cfg.effective_engine_config().use_badsum);

        cfg.preset = PresetKind::Restricted;
        assert_eq!(cfg.effective_engine_config().desync_mode, DesyncMode::FakeDisorder);
        assert!(cfg.effective_engine_config().multi_split);
        assert!(cfg.effective_engine_config().auto_tls_frag);
        assert!(cfg.effective_engine_config().use_badsum);

        cfg.preset = PresetKind::Custom;
        cfg.desync_mode = DesyncMode::FakeSplit;
        cfg.fake_ttl = 99;
        cfg.clamp_fields();
        assert_eq!(cfg.effective_engine_config().desync_mode, DesyncMode::FakeSplit);
        assert_eq!(cfg.effective_engine_config().fake_ttl, 16);
    }

    #[test]
    fn test_domain_normalization_and_matching() {
        assert_eq!(
            normalize_domain_rule("  HTTPS://*.Example.COM:443/path "),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_domain_rule("   "), None);
        assert_eq!(normalize_domain_rule("bad host!"), None);

        let mut cfg = AppConfig::default();
        cfg.domain_rules = vec!["bank.kr".to_string()];
        cfg.domain_rule_mode = DomainRuleMode::ExcludeListed;
        assert!(!cfg.should_desync_host(Some("bank.kr")));
        assert!(!cfg.should_desync_host(Some("login.bank.kr")));
        assert!(cfg.should_desync_host(Some("notbank.kr")));
        assert!(cfg.should_desync_host(None));

        cfg.domain_rule_mode = DomainRuleMode::IncludeOnly;
        assert!(cfg.should_desync_host(Some("bank.kr")));
        assert!(cfg.should_desync_host(Some("api.bank.kr")));
        assert!(!cfg.should_desync_host(Some("example.com")));
        assert!(!cfg.should_desync_host(None));
    }

    #[test]
    fn test_ui_scale_mode_serde() {
        let s = serde_json::to_string(&UiScaleMode::Scale125).unwrap();
        assert_eq!(s, "\"scale125\"");
        let parsed: UiScaleMode = serde_json::from_str("\"auto\"").unwrap();
        assert_eq!(parsed, UiScaleMode::Auto);
    }

    #[test]
    fn test_dns_mode_serde_and_engine_config() {
        let s = serde_json::to_string(&DnsMode::System).unwrap();
        assert_eq!(s, "\"system\"");
        assert_eq!(serde_json::from_str::<DnsMode>("\"cloudflare\"").unwrap(), DnsMode::Cloudflare);

        let mut cfg = AppConfig::default();
        assert_eq!(cfg.effective_engine_config().dns_mode, DnsMode::Auto);
        assert!(cfg.effective_engine_config().doh_enabled);

        cfg.dns_mode = DnsMode::System;
        assert!(!cfg.effective_engine_config().doh_enabled);
    }

    #[test]
    fn test_auto_check_update_default_and_roundtrip() {
        let legacy: AppConfig = serde_json::from_str(r#"{"preset":"standard"}"#).unwrap();
        assert!(legacy.auto_check_update);

        let mut cfg = AppConfig::default();
        assert!(cfg.auto_check_update);
        cfg.auto_check_update = false;
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: AppConfig = serde_json::from_str(&json).unwrap();
        assert!(!parsed.auto_check_update);
    }
}
