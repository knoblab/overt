import React, { useRef } from 'react';
import { ArrowLeft, ChevronRight, Coffee, ExternalLink, Moon, Sun } from 'lucide-react';
import symbolLight from '../assets/symbol-light.svg';
import symbolDark from '../assets/symbol-dark.svg';
import { AppSettings, DnsMode, PresetKind, SettingsPatch, UiScaleMode } from '../bridge';
import { useSlidingIndicator } from './SlidingIndicator';

export type SettingsRoute = 'settings' | 'domain_rules' | 'advanced' | 'diagnostics';

interface SettingsViewProps {
  settings: AppSettings;
  version: string;
  settingsError?: string | null;
  isTestingDns?: boolean;
  updateStatusText: string;
  hasAvailableUpdate?: boolean;
  isCheckingUpdate: boolean;
  onPatch: (patch: SettingsPatch) => void;
  onNavigate: (route: SettingsRoute) => void;
  onBack: () => void;
  onCheckUpdate: () => void;
  onOpenSupport: () => void;
  onQuit: () => void;
  onHeaderMouseDown: (e: React.MouseEvent) => void;
}

export function SettingsView({
  settings,
  version,
  settingsError,
  isTestingDns,
  updateStatusText,
  hasAvailableUpdate,
  isCheckingUpdate,
  onPatch,
  onNavigate,
  onBack,
  onCheckUpdate,
  onOpenSupport,
  onQuit,
  onHeaderMouseDown,
}: SettingsViewProps) {
  const symbolSrc = settings.theme === 'dark' ? symbolDark : symbolLight;
  const presets: { key: PresetKind; label: string }[] = [
    { key: 'standard', label: 'Standard' },
    { key: 'restricted', label: 'Restricted' },
    { key: 'custom', label: 'Custom' },
  ];
  const dnsOptions: { key: DnsMode; label: string }[] = [
    { key: 'system', label: 'Off' },
    { key: 'auto', label: 'Auto' },
    { key: 'google', label: 'Google' },
    { key: 'cloudflare', label: 'CF' },
  ];
  const scales: { key: UiScaleMode; label: string }[] = [
    { key: 'auto', label: 'Auto' },
    { key: 'scale100', label: '100%' },
    { key: 'scale125', label: '125%' },
    { key: 'scale150', label: '150%' },
  ];

  const presetRef = useRef<HTMLDivElement>(null);
  const dnsRef = useRef<HTMLDivElement>(null);
  const themeRef = useRef<HTMLDivElement>(null);
  const scaleRef = useRef<HTMLDivElement>(null);

  const presetSlide = useSlidingIndicator(presetRef, settings.preset);
  const dnsSlide = useSlidingIndicator(dnsRef, settings.dnsMode);
  const themeSlide = useSlidingIndicator(themeRef, settings.theme);
  const scaleSlide = useSlidingIndicator(scaleRef, settings.uiScale);

  return (
    <>
      <div className="ov-header" onMouseDown={onHeaderMouseDown}>
        <div className="ov-lockup">
          <img className="ov-lockup-symbol" src={symbolSrc} alt="" />
          <span className="ov-wordmark">overt</span>
        </div>
        <button
          type="button"
          className="ov-icon-btn"
          aria-label="Back"
          onMouseDown={(e) => e.stopPropagation()}
          onClick={onBack}
        >
          <ArrowLeft size={16} strokeWidth={1.75} />
        </button>
      </div>

      <div className="ov-scroll-body">
        {settingsError && (
          <div className="ov-inline-error" title={settingsError}>
            {settingsError}
          </div>
        )}
        {/* Group 1: Preset, Domain Rules, Advanced (Custom only) */}
        <div className="ov-group">
          <div className="ov-preset-block">
            <div className="ov-preset-header">
              <span className="ov-section-title">Preset</span>
              <span className="ov-preset-desc">
                Choose a preconfigured rule set for your network.
              </span>
            </div>
            <div ref={presetRef} className="ov-segmented" role="tablist" aria-label="Preset">
              {presetSlide.ready && (
                <span
                  className={`ov-slide-thumb ${presetSlide.animate ? 'is-animated' : ''}`}
                  style={{
                    width: presetSlide.width,
                    transform: `translateX(${presetSlide.left}px)`,
                  }}
                />
              )}
              {presets.map((p) => (
                <button
                  key={p.key}
                  type="button"
                  role="tab"
                  aria-selected={settings.preset === p.key}
                  data-active={settings.preset === p.key ? 'true' : 'false'}
                  className={`ov-seg-btn ${settings.preset === p.key ? 'is-active' : ''}`}
                  onClick={() => onPatch({ preset: p.key })}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div className="ov-row">
            <span className="ov-row-label">DNS</span>
            <div ref={dnsRef} className="ov-scale-pill" role="group" aria-label="DNS mode">
              {dnsSlide.ready && (
                <span
                  className={`ov-slide-thumb is-pill ${dnsSlide.animate ? 'is-animated' : ''}`}
                  style={{
                    width: dnsSlide.width,
                    transform: `translateX(${dnsSlide.left}px)`,
                  }}
                />
              )}
              {dnsOptions.map((d) => (
                <button
                  key={d.key}
                  type="button"
                  data-active={settings.dnsMode === d.key ? 'true' : 'false'}
                  className={`ov-scale-slot ${settings.dnsMode === d.key ? 'is-active' : ''}`}
                  onClick={() => onPatch({ dnsMode: d.key })}
                >
                  {d.label}
                </button>
              ))}
            </div>
          </div>
          {settings.dnsMode === 'auto' && (
            <div className="ov-dns-caption">
              {isTestingDns
                ? 'Testing DoH servers...'
                : settings.autoDnsInfo
                  ? `Best: ${settings.autoDnsInfo}`
                  : 'Auto-selects fastest DoH server'}
            </div>
          )}

          <button
            type="button"
            className="ov-row ov-row-btn"
            onClick={() => onNavigate('domain_rules')}
          >
            <span className="ov-row-label">Domain Rules</span>
            <span className="ov-row-right">
              <span className="ov-badge">
                {settings.domainRuleMode === 'exclude_listed' ? 'Exclude' : 'Only'}{' '}
                {settings.domainRules.length}
              </span>
              <ChevronRight size={14} />
            </span>
          </button>

          {settings.preset === 'custom' && (
            <button
              type="button"
              className="ov-row ov-row-btn"
              onClick={() => onNavigate('advanced')}
            >
              <span className="ov-row-label">Advanced</span>
              <span className="ov-row-right">
                <span className="ov-badge">{settings.desyncMode.replace('_', ' ')}</span>
                <ChevronRight size={14} />
              </span>
            </button>
          )}
        </div>

        <div className="ov-divider" />

        {/* Group 2: Launch at startup, Enable on launch, Theme */}
        <div className="ov-group">
          <div className="ov-row">
            <span className="ov-row-label">Launch at startup</span>
            <button
              type="button"
              role="switch"
              aria-checked={settings.launchAtStartup}
              className={`ov-switch ${settings.launchAtStartup ? 'is-on' : ''}`}
              onClick={() => onPatch({ launchAtStartup: !settings.launchAtStartup })}
            >
              <span className="ov-switch-thumb" />
            </button>
          </div>

          <div className="ov-row">
            <span className="ov-row-label">Enable on launch</span>
            <button
              type="button"
              role="switch"
              aria-checked={settings.enableOnLaunch}
              className={`ov-switch ${settings.enableOnLaunch ? 'is-on' : ''}`}
              onClick={() => onPatch({ enableOnLaunch: !settings.enableOnLaunch })}
            >
              <span className="ov-switch-thumb" />
            </button>
          </div>

          <div className="ov-row">
            <span className="ov-row-label">Theme</span>
            <div ref={themeRef} className="ov-theme-pill" role="group" aria-label="Theme">
              {themeSlide.ready && (
                <span
                  className={`ov-slide-thumb is-pill ${themeSlide.animate ? 'is-animated' : ''}`}
                  style={{
                    width: themeSlide.width,
                    transform: `translateX(${themeSlide.left}px)`,
                  }}
                />
              )}
              <button
                type="button"
                aria-label="Light theme"
                data-active={settings.theme === 'light' ? 'true' : 'false'}
                className={`ov-theme-slot ${settings.theme === 'light' ? 'is-active' : ''}`}
                onClick={() => onPatch({ theme: 'light' })}
              >
                <Sun size={12} strokeWidth={1.8} />
              </button>
              <button
                type="button"
                aria-label="Dark theme"
                data-active={settings.theme === 'dark' ? 'true' : 'false'}
                className={`ov-theme-slot ${settings.theme === 'dark' ? 'is-active' : ''}`}
                onClick={() => onPatch({ theme: 'dark' })}
              >
                <Moon size={12} strokeWidth={1.8} />
              </button>
            </div>
          </div>

          <div className="ov-row">
            <span className="ov-row-label">Scale</span>
            <div ref={scaleRef} className="ov-scale-pill" role="group" aria-label="Display scale">
              {scaleSlide.ready && (
                <span
                  className={`ov-slide-thumb is-pill ${scaleSlide.animate ? 'is-animated' : ''}`}
                  style={{
                    width: scaleSlide.width,
                    transform: `translateX(${scaleSlide.left}px)`,
                  }}
                />
              )}
              {scales.map((sc) => (
                <button
                  key={sc.key}
                  type="button"
                  data-active={settings.uiScale === sc.key ? 'true' : 'false'}
                  className={`ov-scale-slot ${settings.uiScale === sc.key ? 'is-active' : ''}`}
                  onClick={() => onPatch({ uiScale: sc.key })}
                >
                  {sc.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="ov-divider" />

        {/* Group 3: Check Update, Diagnostics & About, Quit overt */}
        <div className="ov-group">
          <div className="ov-row">
            <span className="ov-row-label ov-update-label-wrap">
              <span>{hasAvailableUpdate ? 'Update Available' : 'Check Update'}</span>
              <span className="ov-version-tag">v{version}</span>
            </span>
            <button
              type="button"
              className="ov-pill-btn"
              style={
                hasAvailableUpdate
                  ? {
                      background: 'var(--ov-accent)',
                      color: '#fff',
                      borderColor: 'var(--ov-accent)',
                    }
                  : undefined
              }
              disabled={isCheckingUpdate}
              onClick={onCheckUpdate}
            >
              {updateStatusText}
            </button>
          </div>

          <div className="ov-row">
            <span className="ov-row-label">Update popup on open</span>
            <button
              type="button"
              role="switch"
              aria-checked={settings.autoCheckUpdate}
              className={`ov-switch ${settings.autoCheckUpdate ? 'is-on' : ''}`}
              onClick={() => onPatch({ autoCheckUpdate: !settings.autoCheckUpdate })}
            >
              <span className="ov-switch-thumb" />
            </button>
          </div>

          <button
            type="button"
            className="ov-row ov-row-btn"
            onClick={() => onNavigate('diagnostics')}
          >
            <span className="ov-row-label">Diagnostics &amp; About</span>
            <span className="ov-row-right">
              <ChevronRight size={14} />
            </span>
          </button>

          <button type="button" className="ov-row ov-row-btn ov-row-quit" onClick={onQuit}>
            <span className="ov-row-label" style={{ color: 'inherit' }}>
              Quit overt
            </span>
          </button>
        </div>

        <div className="ov-divider" />

        <div className="ov-group">
          <button
            type="button"
            className="ov-row ov-row-btn ov-support-btn"
            onClick={onOpenSupport}
          >
            <span className="ov-support-left">
              <Coffee size={13} strokeWidth={1.8} />
              <span>Buy me a coffee</span>
            </span>
            <ExternalLink size={12} strokeWidth={1.75} className="ov-support-ext" />
          </button>
        </div>
      </div>
    </>
  );
}
