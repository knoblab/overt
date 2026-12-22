import React, { useEffect, useState } from 'react';
import { ArrowLeft } from 'lucide-react';
import symbolLight from '../assets/symbol-light.svg';
import symbolDark from '../assets/symbol-dark.svg';
import { appBridge, AppSettings, DiagnosticsInfo, SettingsPatch } from '../bridge';

interface DiagnosticsViewProps {
  settings: AppSettings;
  version: string;
  onPatch: (patch: SettingsPatch) => void;
  onBack: () => void;
  onHeaderMouseDown: (e: React.MouseEvent) => void;
}

export function DiagnosticsView({
  settings,
  version,
  onPatch,
  onBack,
  onHeaderMouseDown,
}: DiagnosticsViewProps) {
  const [diag, setDiag] = useState<DiagnosticsInfo | null>(null);
  const [proxyResetText, setProxyResetText] = useState('Reset Proxy');
  const [autoFragResetText, setAutoFragResetText] = useState('Reset');
  const symbolSrc = settings.theme === 'dark' ? symbolDark : symbolLight;

  useEffect(() => {
    let active = true;
    const load = () => {
      appBridge
        .getDiagnostics()
        .then((d) => {
          if (active) setDiag(d);
        })
        .catch(() => {});
    };
    load();
    const id = window.setInterval(load, 3000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, []);

  const driverSummary = diag
    ? diag.driverServiceRunning
      ? 'Running'
      : diag.driverServiceRegistered
        ? 'Registered'
        : diag.driverSysPresent
          ? 'File ready'
          : 'Missing'
    : '...';

  const handleResetProxy = async () => {
    try {
      await appBridge.resetSystemProxy();
      setProxyResetText('Restored');
      window.setTimeout(() => setProxyResetText('Reset Proxy'), 1800);
    } catch {
      setProxyResetText('Failed');
    }
  };

  const handleResetAutoFrag = async () => {
    try {
      await appBridge.resetAutoFrag();
      setAutoFragResetText('Cleared');
      const d = await appBridge.getDiagnostics();
      setDiag(d);
      window.setTimeout(() => setAutoFragResetText('Reset'), 1800);
    } catch {
      setAutoFragResetText('Failed');
    }
  };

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
          aria-label="Back to Settings"
          onMouseDown={(e) => e.stopPropagation()}
          onClick={onBack}
        >
          <ArrowLeft size={16} strokeWidth={1.75} />
        </button>
      </div>

      <div className="ov-scroll-body">
        <div className="ov-sub-header">
          <span className="ov-section-title">Diagnostics &amp; About</span>
          <span className="ov-sub-subtitle">v{version} · AGPL-3.0</span>
        </div>

        <div className="ov-stat-grid">
          <div className="ov-stat-card">
            <span className="ov-stat-k">WinDivert Driver</span>
            <span className="ov-stat-v">{driverSummary}</span>
          </div>
          <div className="ov-stat-card">
            <span className="ov-stat-k">Desynced Handshakes</span>
            <span className="ov-stat-v">{diag ? diag.packetsDesynced : 0}</span>
          </div>
          <div className="ov-stat-card">
            <span className="ov-stat-k">QUIC Blocked</span>
            <span className="ov-stat-v">{diag ? diag.quicBlocked : 0}</span>
          </div>
          <div className="ov-stat-card">
            <span className="ov-stat-k">DoH Resolved</span>
            <span className="ov-stat-v">{diag ? diag.dohResolved : 0}</span>
          </div>
        </div>

        <div className="ov-row">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            <span className="ov-row-label">Auto-Frag Learned</span>
            <span className="ov-sub-subtitle">
              {diag ? `${diag.autoFragDomains} domains · ${diag.autoFragIps} IPs` : '0 domains · 0 IPs'}
            </span>
          </div>
          <button type="button" className="ov-pill-btn" onClick={handleResetAutoFrag}>
            {autoFragResetText}
          </button>
        </div>

        <div className="ov-row">
          <span className="ov-row-label">Verbose logs</span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.debugLogs}
            className={`ov-switch ${settings.debugLogs ? 'is-on' : ''}`}
            onClick={() => onPatch({ debugLogs: !settings.debugLogs })}
          >
            <span className="ov-switch-thumb" />
          </button>
        </div>

        <div className="ov-actions-grid">
          <button type="button" className="ov-pill-btn" onClick={() => appBridge.openLogFile()}>
            Open Log
          </button>
          <button type="button" className="ov-pill-btn" onClick={() => appBridge.openDataDir()}>
            Data Folder
          </button>
          <button type="button" className="ov-pill-btn" onClick={handleResetProxy}>
            {proxyResetText}
          </button>
          <button type="button" className="ov-pill-btn" onClick={() => appBridge.openGithub()}>
            GitHub
          </button>
        </div>
      </div>
    </>
  );
}
