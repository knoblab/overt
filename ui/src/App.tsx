import React, { useEffect, useRef, useState } from 'react';
import {
  appBridge,
  AppSettings,
  defaultSettings,
  SettingsPatch,
  UpdateCheckResult,
} from './bridge';
import { MainView } from './components/MainView';
import { SettingsRoute, SettingsView } from './components/SettingsView';
import { DomainRulesView } from './components/DomainRulesView';
import { AdvancedView } from './components/AdvancedView';
import { DiagnosticsView } from './components/DiagnosticsView';

type ViewRoute = 'main' | SettingsRoute;

export default function App() {
  const [route, setRoute] = useState<ViewRoute>('main');
  const [isRunning, setIsRunning] = useState(false);
  const [isTransitioning, setIsTransitioning] = useState(false);
  const [version, setVersion] = useState('1.0.6');
  const [settings, setSettings] = useState<AppSettings>(defaultSettings);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [settingsError, setSettingsError] = useState<string | null>(null);
  const [isTestingDns, setIsTestingDns] = useState(false);
  const [updateLabel, setUpdateLabel] = useState('Check');
  const [isCheckingUpdate, setIsCheckingUpdate] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateCheckResult | null>(null);
  const [showUpdatePopup, setShowUpdatePopup] = useState(false);
  const [popupBusy, setPopupBusy] = useState(false);
  const [popupError, setPopupError] = useState<string | null>(null);

  const updateTimerRef = useRef<number | null>(null);
  const settingsErrTimerRef = useRef<number | null>(null);
  const dnsTestTimerRef = useRef<number | null>(null);

  const applyThemeDom = (theme: 'light' | 'dark') => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('overt-theme', theme);
    } catch {
      // ignore storage errors
    }
  };

  useEffect(() => {
    let cancelled = false;
    let unlistenStatus: (() => void) | null = null;
    let unlistenSettings: (() => void) | null = null;
    let unlistenAutoDns: (() => void) | null = null;

    appBridge.getInitialState().then((state) => {
      if (cancelled) return;
      setIsRunning(state.isRunning);
      if (state.version) setVersion(state.version);
      if (state.settings) {
        setSettings(state.settings);
        applyThemeDom(state.settings.theme);
      }
      if (state.startupError) {
        setErrorMsg(state.startupError);
      }
      if (state.settings?.autoCheckUpdate) {
        appBridge.checkUpdateAuto().then((res) => {
          if (cancelled) return;
          if (res.result.status === 'update_available') {
            setAvailableUpdate(res.result);
            setUpdateLabel(
              res.result.latestVersion ? `Update ${res.result.latestVersion}` : 'Update',
            );
            if (res.shouldShowPopup) {
              setPopupError(null);
              setShowUpdatePopup(true);
            }
          }
        });
      }
    });

    appBridge
      .onStatusUpdate((status) => {
        if (cancelled) return;
        setIsRunning(status.isRunning);
        setErrorMsg(status.error ?? null);
      })
      .then((unlisten) => {
        if (cancelled) {
          unlisten();
        } else {
          unlistenStatus = unlisten;
        }
      });

    appBridge
      .onSettingsUpdate((next) => {
        if (cancelled) return;
        setSettings(next);
        applyThemeDom(next.theme);
      })
      .then((unlisten) => {
        if (cancelled) {
          unlisten();
        } else {
          unlistenSettings = unlisten;
        }
      });

    appBridge
      .onAutoDnsInfo((info) => {
        if (cancelled) return;
        setIsTestingDns(false);
        if (dnsTestTimerRef.current !== null) {
          window.clearTimeout(dnsTestTimerRef.current);
          dnsTestTimerRef.current = null;
        }
        setSettings((prev) => ({ ...prev, autoDnsInfo: info }));
      })
      .then((unlisten) => {
        if (cancelled) {
          unlisten();
        } else {
          unlistenAutoDns = unlisten;
        }
      });

    return () => {
      cancelled = true;
      if (unlistenStatus) unlistenStatus();
      if (unlistenSettings) unlistenSettings();
      if (unlistenAutoDns) unlistenAutoDns();
      if (updateTimerRef.current !== null) {
        window.clearTimeout(updateTimerRef.current);
      }
      if (settingsErrTimerRef.current !== null) {
        window.clearTimeout(settingsErrTimerRef.current);
      }
      if (dnsTestTimerRef.current !== null) {
        window.clearTimeout(dnsTestTimerRef.current);
      }
    };
  }, []);

  const handleHeaderMouseDown = async (e: React.MouseEvent) => {
    if (e.button === 0) {
      await appBridge.startDragging();
    }
  };

  const handleToggle = async () => {
    if (isTransitioning) return;
    setIsTransitioning(true);
    setErrorMsg(null);
    try {
      const status = await appBridge.toggleService();
      setIsRunning(status.isRunning);
      if (status.error) setErrorMsg(status.error);
    } finally {
      setIsTransitioning(false);
    }
  };

  const handlePatchSettings = async (patch: SettingsPatch) => {
    const prev = settings;
    const optimistic = { ...settings, ...patch };
    setSettings(optimistic);
    setSettingsError(null);
    if (patch.theme) {
      applyThemeDom(patch.theme);
    }
    if (patch.dnsMode === 'auto') {
      setIsTestingDns(true);
      if (dnsTestTimerRef.current !== null) {
        window.clearTimeout(dnsTestTimerRef.current);
      }
      dnsTestTimerRef.current = window.setTimeout(() => {
        setIsTestingDns(false);
        dnsTestTimerRef.current = null;
      }, 4000);
    } else if (patch.dnsMode) {
      setIsTestingDns(false);
    }
    try {
      const saved = await appBridge.updateSettings(patch);
      setSettings(saved);
      applyThemeDom(saved.theme);
    } catch (e) {
      setSettings(prev);
      applyThemeDom(prev.theme);
      const msg = String(e);
      setErrorMsg(msg);
      setSettingsError(msg);
      if (settingsErrTimerRef.current !== null) {
        window.clearTimeout(settingsErrTimerRef.current);
      }
      settingsErrTimerRef.current = window.setTimeout(() => {
        setSettingsError(null);
        settingsErrTimerRef.current = null;
      }, 4000);
    }
  };

  const handleDismissPopup = () => {
    if (popupBusy) return;
    setShowUpdatePopup(false);
    setPopupError(null);
    appBridge.dismissUpdatePopup(availableUpdate?.latestVersion);
  };

  const handleInstallFromPopup = async () => {
    if (popupBusy || !availableUpdate) return;
    setPopupBusy(true);
    setPopupError(null);
    setUpdateLabel('Downloading...');
    try {
      const res = await appBridge.installUpdate(
        availableUpdate.setupUrl,
        availableUpdate.setupName,
        availableUpdate.releaseUrl,
      );
      if (res === 'opened_browser') {
        setPopupBusy(false);
        setShowUpdatePopup(false);
        setUpdateLabel('Opened');
      } else {
        setUpdateLabel('Launching...');
      }
    } catch (e) {
      setPopupBusy(false);
      setPopupError(String(e));
      setUpdateLabel(
        availableUpdate.latestVersion ? `Update ${availableUpdate.latestVersion}` : 'Update',
      );
    }
  };

  const handleCheckUpdate = async () => {
    if (isCheckingUpdate) return;
    if (updateTimerRef.current !== null) {
      window.clearTimeout(updateTimerRef.current);
      updateTimerRef.current = null;
    }

    // If an update was already found, clicking the button downloads & launches Setup directly
    if (availableUpdate && availableUpdate.status === 'update_available') {
      setIsCheckingUpdate(true);
      setUpdateLabel('Downloading...');
      try {
        const res = await appBridge.installUpdate(
          availableUpdate.setupUrl,
          availableUpdate.setupName,
          availableUpdate.releaseUrl,
        );
        if (res === 'opened_browser') {
          setUpdateLabel('Opened');
          setIsCheckingUpdate(false);
        } else {
          setUpdateLabel('Launching...');
        }
      } catch (e) {
        setIsCheckingUpdate(false);
        setUpdateLabel('Failed');
        setSettingsError(String(e));
        updateTimerRef.current = window.setTimeout(() => {
          setUpdateLabel(
            availableUpdate.latestVersion ? `Update ${availableUpdate.latestVersion}` : 'Update',
          );
          updateTimerRef.current = null;
        }, 2500);
      }
      return;
    }

    setIsCheckingUpdate(true);
    setUpdateLabel('Checking...');
    try {
      const res = await appBridge.checkUpdate();
      if (res.status === 'up_to_date') {
        setAvailableUpdate(null);
        setUpdateLabel('Up to date');
        updateTimerRef.current = window.setTimeout(() => {
          setUpdateLabel('Check');
          updateTimerRef.current = null;
        }, 2500);
      } else if (res.status === 'update_available') {
        setAvailableUpdate(res);
        setUpdateLabel(res.latestVersion ? `Update ${res.latestVersion}` : 'Update');
      } else {
        setAvailableUpdate(null);
        setUpdateLabel('Failed');
        updateTimerRef.current = window.setTimeout(() => {
          setUpdateLabel('Check');
          updateTimerRef.current = null;
        }, 2500);
      }
    } finally {
      setIsCheckingUpdate(false);
    }
  };

  return (
    <div className="ov-window">
      {route === 'main' && (
        <MainView
          isRunning={isRunning}
          isTransitioning={isTransitioning}
          theme={settings.theme}
          errorMsg={errorMsg}
          onToggle={handleToggle}
          onOpenSettings={() => setRoute('settings')}
          onHeaderMouseDown={handleHeaderMouseDown}
        />
      )}

      {route === 'settings' && (
        <SettingsView
          settings={settings}
          version={version}
          settingsError={settingsError}
          isTestingDns={isTestingDns}
          updateStatusText={updateLabel}
          hasAvailableUpdate={availableUpdate?.status === 'update_available'}
          isCheckingUpdate={isCheckingUpdate}
          onPatch={handlePatchSettings}
          onNavigate={(r) => setRoute(r)}
          onBack={() => setRoute('main')}
          onCheckUpdate={handleCheckUpdate}
          onOpenSupport={() => appBridge.openSupport()}
          onQuit={() => appBridge.quitApp()}
          onHeaderMouseDown={handleHeaderMouseDown}
        />
      )}

      {route === 'domain_rules' && (
        <DomainRulesView
          settings={settings}
          onPatch={handlePatchSettings}
          onBack={() => setRoute('settings')}
          onHeaderMouseDown={handleHeaderMouseDown}
        />
      )}

      {route === 'advanced' && (
        <AdvancedView
          settings={settings}
          onPatch={handlePatchSettings}
          onBack={() => setRoute('settings')}
          onHeaderMouseDown={handleHeaderMouseDown}
        />
      )}

      {route === 'diagnostics' && (
        <DiagnosticsView
          settings={settings}
          version={version}
          onPatch={handlePatchSettings}
          onBack={() => setRoute('settings')}
          onHeaderMouseDown={handleHeaderMouseDown}
        />
      )}

      {showUpdatePopup && availableUpdate?.status === 'update_available' && (
        <div className="ov-modal-backdrop" onClick={handleDismissPopup}>
          <div
            className="ov-modal-card"
            role="dialog"
            aria-modal="true"
            aria-labelledby="ov-update-modal-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div id="ov-update-modal-title" className="ov-modal-title">
              Update available
            </div>
            <div className="ov-modal-versions">
              <span>v{version}</span>
              <span className="ov-modal-arrow">&rarr;</span>
              <span className="ov-modal-ver-new">
                {availableUpdate.latestVersion ?? 'latest'}
              </span>
            </div>
            <div className="ov-modal-desc">
              A new version of overt is ready to install.
            </div>
            {popupError && (
              <div className="ov-modal-error" title={popupError}>
                {popupError}
              </div>
            )}
            <div className="ov-modal-actions">
              <button
                type="button"
                className="ov-pill-btn"
                disabled={popupBusy}
                onClick={handleDismissPopup}
              >
                Later
              </button>
              <button
                type="button"
                className="ov-pill-btn is-primary"
                disabled={popupBusy}
                onClick={handleInstallFromPopup}
              >
                {popupBusy ? updateLabel : 'Update now'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
