import { invoke } from '@tauri-apps/api/core';
import { listen, UnlistenFn } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';

export type PresetKind = 'standard' | 'restricted' | 'custom';
export type DesyncMode = 'fake_disorder' | 'sni_split' | 'header_split' | 'disorder' | 'fake_split';
export type DomainRuleMode = 'exclude_listed' | 'include_only';
export type ThemeMode = 'light' | 'dark';
export type UiScaleMode = 'auto' | 'scale100' | 'scale125' | 'scale150';
export type DnsMode = 'system' | 'auto' | 'google' | 'cloudflare';

export interface AppSettings {
  preset: PresetKind;
  desyncMode: DesyncMode;
  splitPos: number;
  delayMs: number;
  fakeTtl: number;
  blockQuic: boolean;
  dnsMode: DnsMode;
  autoDnsInfo?: string | null;
  dohEnabled: boolean;
  domainRuleMode: DomainRuleMode;
  domainRules: string[];
  launchAtStartup: boolean;
  enableOnLaunch: boolean;
  theme: ThemeMode;
  uiScale: UiScaleMode;
  debugLogs: boolean;
  autoCheckUpdate: boolean;
}

export type SettingsPatch = Partial<AppSettings>;

export interface InitialState {
  isRunning: boolean;
  version: string;
  settings: AppSettings;
  startupError?: string | null;
}

export interface StatusPayload {
  isRunning: boolean;
  error?: string | null;
}

export interface DiagnosticsInfo {
  version: string;
  isRunning: boolean;
  activePreset: PresetKind;
  driverDllPresent: boolean;
  driverSysPresent: boolean;
  driverServiceRegistered: boolean;
  driverServiceRunning: boolean;
  packetsDesynced: number;
  quicBlocked: number;
  dohResolved: number;
  autoFragDomains: number;
  autoFragIps: number;
  debugLogs: boolean;
  dataDir: string;
}

export interface UpdateCheckResult {
  status: 'up_to_date' | 'update_available' | 'error';
  latestVersion?: string | null;
  releaseUrl?: string | null;
  setupUrl?: string | null;
  setupName?: string | null;
}

export interface AutoUpdateCheckResponse {
  result: UpdateCheckResult;
  shouldShowPopup: boolean;
}

export const defaultSettings: AppSettings = {
  preset: 'standard',
  desyncMode: 'fake_disorder',
  splitPos: 2,
  delayMs: 0,
  fakeTtl: 0,
  blockQuic: true,
  dnsMode: 'auto',
  autoDnsInfo: null,
  dohEnabled: true,
  domainRuleMode: 'exclude_listed',
  domainRules: [],
  launchAtStartup: true,
  enableOnLaunch: true,
  theme: 'light',
  uiScale: 'auto',
  debugLogs: false,
  autoCheckUpdate: true,
};

export const appBridge = {
  startDragging: async () => {
    try {
      await getCurrentWindow().startDragging();
    } catch (e) {
      console.warn('startDragging failed:', e);
    }
  },

  toggleService: async (): Promise<StatusPayload> => {
    try {
      return await invoke<StatusPayload>('toggle_service');
    } catch (e) {
      return { isRunning: false, error: String(e) };
    }
  },

  getInitialState: async (): Promise<InitialState> => {
    try {
      return await invoke<InitialState>('get_initial_state');
    } catch (e) {
      console.warn('get_initial_state fallback:', e);
      return {
        isRunning: false,
        version: '1.0.6',
        settings: defaultSettings,
        startupError: null,
      };
    }
  },

  updateSettings: async (patch: SettingsPatch): Promise<AppSettings> => {
    return await invoke<AppSettings>('update_settings', { patch });
  },

  getDiagnostics: async (): Promise<DiagnosticsInfo> => {
    return await invoke<DiagnosticsInfo>('get_diagnostics');
  },

  openLogFile: async () => {
    await invoke('open_log_file');
  },

  openDataDir: async () => {
    await invoke('open_data_dir');
  },

  resetSystemProxy: async () => {
    await invoke('reset_system_proxy');
  },

  resetAutoFrag: async () => {
    await invoke('reset_auto_frag');
  },

  openGithub: async () => {
    await invoke('open_github');
  },

  openSupport: async () => {
    await invoke('open_support');
  },

  checkUpdate: async (): Promise<UpdateCheckResult> => {
    try {
      return await invoke<UpdateCheckResult>('check_update');
    } catch {
      return { status: 'error', latestVersion: null };
    }
  },

  checkUpdateAuto: async (): Promise<AutoUpdateCheckResponse> => {
    try {
      return await invoke<AutoUpdateCheckResponse>('check_update_auto');
    } catch {
      return {
        result: { status: 'error', latestVersion: null },
        shouldShowPopup: false,
      };
    }
  },

  dismissUpdatePopup: async (latestVersion?: string | null): Promise<void> => {
    try {
      await invoke('dismiss_update_popup', { latestVersion: latestVersion ?? null });
    } catch {
      // ignore dismiss errors
    }
  },

  installUpdate: async (
    setupUrl?: string | null,
    setupName?: string | null,
    releaseUrl?: string | null,
  ): Promise<string> => {
    return await invoke<string>('install_update', {
      setupUrl: setupUrl ?? null,
      setupName: setupName ?? null,
      releaseUrl: releaseUrl ?? null,
    });
  },

  quitApp: async () => {
    await invoke('quit_app');
  },

  onStatusUpdate: (callback: (status: StatusPayload) => void): Promise<UnlistenFn> => {
    return listen<StatusPayload>('status-update', (event) => {
      callback(event.payload);
    });
  },

  onSettingsUpdate: (callback: (settings: AppSettings) => void): Promise<UnlistenFn> => {
    return listen<AppSettings>('settings-update', (event) => {
      callback(event.payload);
    });
  },

  onAutoDnsInfo: (callback: (info: string | null) => void): Promise<UnlistenFn> => {
    return listen<string | null>('auto-dns-info', (event) => {
      callback(event.payload);
    });
  },
};
