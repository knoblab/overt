import React from 'react';
import { Settings } from 'lucide-react';
import symbolLight from '../assets/symbol-light.svg';
import symbolDark from '../assets/symbol-dark.svg';
import { ThemeMode } from '../bridge';

interface MainViewProps {
  isRunning: boolean;
  isTransitioning: boolean;
  theme: ThemeMode;
  errorMsg: string | null;
  onToggle: () => void;
  onOpenSettings: () => void;
  onHeaderMouseDown: (e: React.MouseEvent) => void;
}

export function MainView({
  isRunning,
  isTransitioning,
  theme,
  errorMsg,
  onToggle,
  onOpenSettings,
  onHeaderMouseDown,
}: MainViewProps) {
  const symbolSrc = theme === 'dark' ? symbolDark : symbolLight;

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
          aria-label="Settings"
          onMouseDown={(e) => e.stopPropagation()}
          onClick={onOpenSettings}
        >
          <Settings size={16} strokeWidth={1.75} />
        </button>
      </div>

      <div className="ov-main-body">
        <button
          type="button"
          className="ov-toggle-btn"
          aria-label={isRunning ? 'Disable overt' : 'Enable overt'}
          onClick={onToggle}
          disabled={isTransitioning}
        >
          <svg
            className={`ov-toggle-svg ${isRunning ? 'is-on' : 'is-off'}`}
            width="64"
            height="64"
            viewBox="0 0 64 64"
            fill="none"
            aria-hidden="true"
          >
            <circle className="ov-ring-o" cx="32" cy="32" r="21.5" strokeWidth="5" />
            <path
              className="ov-ring-c"
              d="M46.75 57.5477C42.2652 60.137 37.1778 61.5001 31.9992 61.5C26.8206 61.4999 21.7333 60.1365 17.2487 57.547C12.764 54.9575 9.04005 51.233 6.4511 46.748C3.86215 42.263 2.49946 37.1755 2.5 31.9969C2.50054 26.8183 3.86429 21.7311 6.45417 17.2467C9.04404 12.7622 12.7688 9.03855 17.254 6.44995C21.7392 3.86136 26.8268 2.49906 32.0054 2.5C37.184 2.50094 42.2711 3.86509 46.7553 6.45532"
              strokeWidth="5"
              pathLength={100}
            />
          </svg>
        </button>
        <div className={`ov-status-label ${isRunning ? 'is-on' : ''}`}>
          {isRunning ? 'ON' : 'OFF'}
        </div>
        {errorMsg && <div className="ov-main-error" title={errorMsg}>{errorMsg}</div>}
      </div>
    </>
  );
}
