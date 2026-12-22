import React, { useEffect, useRef, useState } from 'react';
import { ArrowLeft } from 'lucide-react';
import symbolLight from '../assets/symbol-light.svg';
import symbolDark from '../assets/symbol-dark.svg';
import { AppSettings, DesyncMode, SettingsPatch } from '../bridge';
import { useSlidingIndicator } from './SlidingIndicator';

interface AdvancedViewProps {
  settings: AppSettings;
  onPatch: (patch: SettingsPatch) => void;
  onBack: () => void;
  onHeaderMouseDown: (e: React.MouseEvent) => void;
}

export function AdvancedView({
  settings,
  onPatch,
  onBack,
  onHeaderMouseDown,
}: AdvancedViewProps) {
  const symbolSrc = settings.theme === 'dark' ? symbolDark : symbolLight;
  const modes: { key: DesyncMode; label: string }[] = [
    { key: 'fake_disorder', label: 'Fake+Dis' },
    { key: 'disorder', label: 'Disorder' },
    { key: 'sni_split', label: 'SNI' },
    { key: 'header_split', label: 'Header' },
    { key: 'fake_split', label: 'Fake' },
  ];

  const [delayMs, setDelayMs] = useState(settings.delayMs);
  const [splitPos, setSplitPos] = useState(settings.splitPos);
  const [fakeTtl, setFakeTtl] = useState(settings.fakeTtl);
  const modeRef = useRef<HTMLDivElement>(null);
  const modeSlide = useSlidingIndicator(modeRef, settings.desyncMode);

  const pendingPatchRef = useRef<SettingsPatch>({});
  const debounceTimerRef = useRef<number | null>(null);
  const onPatchRef = useRef(onPatch);
  onPatchRef.current = onPatch;

  useEffect(() => {
    setDelayMs(settings.delayMs);
    setSplitPos(settings.splitPos);
    setFakeTtl(settings.fakeTtl);
  }, [settings.delayMs, settings.splitPos, settings.fakeTtl]);

  const flushPending = () => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    const pending = pendingPatchRef.current;
    if (Object.keys(pending).length > 0) {
      pendingPatchRef.current = {};
      onPatchRef.current(pending);
    }
  };

  useEffect(() => {
    return () => {
      flushPending();
    };
  }, []);

  const scheduleStepperPatch = (patch: SettingsPatch) => {
    pendingPatchRef.current = { ...pendingPatchRef.current, ...patch };
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      const pending = pendingPatchRef.current;
      pendingPatchRef.current = {};
      if (Object.keys(pending).length > 0) {
        onPatchRef.current(pending);
      }
    }, 350);
  };

  const handleBack = () => {
    flushPending();
    onBack();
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
          onClick={handleBack}
        >
          <ArrowLeft size={16} strokeWidth={1.75} />
        </button>
      </div>

      <div className="ov-scroll-body">
        <div className="ov-sub-header">
          <span className="ov-section-title">Advanced</span>
          <span className="ov-sub-subtitle">Custom Preset Engine</span>
        </div>

        <div style={{ padding: '0 12px 8px' }}>
          <div ref={modeRef} className="ov-segmented cols-5">
            {modeSlide.ready && (
              <span
                className={`ov-slide-thumb ${modeSlide.animate ? 'is-animated' : ''}`}
                style={{
                  width: modeSlide.width,
                  transform: `translateX(${modeSlide.left}px)`,
                }}
              />
            )}
            {modes.map((m) => (
              <button
                key={m.key}
                type="button"
                data-active={settings.desyncMode === m.key ? 'true' : 'false'}
                className={`ov-seg-btn ${settings.desyncMode === m.key ? 'is-active' : ''}`}
                onClick={() => onPatch({ desyncMode: m.key })}
              >
                {m.label}
              </button>
            ))}
          </div>
        </div>

        <div className="ov-row">
          <span className="ov-row-label">Split Delay</span>
          <div className="ov-stepper">
            <button
              type="button"
              className="ov-step-btn"
              onClick={() => {
                const next = Math.max(0, delayMs - 1);
                setDelayMs(next);
                scheduleStepperPatch({ delayMs: next });
              }}
            >
              -
            </button>
            <span className="ov-step-val">{delayMs} ms</span>
            <button
              type="button"
              className="ov-step-btn"
              onClick={() => {
                const next = Math.min(50, delayMs + 1);
                setDelayMs(next);
                scheduleStepperPatch({ delayMs: next });
              }}
            >
              +
            </button>
          </div>
        </div>

        {settings.desyncMode === 'header_split' && (
          <div className="ov-row">
            <span className="ov-row-label">Header Split Offset</span>
            <div className="ov-stepper">
              <button
                type="button"
                className="ov-step-btn"
                onClick={() => {
                  const next = Math.max(1, splitPos - 1);
                  setSplitPos(next);
                  scheduleStepperPatch({ splitPos: next });
                }}
              >
                -
              </button>
              <span className="ov-step-val">{splitPos} B</span>
              <button
                type="button"
                className="ov-step-btn"
                onClick={() => {
                  const next = Math.min(5, splitPos + 1);
                  setSplitPos(next);
                  scheduleStepperPatch({ splitPos: next });
                }}
              >
                +
              </button>
            </div>
          </div>
        )}

        {(settings.desyncMode === 'fake_split' || settings.desyncMode === 'fake_disorder') && (
          <div className="ov-row">
            <span className="ov-row-label">Fake Packet TTL</span>
            <div className="ov-stepper">
              <button
                type="button"
                className="ov-step-btn"
                onClick={() => {
                  const next = Math.max(0, fakeTtl - 1);
                  setFakeTtl(next);
                  scheduleStepperPatch({ fakeTtl: next });
                }}
              >
                -
              </button>
              <span className="ov-step-val">{fakeTtl === 0 ? 'Auto' : fakeTtl}</span>
              <button
                type="button"
                className="ov-step-btn"
                onClick={() => {
                  const next = Math.min(16, fakeTtl + 1);
                  setFakeTtl(next);
                  scheduleStepperPatch({ fakeTtl: next });
                }}
              >
                +
              </button>
            </div>
          </div>
        )}

        <div className="ov-row">
          <span className="ov-row-label">Block QUIC (UDP 443)</span>
          <button
            type="button"
            role="switch"
            aria-checked={settings.blockQuic}
            className={`ov-switch ${settings.blockQuic ? 'is-on' : ''}`}
            onClick={() => onPatch({ blockQuic: !settings.blockQuic })}
          >
            <span className="ov-switch-thumb" />
          </button>
        </div>
      </div>
    </>
  );
}
