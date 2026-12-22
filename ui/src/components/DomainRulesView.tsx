import React, { useRef, useState } from 'react';
import { ArrowLeft, Trash2 } from 'lucide-react';
import symbolLight from '../assets/symbol-light.svg';
import symbolDark from '../assets/symbol-dark.svg';
import { AppSettings, SettingsPatch } from '../bridge';
import { useSlidingIndicator } from './SlidingIndicator';

interface DomainRulesViewProps {
  settings: AppSettings;
  onPatch: (patch: SettingsPatch) => void;
  onBack: () => void;
  onHeaderMouseDown: (e: React.MouseEvent) => void;
}

function normalizeDomainInput(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.startsWith('https://')) s = s.slice(8);
  else if (s.startsWith('http://')) s = s.slice(7);
  const slashIdx = s.indexOf('/');
  if (slashIdx !== -1) s = s.slice(0, slashIdx);
  const colonIdx = s.indexOf(':');
  if (colonIdx !== -1) s = s.slice(0, colonIdx);
  while (s.startsWith('*.')) s = s.slice(2);
  s = s.replace(/^\.+|\.+$/g, '').trim();
  if (!s || s.length > 253 || !/^[a-z0-9.-]+$/.test(s)) {
    return null;
  }
  return s;
}

export function DomainRulesView({
  settings,
  onPatch,
  onBack,
  onHeaderMouseDown,
}: DomainRulesViewProps) {
  const [input, setInput] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const symbolSrc = settings.theme === 'dark' ? symbolDark : symbolLight;
  const modeRef = useRef<HTMLDivElement>(null);
  const modeSlide = useSlidingIndicator(modeRef, settings.domainRuleMode);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    const normalized = normalizeDomainInput(input);
    if (!normalized) {
      setValidationError('Enter a valid domain (e.g. example.com)');
      return;
    }
    if (settings.domainRules.includes(normalized)) {
      setValidationError('Already in list');
      return;
    }
    setValidationError(null);
    onPatch({ domainRules: [...settings.domainRules, normalized] });
    setInput('');
  };

  const handleRemove = (domain: string) => {
    onPatch({
      domainRules: settings.domainRules.filter((d) => d !== domain),
    });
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
          <span className="ov-section-title">Domain Rules</span>
          <span className="ov-sub-subtitle">
            {settings.domainRuleMode === 'exclude_listed'
              ? 'Bypass all except listed'
              : 'Bypass only listed'}
          </span>
        </div>

        <div style={{ padding: '0 12px 8px' }}>
          <div ref={modeRef} className="ov-segmented cols-2">
            {modeSlide.ready && (
              <span
                className={`ov-slide-thumb ${modeSlide.animate ? 'is-animated' : ''}`}
                style={{
                  width: modeSlide.width,
                  transform: `translateX(${modeSlide.left}px)`,
                }}
              />
            )}
            <button
              type="button"
              data-active={settings.domainRuleMode === 'exclude_listed' ? 'true' : 'false'}
              className={`ov-seg-btn ${
                settings.domainRuleMode === 'exclude_listed' ? 'is-active' : ''
              }`}
              onClick={() => onPatch({ domainRuleMode: 'exclude_listed' })}
            >
              Exclude Listed
            </button>
            <button
              type="button"
              data-active={settings.domainRuleMode === 'include_only' ? 'true' : 'false'}
              className={`ov-seg-btn ${
                settings.domainRuleMode === 'include_only' ? 'is-active' : ''
              }`}
              onClick={() => onPatch({ domainRuleMode: 'include_only' })}
            >
              Only Listed
            </button>
          </div>
        </div>

        <form className="ov-input-row" onSubmit={handleAdd}>
          <input
            type="text"
            className="ov-input"
            placeholder="example.com"
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              if (validationError) setValidationError(null);
            }}
          />
          <button type="submit" className="ov-pill-btn is-primary">
            Add
          </button>
        </form>
        {validationError && <div className="ov-inline-error">{validationError}</div>}

        {settings.domainRules.length === 0 ? (
          <div className="ov-empty-hint">
            No domains added yet. Subdomains match automatically.
          </div>
        ) : (
          <div className="ov-domain-list">
            {settings.domainRules.map((domain) => (
              <div key={domain} className="ov-domain-item">
                <span>{domain}</span>
                <button
                  type="button"
                  className="ov-icon-btn"
                  style={{ width: 22, height: 22 }}
                  aria-label={`Remove ${domain}`}
                  onClick={() => handleRemove(domain)}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
