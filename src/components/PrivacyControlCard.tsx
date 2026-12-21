import { __, sprintf } from '@wordpress/i18n';
import { useState, useEffect, useCallback, useRef } from '@wordpress/element';
import {
  ShieldCheck,
  Lock,
  Globe,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  EyeOff,
  Loader2,
  Save,
  ExternalLink
} from 'lucide-react';

interface PrivacyChannel {
  id: string;
  label: string;
  setting_key: string;
  enabled: boolean;
  opt_in_saved: boolean;
  hosts: string[];
  allow_custom_https_host: boolean;
  disclosure: string;
  trigger: string;
  retention: string;
  risk_level: 'low' | 'moderate' | 'medium' | 'elevated';
  last_contact_timestamp: number | null;
}

interface PrivacyLedgerEvent {
  timestamp: number;
  channel: string;
  host: string;
  allowed: boolean;
  reason: string;
}

interface PrivacyAuditReport {
  revision: number;
  strict_local_mode: boolean;
  constant_locked: boolean;
  storage_path: string;
  ledger_available: boolean;
  summary: {
    total_events: number;
    allowed_events: number;
    blocked_events: number;
    active_channels: number;
  };
  channels: PrivacyChannel[];
  recent_events: PrivacyLedgerEvent[];
}

// A proxy or expired login can return a successful HTTP response without an audit.
export function isPrivacyAuditReport(data: unknown): data is PrivacyAuditReport {
  if (!data || typeof data !== 'object') return false;
  const { revision, strict_local_mode, constant_locked, storage_path, ledger_available, summary, channels, recent_events } = data as Partial<PrivacyAuditReport>;
  return Number.isSafeInteger(revision) && Number(revision) >= 0
    && typeof strict_local_mode === 'boolean' && typeof constant_locked === 'boolean'
    && (!constant_locked || strict_local_mode)
    && typeof ledger_available === 'boolean' && typeof storage_path === 'string' && !!summary
    && [summary.active_channels, summary.allowed_events, summary.blocked_events, summary.total_events]
      .every(count => Number.isSafeInteger(count) && count >= 0)
    && Array.isArray(channels) && channels.every(ch => ch
      && typeof ch.id === 'string' && typeof ch.label === 'string' && /^privacy_allow_[a-z0-9_]+$/.test(ch.setting_key)
      && typeof ch.enabled === 'boolean' && typeof ch.opt_in_saved === 'boolean'
      && (!ch.enabled || (!strict_local_mode && ch.opt_in_saved))
      && Array.isArray(ch.hosts) && ch.hosts.every(host => typeof host === 'string')
      && typeof ch.allow_custom_https_host === 'boolean' && typeof ch.disclosure === 'string' && Boolean(ch.disclosure)
      && typeof ch.trigger === 'string' && Boolean(ch.trigger) && typeof ch.retention === 'string' && Boolean(ch.retention)
      && ['low', 'moderate', 'medium', 'elevated'].includes(ch.risk_level)
      && (ch.last_contact_timestamp === null || Number.isSafeInteger(ch.last_contact_timestamp)))
    && Array.isArray(recent_events) && recent_events.every(event => event
      && Number.isSafeInteger(event.timestamp) && typeof event.channel === 'string'
      && typeof event.host === 'string' && typeof event.allowed === 'boolean' && typeof event.reason === 'string');
}

interface PrivacyControlCardProps {
  apiRequest: (options: { path: string; method?: string; data?: any; signal?: AbortSignal }) => Promise<any>;
  settings: Record<string, any>;
  onUpdateSetting: (key: string, value: boolean, revision: number) => void;
  revision?: number | null;
  draftRevision?: number | null;
  onDiscard?: () => void;
  onLocalChange?: (local?: boolean) => void;
  onSave?: () => Promise<void> | void;
  saving?: boolean;
}

const PrivacyTogglePill = ({
  label, checked, describedBy,
  disabled = false,
  onChange,
  activeLabel = 'Enabled',
  inactiveLabel = 'Off',
  activeColor = '#10b981',
}: {
  label: string;
  checked: boolean;
  describedBy?: string;
  disabled?: boolean;
  onChange: (next: boolean) => void;
  activeLabel?: string;
  inactiveLabel?: string;
  activeColor?: string;
}) => (
  <button
    type="button"
    role="switch"
    aria-label={label}
    aria-describedby={describedBy}
    aria-checked={checked}
    disabled={disabled}
    onClick={() => !disabled && onChange(!checked)}
    style={{
      display: 'inline-flex',
      alignItems: 'center',
      gap: '8px',
      background: 'transparent',
      border: 'none',
      padding: 0,
      cursor: disabled ? 'not-allowed' : 'pointer',
      opacity: disabled ? 0.6 : 1,
    }}
  >
    <span
      style={{
        width: '38px',
        height: '22px',
        borderRadius: '999px',
        background: checked ? activeColor : 'var(--webcare-border-strong, #cbd5e1)',
        position: 'relative',
        transition: 'background 0.2s ease',
        display: 'inline-block',
        flexShrink: 0,
      }}
    >
      <span
        style={{
          width: '16px',
          height: '16px',
          borderRadius: '50%',
          background: '#ffffff',
          position: 'absolute',
          top: '3px',
          left: checked ? '19px' : '3px',
          transition: 'left 0.2s ease',
          boxShadow: '0 1px 2px rgba(0,0,0,0.2)',
        }}
      />
    </span>
    <span style={{ fontSize: '12px', fontWeight: 700, color: checked ? activeColor : 'var(--webcare-text-muted)' }}>
      {checked ? activeLabel : inactiveLabel}
    </span>
  </button>
);

export const PrivacyControlCard = ({
  apiRequest,
  settings,
  onUpdateSetting,
  revision, draftRevision, onDiscard, onLocalChange, onSave,
  saving = false,
}: PrivacyControlCardProps) => {
  const [report, setReport] = useState<PrivacyAuditReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshingAdvisories, setRefreshingAdvisories] = useState(false);
  const [advisoryNotice, setAdvisoryNotice] = useState('');
  const [syncingSelectiveIntel, setSyncingSelectiveIntel] = useState(false);
  const [selectiveIntelNotice, setSelectiveIntelNotice] = useState('');

  const isConstantLocked = Boolean(report?.constant_locked);
  const strictLocalMode = isConstantLocked || (settings.privacy_strict_local_mode ?? report?.strict_local_mode ?? true);
  const pending = useRef<AbortController | null>(null);

  const fetchAudit = useCallback(async () => {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    setLoading(true);
    setError(null);
    try {
      const data = await apiRequest({
        path: '/webcare-pro-security/v1/privacy/audit',
        method: 'GET', signal: request.signal,
      });
      if (request.signal.aborted) return;
      if (!isPrivacyAuditReport(data)) {
        throw new Error('Incomplete privacy audit');
      }
      setReport(data);
      onLocalChange?.(data.strict_local_mode);
    } catch {
      if (request.signal.aborted) return;
      onLocalChange?.(undefined);
      setReport(null);
      setError(__('The privacy report is unavailable. Try again to review your settings.', 'webcare-pro-security'));
    } finally {
      if (!request.signal.aborted) setLoading(false);
    }
  }, [apiRequest, onLocalChange]);

  useEffect(() => {
    void fetchAudit();
    return () => pending.current?.abort();
  }, [fetchAudit, revision]);

  const refreshAdvisories = async () => {
    setRefreshingAdvisories(true);
    setAdvisoryNotice('');
    try {
      const result = await apiRequest({
        path: '/webcare-pro-security/v1/threat-intel/advisory-snapshot/refresh',
        method: 'POST',
      });
      setAdvisoryNotice(result?.success
        ? (result.unchanged ? 'The local advisory snapshot is current.' : 'Signed advisory snapshot updated.')
        : (result?.error || 'Unable to update the advisory snapshot.'));
      await fetchAudit();
    } catch (err: any) {
      setAdvisoryNotice(err?.message || 'Unable to update the advisory snapshot.');
    } finally {
      setRefreshingAdvisories(false);
    }
  };

  const syncSelectiveIntel = async () => {
    setSyncingSelectiveIntel(true);
    setSelectiveIntelNotice('');
    try {
      const res = await apiRequest({
        path: '/webcare-pro-security/v1/intel/sync',
        method: 'POST',
        data: { force: false },
      });
      if (res?.success) {
        const st = res?.status || {};
        setSelectiveIntelNotice(
          `Synced ${st.verified_plugins ?? 0} plugins & ${st.verified_themes ?? 0} themes (${st.total_indexed_files ?? 0} verified files).`
        );
      } else {
        setSelectiveIntelNotice(res?.result?.reason || res?.message || 'Unable to sync stack hash shards.');
      }
      await fetchAudit();
    } catch (err: any) {
      setSelectiveIntelNotice(err?.message || 'Unable to sync stack hash shards.');
    } finally {
      setSyncingSelectiveIntel(false);
    }
  };

  const formatTimestamp = (ts: number | null): string => {
    if (!ts) return 'No record';
    try {
      return new Date(ts * 1000).toLocaleString();
    } catch {
      return String(ts);
    }
  };

  if (!report) {
    return (
      <div className="webcare-firewall-rule-card" role="status">
        {error ? (
          <>
            <p><AlertTriangle size={14} aria-hidden="true" /> {error}</p>
            <button type="button" className="button" disabled={loading} onClick={fetchAudit}>
              {__('Retry privacy report', 'webcare-pro-security')}
            </button>
          </>
        ) : __('Loading privacy report…', 'webcare-pro-security')}
      </div>
    );
  }

  const base = draftRevision ?? revision;
  const stale = base != null && base !== report.revision;
  const changed = strictLocalMode !== report.strict_local_mode || report.channels.some(ch =>
    (settings[ch.setting_key] ?? ch.opt_in_saved) !== ch.opt_in_saved);
  const blocked = saving || loading || stale || isConstantLocked;
  return (
    <div className="webcare-firewall-section-group webcare-privacy-controls" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
      {stale && <p role="alert">{__('Settings changed elsewhere. Review the latest saved choices before editing.', 'webcare-pro-security')}</p>}
      {(changed || stale) && (
        <div className="webcare-privacy-draft" role="status">
          <strong>{__('Unsaved changes', 'webcare-pro-security')}</strong>
          {changed && <span>{strictLocalMode
            ? __('After saving, Strict Local Mode will block optional connections.', 'webcare-pro-security')
            : __('After saving, selective mode can use all checked connections, including earlier opt-ins. Review the list below.', 'webcare-pro-security')}</span>}
          {onDiscard && <button type="button" className="button" onClick={onDiscard} disabled={saving}>
            {__('Discard privacy changes', 'webcare-pro-security')}
          </button>}
        </div>
      )}
      {/* Hero Status Banner */}
      <div
        className="webcare-firewall-rule-card"
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '16px',
          flexWrap: 'wrap',
          padding: '20px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px', maxWidth: '720px' }}>
          <div
            className={report.strict_local_mode ? 'webcare-badge-pill webcare-badge-success' : 'webcare-badge-pill webcare-badge-warning'}
            style={{ padding: '10px', borderRadius: '10px', display: 'inline-flex', flexShrink: 0 }}
          >
            {report.strict_local_mode ? <ShieldCheck size={22} /> : <Globe size={22} />}
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '4px' }}>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700, color: 'var(--webcare-text-main)' }}>
                {report.strict_local_mode
                  ? __('Strict Local Mode is on.', 'webcare-pro-security')
                  : __('Selective mode is on.', 'webcare-pro-security')}
              </h3>
              {isConstantLocked && (
                <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '11px' }}>
                  <Lock size={11} style={{ marginRight: '4px' }} />
                  Locked via wp-config.php
                </span>
              )}
            </div>
            <p style={{ margin: 0, fontSize: '13px', lineHeight: 1.55, color: 'var(--webcare-text-muted)' }}>
              {report.strict_local_mode
                ? __('WebCare Pro blocks its optional connections. Saved opt-ins remain on file.', 'webcare-pro-security')
                : __('WebCare Pro can use the connections marked “Allowed now”. An allowed request does not confirm delivery.', 'webcare-pro-security')}
            </p>
            <div style={{ marginTop: '10px', display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12.5px', color: 'var(--webcare-text-muted)', lineHeight: 1.6 }}>
              <div>
                <strong>Review optional connections</strong> before enabling them. WordPress, other plugins and hosting services have separate network settings.
              </div>
              <div>
                <a
                  href="https://webcarepro.dev/blog/docs/security/strict-local-privacy-and-selective-outbound-mode"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="webcare-badge-pill webcare-badge-info"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', textDecoration: 'none', fontWeight: 600 }}
                >
                  <span>Read Plain-English PrivacyGuide</span>
                  <ExternalLink size={12} />
                </a>
              </div>
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
            <PrivacyTogglePill
              label={__('Strict Local Mode', 'webcare-pro-security')}
              checked={strictLocalMode}
              disabled={blocked}
              activeLabel={__('Strict Local', 'webcare-pro-security')}
              inactiveLabel={__('Selective', 'webcare-pro-security')}
              onChange={(val) => onUpdateSetting('privacy_strict_local_mode', val, report.revision)}
            />
          </div>
          {!isConstantLocked && !strictLocalMode && (
            <button type="button" className="webcare-btn-micro" disabled={blocked}
              onClick={() => onUpdateSetting('privacy_strict_local_mode', true, report.revision)}>
              {__('Keep local only', 'webcare-pro-security')}
            </button>
          )}
          {onSave && (
            <button
              type="button"
              className="webcare-firewall-rule-save-btn"
              onClick={async () => {
                await onSave();
                if (revision == null && pending.current && !pending.current.signal.aborted) await fetchAudit();
              }}
              disabled={blocked || !changed}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
            >
              {saving ? <Loader2 size={14} className="webcare-spin" /> : <Save size={14} />}
              <span>{saving ? __('Saving…', 'webcare-pro-security') : __('Save Privacy Settings', 'webcare-pro-security')}</span>
            </button>
          )}
          <button
            type="button"
            className="webcare-btn-micro"
            onClick={fetchAudit}
            disabled={loading || saving}
            title="Refresh Privacy Audit"
          >
            {loading ? <Loader2 size={14} className="webcare-spin" /> : <RefreshCw size={14} />}
            <span style={{ marginLeft: '6px' }}>Refresh</span>
          </button>
        </div>
      </div>

      {/* Per-Channel Opt-In Matrix */}
      <div className="webcare-firewall-rule-card" style={{ padding: '18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', gap: '12px', flexWrap: 'wrap' }}>
          <div>
            <h4 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--webcare-text-main)' }}>
              {/* translators: %d: Number of optional connections currently allowed by privacy settings. */}
              {sprintf(__('Optional connections (%d allowed now)', 'webcare-pro-security'), report.summary.active_channels)}
            </h4>
            <p style={{ margin: '4px 0 0', fontSize: '12.5px', color: 'var(--webcare-text-muted)' }}>
              {strictLocalMode
                ? __('Checked switches show your saved choices. Strict Local Mode blocks all of them. Choose selective mode to edit the list.', 'webcare-pro-security')
                : __('Choose only the services you need, then save. To stop a connection, switch it off and save. This cannot remove data or rules already held by a recipient.', 'webcare-pro-security')}
            </p>
          </div>
          <span className="webcare-badge-pill webcare-badge-neutral" style={{ fontSize: '11.5px' }}>
            <EyeOff size={12} style={{ marginRight: '5px' }} />
            {__('No usage analytics', 'webcare-pro-security')}
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))', gap: '12px' }}>
          {report.channels.map((ch) => {
            if (ch.id === 'self_defense_manifest') return (
              <div key={ch.id} className="webcare-firewall-rule-card webcare-privacy-channel">
                <strong>{ch.label}</strong>
                <span className="webcare-badge-pill webcare-badge-info">{__('Local only', 'webcare-pro-security')}</span>
                <p>{ch.disclosure}</p>
              </div>
            );
            const savedVal = settings[ch.setting_key] ?? ch.opt_in_saved;
            const disabled = strictLocalMode || blocked;
            const disclosureId = 'webcare-privacy-info-' + ch.id;
            return (
              <div key={ch.id} className="webcare-firewall-rule-card webcare-privacy-channel">
                <strong>{ch.label}</strong>
                <div className="webcare-privacy-flags">
                  <span>{ch.opt_in_saved ? __('Saved on', 'webcare-pro-security') : __('Saved off', 'webcare-pro-security')}</span>
                  <strong>{ch.enabled ? __('Allowed now', 'webcare-pro-security') : __('Blocked now', 'webcare-pro-security')}</strong>
                  {ch.opt_in_saved !== savedVal && <span>{savedVal ? __('Draft on', 'webcare-pro-security') : __('Draft off', 'webcare-pro-security')}</span>}
                </div>
                <div id={disclosureId}>
                  <p>{ch.disclosure}</p>
                  <p><b>{__('Recipient', 'webcare-pro-security')}</b> · {ch.hosts.length > 0 ? ch.hosts.join(', ') : __('Your configured HTTPS destination', 'webcare-pro-security')}</p>
                  <p><b>{__('When', 'webcare-pro-security')}</b> · {ch.trigger}</p>
                  <p>{ch.retention}</p>
                  <p>{__('Switch off and save to stop future requests.', 'webcare-pro-security')}</p>
                </div>
                <div className="webcare-report-bar" style={{marginBlockStart: 'auto'}}>
                  <span>{__('Last allowed request', 'webcare-pro-security')} <strong>{formatTimestamp(ch.last_contact_timestamp)}</strong></span>
                  <PrivacyTogglePill
                    label={ch.label}
                    describedBy={disclosureId}
                    checked={savedVal}
                    disabled={disabled}
                    activeLabel={__('On', 'webcare-pro-security')}
                    inactiveLabel={__('Off', 'webcare-pro-security')}
                    onChange={(val) => onUpdateSetting(ch.setting_key, val, report.revision)}
                  />
                </div>
                {ch.id === 'cve_bulk_feed' && (
                  <>
                    <button type="button" className="webcare-firewall-rule-save-btn" onClick={refreshAdvisories}
                      disabled={disabled || !savedVal || !ch.enabled || refreshingAdvisories}>
                      {refreshingAdvisories ? 'Updating advisories…' : 'Refresh advisory snapshot'}
                    </button>
                    {advisoryNotice && <p role="status" style={{ margin: 0, color: 'var(--webcare-text-muted)' }}>{advisoryNotice}</p>}
                  </>
                )}
                {ch.id === 'selective_intel_shards' && (
                  <>
                    <button
                      type="button"
                      className="webcare-firewall-rule-save-btn"
                      onClick={syncSelectiveIntel}
                      disabled={disabled || !savedVal || !ch.enabled || syncingSelectiveIntel}
                    >
                      {syncingSelectiveIntel ? 'Syncing stack hashes…' : 'Sync installed stack hashes'}
                    </button>
                    {selectiveIntelNotice && (
                      <p role="status" style={{ margin: 0, fontSize: '12px', color: 'var(--webcare-text-muted)' }}>
                        {selectiveIntelNotice}
                      </p>
                    )}
                  </>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Vault-Only Outbound Audit Ledger */}
      <div className="webcare-waf-table-card" style={{ padding: '18px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', flexWrap: 'wrap', gap: '8px' }}>
          <div>
            <h4 style={{ margin: 0, fontSize: '15px', fontWeight: 700, color: 'var(--webcare-text-main)' }}>
              Outbound privacy log
            </h4>
            <p style={{ margin: '4px 0 0', fontSize: '12px', color: 'var(--webcare-text-muted)' }}>
              Stores up to 100 recent decisions in encrypted private storage. A decision to allow a request does not confirm delivery.
            </p>
          </div>
          {report.ledger_available && <div style={{ display: 'flex', gap: '8px' }}>
            <span className="webcare-badge-pill webcare-badge-success" style={{ fontSize: '11.5px' }}>
              Allowed: {report.summary.allowed_events}
            </span>
            <span className="webcare-badge-pill webcare-badge-neutral" style={{ fontSize: '11.5px' }}>
              Blocked: {report.summary.blocked_events}
            </span>
          </div>}
        </div>

        {!report.ledger_available ? (
          <p role="status">History unavailable. Retry when storage is free. If this continues, check the private vault in System Doctor. Privacy controls still apply.</p>
        ) : report.recent_events.length === 0 ? (
          <div style={{ padding: '18px', textAlign: 'center', fontSize: '13px', color: 'var(--webcare-text-muted)' }}>
            No saved decisions to display.
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="widefat striped" style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Channel</th>
                  <th>Host</th>
                  <th>Decision</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {report.recent_events.slice(0, 25).map((ev, idx) => (
                  <tr key={`${ev.timestamp}-${ev.channel}-${idx}`}>
                    <td style={{ fontSize: '12px' }}>{formatTimestamp(ev.timestamp)}</td>
                    <td style={{ fontSize: '12px' }}><code>{ev.channel}</code></td>
                    <td style={{ fontSize: '12px' }}><code>{ev.host}</code></td>
                    <td>
                      <span className={`webcare-badge-pill ${ev.allowed ? 'webcare-badge-info' : 'webcare-badge-success'}`} style={{ fontSize: '11px' }}>
                        {ev.allowed ? <CheckCircle2 size={11} style={{ marginRight: '4px' }} /> : <XCircle size={11} style={{ marginRight: '4px' }} />}
                        {ev.allowed ? 'Allowed' : 'Blocked'}
                      </span>
                    </td>
                    <td style={{ fontSize: '12px', color: 'var(--webcare-text-muted)' }}>{ev.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
