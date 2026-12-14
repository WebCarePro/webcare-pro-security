import { __ } from '@wordpress/i18n';
import { useState, useEffect, useCallback } from '@wordpress/element';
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
  const { strict_local_mode, constant_locked, storage_path, ledger_available, summary, channels, recent_events } = data as Partial<PrivacyAuditReport>;
  return typeof strict_local_mode === 'boolean' && typeof constant_locked === 'boolean'
    && typeof ledger_available === 'boolean' && typeof storage_path === 'string' && !!summary
    && [summary.active_channels, summary.allowed_events, summary.blocked_events, summary.total_events]
      .every(count => Number.isSafeInteger(count) && count >= 0)
    && Array.isArray(channels) && channels.every(ch => ch
      && typeof ch.id === 'string' && typeof ch.label === 'string' && typeof ch.setting_key === 'string'
      && typeof ch.enabled === 'boolean' && typeof ch.opt_in_saved === 'boolean'
      && Array.isArray(ch.hosts) && ch.hosts.every(host => typeof host === 'string')
      && typeof ch.allow_custom_https_host === 'boolean' && typeof ch.disclosure === 'string'
      && ['low', 'moderate', 'medium', 'elevated'].includes(ch.risk_level)
      && (ch.last_contact_timestamp === null || Number.isSafeInteger(ch.last_contact_timestamp)))
    && Array.isArray(recent_events) && recent_events.every(event => event
      && Number.isSafeInteger(event.timestamp) && typeof event.channel === 'string'
      && typeof event.host === 'string' && typeof event.allowed === 'boolean' && typeof event.reason === 'string');
}

interface PrivacyControlCardProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  settings: Record<string, any>;
  onUpdateSetting: (key: string, value: boolean) => void;
  onSave?: () => Promise<void> | void;
  onEnableAll?: (channelKeys: string[]) => Promise<void> | void;
  showEnableAllButton?: boolean;
  saving?: boolean;
}

const PrivacyTogglePill = ({
  checked,
  disabled = false,
  onChange,
  activeLabel = 'Enabled',
  inactiveLabel = 'Off',
  activeColor = '#10b981',
}: {
  checked: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
  activeLabel?: string;
  inactiveLabel?: string;
  activeColor?: string;
}) => (
  <button
    type="button"
    role="switch"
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
  onSave,
  onEnableAll,
  showEnableAllButton = true,
  saving = false,
}: PrivacyControlCardProps) => {
  const [report, setReport] = useState<PrivacyAuditReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshingAdvisories, setRefreshingAdvisories] = useState(false);
  const [advisoryNotice, setAdvisoryNotice] = useState('');
  const [syncingSelectiveIntel, setSyncingSelectiveIntel] = useState(false);
  const [selectiveIntelNotice, setSelectiveIntelNotice] = useState('');

  const strictLocalMode =
    settings.privacy_strict_local_mode !== undefined
      ? Boolean(settings.privacy_strict_local_mode)
      : report?.strict_local_mode ?? true;
  const isConstantLocked = Boolean(report?.constant_locked);

  const fetchAudit = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiRequest({
        path: '/webcare-pro-security/v1/privacy/audit',
        method: 'GET',
      });
      if (!isPrivacyAuditReport(data)) {
        throw new Error('Incomplete privacy audit');
      }
      setReport(data);
    } catch {
      setReport(null);
      setError(__('The privacy report is unavailable. Try again to review your settings.', 'webcare-pro-security'));
    } finally {
      setLoading(false);
    }
  }, [apiRequest]);

  useEffect(() => {
    fetchAudit();
  }, [fetchAudit]);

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

  return (
    <div className="webcare-firewall-section-group" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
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
            className={strictLocalMode ? 'webcare-badge-pill webcare-badge-success' : 'webcare-badge-pill webcare-badge-warning'}
            style={{ padding: '10px', borderRadius: '10px', display: 'inline-flex', flexShrink: 0 }}
          >
            {strictLocalMode ? <ShieldCheck size={22} /> : <Globe size={22} />}
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginBottom: '4px' }}>
              <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700, color: 'var(--webcare-text-main)' }}>
                {strictLocalMode
                  ? 'Strict Local Mode is on.'
                  : 'Selective Outbound Mode — Explicit per-channel opt-ins active.'}
              </h3>
              {isConstantLocked && (
                <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '11px' }}>
                  <Lock size={11} style={{ marginRight: '4px' }} />
                  Locked via wp-config.php
                </span>
              )}
            </div>
            <p style={{ margin: 0, fontSize: '13px', lineHeight: 1.55, color: 'var(--webcare-text-muted)' }}>
              {strictLocalMode
                ? 'WebCare Pro runs local scans and bundled integrity checks. Its optional external integrations are disabled.'
                : 'Strict Local Mode is off. Only the individual outbound channels you explicitly enable below are allowed to contact their allowlisted hosts.'}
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
              checked={strictLocalMode}
              disabled={isConstantLocked}
              activeLabel="Strict Local"
              inactiveLabel="Selective"
              onChange={(val) => onUpdateSetting('privacy_strict_local_mode', val)}
            />
          </div>
          {showEnableAllButton && !isConstantLocked && report.channels.length > 0 && (
            <button
              type="button"
              className="webcare-btn-micro"
              onClick={async () => {
                const keys = report.channels.map((c) => c.setting_key);
                if (onEnableAll) {
                  await onEnableAll(keys);
                } else {
                  onUpdateSetting('privacy_strict_local_mode', false);
                  keys.forEach((k) => onUpdateSetting(k, true));
                }
                fetchAudit();
              }}
              disabled={saving || loading}
              title="Switch to Selective Outbound Mode and enable all outbound network channels"
              style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}
            >
              <CheckCircle2 size={14} />
              <span>Enable All</span>
            </button>
          )}
          {onSave && (
            <button
              type="button"
              className="webcare-firewall-rule-save-btn"
              onClick={async () => {
                await onSave();
                fetchAudit();
              }}
              disabled={saving || isConstantLocked}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
            >
              {saving ? <Loader2 size={14} className="webcare-spin" /> : <Save size={14} />}
              <span>{saving ? 'Saving...' : 'Save Privacy Settings'}</span>
            </button>
          )}
          <button
            type="button"
            className="webcare-btn-micro"
            onClick={fetchAudit}
            disabled={loading}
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
              Outbound Network Channels ({report.summary.active_channels} active)
            </h4>
            <p style={{ margin: '4px 0 0', fontSize: '12.5px', color: 'var(--webcare-text-muted)' }}>
              {strictLocalMode
                ? 'Individual channel toggles are locked off while Strict Local Mode is active. Turn off Strict Local Mode above and save settings to opt into specific channels.'
                : 'Enable only the external integrations you want. Remember to click Save Settings after changing channel opt-ins.'}
            </p>
          </div>
          <span className="webcare-badge-pill webcare-badge-neutral" style={{ fontSize: '11.5px' }}>
            <EyeOff size={12} style={{ marginRight: '5px' }} />
            Zero Telemetry • Zero Phone-Home
          </span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '12px' }}>
          {report.channels.map((ch) => {
            const savedVal = Boolean(settings[ch.setting_key] ?? ch.enabled);
            const moderateRisk = ch.risk_level === 'moderate' || ch.risk_level === 'medium';
            const disabled = strictLocalMode || isConstantLocked;
            const riskClass =
              ch.risk_level === 'elevated'
                ? 'webcare-badge-warning'
                : moderateRisk
                ? 'webcare-badge-info'
                : 'webcare-badge-success';

            return (
              <div
                key={ch.id}
                className="webcare-firewall-rule-card"
                style={{
                  padding: '14px',
                  opacity: disabled ? 0.72 : 1,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px' }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '13.5px', color: 'var(--webcare-text-main)' }}>
                      {ch.label}
                    </div>
                    <div style={{ fontSize: '11.5px', color: 'var(--webcare-text-muted)', marginTop: '2px' }}>
                      Last allowed request <strong>{formatTimestamp(ch.last_contact_timestamp)}</strong>
                    </div>
                  </div>
                  <PrivacyTogglePill
                    checked={!strictLocalMode && savedVal}
                    disabled={disabled}
                    activeLabel="Enabled"
                    inactiveLabel="Off"
                    onChange={(val) => onUpdateSetting(ch.setting_key, val)}
                  />
                </div>

                <p style={{ margin: 0, fontSize: '12px', lineHeight: 1.5, color: 'var(--webcare-text-muted)' }}>
                  {ch.disclosure}
                </p>

                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '6px', marginTop: 'auto' }}>
                  <span className={`webcare-badge-pill ${riskClass}`} style={{ fontSize: '11px' }}>
                    {ch.risk_level === 'elevated'
                      ? 'Sends Site Metadata'
                      : moderateRisk
                      ? 'Scoped API / Version'
                      : 'Public Feed'}
                  </span>
                  <code style={{ fontSize: '11px', color: 'var(--webcare-text-muted)' }}>
                    {ch.hosts.length > 0 ? ch.hosts.slice(0, 2).join(', ') + (ch.hosts.length > 2 ? ` +${ch.hosts.length - 2}` : '') : 'Owner HTTPS URL'}
                  </code>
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
