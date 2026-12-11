import React, { useEffect, useMemo, useState } from 'react';
import {
  Archive,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { ConfirmDialog } from './ConfirmDialog';
import { toast } from '../utils/dialog';
import { copyToClipboard } from '../utils/clipboard';

export interface FormQuarantineEntry {
  id: string;
  form_source: string;
  reason: string;
  excerpt: string;
  domains: string[];
  network: string;
  ip_hash: string;
  campaign_key?: string;
  shadow_drop?: boolean;
  has_recovery_payload?: boolean;
  restored_payload?: Record<string, unknown> | null;
  restored_comment_id?: number;
  quarantined_at: number;
  expires_at: number;
  restored_at?: number;
  status: 'quarantined' | 'restored' | string;
}

interface FormQuarantineVaultCardProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  onBackToRules?: () => void;
}

const REASON_LABELS: Record<string, string> = {
  campaign_spam_detected: 'Cross-IP Campaign Fingerprint',
  excessive_links_detected: 'Excessive Outbound Links',
  spam_keyword_matched: 'Promotional / Cloaking Match',
};

const formatUtcTimestamp = (epochSeconds: number): string => {
  if (!epochSeconds || epochSeconds <= 0) {
    return '—';
  }
  try {
    return new Date(epochSeconds * 1000).toLocaleString();
  } catch (e) {
    return String(epochSeconds);
  }
};

export const FormQuarantineVaultCard: React.FC<FormQuarantineVaultCardProps> = ({
  apiRequest,
  onBackToRules,
}) => {
  const [entries, setEntries] = useState<FormQuarantineEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [includeRestored, setIncludeRestored] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [recoveredView, setRecoveredView] = useState<{
    id: string;
    form_source: string;
    payload: Record<string, unknown>;
    comment_id?: number;
  } | null>(null);
  const [statusAnnouncement, setStatusAnnouncement] = useState<string>('');
  const [confirmState, setConfirmState] = useState<{
    isOpen: boolean;
    title: string;
    message: string;
    targetItem?: string;
    confirmLabel: string;
    variant: 'danger' | 'warning' | 'info';
    isLoading?: boolean;
    onConfirm?: () => Promise<void>;
  }>({
    isOpen: false,
    title: '',
    message: '',
    confirmLabel: 'Confirm',
    variant: 'danger',
  });

  const loadQuarantine = async (showAll = includeRestored, silent = false) => {
    try {
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      const query = showAll ? '?all=1' : '';
      const res = await apiRequest({ path: `/firewall/form-quarantine${query}`, method: 'GET' });
      const list = Array.isArray(res?.items) ? (res.items as FormQuarantineEntry[]) : [];
      setEntries(list);
      setStatusAnnouncement(`Loaded ${list.length} quarantined form submission${list.length === 1 ? '' : 's'}.`);
    } catch (err: any) {
      toast.error(err?.message || 'Failed to load quarantined form submissions.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    loadQuarantine(includeRestored);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [includeRestored]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return entries;
    }
    return entries.filter((item) => {
      const domainMatch = Array.isArray(item.domains) && item.domains.some((d) => d.toLowerCase().includes(q));
      return (
        item.id.toLowerCase().includes(q)
        || (item.form_source || '').toLowerCase().includes(q)
        || (item.reason || '').toLowerCase().includes(q)
        || (item.excerpt || '').toLowerCase().includes(q)
        || (item.network || '').toLowerCase().includes(q)
        || domainMatch
      );
    });
  }, [entries, searchQuery]);

  const handleRestore = (entry: FormQuarantineEntry) => {
    setConfirmState({
      isOpen: true,
      title: 'Decrypt & Restore Quarantined Form Submission?',
      message: 'Restoring decrypts the 14-day SecretVault payload, recovers original submitted fields (re-queuing pending WP comments when applicable), and fires the restoration hook without changing IP blocklists.',
      targetItem: `${entry.form_source} (${entry.id})`,
      confirmLabel: 'Decrypt & Restore',
      variant: 'info',
      onConfirm: async () => {
        try {
          setBusyId(entry.id);
          const res = await apiRequest({
            path: '/firewall/form-quarantine/restore',
            method: 'POST',
            data: { id: entry.id },
          });
          const payload = (res?.restored_payload || res?.entry?.restored_payload || null) as Record<string, unknown> | null;
          if (payload && typeof payload === 'object') {
            setRecoveredView({
              id: entry.id,
              form_source: entry.form_source,
              payload,
              comment_id: res?.entry?.restored_comment_id,
            });
          }
          toast.success(`Recovered & restored form entry ${entry.id}.`);
          setStatusAnnouncement(`Recovered & restored form entry ${entry.id}.`);
          await loadQuarantine(includeRestored, true);
        } catch (err: any) {
          toast.error(err?.message || 'Failed to restore form submission.');
        } finally {
          setBusyId(null);
        }
      },
    });
  };

  const handleDelete = (entry: FormQuarantineEntry) => {
    setConfirmState({
      isOpen: true,
      title: 'Delete Quarantined Submission Permanently?',
      message: 'This permanently erases the 14-day redacted record from WordPress storage and cannot be undone.',
      targetItem: `${entry.form_source} (${entry.id})`,
      confirmLabel: 'Delete Permanently',
      variant: 'danger',
      onConfirm: async () => {
        try {
          setBusyId(entry.id);
          await apiRequest({
            path: '/firewall/form-quarantine/delete',
            method: 'POST',
            data: { id: entry.id },
          });
          toast.success(`Removed form entry ${entry.id}.`);
          setStatusAnnouncement(`Deleted form entry ${entry.id}.`);
          setEntries((prev) => prev.filter((item) => item.id !== entry.id));
        } catch (err: any) {
          toast.error(err?.message || 'Failed to delete form submission.');
        } finally {
          setBusyId(null);
        }
      },
    });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="webcare-card" style={{ padding: '20px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '14px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '44px',
                height: '44px',
                borderRadius: '10px',
                background: 'rgba(16, 185, 129, 0.12)',
                border: '1px solid rgba(16, 185, 129, 0.28)',
                color: '#10b981',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <Archive size={22} />
            </div>
            <div>
              <h3 style={{ margin: 0, fontSize: '17px', fontWeight: 700, color: 'var(--webcare-text-heading, #0f172a)' }}>
                14-Day Form Quarantine Vault (PII-Redacted)
              </h3>
              <p style={{ margin: '3px 0 0 0', fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Inspect form submissions held by cross-IP spam campaign fingerprinting, excessive link checks, or shadow-drop mode without risking checkout or payment traffic.
              </p>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            {onBackToRules && (
              <button
                type="button"
                className="webcare-btn webcare-btn-secondary"
                onClick={onBackToRules}
              >
                <ShieldCheck size={14} />
                <span>Form Protection Rules</span>
              </button>
            )}
            <button
              type="button"
              className="webcare-btn webcare-btn-primary"
              onClick={() => loadQuarantine(includeRestored, true)}
              disabled={refreshing || loading}
            >
              {refreshing ? <Loader2 size={14} className="webcare-spin-icon" /> : <RefreshCw size={14} />}
              <span>Refresh Vault</span>
            </button>
          </div>
        </div>
      </div>

      <div aria-live="polite" style={{ position: 'absolute', width: '1px', height: '1px', overflow: 'hidden', clipPath: 'inset(50%)' }}>
        {statusAnnouncement}
      </div>

      {recoveredView && (
        <div className="webcare-firewall-section-group" style={{ padding: '16px 18px', borderRadius: '10px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', marginBottom: '10px', flexWrap: 'wrap' }}>
            <div>
              <strong style={{ fontSize: '13.5px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                Decrypted Recovery Payload: {recoveredView.form_source} ({recoveredView.id})
              </strong>
              {recoveredView.comment_id && (
                <div style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', marginTop: '2px' }}>
                  WordPress Comment #{recoveredView.comment_id} was restored into the moderation queue.
                </div>
              )}
            </div>
            <div style={{ display: 'flex', gap: '8px' }}>
              <button
                type="button"
                className="webcare-btn-micro"
                onClick={() => {
                  void copyToClipboard(JSON.stringify(recoveredView.payload, null, 2)).then((copied) => {
                    if (copied) {
                      toast.success('Copied decrypted submission JSON to clipboard.');
                    } else {
                      toast.error('Failed to copy decrypted submission JSON.');
                    }
                  });
                }}
              >
                Copy JSON
              </button>
              <button
                type="button"
                className="webcare-btn-micro"
                onClick={() => setRecoveredView(null)}
              >
                Dismiss
              </button>
            </div>
          </div>
          <pre
            style={{
              margin: 0,
              padding: '10px 12px',
              borderRadius: '8px',
              fontSize: '12px',
              overflowX: 'auto',
              background: 'var(--webcare-bg-card, #ffffff)',
              color: 'var(--webcare-text-primary, #0f172a)',
              border: '1px solid var(--webcare-border-subtle, #e2e8f0)',
            }}
          >
            {JSON.stringify(recoveredView.payload, null, 2)}
          </pre>
        </div>
      )}

      <div className="webcare-waf-table-card" style={{ borderRadius: '12px', overflow: 'hidden' }}>
        <div
          className="webcare-waf-toolbar-card"
          style={{ padding: '14px 18px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flex: '1 1 260px', maxWidth: '400px', position: 'relative' }}>
            <Search size={15} style={{ position: 'absolute', left: '10px', color: 'var(--webcare-text-muted, #64748b)', pointerEvents: 'none' }} />
            <label htmlFor="form-quarantine-search" style={{ position: 'absolute', width: '1px', height: '1px', overflow: 'hidden', clipPath: 'inset(50%)' }}>
              Search quarantined submissions
            </label>
            <input
              id="form-quarantine-search"
              type="search"
              className="webcare-input"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search form plugin, snippet, domain, or subnet..."
              style={{ width: '100%', paddingLeft: '32px', fontSize: '12.5px' }}
            />
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '14px', flexWrap: 'wrap' }}>
            <label htmlFor="form-quarantine-include-restored" style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', cursor: 'pointer', color: 'var(--webcare-text-primary, #0f172a)' }}>
              <input
                id="form-quarantine-include-restored"
                type="checkbox"
                checked={includeRestored}
                onChange={(e) => setIncludeRestored(e.target.checked)}
              />
              <span>Include Restored Entries</span>
            </label>
            <span className="webcare-badge-pill webcare-badge-info">
              {filteredEntries.length} Shown
            </span>
          </div>
        </div>

        {loading ? (
          <div style={{ padding: '40px 20px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
            <Loader2 size={24} className="webcare-spin-icon" style={{ marginBottom: '8px' }} />
            <div style={{ fontSize: '13px' }}>Loading Form Quarantine Vault...</div>
          </div>
        ) : filteredEntries.length === 0 ? (
          <div style={{ padding: '42px 24px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
            <CheckCircle2 size={28} color="#10b981" style={{ marginBottom: '8px' }} />
            <div style={{ fontSize: '14px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
              No Quarantined Submissions Found
            </div>
            <div style={{ fontSize: '12.5px', marginTop: '4px' }}>
              Expired entries older than 14 days are pruned automatically on load.
            </div>
          </div>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="form-quarantine-table-caption"
            style={{ overflowX: 'auto', maxBlockSize: 'min(560px, 75vh)' }}
          >
            <table className="webcare-table" style={{ width: '100%', borderCollapse: 'separate', borderSpacing: 0, fontSize: '12.5px' }}>
              <caption
                id="form-quarantine-table-caption"
                style={{ textAlign: 'left', padding: '10px 18px 6px', fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}
              >
                Redacted form submissions retained for 14 days (emails and long digit sequences masked at capture).
              </caption>
              <thead>
                <tr>
                  <th scope="col" style={{ textAlign: 'left', padding: '10px 16px' }}>Form Source</th>
                  <th scope="col" style={{ textAlign: 'left', padding: '10px 16px' }}>Trigger Signal</th>
                  <th scope="col" style={{ textAlign: 'left', padding: '10px 16px' }}>Redacted Excerpt</th>
                  <th scope="col" style={{ textAlign: 'left', padding: '10px 16px' }}>Network Prefix</th>
                  <th scope="col" style={{ textAlign: 'left', padding: '10px 16px' }}>Status</th>
                  <th scope="col" style={{ textAlign: 'right', padding: '10px 16px' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredEntries.map((item) => {
                  const isExpanded = expandedId === item.id;
                  const isRestored = item.status === 'restored';
                  const isBusy = busyId === item.id;
                  return (
                    <React.Fragment key={item.id}>
                      <tr>
                        <th scope="row" style={{ textAlign: 'left', padding: '11px 16px', fontWeight: 600 }}>
                          <div>{item.form_source || 'Public Form'}</div>
                          <div style={{ fontSize: '11px', fontWeight: 400, color: 'var(--webcare-text-muted, #64748b)' }}>
                            {formatUtcTimestamp(item.quarantined_at)}
                          </div>
                        </th>
                        <td style={{ padding: '11px 16px' }}>
                          <span className="webcare-badge-pill webcare-badge-warn">
                            {REASON_LABELS[item.reason] || item.reason}
                          </span>
                          {item.shadow_drop && (
                            <span className="webcare-badge-pill webcare-badge-info" style={{ marginLeft: '6px' }}>
                              Shadow-Drop 200
                            </span>
                          )}
                        </td>
                        <td style={{ padding: '11px 16px', maxWidth: '300px' }}>
                          <div style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={item.excerpt || ''}>
                            {item.excerpt || '—'}
                          </div>
                          {Array.isArray(item.domains) && item.domains.length > 0 && (
                            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '2px' }}>
                              Domains: {item.domains.join(', ')}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: '11px 16px', fontFamily: 'monospace', fontSize: '11.5px' }}>
                          {item.network || 'masked'}
                        </td>
                        <td style={{ padding: '11px 16px' }}>
                          <span className={`webcare-badge-pill ${isRestored ? 'webcare-badge-clean' : 'webcare-badge-danger'}`}>
                            {isRestored ? 'Restored' : 'Quarantined'}
                          </span>
                        </td>
                        <td style={{ padding: '11px 16px', textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                            <button
                              type="button"
                              className="webcare-btn-micro"
                              onClick={() => setExpandedId(isExpanded ? null : item.id)}
                              aria-expanded={isExpanded}
                              aria-label={`${isExpanded ? 'Hide' : 'Inspect'} details for entry ${item.id}`}
                            >
                              {isExpanded ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
                              <span>Details</span>
                            </button>
                            {!isRestored && (
                              <button
                                type="button"
                                className="webcare-btn webcare-action-btn-clean"
                                style={{ padding: '4px 9px', fontSize: '11.5px' }}
                                onClick={() => handleRestore(item)}
                                disabled={isBusy}
                                aria-label={`Restore quarantined entry ${item.id}`}
                              >
                                {isBusy ? <Loader2 size={12} className="webcare-spin-icon" /> : <RotateCcw size={12} />}
                                <span>Restore</span>
                              </button>
                            )}
                            <button
                              type="button"
                              className="webcare-btn-micro"
                              onClick={() => handleDelete(item)}
                              disabled={isBusy}
                              aria-label={`Delete quarantined entry ${item.id}`}
                            >
                              <Trash2 size={12} />
                              <span>Delete</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr className="webcare-waf-expanded-row">
                          <td colSpan={6} style={{ padding: '12px 18px' }}>
                            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px', fontSize: '12px' }}>
                              <div>
                                <strong>Entry ID:</strong> <code>{item.id}</code>
                              </div>
                              <div>
                                <strong>Campaign Key:</strong> <code>{item.campaign_key || 'n/a'}</code>
                              </div>
                              <div>
                                <strong>IP HMAC Digest:</strong> <code>{item.ip_hash || 'n/a'}</code>
                              </div>
                              <div>
                                <strong>Auto-Purges At:</strong> {formatUtcTimestamp(item.expires_at)}
                              </div>
                              <div style={{ gridColumn: '1 / -1' }}>
                                <strong>Full Redacted Excerpt:</strong>
                                <div style={{ marginTop: '4px', fontFamily: 'monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                                  {item.excerpt || 'No textual content captured.'}
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        isOpen={confirmState.isOpen}
        title={confirmState.title}
        message={confirmState.message}
        targetItem={confirmState.targetItem}
        confirmLabel={confirmState.confirmLabel}
        variant={confirmState.variant}
        isLoading={confirmState.isLoading}
        onClose={() => setConfirmState((prev) => ({ ...prev, isOpen: false }))}
        onConfirm={async () => {
          const fn = confirmState.onConfirm;
          setConfirmState((prev) => ({ ...prev, isOpen: false }));
          if (fn) {
            await fn();
          }
        }}
      />
    </div>
  );
};
