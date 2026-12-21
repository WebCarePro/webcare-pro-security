import { useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { showConfirm } from '../utils/dialog';
import { buildAdminUrl } from '../utils/routeRegistry';
import type { ReportRequest } from '../hooks/useScanRecords';

interface Decision {
  action: 'revoke' | 'ignore' | 'reopen' | 'week' | 'month';
  scan_id: number;
  finding: number;
  at: number;
  actor: number;
}
interface Exception extends Decision {
  id: string;
  path: string;
  type: string;
  sha256: string;
  engine: string;
  expires_at: number;
}
interface Props { apiRequest: ReportRequest; onRefreshFindings?: () => void }

function label(action: Decision['action']) {
  return {
    ignore: __('Ignored once', 'webcare-pro-security'),
    reopen: __('Reopened', 'webcare-pro-security'),
    week: __('Ignored for 7 days', 'webcare-pro-security'),
    month: __('Ignored for 30 days', 'webcare-pro-security'),
    revoke: __('Exception ended', 'webcare-pro-security'),
  }[action];
}
const path = '/webcare-pro-security/v1/finding-review';
const recordLink = (entry: Decision) => buildAdminUrl('webcare-pro-scanner', 'malware', 'issues',
  {scan_id: entry.scan_id, finding: entry.finding});

export function WhitelistManagerTab({apiRequest, onRefreshFindings}: Props) {
  const [data, setData] = useState<{rules: Exception[]; history: Decision[]} | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const active = useRef<AbortController | null>(null);

  async function read() {
    active.current?.abort();
    const ctrl = new AbortController();
    active.current = ctrl;
    setBusy(true);
    setError('');
    try {
      const result = await apiRequest({path: path + '/exceptions', signal: ctrl.signal});
      if (ctrl.signal.aborted) return;
      if (result?.success !== true || !Array.isArray(result.rules) || !Array.isArray(result.history)) throw Error();
      setData(result);
    } catch {
      if (!ctrl.signal.aborted) setError(__('Exceptions unavailable. Check private storage and refresh this list.', 'webcare-pro-security'));
    } finally {
      if (!ctrl.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    void read();
    return () => active.current?.abort();
  }, [apiRequest]);

  async function revoke(rule: Exception) {
    if (busy || error || !await showConfirm({
      title: __('End this exception?', 'webcare-pro-security'), variant: 'warning',
      message: rule.path + ' · ' + rule.type + '\n' + __('Future scans will report this match. Saved findings stay as recorded.', 'webcare-pro-security'),
      confirmLabel: __('End exception', 'webcare-pro-security'),
    }) || active.current?.signal.aborted) return;
    setBusy(true);
    setMessage('');
    try {
      const result = await apiRequest({path, method: 'POST', data: {action: 'revoke', rule: rule.id}});
      if (result?.success !== true || result.revoked !== rule.id) throw Error();
      if (active.current?.signal.aborted) return;
      setMessage(__('Exception ended. Run a new scan to check the current file.', 'webcare-pro-security'));
      onRefreshFindings?.();
      await read();
    } catch {
      setBusy(false);
      setError(__('Change unconfirmed. Refresh the list before trying again.', 'webcare-pro-security'));
    }
  }

  return <section aria-labelledby="webcare-exceptions" className="webcare-exception">
    <h2 id="webcare-exceptions">{__('Scanner exceptions', 'webcare-pro-security')}</h2>
    <p>{__('Future matches move to Ignored only for this exact path, file digest, check and finding type. Reopening a saved finding leaves these rules unchanged.', 'webcare-pro-security')}</p>
    <button type="button" className="webcare-btn webcare-btn-secondary" disabled={busy} onClick={() => void read()}>{__('Refresh exceptions', 'webcare-pro-security')}</button>
    <p role="status">{busy ? __('Checking exceptions…', 'webcare-pro-security') : message}</p>
    {error && <p role="alert">{error}</p>}
    {data && !error && <>
      {!data.rules.length && <p>{__('No active exceptions at the last check.', 'webcare-pro-security')}</p>}
      {data.rules.map(rule => <article className="webcare-firewall-rule-card" key={rule.id}>
        <h3><bdi>{rule.path}</bdi></h3>
        <p>{rule.engine} · {rule.type}</p>
        <code dir="ltr">{rule.sha256}</code>
        <p>{__('Ends', 'webcare-pro-security')} {new Date(rule.expires_at * 1000).toLocaleString()}</p>
        <div className="webcare-report-actions">
          <a href={recordLink(rule)}>{__('Review saved finding', 'webcare-pro-security')} #{rule.finding}</a>
          <button className="webcare-btn webcare-btn-secondary" type="button" disabled={busy} onClick={() => void revoke(rule)}>
            {__('End exception', 'webcare-pro-security')}</button>
        </div>
      </article>)}
      {data.history.length > 0 && <details className="webcare-report-tools">
        <summary>{__('Recent decisions (up to 25)', 'webcare-pro-security')}</summary>
        <ol>{data.history.map((entry, i) => <li key={i}>
          {new Date(entry.at * 1000).toLocaleString()} · {__('Owner account', 'webcare-pro-security')} #{entry.actor} · {label(entry.action)} ·{' '}
          <a href={recordLink(entry)}>{__('Scan', 'webcare-pro-security')} #{entry.scan_id} · {__('Finding', 'webcare-pro-security')} #{entry.finding}</a>
        </li>)}</ol>
      </details>}
    </>}
  </section>;
}
