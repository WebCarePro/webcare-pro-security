import { useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { RefreshCw } from 'lucide-react';
import { buildAdminUrl } from '../utils/routeRegistry';
import { ConfirmDialog } from './ConfirmDialog';

const changes = {
  disable_webcare_2fa: {
    key: 'auth_2fa_enabled', before: true, after: false,
    title: __('Turn off two-factor sign-in in WebCare Pro?', 'webcare-pro-security'),
    impact: __('This removes the WebCare Pro second-factor requirement. Verify that another method and recovery access work in a separate session first. Keep this session open. You can turn it back on under Login.', 'webcare-pro-security'),
  },
  enable_cloudflare_proxy_trust: {
    key: 'waf_cloudflare_proxy_trust_mode', before: 'disabled', after: 'enabled',
    title: __('Use visitor addresses from verified Cloudflare peers?', 'webcare-pro-security'),
    impact: __('This changes local visitor identification and rate limits. Confirm your proxy configuration with your host first. You can turn off proxy trust under Firewall. No Cloudflare rules will change.', 'webcare-pro-security'),
  },
} as const;
type Action = keyof typeof changes;
interface Item {
  id: string;
  category: string;
  plain_title: string;
  extended_details: string;
  recommended_action: string;
  target_page: string;
  target_tab: string;
  fix_action?: Action;
  fix_label?: string;
}
interface Report {
  success: boolean;
  checked_plugins_count: number;
  checked_at_gmt: string;
  conflicts: Item[];
  checks: { id: string; title: string; signal: string; evidence: string; next: string }[];
}

function validReport(report: Report | undefined): report is Report {
  return report?.success === true && Number.isSafeInteger(report.checked_plugins_count) &&
    report.checked_plugins_count >= 0 && Array.isArray(report.conflicts) && Array.isArray(report.checks) &&
    Number.isFinite(Date.parse(report.checked_at_gmt));
}

export function PluginConflictCheckerCard({ apiRequest, commit, locked, revision }: {
  apiRequest: (options: { path: string; method: string; signal: AbortSignal }) => Promise<Report>;
  commit: (path: string, data: Record<string, unknown>) => Promise<{settings: object; revision: number; report?: Report}>;
  locked: boolean;
  revision: number | null;
}) {
  const [result, setResult] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [notice, setNotice] = useState('');
  const [observed, setObserved] = useState<string[]>([]);
  const [review, setReview] = useState<{ action: Action; undo: boolean } | null>(null);
  const [undo, setUndo] = useState<{ action: Action; revision: number } | null>(null);
  const controller = useRef<AbortController | null>(null);
  const status = useRef<HTMLDivElement>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const check = async (id?: string) => {
    controller.current?.abort();
    const next = new AbortController();
    controller.current = next;
    setBusy(true);
    setNotice('');
    try {
      const res = await apiRequest({path: '/system/conflict-check', method: 'POST', signal: next.signal});
      if (next.signal.aborted) return;
      if (!validReport(res)) throw new Error();
      setResult(res);
      setStale(false);
      if (id) setNotice(res.conflicts.some(item => item.id === id)
        ? __('The same signal is still present. Test the affected task.', 'webcare-pro-security')
        : __('The earlier signal was not observed this time. Test the task to verify the outcome.', 'webcare-pro-security'));
    } catch {
      if (!next.signal.aborted) setStale(true);
    } finally {
      if (!next.signal.aborted) setBusy(false);
    }
  };

  const apply = async () => {
    if (locked || !review || busy || (stale && !review.undo)) return;
    const { action, undo: reverting } = review;
    const { key, before, after } = changes[action];
    setBusy(true);
    setNotice('');
    try {
      if (reverting && (undo?.revision !== revision || undo.action !== action)) throw new Error();
      const res = reverting
        ? await commit('/settings', { [key]: before })
        : await commit('/system/conflict-check/fix', { fix_action: action });
      if (Reflect.get(res.settings, key) !== (reverting ? before : after)) throw new Error();
      setUndo(reverting ? null : { action, revision: res.revision });
      if (validReport(res.report)) {
        setResult(res.report);
        setStale(false);
      } else await check();
      setNotice(reverting
        ? __('The previous WebCare Pro setting was restored. Repeat your safe test.', 'webcare-pro-security')
        : __('Setting saved. Awaiting verification. Repeat the affected task in another window before leaving this page.', 'webcare-pro-security'));
    } catch {
      setStale(true);
      setNotice(__('Change unconfirmed. Review saved settings before trying again.', 'webcare-pro-security'));
    } finally {
      setBusy(false);
      setReview(null);
      requestAnimationFrame(() => status.current?.focus());
    }
  };

  return <section className="webcare-card webcare-conflict-check" aria-label={__('Plugin Conflict Checker', 'webcare-pro-security')}>
    <p>{__('Check active plugins, server startup, proxy settings and selected WordPress hooks locally. This read-only check cannot confirm a conflict or test a live transaction.', 'webcare-pro-security')}</p>
    <button type="button" className="webcare-owner-button" onClick={() => check()} disabled={busy}>
      <RefreshCw size={15} aria-hidden="true"/>
      {busy ? __('Checking…', 'webcare-pro-security') : result ? __('Check again', 'webcare-pro-security') : __('Run conflict check', 'webcare-pro-security')}
    </button>
    <div role="status" tabIndex={-1} ref={status}>
      {notice && <p>{notice}</p>}
      {stale && <p>{result ? __('Check unavailable. The previous results below may be out of date.', 'webcare-pro-security') : __('Check unavailable. Try again.', 'webcare-pro-security')}</p>}
      {undo && revision === undo.revision && <button type="button" className="webcare-owner-button" disabled={busy || locked}
        onClick={() => setReview({ action: undo.action, undo: true })}>{__('Undo this change', 'webcare-pro-security')}</button>}
    </div>
    {result && <>
      <p>{__('Last checked', 'webcare-pro-security')} <time dateTime={result.checked_at_gmt}>{new Date(result.checked_at_gmt).toLocaleString()}</time>
        {' · '}{__('Other active plugins checked', 'webcare-pro-security')} {result.checked_plugins_count}</p>
      <h3>{__('Possible overlaps', 'webcare-pro-security')} ({result.conflicts.length})</h3>
      {!result.conflicts.length && <p>{__('No matching overlap in these checks. Other causes are possible.', 'webcare-pro-security')}</p>}
      {result.conflicts.map(item => {
        const action = item.fix_action;
        const seen = observed.includes(item.id);
        return <article key={item.id} className="webcare-firewall-rule-card">
          <span className="webcare-badge-pill">{item.category}</span>
          <h4>{item.plain_title}</h4>
          <p>{item.extended_details}</p>
          <p>{item.recommended_action}</p>
          <label><input type="checkbox" checked={seen} onChange={() => setObserved(seen
            ? observed.filter(id => id !== item.id) : [...observed, item.id])} />
            {__('I noticed this symptom', 'webcare-pro-security')}</label>
          <p>{seen ? __('Symptom reported in this window. Cause unconfirmed.', 'webcare-pro-security') : __('Possible overlap based on local settings or names only.', 'webcare-pro-security')}</p>
          <div className="webcare-rescue-actions">
            <a href={buildAdminUrl(item.target_page, item.target_tab)}>{__('Review related settings or activity', 'webcare-pro-security')}</a>
            <button type="button" className="webcare-owner-button" onClick={() => check(item.id)} disabled={busy}>{__('Recheck', 'webcare-pro-security')}</button>
            {action && Object.hasOwn(changes, action) && <button type="button" className="webcare-owner-button"
              disabled={busy || stale || locked || !seen || !!(undo && revision === undo.revision)}
              onClick={() => setReview({ action, undo: false })}>{item.fix_label}</button>}
          </div>
          {action && !seen && <p>{__('Confirm the symptom above to review a WebCare Pro change.', 'webcare-pro-security')}</p>}
          {action && locked && <p>{__('Resolve any unsaved or conflicting edits first. Administrator access is required.', 'webcare-pro-security')}</p>}
        </article>;
      })}
      <h3>{__('Workflow checks', 'webcare-pro-security')}</h3>
      {result.checks.map(item => <article key={item.id} className="webcare-firewall-rule-card">
        <h4>{item.title}</h4><p>{item.evidence}</p><p>{item.next}</p>
      </article>)}
    </>}
    <ConfirmDialog isOpen={!!review} isLoading={busy} variant="warning" onClose={() => setReview(null)} onConfirm={apply}
      title={!review ? '' : review.undo ? __('Restore the previous WebCare Pro setting?', 'webcare-pro-security') : changes[review.action].title}
      message={!review ? '' : review.undo ? (review.action === 'disable_webcare_2fa'
        ? __('Turn WebCare Pro two-factor sign-in back on. Keep a separate session open while testing access.', 'webcare-pro-security')
        : __('Turn verified proxy trust off. This may affect visitor identification and rate limits.', 'webcare-pro-security')) : changes[review.action].impact}
      cancelLabel={__('Keep current settings', 'webcare-pro-security')}
      confirmLabel={review?.undo ? __('Restore setting', 'webcare-pro-security') : __('Change WebCare Pro only', 'webcare-pro-security')}/>
  </section>;
}
