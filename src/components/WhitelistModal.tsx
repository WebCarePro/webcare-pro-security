import { useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { useDialogFocus } from '../hooks/useDialogFocus';
import type { IssueData } from '../App';
import type { ReportRequest } from '../hooks/useScanRecords';

interface Review {
  revision: string;
  file: null | {path: string; sha256: string};
  status: 'open' | 'ignored';
  allow_future: boolean;
  expires_at: number | null;
}

interface Props {
  issue: IssueData;
  onClose: () => void;
  onSuccess: () => void;
  apiRequest: ReportRequest;
}

const path = '/webcare-pro-security/v1/finding-review';

export function WhitelistModal({ issue, onClose, onSuccess, apiRequest }: Props) {
  const [review, setReview] = useState<Review | null>(null);
  const [choice, setChoice] = useState('ignore');
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const active = useRef(false);
  const dialog = useDialogFocus(true, onClose, saving);
  const finding = Number(issue.id);
  const scan = Number(issue.scan_id);
  const reopen = issue.status === 'ignored';
  useEffect(() => {
    const ctrl = new AbortController();
    setReview(null);
    setChoice('ignore');
    setError('');
    apiRequest({ path, method: 'POST', signal: ctrl.signal, data: {action: 'preview', finding, scan_id: scan} })
      .then(data => {
        if (ctrl.signal.aborted) return;
        if (data?.success !== true || !data.revision || data.finding !== finding || data.scan_id !== scan ||
          data.status !== issue.status || data.type !== issue.type || data.engine !== issue.engine) throw Error('changed');
        setReview(data);
      }).catch(() => {
        if (!ctrl.signal.aborted) setError(__('Review unavailable. Refresh the report and choose a finding from a finished scan.', 'webcare-pro-security'));
      });
    return () => ctrl.abort();
  }, [finding, scan, issue.status, issue.type, issue.engine, apiRequest]);

  async function apply() {
    if (!review || active.current || error) return;
    active.current = true;
    setSaving(true);
    try {
      const result = await apiRequest({ path, method: 'POST',
        data: { action: reopen ? 'reopen' : choice, finding, scan_id: scan, revision: review.revision } });
      if (result?.success !== true || result.finding !== finding || result.scan_id !== scan ||
        result.status !== (reopen ? 'open' : 'ignored') ||
        (!reopen && choice !== 'ignore' && !result.expires_at)) throw Error('unconfirmed');
      onSuccess();
    } catch {
      setError(__('Change unconfirmed. Check the saved finding and Exceptions before trying again.', 'webcare-pro-security'));
    } finally {
      active.current = false;
      setSaving(false);
    }
  }

  return <div className="webcare-confirm-modal-overlay">
    <div ref={dialog} className="webcare-confirm-dialog-card webcare-exception" role="dialog" tabIndex={-1}
      aria-modal="true" aria-labelledby="webcare-exception-title" aria-busy={saving}>
      <header><h2 id="webcare-exception-title">{reopen ? __('Reopen finding', 'webcare-pro-security') : __('Review exception', 'webcare-pro-security')}</h2></header>
      <p>{__('Scan', 'webcare-pro-security')} #{scan} · {__('Finding', 'webcare-pro-security')} #{finding}</p>
      <strong>{issue.type} · {issue.engine}</strong>
      <p><bdi>{review?.file?.path || issue.file_path}</bdi></p>
      {review && (reopen ? <p>{__('Restore this finding to the open list. To stop ignoring future matches, end the rule separately in Exceptions.', 'webcare-pro-security')}</p> :
        <>
          <p>{__('Move this finding to Ignored. It stays in the report and you can reopen it. This does not repair or change the item.', 'webcare-pro-security')}</p>
          {review.file && <>
            <small>{__('Current file SHA-256', 'webcare-pro-security')}</small>
            <code dir="ltr">{review.file.sha256}</code>
          </>}
          {review.expires_at && <p>{__('An exception for this file already exists until', 'webcare-pro-security')} {new Date(review.expires_at * 1000).toLocaleString()}</p>}
          {review.allow_future && review.file ?
            <>
              <label>{__('Apply to', 'webcare-pro-security')}
                <select className="webcare-input" value={choice} disabled={saving} onChange={event => setChoice(event.target.value)}>
                  <option value="ignore">{__('This finding only', 'webcare-pro-security')}</option>
                  <option value="week">{__('This finding and exact matches for 7 days', 'webcare-pro-security')}</option>
                  <option value="month">{__('This finding and exact matches for 30 days', 'webcare-pro-security')}</option>
                </select>
              </label>
              {choice !== 'ignore' && <p role="status">{__('The same check and finding type will go to Ignored only at this path while the file bytes match. End it early under Exceptions.', 'webcare-pro-security')}</p>}
            </> :
            <p>{__('This choice will affect only this saved finding.', 'webcare-pro-security')}</p>}
        </>)}
      {error ? <p role="alert">{error}</p> : !review && <p role="status">{__('Checking the saved finding…', 'webcare-pro-security')}</p>}
      <footer>
        <button className="webcare-btn webcare-btn-secondary" disabled={saving} type="button" onClick={onClose}>{__('Cancel', 'webcare-pro-security')}</button>
        <button className="webcare-btn webcare-btn-primary" disabled={!review || saving || !!error} type="button" onClick={() => void apply()}>
          {saving ? __('Saving…', 'webcare-pro-security') : reopen ? __('Reopen', 'webcare-pro-security') :
            choice === 'ignore' ? __('Ignore this finding', 'webcare-pro-security') : __('Ignore and set expiry', 'webcare-pro-security')}
        </button>
      </footer>
    </div>
  </div>;
}
