import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { ReportRequest } from '../hooks/useScanRecords';
import { buildAdminUrl } from '../utils/routeRegistry';
import { ConfirmDialog } from './ConfirmDialog';

type Props = { issueId: number; request: ReportRequest; onClose: () => void; onChange: () => void };
type Review = { issue_id: number; row_id: number; column: string; bytes: number; revision: string;
  storage: boolean; sample: string; truncated: boolean };
const base = '/webcare-pro-security/v1/database/';

export default function DatabaseFindingReview({ issueId, request, onClose, onChange }: Props) {
  const [review, setReview] = useState<Review>();
  const [step, setStep] = useState<'read' | 'preview' | 'confirm' | 'writing' | 'done' | 'failed' | 'uncertain'>('read');
  const [attempt, refresh] = useState(0);
  const busy = useRef(false);
  const pending = useRef<AbortController>();
  const undo = buildAdminUrl('webcare-pro-backups', 'rollback');
  useEffect(() => {
    const read = new AbortController();
    const timer = setTimeout(() => read.abort(), 15000);
    let current = true;
    setStep('read');
    setReview(undefined);
    void request({path: base + 'row', method: 'POST', data: {issue_id: issueId}, signal: read.signal})
      .then(data => {
        if (!current) return;
        if (data?.success !== true || data.issue_id !== issueId || !Number.isSafeInteger(data.row_id) || data.row_id < 1
            || !['post_content', 'post_excerpt', 'comment_content'].includes(data.column) || !/^[a-f0-9]{64}$/.test(data.revision)
            || typeof data.sample !== 'string' || typeof data.truncated !== 'boolean'
            || !Number.isSafeInteger(data.bytes) || data.bytes < 1 || read.signal.aborted) throw Error();
        setReview(data);
        setStep('preview');
      })
      .catch(() => { if (current) setStep('failed'); })
      .finally(() => clearTimeout(timer));
    return () => { current = false; clearTimeout(timer); read.abort(); pending.current?.abort(); };
  }, [issueId, request, attempt]);

  async function confirm() {
    if (busy.current) return;
    if (step === 'failed') return refresh(i => i + 1);
    if (review?.storage !== true) return;
    if (step === 'preview') return setStep('confirm');
    if (step !== 'confirm') return;
    busy.current = true;
    setStep('writing');
    const controller = new AbortController();
    pending.current = controller;
    const timer = setTimeout(() => controller.abort(), 45000);
    try {
      const result = await request({path: base + 'remediate', method: 'POST',
        data: {issue_id: issueId, revision: review.revision}, signal: controller.signal});
      if (controller.signal.aborted || result?.success !== true || result.verification !== 'verified'
          || !result.tx_id || typeof result.tx_id !== 'string') throw Error();
      setStep('done');
      onChange();
    } catch {
      setStep('uncertain');
    } finally {
      busy.current = false;
      clearTimeout(timer);
    }
  }
  const canClear = (step === 'preview' || step === 'confirm') && review?.storage === true;
  return <ConfirmDialog isOpen onClose={onClose} onConfirm={confirm}
    title={step === 'confirm' ? __('Clear the entire field?', 'webcare-pro-security') : __('Review content field', 'webcare-pro-security')}
    showConfirm={canClear || step === 'failed' || step === 'writing'} isLoading={step === 'writing'}
    confirmLabel={step === 'failed' ? __('Retry preview', 'webcare-pro-security') : step === 'preview'
      ? __('Review clearing this field', 'webcare-pro-security') : __('Save a copy and clear field', 'webcare-pro-security')}
    cancelLabel={canClear ? __('Cancel', 'webcare-pro-security') : __('Close', 'webcare-pro-security')}
    variant={step === 'confirm' ? 'danger' : ['uncertain','failed'].includes(step) ? 'warning' : 'info'}
    message={<div aria-live="polite">
      {step === 'read' && <p>{__('Checking the current finding and your access…', 'webcare-pro-security')}</p>}
      {step === 'failed' && <p>{__('Preview unavailable. Check that the finding is still open and you can edit the content. Use the WordPress editor for protected or large items.', 'webcare-pro-security')}</p>}
      {review && (step === 'preview' || step === 'confirm') && <>
        <p>{/* translators: 1: field name, 2: record ID, 3: field size in bytes. */}
          {sprintf(__('%1$s in record %2$d (%3$d bytes)', 'webcare-pro-security'), review.column, review.row_id, review.bytes)}</p>
        <p>{review.truncated ? __('Partial preview with sensitive values masked', 'webcare-pro-security')
          : __('Preview with sensitive values masked', 'webcare-pro-security')}</p>
        <pre className="webcare-field-preview" tabIndex={0}>{review.sample}</pre>
        <p>{review.storage === true
          ? __('This removes all text in the selected field, including any text outside the preview. To keep part of it, cancel and edit the content in WordPress. An encrypted copy must be verified before clearing.', 'webcare-pro-security')
          : __('Clearing is paused until private recovery storage is available outside the website.', 'webcare-pro-security')}</p>
      </>}
      {step === 'writing' && <p>{__('Saving a private copy and checking the result…', 'webcare-pro-security')}</p>}
      {step === 'done' && <p>{__('Field cleared and verified. Check the page, then scan again to confirm the finding is resolved.', 'webcare-pro-security')}</p>}
      {step === 'uncertain' && <p>{__('Could not confirm the change. Check the live content and recovery history before taking another action.', 'webcare-pro-security')}</p>}
      {step !== 'read' && step !== 'writing' && <a href={undo}>{__('Open Undo & Rollback', 'webcare-pro-security')}</a>}
    </div>}
  />;
}
