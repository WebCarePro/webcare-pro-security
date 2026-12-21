import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { IssueData, UserRemediation } from '../App';
import type { ReportRequest } from '../hooks/useScanRecords';
import { buildAdminUrl } from '../utils/routeRegistry';
import { ConfirmDialog } from './ConfirmDialog';

type Props = { issue: IssueData; action: UserRemediation; recipient?: number; request: ReportRequest;
  onClose: () => void; onChange: () => void };
type Review = { revision: string; expires: number; items: number; post_ids: number[]; more: boolean; roles: string[] };
const titles = {
  assign_default_role: __('Assign the Subscriber role?', 'webcare-pro-security'),
  strip_capabilities: __('Remove direct permissions?', 'webcare-pro-security'),
  delete_user: __('Delete this account?', 'webcare-pro-security'),
  reassign_orphaned_posts: __('Reassign these posts and pages?', 'webcare-pro-security'),
};
const base = '/webcare-pro-security/v1/user/';

export default function AccountFindingReview({ issue, action, recipient, request, onClose, onChange }: Props) {
  const [review, setReview] = useState<Review>();
  const [message, setMessage] = useState('');
  const [complete, setComplete] = useState(false);
  const [saving, setSaving] = useState(false);
  const [checked, setChecked] = useState(false);
  const active = useRef<AbortController>();
  const id = Number(issue.user_id);
  const deleting = action === 'delete_user';
  const moving = action === 'reassign_orphaned_posts';
  const recipientName = issue.admin_options?.find(a => a.id === recipient)?.display_name;
  const payload = () => ({issue_id: issue.id, user_id: id, action,
    ...(deleting ? {reassign_to:'current'} : moving ? {reassign_to:recipient} : {})});

  useEffect(() => {
    const read = new AbortController();
    active.current = read;
    const timer = setTimeout(() => read.abort(), 15000);
    const check = async () => {
      try {
        const data = await request({path: base + 'review', method: 'POST', data: payload(), signal: read.signal});
        if (read.signal.aborted || data?.success !== true || data.user_id !== id || data.action !== action
            || !/^[a-f0-9]{64}$/.test(data.revision) || !Number.isSafeInteger(data.expires)
            || !Number.isSafeInteger(data.items) || data.items < 0 || !Array.isArray(data.roles)
            || !data.roles.every((role:unknown) => typeof role === 'string') || !Array.isArray(data.post_ids)
            || (moving && (!recipientName || !data.items || data.items > 25 || data.post_ids.length !== data.items
              || !data.post_ids.every((n:unknown) => Number.isSafeInteger(n) && Number(n) > 0)))) throw Error();
        if (active.current === read) setReview(data);
      } catch (e:any) {
        if (active.current === read) setMessage(e?.code === 'account_changed' && typeof e.message === 'string'
          ? e.message : __('Could not verify this account. Refresh the findings and review it in WordPress Users.', 'webcare-pro-security'));
      } finally {
        clearTimeout(timer);
        if (active.current === read) active.current = undefined;
      }
    };
    void check();
    return () => {active.current?.abort(); active.current = undefined;};
  }, [issue, action, recipient, request]);

  async function submit() {
    if (!review || active.current || message || (deleting && !checked)) return;
    const write = new AbortController();
    active.current = write;
    const timer = setTimeout(() => write.abort(), 45000);
    setSaving(true);
    try {
      const result = await request({path: base + 'remediate', method:'POST', signal: write.signal,
        data:{...payload(), revision:review.revision, expires:review.expires}});
      if (write.signal.aborted || result?.success !== true || result.verification !== 'verified'
          || !result.message || typeof result.message !== 'string') throw Error();
      setMessage(result.message);
      setComplete(true);
      onChange();
    } catch (e:any) {
      if (active.current === write) setMessage(e?.code === 'account_changed' && typeof e.message === 'string'
        ? e.message : __('Change unconfirmed. Check WordPress Users, the affected posts and Recovery before taking another action.', 'webcare-pro-security'));
    } finally {
      clearTimeout(timer);
      if (active.current === write) {setSaving(false); active.current = undefined;}
    }
  }

  return <ConfirmDialog isOpen title={complete ? __('Change verified', 'webcare-pro-security')
    : message ? __('Check account status', 'webcare-pro-security') : titles[action]} isLoading={saving}
    onConfirm={submit} onClose={onClose} showConfirm={!!review && !message && (!deleting || checked)}
    cancelLabel={message ? __('Close', 'webcare-pro-security') : __('Cancel', 'webcare-pro-security')}
    confirmLabel={deleting ? __('Delete account', 'webcare-pro-security') : __('Apply change', 'webcare-pro-security')}
    variant={complete ? 'info' : deleting ? 'danger' : 'warning'}
    message={<div aria-live="polite">
      <p><strong>{issue.user_login || issue.user_display_name}</strong> · #{id}</p>
      {message ? <p>{message}</p> : !review ? <p>{__('Checking this finding and your permissions…', 'webcare-pro-security')}</p> : <>
        {!moving && <p>{__('Current roles', 'webcare-pro-security')} · {review.roles.join(', ') || __('None', 'webcare-pro-security')}</p>}
        {action === 'assign_default_role' && <p>{__('This gives the account Subscriber access. Only proceed if the account should be able to sign in.', 'webcare-pro-security')}</p>}
        {action === 'strip_capabilities' && <p>{__('This removes all direct permissions, including legitimate custom permissions. Registered roles stay in place.', 'webcare-pro-security')}</p>}
        {moving && recipientName && recipient !== undefined && <>
          <p>{/* translators: 1: administrator name, 2: administrator ID, 3: number of items. */}
            {sprintf(__('Reassign to %1$s (#%2$d). This batch includes %3$d posts and pages.', 'webcare-pro-security'), recipientName, recipient, review.items)}</p>
          <p>{__('Post IDs', 'webcare-pro-security')} · {review.post_ids.join(', ')}</p>
          {review.more && <p>{__('More items remain. Review the next batch after checking the result.', 'webcare-pro-security')}</p>}
        </>}
        {deleting ? <>
          <p>{/* translators: %d: number of content items. */}
            {sprintf(__('WordPress will transfer %d content items to you. The encrypted copy covers the core profile and eligible roles. A restored account needs a new password.', 'webcare-pro-security'), review.items)}</p>
          <p>{__('Sessions, direct permissions, other plugins’ settings and previous post ownership cannot be restored from this copy. Custom permissions alone do not prove misuse.', 'webcare-pro-security')}</p>
          <label className="webcare-review-choice"><input type="checkbox" checked={checked} onChange={e => setChecked(e.target.checked)} />
            {__('I checked this account and want to delete it.', 'webcare-pro-security')}</label>
        </> : <p>{__('An encrypted recovery record must be verified before applying this change.', 'webcare-pro-security')}</p>}
      </>}
      <p><a href={buildAdminUrl('webcare-pro-backups','rollback')}>{__('Open Undo & Rollback', 'webcare-pro-security')}</a></p>
    </div>} />;
}
