import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { ReportRequest } from '../hooks/useScanRecords';
import { ConfirmDialog } from './ConfirmDialog';

const base = '/webcare-pro-security/v1/';
const pageSize = 20;
const repairs = {
  completed: __('Repair recorded', 'webcare-pro-security'),
  cancelled: __('Cancelled before making changes', 'webcare-pro-security'),
  in_progress: __('Unfinished repair', 'webcare-pro-security'),
  rollback_applying: __('Rollback started', 'webcare-pro-security'),
  rollback_partial_failure: __('Incomplete rollback', 'webcare-pro-security'),
  rolled_back: __('Rollback verified', 'webcare-pro-security'),
};
const accounts = {
  missing: __('Account missing', 'webcare-pro-security'),
  reset_required: __('Password reset required', 'webcare-pro-security'),
  occupied: __('Account ID, login or email is in use', 'webcare-pro-security'),
  access: __('Access change can be undone', 'webcare-pro-security'),
  matches: __('Access already matches', 'webcare-pro-security'),
  changed: __('Account changed since the repair', 'webcare-pro-security'),
  unavailable: __('Review permissions and available roles', 'webcare-pro-security'),
};

type Transaction = {
  tx_id: string; title: string; revision: string; status: keyof typeof repairs; timestamp: number;
  total_items: number; files_count: number; db_count: number; users_count: number; sample_targets: string[]; author_posts?: number[];
};
type Copy = {
  user_id: number; user_login: string; backup_file: string; revision: string; created_at: number;
  state: keyof typeof accounts; roles: string[]; direct_grants: number;
};
type Decision = { kind: 'undo'; record: Transaction } | { kind: 'restore' | 'delete'; record: Copy };
type Props = { apiRequest: ReportRequest; onRollbackComplete?: () => void };
const valid = (n: unknown) => Number.isSafeInteger(n) && Number(n) >= 0;
const revision = (s: string) => /^[0-9a-f]{64}$/.test(s);
const time = (stamp: number) => new Date(stamp * 1000).toLocaleString();
const primary = 'webcare-btn webcare-btn-primary';
const secondary = 'webcare-btn webcare-btn-secondary';

async function read<T>(api: ReportRequest, route: string, key: string, validate: (item: T) => boolean, signal: AbortSignal): Promise<T[]> {
  const result = await api({path: base + route, signal});
  if (result?.success !== true || !Array.isArray(result[key]) || result[key].length !== result.count
    || result.count > 512 || !result[key].every(validate)) throw Error();
  return result[key];
}
function readRepairs(api: ReportRequest, signal: AbortSignal) {
  return read<Transaction>(api, 'transactions/list', 'transactions', t => t && /^tx_[0-9]{8}_[0-9]{6}_[a-zA-Z0-9]+$/.test(t.tx_id)
    && revision(t.revision) && typeof t.title === 'string' && Object.hasOwn(repairs, t.status)
    && [t.timestamp, t.total_items, t.db_count, t.users_count, t.files_count].every(valid)
    && t.total_items === t.files_count + t.db_count + t.users_count
    && (t.author_posts === undefined || (Array.isArray(t.author_posts) && t.author_posts.length <= 25 && t.author_posts.every(valid)))
    && Array.isArray(t.sample_targets) && t.sample_targets.every(p => typeof p === 'string'), signal);
}
function readCopies(api: ReportRequest, signal: AbortSignal) {
  return read<Copy>(api, 'users/backups', 'backups', c => c && valid(c.user_id) && c.user_id > 0 && valid(c.direct_grants)
    && valid(c.created_at) && revision(c.revision) && typeof c.backup_file === 'string' && typeof c.user_login === 'string'
    && Object.hasOwn(accounts, c.state) && Array.isArray(c.roles) && c.roles.every(r => typeof r === 'string'), signal);
}

function Pager({ page, count, label, change }: {page: number; count: number; label: string; change: (n: number) => void}) {
  if (count <= pageSize) return null;
  const pages = Math.ceil(count / pageSize);
  return <nav aria-label={label}>
    <button className={secondary} type="button" disabled={page <= 1} onClick={() => change(page - 1)}>{__('Previous', 'webcare-pro-security')}</button>
    {/* translators: %1$d is the current page and %2$d the total. */}
    <span>{sprintf(__('Page %1$d of %2$d', 'webcare-pro-security'), page, pages)}</span>
    <button className={secondary} type="button" disabled={page >= pages} onClick={() => change(page + 1)}>{__('Next', 'webcare-pro-security')}</button>
  </nav>;
}

export function RemediationTransactionsCard({apiRequest, onRollbackComplete}: Props) {
  const [tx, setTx] = useState<Transaction[]>([]);
  const [copies, setCopies] = useState<Copy[]>([]);
  const [txPage, setTxPage] = useState(1);
  const [userPage, setUserPage] = useState(1);
  const [loaded, setLoaded] = useState({transactions:false, users:false});
  const [busy, setBusy] = useState(true);
  const [saving, setSaving] = useState(false);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [message, setMessage] = useState<{text:string; error?:boolean} | null>(null);
  const active = useRef<AbortController | null>(null);
  const feedback = useRef<HTMLDivElement>(null);
  const refresh = async (change?: Decision) => {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const signal = controller.signal;
    setBusy(true);
    setSaving(!!change);
    setMessage(null);
    const timeout = window.setTimeout(() => controller.abort(), 75000);
    try {
      let result;
      if (change) {
        const route = change.kind === 'undo' ? 'transactions/rollback' : change.kind === 'delete' ? 'users/backups/delete' : 'users/restore';
        const data = change.kind === 'undo' ? {tx_id: change.record.tx_id, revision: change.record.revision}
          : {backup_file: change.record.backup_file, revision: change.record.revision};
        result = await apiRequest({path: base + route, method:'POST', data, signal});
        if (result?.success !== true || result.verification !== 'verified' || !result.message || typeof result.message !== 'string') throw Error();
      }
      const [transactions, users] = await Promise.allSettled([readRepairs(apiRequest, signal), readCopies(apiRequest, signal)]);
      if (active.current !== controller) return;
      if (signal.aborted) throw Error();
      setLoaded({transactions:transactions.status === 'fulfilled', users:users.status === 'fulfilled'});
      if (transactions.status === 'fulfilled') {
        setTx(transactions.value);
        setTxPage(n => Math.max(1, Math.min(n, Math.ceil(transactions.value.length / pageSize))));
      }
      if (users.status === 'fulfilled') {
        setCopies(users.value);
        setUserPage(n => Math.max(1, Math.min(n, Math.ceil(users.value.length / pageSize))));
      }
      if (change) {
        if (change.kind === 'undo') {
          if (transactions.status !== 'fulfilled' || transactions.value.find(t => t.tx_id === change.record.tx_id)?.status !== 'rolled_back') throw Error();
        } else {
          if (users.status !== 'fulfilled') throw Error();
          const copy = users.value.find(c => c.backup_file === change.record.backup_file);
          if (change.kind === 'delete' ? !!copy : copy?.state !== (change.record.state === 'missing' ? 'reset_required' : 'matches')) throw Error();
        }
        setMessage({text:result.message});
        onRollbackComplete?.();
      }
    } catch (e: any) {
      if (active.current !== controller) return;
      setLoaded({transactions:false, users:false});
      setMessage({error:true, text: typeof e?.message === 'string' && /^(repair|account)_/.test(e.code)
        ? e.message : __('Could not confirm the result. Refresh before taking another action.', 'webcare-pro-security')});
    } finally {
      window.clearTimeout(timeout);
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
        setSaving(false);
        setDecision(null);
        if (change) window.requestAnimationFrame(() => feedback.current?.focus());
      }
    }
  };

  useEffect(() => {
    void refresh();
    return () => {active.current?.abort(); active.current = null;};
  }, [apiRequest]);

  const heading = decision?.kind === 'undo' ? __('Review rollback', 'webcare-pro-security')
    : decision?.kind === 'delete' ? __('Delete the saved copy?', 'webcare-pro-security')
    : decision?.record.state === 'access' ? __('Review access change', 'webcare-pro-security') : __('Review profile recovery', 'webcare-pro-security');
  const confirm = decision?.kind === 'undo' ? __('Undo repair', 'webcare-pro-security')
    : decision?.kind === 'delete' ? __('Delete copy permanently', 'webcare-pro-security')
    : decision?.record.state === 'access' ? __('Restore access settings', 'webcare-pro-security') : __('Restore profile', 'webcare-pro-security');

  return <section className="webcare-quarantine-review webcare-waf-table-card" aria-label={__('Undo and rollback', 'webcare-pro-security')}>
    <header>
      <h2>{__('Undo & Rollback', 'webcare-pro-security')}</h2>
      <button type="button" className={secondary} disabled={busy} onClick={() => void refresh()}>
        {busy ? __('Checking records…', 'webcare-pro-security') : __('Refresh records', 'webcare-pro-security')}
      </button>
    </header>
    <p>{__('Review the saved changes before restoring. Keep a separate site backup and check affected pages afterwards.', 'webcare-pro-security')}</p>
    <div ref={feedback} tabIndex={-1}>
      {message && <p role={message.error ? 'alert' : 'status'}>{message.text}</p>}
    </div>

    <h3>{__('Repair history', 'webcare-pro-security')} {loaded.transactions && <>({tx.length})</>}</h3>
    {!busy && !loaded.transactions && <p role="alert">{__('Repair history unavailable. Check private storage and refresh.', 'webcare-pro-security')}</p>}
    {!busy && loaded.transactions && !tx.length && <p>{__('No repair records were found.', 'webcare-pro-security')}</p>}
    <ul>{tx.slice((txPage - 1) * pageSize, txPage * pageSize).map(t => <li key={t.tx_id}>
      <div>
        <p><strong>{t.title || __('Untitled repair', 'webcare-pro-security')}</strong> · {time(t.timestamp)}</p>
        <p>{repairs[t.status]}</p>
        <small>{__('Files', 'webcare-pro-security')} {t.files_count} · {__('Database rows', 'webcare-pro-security')} {t.db_count} · {__('Accounts', 'webcare-pro-security')} {t.users_count}</small>
        {t.sample_targets.length > 0 && <details>
          <summary>{__('Sample paths', 'webcare-pro-security')} ({t.sample_targets.length})</summary>
          {t.sample_targets.map((p,i) => <code dir="ltr" key={i}>{p}</code>)}
        </details>}
      </div>
      {t.status !== 'rolled_back' && t.status !== 'cancelled' && (t.total_items > 0 || t.status === 'in_progress') &&
        <button type="button" className={secondary} disabled={busy || !loaded.transactions}
          onClick={() => setDecision({kind:'undo', record:t})}>{__('Review rollback', 'webcare-pro-security')}</button>}
    </li>)}</ul>
    <Pager count={tx.length} page={txPage} label={__('Repair pages', 'webcare-pro-security')} change={setTxPage} />

    <h3>{__('Account copies', 'webcare-pro-security')} {loaded.users && <>({copies.length})</>}</h3>
    {!busy && !loaded.users && <p role="alert">{__('Account copies unavailable. Check access and refresh.', 'webcare-pro-security')}</p>}
    {!busy && loaded.users && !copies.length && <p>{__('No saved account copies were found.', 'webcare-pro-security')}</p>}
    <ul>{copies.slice((userPage - 1) * pageSize, userPage * pageSize).map(c => <li key={c.backup_file}>
      <div>
        <p><strong>{c.user_login}</strong> · #{c.user_id} · {time(c.created_at)}</p>
        <p>{accounts[c.state]}</p>
        {c.state === 'reset_required' && <p><a href="users.php">{__('Verify the owner and reset the password in Users', 'webcare-pro-security')}</a></p>}
        <small>{__('Saved roles', 'webcare-pro-security')} · {c.roles.join(', ') || __('None', 'webcare-pro-security')}</small>
      </div>
      <div className="webcare-quarantine-actions">
        {['access', 'missing'].includes(c.state) && <button type="button" className={primary} disabled={!loaded.users || busy}
          onClick={() => setDecision({kind:'restore', record:c})}>{__('Review restore', 'webcare-pro-security')}</button>}
        <button type="button" className={secondary} disabled={!loaded.users || busy}
          onClick={() => setDecision({kind:'delete', record:c})}>{__('Delete copy', 'webcare-pro-security')}</button>
      </div>
    </li>)}</ul>
    <Pager count={copies.length} page={userPage} label={__('Account pages', 'webcare-pro-security')} change={setUserPage} />

    {decision && <ConfirmDialog isOpen title={heading} confirmLabel={confirm} isLoading={saving}
      variant={decision.kind === 'delete' ? 'danger' : 'warning'} onClose={() => setDecision(null)}
      onConfirm={() => refresh(decision)}
      message={decision.kind === 'undo' ? <>
        <p><strong>{decision.record.title}</strong> · {time(decision.record.timestamp)}</p>
        <p>{__('Files', 'webcare-pro-security')} {decision.record.files_count} · {__('Database rows', 'webcare-pro-security')} {decision.record.db_count} · {__('Accounts', 'webcare-pro-security')} {decision.record.users_count}</p>
        <p>{__('Stop other repairs first. This attempts each saved change separately. A changed target stays untouched and may leave the rollback incomplete.', 'webcare-pro-security')}</p>
        {decision.record.users_count > 0 && <p>{__('Check each affected account before restoring access. Recreated accounts require password resets.', 'webcare-pro-security')}</p>}
        {!!decision.record.author_posts?.length && <p>{__('This restores the previous missing author reference for these post IDs', 'webcare-pro-security')} · {decision.record.author_posts.join(', ')}</p>}
        {decision.record.sample_targets.map((p,i) => <code key={i} dir="ltr">{p}</code>)}
      </> : <>
        <p><strong>{decision.record.user_login}</strong> · #{decision.record.user_id} · {time(decision.record.created_at)}</p>
        {decision.kind === 'delete' ? <p>{__('This permanently removes this recovery copy. The current WordPress account stays unchanged.', 'webcare-pro-security')}</p>
          : <>
            <p>{__('Saved roles', 'webcare-pro-security')} · {decision.record.roles.join(', ') || __('None', 'webcare-pro-security')}</p>
            {decision.record.state === 'access' ? <>
              <p>{__('This restores the saved access settings, including individual permissions. Confirm that each grant is appropriate. The profile and password stay unchanged.', 'webcare-pro-security')}</p>
              <p>{__('Individual permissions', 'webcare-pro-security')} · {decision.record.direct_grants}</p>
            </> : <p>{__('This recreates the core profile and eligible roles. Verify the owner and reset their password in WordPress Users. Sessions, individual grants and third-party settings stay excluded. Posts keep their current author.', 'webcare-pro-security')}</p>}
          </>}
      </>} />}
  </section>;
}
