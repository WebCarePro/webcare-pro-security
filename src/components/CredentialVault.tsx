import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { KeyRound } from 'lucide-react';
import { ConfirmDialog } from './ConfirmDialog';
import type { ReportRequest } from '../hooks/useScanRecords';

const base = '/webcare-pro-security/v1/vault/';
const labels = {
  idle: __('Ready to preview', 'webcare-pro-security'),
  staging: __('Preparing encrypted recovery copies', 'webcare-pro-security'),
  committing: __('Checking saved credentials before switching keys', 'webcare-pro-security'),
  publishing: __('Replacing private archives', 'webcare-pro-security'),
  checking: __('Reopening the rotated files', 'webcare-pro-security'),
  verified: __('Rotation verified', 'webcare-pro-security'),
  undoing: __('Restoring the original archives', 'webcare-pro-security'),
  reverting: __('Restoring the previous data key', 'webcare-pro-security'),
  checking_undo: __('Checking the restored copies', 'webcare-pro-security'),
  rolled_back: __('Rollback verified', 'webcare-pro-security'),
  cancelled: __('Cancelled before the key changed', 'webcare-pro-security'),
  cleaning: __('Removing temporary recovery copies', 'webcare-pro-security'),
};
const folders: Record<string, string> = {
  quarantine: __('Quarantine', 'webcare-pro-security'),
  'file-backups': __('File backups', 'webcare-pro-security'),
  transactions: __('Repairs', 'webcare-pro-security'),
  'surgical-snapshots': __('File snapshots', 'webcare-pro-security'),
  'remediation-backups': __('Accounts and database rows', 'webcare-pro-security'),
  'fim-vault': __('File integrity baselines', 'webcare-pro-security'),
  'server-snapshots': __('Server configuration', 'webcare-pro-security'),
};
type Phase = keyof typeof labels;
type Totals = {
  credentials: number; archives: number; bytes: number; required_bytes: number; groups: Record<string, number>;
};
type Status = {
  phase: Phase; job: string; owned: boolean; needs_recovery: boolean; source: 'dedicated' | 'wordpress';
  generation: number | null; cursor: number; totals: Totals | null;
  result: 'verified' | 'rolled_back' | 'cancelled' | ''; checked: number | null; started: number | null;
};
type Prompt = 'rollback' | 'finish' | 'claim' | 'recover' | 'start';
type Operation = Prompt | 'status' | 'preview' | 'step';
type Preview = { token: string; totals: Totals };
const complete = (phase: Phase) => ['verified', 'rolled_back', 'cancelled'].includes(phase);
const canUndo = (phase: Phase) => ['staging', 'committing', 'publishing', 'checking', 'verified'].includes(phase);
const count = (value: unknown) => Number.isSafeInteger(value) && Number(value) >= 0;
const date = (value: number | null) => value ? new Date(value * 1000).toLocaleString() : '';
function validTotals(value: Totals) {
  return value && count(value.credentials) && count(value.archives) && value.archives <= 512 && count(value.bytes)
    && count(value.required_bytes) && value.groups && typeof value.groups === 'object'
    && Object.entries(value.groups).every(([group, n]) => Object.hasOwn(folders, group) && count(n))
    && Object.values(value.groups).reduce((sum, n) => sum + n, 0) === value.archives;
}
function validStatus(value: Status) {
  return value && Object.hasOwn(labels, value.phase) && typeof value.owned === 'boolean'
    && typeof value.needs_recovery === 'boolean' && (value.needs_recovery || count(value.generation))
    && ['dedicated', 'wordpress'].includes(value.source) && count(value.cursor)
    && ['', 'verified', 'rolled_back', 'cancelled'].includes(value.result)
    && (!['verified', 'rolled_back'].includes(value.phase) || (count(value.checked) && !!value.checked))
    && ((value.phase === 'idle' && !value.job && !value.totals && !value.needs_recovery)
      || (/^[a-f0-9]{32}$/.test(value.job) && value.totals && validTotals(value.totals) && value.cursor <= value.totals.archives));
}

function Coverage({ totals }: { totals: Totals }) {
  return <div className="webcare-keys-inventory">
    <dl>
      <div><dt>{__('Saved entries', 'webcare-pro-security')}</dt><dd>{totals.credentials}</dd></div>
      <div><dt>{__('Private files', 'webcare-pro-security')}</dt><dd>{totals.archives}</dd></div>
      <div><dt>{__('Stored bytes', 'webcare-pro-security')}</dt><dd dir="ltr">{totals.bytes.toLocaleString()}</dd></div>
    </dl>
    {totals.archives > 0 && <p>{Object.entries(totals.groups).map(([key, n]) => `${folders[key]} (${n})`).join(' · ')}</p>}
  </div>;
}

export function CredentialVault({ request }: {request: ReportRequest}) {
  const [status, setStatus] = useState<Status | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [prompt, setPrompt] = useState<Prompt | null>(null);
  const [pending, setPending] = useState<Operation | null>('status');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [pausing, setPausing] = useState(false);
  const controller = useRef<AbortController | null>(null);
  const pause = useRef(false);
  const focus = useRef<HTMLHeadingElement>(null);

  const run = async (operation: Operation) => {
    if (controller.current) return;
    const active = new AbortController();
    controller.current = active;
    pause.current = false;
    setPausing(false);
    setPrompt(null);
    setError('');
    setNotice('');
    setPending(operation);
    setPreview(null);
    let next = operation;
    let job = status?.job || '';
    try {
      // No background timer or automatic retry. Each response acknowledges a single durable step.
      for (let step = 0; step < 1800; ++step) {
        const token = next === 'start' ? preview?.token : next === 'preview' ? '' : job;
        const timeout = window.setTimeout(() => active.abort(), 90000);
        let data;
        try {
          data = await request(next === 'status' ? { path: base + 'status', signal: active.signal }
            : { path: base + 'rotation', method: 'POST', data: {operation: next, token}, signal: active.signal });
        } finally {
          window.clearTimeout(timeout);
        }
        if (controller.current !== active) return;
        if (active.signal.aborted) throw Error();
        if (next === 'preview') {
          if (data?.phase !== 'preview' || !/^[a-f0-9]{64}$/.test(data.token) || !validTotals(data.totals)) throw Error();
          setPreview(data);
          return;
        }
        if (!validStatus(data) || (!['status', 'start'].includes(next) && data.job !== job)
          || (next === 'start' && data.phase !== 'staging')) throw Error();
        job = data.job;
        setStatus(data);
        if (next === 'recover' && !data.needs_recovery) setNotice(__('The saved keyring was restored and the credentials reopened.', 'webcare-pro-security'));
        if (['status', 'recover', 'claim'].includes(next) || !data.owned || data.needs_recovery
          || data.phase === 'idle' || complete(data.phase)) return;
        if (pause.current || document.hidden) {
          setNotice(__('Paused at the last confirmed step. Resume when ready.', 'webcare-pro-security'));
          return;
        }
        next = 'step';
      }
      throw Error();
    } catch (e: any) {
      if (controller.current !== active) return;
      const reason = typeof e?.message === 'string' && /^vault_[a-z]+$/.test(e.code) ? e.message
        : __('The last request could not be confirmed. Refresh status before trying again.', 'webcare-pro-security');
      setError(reason);
    } finally {
      if (controller.current === active) {
        controller.current = null;
        setPending(null);
        if (operation !== 'status' || status) window.requestAnimationFrame(() => focus.current?.focus());
      }
    }
  };

  useEffect(() => {
    const stop = () => { if (document.hidden) pause.current = true; };
    document.addEventListener('visibilitychange', stop);
    void run('status');
    return () => {
      document.removeEventListener('visibilitychange', stop);
      controller.current?.abort();
      controller.current = null;
    };
  }, [request]);

  const busy = !!pending;
  const processing = pending && ['step', 'start', 'rollback', 'finish'].includes(pending);
  const phase = status?.phase || 'idle';
  const active = phase !== 'idle';
  const totals = preview?.totals || status?.totals;
  const progress = !!totals?.archives && ['staging', 'publishing', 'checking', 'undoing', 'checking_undo', 'cleaning'].includes(phase);
  const canAct = status && !error && !busy;
  const action = {
    start: __('Start rotation', 'webcare-pro-security'),
    rollback: phase === 'staging' ? __('Cancel rotation', 'webcare-pro-security') : __('Undo rotation', 'webcare-pro-security'),
    finish: __('Finish and remove copies', 'webcare-pro-security'),
    claim: __('Take over job', 'webcare-pro-security'),
    recover: __('Restore saved keyring', 'webcare-pro-security'),
  };
  const impact = {
    start: __('WebCare Pro will stage encrypted copies, change the data key, and reopen every listed file. Keep the original server secret and a separate backup. You can undo this job until you remove the temporary copies.', 'webcare-pro-security'),
    rollback: __('This cancels pending work and restores the previous key and any files already changed. If a file has changed since the job started, WebCare Pro stops before overwriting it.', 'webcare-pro-security'),
    finish: __('This permanently removes the temporary files for this job and ends the one-click undo option. The encrypted keyring and a short receipt stay in private storage.', 'webcare-pro-security'),
    claim: __('You will become the administrator responsible for the next step. Ask the previous administrator to stop working on this job first.', 'webcare-pro-security'),
    recover: __('WebCare Pro will check the protected local copy against saved credentials and restore the database keyring. Keep the original server secret unchanged.', 'webcare-pro-security'),
  };
  const heading = error ? __('Refresh needed', 'webcare-pro-security')
    : pending === 'status' ? __('Checking the private vault…', 'webcare-pro-security')
    : pending === 'preview' ? __('Counting saved data…', 'webcare-pro-security')
    : status?.needs_recovery ? __('Keyring recovery needed', 'webcare-pro-security')
    : preview ? __('Review what will change', 'webcare-pro-security')
    : labels[phase];
  return <section className="webcare-quarantine-review webcare-keys" aria-label={__('Encryption keys', 'webcare-pro-security')}>
    <header>
      <div className="webcare-keys-title"><KeyRound size={20} aria-hidden="true" />
        <h2>{__('Vault data key', 'webcare-pro-security')}</h2>
      </div>
      <button type="button" className="webcare-btn webcare-btn-secondary" disabled={busy}
        onClick={() => void run('status')}>{__('Refresh status', 'webcare-pro-security')}</button>
    </header>
    <p>{__('Rotate the key used for saved credentials and private recovery files. Processing stays on this server.', 'webcare-pro-security')}</p>
    <div className="webcare-keys-state">
      <h3 ref={focus} tabIndex={-1} role="status">{heading}</h3>
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {status && !error && <>
        {status.needs_recovery ? <p>{__('Pause other vault changes. A protected local copy is available. Use it with the original server secret to restore access.', 'webcare-pro-security')}</p>
          : <>
            <p><strong>{status.source === 'dedicated' ? __('Dedicated server secret', 'webcare-pro-security') : __('WordPress salts', 'webcare-pro-security')}</strong>
              {' · '}{__('Rotations started with a new key', 'webcare-pro-security')} {status.generation}</p>
            {active && status.started && <p>{__('Started', 'webcare-pro-security')} {date(status.started)}</p>}
            {active && !status.owned && <p>{__('Another administrator owns this job. Take over only if you need to continue their work.', 'webcare-pro-security')}</p>}
            {progress && totals && <div className="webcare-keys-progress">
              <label>
                {/* translators: %1$d is the processed file count and %2$d the total for this step. */}
                {sprintf(__('Files this step · %1$d of %2$d', 'webcare-pro-security'), status.cursor, totals.archives)}
                <progress max={totals.archives} value={status.cursor} />
              </label>
            </div>}
            {totals && (active || preview) && <Coverage totals={totals} />}
            {preview && <p>
              {/* translators: %s is the number of bytes needed for the rotation and rollback files. */}
              {sprintf(__('Free space checked. Allow %s bytes for working copies. Files will be authenticated during staging.', 'webcare-pro-security'), preview.totals.required_bytes.toLocaleString())}
            </p>}
            {!active && !preview && status.result && <p>{__('Last job', 'webcare-pro-security')} · {labels[status.result]}
              {status.checked && <> · {date(status.checked)}</>}</p>}
            {active && status.checked && <p>{__('Last verified', 'webcare-pro-security')} {date(status.checked)}</p>}
            {active && !complete(phase) && <p>{__('Work pauses after this step if you leave the page. Return here to resume.', 'webcare-pro-security')}</p>}
            {phase === 'verified' && <p>{__('Confirm that your stored services and recovery copies work before you remove the temporary files. Undo is available until then.', 'webcare-pro-security')}</p>}
            {['cancelled', 'rolled_back'].includes(phase) && <p>{__('Finish to remove temporary files and allow another rotation.', 'webcare-pro-security')}</p>}
            {!active && <p>{__('First save a separate backup of the database, private vault and original server secret. Pause other repairs and credential changes.', 'webcare-pro-security')}</p>}
          </>}
      </>}
      <div className="webcare-quarantine-actions">
        {processing && <button type="button" className="webcare-btn webcare-btn-secondary" disabled={pausing}
          onClick={() => {pause.current = true; setPausing(true);}}>
          {pausing ? __('Pausing…', 'webcare-pro-security') : __('Pause after this step', 'webcare-pro-security')}
        </button>}
        {canAct && (status.needs_recovery
          ? <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => setPrompt('recover')}>{action.recover}</button>
          : !status.owned
            ? <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => setPrompt('claim')}>{action.claim}</button>
            : !active
              ? preview ? <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => setPrompt('start')}>{action.start}</button>
                : <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => void run('preview')}>
                  {__('Preview rotation', 'webcare-pro-security')}</button>
              : <>
                {complete(phase) ? <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => setPrompt('finish')}>{action.finish}</button>
                  : <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => void run('step')}>
                    {__('Resume job', 'webcare-pro-security')}</button>}
                {canUndo(phase) && <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => setPrompt('rollback')}>{action.rollback}</button>}
              </>)}
      </div>
    </div>
    <details>
      <summary>{__('What stays the same and how to recover', 'webcare-pro-security')}</summary>
      <p>{__('This changes the data key only. Keep your server secret or WordPress salts unchanged. Previous data keys stay encrypted so older records, including login data, remain readable.', 'webcare-pro-security')}</p>
      <p>{__('Rotation cannot repair a lost or exposed server secret. If the database keyring is damaged, restore it here with the original secret. If the private store is lost, restore a matching backup of all three parts.', 'webcare-pro-security')}</p>
      <p>{__('For larger jobs, an administrator can continue from the server using WP-CLI. Check the current job before each action.', 'webcare-pro-security')}</p>
      <code dir="ltr">wp webcare vault keys status --user=&lt;admin&gt;</code>
      <code dir="ltr">wp webcare vault keys step --job=&lt;id&gt; --user=&lt;admin&gt;</code>
    </details>
    {prompt && <ConfirmDialog isOpen onClose={() => setPrompt(null)} onConfirm={() => run(prompt)}
      title={action[prompt]} confirmLabel={action[prompt]} variant={prompt === 'finish' ? 'danger' : 'warning'}
      message={<><p>{impact[prompt]}</p>{totals && prompt === 'start' && <Coverage totals={totals} />}</>} />}
  </section>;
}
