import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { ConfirmDialog } from './components/ConfirmDialog';
import type { ReportRequest } from './hooks/useScanRecords';

type RecordItem = {
  id: number;
  original_path: string;
  sha256: string;
  file_size: number;
  status: 'quarantined' | 'restored';
  quarantined_at: string;
  restored_at?: string;
};
type Page = { records: RecordItem[]; total: number; page: number; limit: number; checked_at: string };
type Filters = { page: number; status: string; search: string };
type Action =
  | { kind: 'restore'; file: RecordItem; revision: string; checked: string }
  | { kind: 'remove'; file: RecordItem }
  | { kind: 'clear'; files: RecordItem[] };
type Props = { apiRequest: ReportRequest; onChange?: () => void };

const initial: Filters = { page: 1, status: 'all', search: '' };
const base = '/webcare-pro-security/v1/quarantine';
const timestamp = (date: string) => new Date(date).toLocaleString();
const validDate = (date: unknown) => typeof date === 'string' && Number.isFinite(Date.parse(date));
const digest = (value: unknown) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
function validPage(data: any): data is Page {
  return data?.success === true && Array.isArray(data.records) && Number.isSafeInteger(data.total)
    && data.total >= 0 && data.limit === 25 && Number.isSafeInteger(data.page) && data.page > 0
    && data.page <= Math.max(1, Math.ceil(data.total / data.limit)) && validDate(data.checked_at)
    && data.records.length === Math.min(data.limit, data.total - (data.page - 1) * data.limit)
    && data.records.every((file: RecordItem) => file && Number.isSafeInteger(file.id) && file.id > 0
      && ['restored', 'quarantined'].includes(file.status) && typeof file.original_path === 'string' && file.original_path
      && Number.isSafeInteger(file.file_size) && file.file_size >= 0 && digest(file.sha256));
}

export function QuarantinePage({ apiRequest, onChange }: Props) {
  const [filters, setFilters] = useState(initial);
  const [search, setSearch] = useState('');
  const [data, setData] = useState<Page | null>(null);
  const [busy, setBusy] = useState(true);
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState<{ message: string; error?: boolean } | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [pending, setPending] = useState(false);
  const [checking, setChecking] = useState(0);
  const preview = useRef<AbortController | null>(null);
  const saving = useRef(false);
  const mounted = useRef(false);
  const result = useRef<HTMLParagraphElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; preview.current?.abort(); };
  }, []);
  useEffect(() => {
    const request = new AbortController();
    setBusy(true);
    setFailed(false);
    void (async () => {
      try {
        const response = await apiRequest({
          ...(filters.search ? { path: base + '/search', method: 'POST', data: filters }
            : { path: filters.status === 'all' && filters.page === 1 ? base : base + `?page=${filters.page}&status=${filters.status}` }),
          signal: request.signal,
        });
        if (!validPage(response)) throw Error('unavailable');
        if (!request.signal.aborted) setData(response);
      } catch {
        if (!request.signal.aborted) setFailed(true);
      } finally {
        if (!request.signal.aborted) setBusy(false);
      }
    })();
    return () => request.abort();
  }, [filters, apiRequest]);

  const change = (patch: Partial<Filters>) => {
    preview.current?.abort();
    setChecking(0);
    setNotice(null);
    setFilters(previous => ({ ...previous, ...patch }));
  };
  function announce(message: string, error = false) {
    setNotice({message, error});
    window.requestAnimationFrame(() => result.current?.focus());
  }

  async function review(file: RecordItem) {
    preview.current?.abort();
    const controller = new AbortController();
    preview.current = controller;
    setChecking(file.id);
    setNotice(null);
    try {
      const res = await apiRequest({ path: `${base}/${file.id}/preview`, signal: controller.signal });
      if (controller.signal.aborted) return;
      if (res?.success === false && typeof res.message === 'string') return announce(res.message, true);
      if (res?.success !== true || res.id !== file.id || res.sha256 !== file.sha256
        || res.original_path !== file.original_path || res.file_size !== file.file_size
        || !digest(res.revision) || !validDate(res.checked_at)) throw Error('stale');
      setAction({ kind: 'restore', file, revision: res.revision, checked: res.checked_at });
    } catch {
      if (!controller.signal.aborted) announce(__('Preview unavailable. Refresh the vault and check the file again.', 'webcare-pro-security'), true);
    } finally {
      if (!controller.signal.aborted) setChecking(0);
    }
  }

  async function confirm() {
    if (!action || saving.current) return;
    saving.current = true;
    setPending(true);
    try {
      const res = await apiRequest(action.kind === 'restore'
        ? { path: `${base}/${action.file.id}/restore`, method: 'POST', data: { revision: action.revision } }
        : action.kind === 'remove'
          ? { path: `${base}/${action.file.id}`, method: 'DELETE', data: {status: action.file.status, sha256: action.file.sha256} }
          : { path: base + '/restored', method: 'DELETE', data: {ids: action.files.map(file => file.id)} });
      if (!mounted.current) return;
      if (action.kind === 'restore') {
        if (!validDate(res?.checked_at)) throw Error('unconfirmed');
        const verified = res.success === true && res.id === action.file.id && res.sha256 === action.file.sha256 && res.verification === 'verified';
        const status = verified ? __('Verified', 'webcare-pro-security')
          : res.success === false && res.verification === 'rolled_back'
            ? __('Rolled back', 'webcare-pro-security') : __('Verification incomplete', 'webcare-pro-security');
        const next = verified ? __('The restored file and vault record match. Check the affected page and run a new scan.', 'webcare-pro-security')
          : res.success === false && typeof res.message === 'string' ? res.message : __('Check the destination and vault record.', 'webcare-pro-security');
        announce(`${status} · ${timestamp(res.checked_at)} · ${action.file.original_path} — ${next}`, !verified);
      } else {
        if (res?.success !== true || (action.kind === 'clear' && res.removed !== action.files.length)) throw Error('unconfirmed');
        announce(res.message || __('Removal confirmed.', 'webcare-pro-security'));
      }
    } catch {
      if (mounted.current) announce(__('Verification incomplete. Check the current file and vault record before trying again.', 'webcare-pro-security'), true);
    } finally {
      saving.current = false;
      if (mounted.current) {
        setPending(false);
        setAction(null);
        setFilters(previous => ({ ...previous, page: data?.page ?? 1 }));
        onChange?.();
      }
    }
  }

  const restored = data?.records.filter(row => row.status === 'restored') ?? [];
  const pages = data ? Math.ceil(data.total / data.limit) : 0;
  const disabled = busy || failed || !!checking || pending;
  const removeCopy = action?.kind === 'remove' && action.file.status === 'quarantined';
  return (
    <section className="webcare-quarantine-review webcare-waf-table-card" aria-label={__('Quarantined files', 'webcare-pro-security')}>
      <header>
        <div>
          <h2>{__('Quarantined files', 'webcare-pro-security')}</h2>
          <p>{__('Review a private copy before returning it to your site. Times on file records use the site time zone.', 'webcare-pro-security')}</p>
        </div>
        <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => change({})} disabled={busy}>
          {failed ? __('Retry', 'webcare-pro-security') : __('Refresh', 'webcare-pro-security')}
        </button>
      </header>
      <form onSubmit={event => { event.preventDefault(); change({ search: search.trim(), page: 1 }); }}>
        <label>{__('File name or path', 'webcare-pro-security')}
          <input type="search" ref={searchRef} className="webcare-input" value={search} autoComplete="off"
            maxLength={128} onChange={event => setSearch(event.target.value)} />
        </label>
        <label>{__('Status', 'webcare-pro-security')}
          <select className="webcare-input" value={filters.status} onChange={event => change({status: event.target.value, search: search.trim(), page: 1})}>
            <option value="all">{__('All records', 'webcare-pro-security')}</option>
            <option value="quarantined">{__('In quarantine', 'webcare-pro-security')}</option>
            <option value="restored">{__('Restored', 'webcare-pro-security')}</option>
          </select>
        </label>
        <button type="submit" className="webcare-btn webcare-btn-secondary">{__('Search files', 'webcare-pro-security')}</button>
        {(search || filters.search || filters.status !== 'all') && <button type="button" className="webcare-btn webcare-btn-secondary"
          onClick={() => { setSearch(''); change(initial); searchRef.current?.focus(); }}>{__('Clear filters', 'webcare-pro-security')}</button>}
      </form>
      {notice && <p className="webcare-report-message" ref={result} tabIndex={-1}
        role={notice.error ? 'alert' : 'status'}>{notice.message}</p>}
      {failed && <p role="alert">{__('Quarantine records unavailable. Check private storage and retry.', 'webcare-pro-security')}</p>}
      {busy && <p role="status">{__('Loading quarantine…', 'webcare-pro-security')}</p>}
      {data && <>
        <p role="status">
          {failed || busy ? __('Last confirmed list', 'webcare-pro-security') : __('Matching records', 'webcare-pro-security')}
          {' · '}{data.total.toLocaleString()}{' · '}{timestamp(data.checked_at)}
        </p>
        {!data.total && !busy && !failed && <p>{filters.search || filters.status !== 'all'
          ? __('No records match these filters.', 'webcare-pro-security') : __('No files are recorded in this vault.', 'webcare-pro-security')}</p>}
        <ul>
          {data.records.map(file => {
            const isolated = file.status === 'quarantined';
            return <li key={file.id}>
              <div>
                <span className={`webcare-badge-pill ${isolated ? 'webcare-badge-warn' : 'webcare-badge-info'}`}>
                  {isolated ? __('In quarantine', 'webcare-pro-security') : __('Restored', 'webcare-pro-security')}
                </span>
                <code dir="ltr">{file.original_path}</code>
                <small>{(isolated ? file.quarantined_at : file.restored_at) || __('Time unavailable', 'webcare-pro-security')}
                  {' · '}{file.file_size.toLocaleString()} {__('bytes', 'webcare-pro-security')}</small>
                <details><summary>{__('File fingerprint', 'webcare-pro-security')}</summary><code dir="ltr">SHA-256 {file.sha256}</code></details>
              </div>
              <div className="webcare-quarantine-actions">
                {isolated && <button type="button" className="webcare-btn webcare-btn-primary" disabled={disabled}
                  onClick={() => review(file)}>
                  {checking === file.id ? __('Checking…', 'webcare-pro-security') : __('Preview restore', 'webcare-pro-security')}
                  <span className="screen-reader-text"> {file.original_path}</span>
                </button>}
                <button type="button" className="webcare-btn webcare-btn-secondary" disabled={disabled}
                  onClick={() => setAction({kind: 'remove', file})}>
                  {isolated ? __('Delete copy', 'webcare-pro-security') : __('Remove record', 'webcare-pro-security')}
                  <span className="screen-reader-text"> {file.original_path}</span>
                </button>
              </div>
            </li>;
          })}
        </ul>
        <footer>
          {pages > 1 && <nav aria-label={__('Quarantine pages', 'webcare-pro-security')}>
            <button className="webcare-btn webcare-btn-secondary" type="button" disabled={busy || failed || data.page <= 1}
              onClick={() => change({page: data.page - 1})}>{__('Previous', 'webcare-pro-security')}</button>
            {/* translators: 1: current page, 2: number of pages. */}
            <span>{sprintf(__('Page %1$d of %2$d', 'webcare-pro-security'), data.page, pages)}</span>
            <button className="webcare-btn webcare-btn-secondary" type="button" disabled={busy || failed || data.page >= pages}
              onClick={() => change({page: data.page + 1})}>{__('Next', 'webcare-pro-security')}</button>
          </nav>}
          {restored.length > 1 && <button className="webcare-btn webcare-btn-secondary" type="button" disabled={disabled}
            onClick={() => setAction({kind: 'clear', files: restored})}>
            {__('Remove restored history on this page', 'webcare-pro-security')} ({restored.length})
          </button>}
        </footer>
      </>}
      {action && <ConfirmDialog isOpen isLoading={pending} onClose={() => setAction(null)} onConfirm={confirm}
        title={action.kind === 'restore' ? __('Preview restore', 'webcare-pro-security')
          : removeCopy ? __('Permanently delete this copy?', 'webcare-pro-security') : __('Remove restored history?', 'webcare-pro-security')}
        variant={removeCopy ? 'danger' : 'warning'}
        confirmLabel={action.kind === 'restore' ? __('Restore file', 'webcare-pro-security')
          : removeCopy ? __('Delete permanently', 'webcare-pro-security') : __('Remove history', 'webcare-pro-security')}
        message={action.kind === 'restore' ? <div className="webcare-restore-preview">
          <p>{__('File in quarantine', 'webcare-pro-security')} · {action.file.quarantined_at} · {action.file.file_size.toLocaleString()} {__('bytes', 'webcare-pro-security')}</p>
          <code dir="ltr">{action.file.original_path}</code>
          <p>{__('Private copy found. Original location is free.', 'webcare-pro-security')} {timestamp(action.checked)}</p>
          <p>{__('Restore only if you recognize this file. It will become available on your site. No existing file will be replaced.', 'webcare-pro-security')}</p>
          <p>{__('WebCare Pro checks the fingerprint before placing the file, then verifies the restored bytes and vault record before removing the copy.', 'webcare-pro-security')}</p>
          <code dir="ltr">SHA-256 {action.file.sha256}</code>
          <p>{__('To isolate it again, review the reopened finding in Scanner.', 'webcare-pro-security')}</p>
        </div> : <>
          <p>{removeCopy ? __('This permanently removes the private file and its record. You cannot undo this action.', 'webcare-pro-security')
            : __('This removes only the history shown below. Restored files stay in place.', 'webcare-pro-security')}</p>
          {(action.kind === 'clear' ? action.files : [action.file]).map(file => <p key={file.id}><code dir="ltr">{file.original_path}</code></p>)}
        </>} />}
    </section>
  );
}
