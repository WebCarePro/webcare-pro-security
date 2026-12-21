import { ReportPager } from './components/ReportPager';
import { useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { scanScope as scope } from './utils/scanScope';
import { ArrowLeft, ArrowRight, RefreshCw, History, FileSearch, Copy } from 'lucide-react';
import { showConfirm, toast } from './utils/dialog';
import { copyToClipboard } from './utils/clipboard';
import { scanOutcome, reportCoverage } from './scanProgress';
import { buildAdminUrl } from './utils/routeRegistry';
import { resolveScanInterruptionRecord, resolveScanExecutionTrace } from './utils/scanDetailHelpers';
import { useScanRecords, type ReportRequest } from './hooks/useScanRecords';
import { HistoryExport, FindingsExport, saveReport } from './components/ScanReportExports';

import { RunStatus } from './components/RunStatus';
const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value.toLocaleString() : '—';
const primary = 'webcare-btn webcare-btn-primary';
const secondary = 'webcare-btn webcare-btn-secondary';
const logs = 'webcare-pro-logs';
const scanUrl = (id?: number) => buildAdminUrl('webcare-pro-scanner', 'malware', 'issues', id ? { scan_id: id } : {});

type Records = ReturnType<typeof useScanRecords>;
function Report({ records, request }: { records: Records; request: ReportRequest }) {
  const { detail, reportId, filters, changeFilters, page, setPage, pending, error, reload, select } = records;
  const [downloading, setDownloading] = useState(false);
  const [privateError, setPrivateError] = useState(false);
  const [copyMessage, setCopyMessage] = useState('');
  const download = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const interrupted = resolveScanInterruptionRecord(detail);
  const events = resolveScanExecutionTrace(detail);
  const coverage = reportCoverage(detail);
  const diag = detail?.diagnostics;
  const scan = detail?.scan;
  const link = buildAdminUrl(logs, 'scans', '', { scanresults: reportId! });
  const outcome = scanOutcome(scan, detail);
  const refreshing = Boolean(error || pending);

  useEffect(() => () => download.current?.abort(), []);
  useEffect(() => {
    const close = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented && !document.querySelector('[aria-modal="true"], dialog[open]')) select(null);
    };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [select]);

  async function saveManifest() {
    if (download.current || !reportId) return;
    const controller = new AbortController();
    download.current = controller;
    setDownloading(true);
    setPrivateError(false);
    try {
      const response: Response = await request({ path: `/scan/manifest/download?scan_id=${reportId}&format=raw`,
        method: 'GET', parse: false, signal: controller.signal });
      if (!response.ok) throw Error();
      let blob: Blob;
      if (response.headers.get('Content-Disposition')) blob = await response.blob();
      else {
        const data = await response.json();
        if (typeof data.manifest_json !== 'string') throw Error();
        blob = new Blob([data.manifest_json], {type: 'application/json'});
      }
      if (!controller.signal.aborted) saveReport(blob, 'webcare-private-manifest-' + reportId + '.json');
    } catch {
      if (!controller.signal.aborted) setPrivateError(true);
    } finally {
      download.current = null;
      if (!controller.signal.aborted) setDownloading(false);
    }
  }

  return <section className="webcare-report-card" id="webcare-scan-log-inspector" tabIndex={-1} aria-labelledby="webcare-report-title">
    <div className="webcare-report-actions">
      <button className={secondary} type="button" onClick={() => select(null)}><ArrowLeft size={16} /> {__('Close report', 'webcare-pro-security')}</button>
      <button type="button" className={secondary} onClick={async () => setCopyMessage(await copyToClipboard(new URL(link, location.href).href)
        ? __('Link copied.', 'webcare-pro-security') : __('Copy the address from your browser.', 'webcare-pro-security'))}>
        <Copy size={15} />{__('Copy report link', 'webcare-pro-security')}
      </button>
      <span role="status">{copyMessage}</span>
    </div>
    <h2 id="webcare-report-title">{__('Report', 'webcare-pro-security')} #{reportId}{scan && ' · ' + scope(scan)}</h2>
    {error && <div role="alert" className="webcare-report-notice">
      {error === 'changed' ? __('This report changed. Refresh before continuing.', 'webcare-pro-security')
        : __('The report could not be loaded. It may have expired or storage may be busy.', 'webcare-pro-security')}
      <button type="button" className={secondary} onClick={reload}>{__('Retry', 'webcare-pro-security')}</button>
    </div>}
    {pending && <p role="status">{__('Reading report…', 'webcare-pro-security')}</p>}
    {detail && scan && <>
      <RunStatus scan={scan} detail={detail} />
      {refreshing && <p>{__('Showing the previous response until new data is available.', 'webcare-pro-security')}</p>}
      {outcome.state === 'stopped' && <div className="webcare-report-notice">
        <strong>{interrupted.title || interrupted.reason_code || __('The scan stopped before completion.', 'webcare-pro-security')}</strong>
        <p>{interrupted.explanation || interrupted.message || __('Review the activity below before starting another scan.', 'webcare-pro-security')}</p>
        {interrupted.recommended_action && <p>{String(interrupted.recommended_action)}</p>}
      </div>}
      <dl className="webcare-report-grid">
        <div><dt>{__('Fully checked', 'webcare-pro-security')}</dt><dd>{number(coverage?.complete_files)}</dd></div>
        <div><dt>{__('Open findings', 'webcare-pro-security')}</dt><dd>{number(detail.status_counts.open)}</dd></div>
        <div><dt>{__('Checks completed', 'webcare-pro-security')}</dt><dd>{number(diag?.engines_completed ?? diag?.engines_active)}</dd></div>
        <div><dt>{__('Files per second', 'webcare-pro-security')}</dt><dd>{number(diag?.files_per_second)}</dd></div>
      </dl>
      {coverage && <p>
        {__('Partial', 'webcare-pro-security')} {number(coverage.partial_files)} · {__('Skipped', 'webcare-pro-security')} {number(coverage.skipped_files)} · {__('Failed', 'webcare-pro-security')} {number(coverage.error_files)} · {__('Reused metadata', 'webcare-pro-security')} {number(coverage.reused_metadata)} · {__('Reused verified content', 'webcare-pro-security')} {number(coverage.reused_verified_bytes)} · {__('Incomplete checks', 'webcare-pro-security')} {number(coverage.incomplete_engines)}
      </p>}
      {!coverage && <p>{__('Full coverage could not be verified. Missing measurements are shown as a dash.', 'webcare-pro-security')}</p>}
      <details className="webcare-report-tools">
        <summary>{__('Timing, environment and activity', 'webcare-pro-security')}</summary>
        <p>{scan.created_at} · {diag?.duration_formatted ?? (Number.isFinite(scan.duration) ? scan.duration + ' s' : '—')} · {__('Peak memory', 'webcare-pro-security')} {diag?.peak_memory_fmt ?? '—'} · PHP {diag?.php_version ?? '—'} ({diag?.php_sapi ?? '—'})</p>
        {!!events.length && <ol>{events.map((ev, index) => <li key={index}>{ev?.ts} · {ev?.event} · {ev?.detail}</li>)}</ol>}
        {detail.manifest_summary?.exists && <div>
          <p>{__('The private file list contains local paths and site details. Keep it on a trusted device.', 'webcare-pro-security')}</p>
          <button type="button" className={secondary} disabled={downloading} onClick={() => void saveManifest()}>{__('Download private file list', 'webcare-pro-security')}</button>
          {privateError && <span role="alert">{__('Download failed. Check storage and try again.', 'webcare-pro-security')}</span>}
        </div>}
      </details>
      <h3 tabIndex={-1} ref={heading}>{__('Findings', 'webcare-pro-security')} ({number(detail.total_issues)})</h3>
      <p>{__('This report shows saved evidence. Open the scan to check the current item before taking action.', 'webcare-pro-security')}</p>
      <div className="webcare-report-actions">
        <a href={scanUrl(reportId!)} className={primary}>{__('Review in Scanner', 'webcare-pro-security')} <ArrowRight size={16}/></a>
        <a href={buildAdminUrl('webcare-pro-backups', 'quarantine')}>{__('Review quarantine', 'webcare-pro-security')}</a>
      </div>
      {detail.enrichment_truncated && <p role="status">{__('Some explanations are unavailable. The finding count includes all stored records.', 'webcare-pro-security')}</p>}
      {detail.total_issues === 0 ? <p>{outcome.state === 'clear' ? __('No findings in the selected scope.', 'webcare-pro-security')
        : __('No findings have been recorded. The scan did not confirm complete coverage.', 'webcare-pro-security')}</p> : <>
        <div className="webcare-report-fields">
          <label>{__('Search saved findings', 'webcare-pro-security')}
            <input className="webcare-input" type="search" maxLength={64} value={filters.search} onChange={e => changeFilters({search: e.target.value})} />
          </label>
          <label>{__('Status', 'webcare-pro-security')}
            <select className="webcare-input" value={filters.status} onChange={e => changeFilters({ status: e.target.value })}>
              <option value="all">{__('All', 'webcare-pro-security')}</option>
              <option value="open">{__('Open', 'webcare-pro-security')}</option>
              <option value="ignored">{__('Ignored', 'webcare-pro-security')}</option>
              <option value="repaired">{__('Repaired', 'webcare-pro-security')}</option>
              <option value="quarantined">{__('Quarantined', 'webcare-pro-security')}</option>
            </select>
          </label>
          <label>{__('Severity', 'webcare-pro-security')}
            <select className="webcare-input" value={filters.severity} onChange={e => changeFilters({ severity: e.target.value })}>
              <option value="all">{__('All', 'webcare-pro-security')}</option>
              {['critical','high','medium','low','info'].map(level => <option key={level} value={level}>{level} ({number(detail.severity_counts[level])})</option>)}
            </select>
          </label>
          <label>{__('Category', 'webcare-pro-security')}
            <select className="webcare-input" value={filters.category} onChange={e => changeFilters({ category: e.target.value })}>
              <option value="all">{__('All', 'webcare-pro-security')}</option>
              <option value="critical">{__('Critical and high', 'webcare-pro-security')}</option>
              <option value="fim">{__('File integrity', 'webcare-pro-security')}</option>
              <option value="cve">{__('Advisories and warnings', 'webcare-pro-security')}</option>
              <option value="spam">{__('Content and spam', 'webcare-pro-security')}</option>
              <option value="users">{__('Accounts', 'webcare-pro-security')}</option>
            </select>
          </label>
          <label>{__('Per page', 'webcare-pro-security')}
            <select className="webcare-input" value={filters.limit} onChange={e => changeFilters({ limit: Number(e.target.value) })}>
              {[25,50,100,200].map(n => <option key={n}>{n}</option>)}
            </select>
          </label>
        </div>
        <FindingsExport request={request} detail={detail} filters={filters} disabled={refreshing} />
        <ReportPager detail={detail} page={page} limit={filters.limit} refreshing={refreshing}
          onPage={next => { setPage(next); heading.current?.focus(); }}/>
        <div aria-busy={pending} className="webcare-report-list">
          {detail.issues.map((item, i) => <details className="webcare-report-item" key={item.id ?? i}>
            <summary>
              <span className="webcare-badge-pill">{item.severity}</span>
              <strong>{item.display_title || item.type || item.engine}</strong>
              <span>{item.status}</span>
              <code>{item.file_path}</code>
            </summary>
            <p>{item.description || item.plain_english?.what_is_this}</p>
            <p>{__('An expected update or customization can also cause a change. Compare the current item with a trusted reference before changing it.', 'webcare-pro-security')}</p>
            <p>#{item.id} · {item.engine} · {__('Recorded confidence', 'webcare-pro-security')} {number(item.confidence)}</p>
            {item.code_snippet && <details><summary>{__('Technical evidence', 'webcare-pro-security')}</summary><pre>{item.code_snippet}</pre></details>}
          </details>)}
        </div>
      </>}
    </>}
  </section>;
}

export function ScanLogsPage({apiRequest}: { apiRequest: ReportRequest }) {
  const records = useScanRecords(apiRequest);
  const {history, historyPending, historyError, reportId, select, reload} = records;
  const [trigger, setTrigger] = useState('all');
  const [clearing, setClearing] = useState(false);
  const runs = history?.scans ?? [];
  const rows = trigger === 'all' ? runs : runs.filter(scan => scan.trigger_type === trigger);
  const incomplete = rows.filter(row => !scanOutcome(row).complete).length;
  useEffect(() => {
    window.addEventListener('webcare:refresh-history', reload);
    return () => window.removeEventListener('webcare:refresh-history', reload);
  }, [reload]);

  async function clearPast() {
    if (clearing || !(await showConfirm({
      title: __('Clear past scans?', 'webcare-pro-security'),
      message: __('This removes all retained past reports and their findings, including any outside this view. Active work continues. You cannot undo this. Export a summary first if you need it.', 'webcare-pro-security'),
      confirmLabel: __('Clear past scans', 'webcare-pro-security'), cancelLabel: __('Cancel', 'webcare-pro-security'), variant: 'danger',
    }))) return;
    setClearing(true);
    try {
      const result = await apiRequest({ path: '/scan/history/clear', method: 'POST' });
      if (result?.success !== true) throw Error();
      if (reportId) select(null);
      reload();
      toast.success(__('Past scan history cleared.', 'webcare-pro-security'));
    } catch {
      toast.error(__('Could not confirm removal. Refresh history before retrying.', 'webcare-pro-security'));
    } finally { setClearing(false); }
  }

  return <div className="webcare-reports">
    <section className="webcare-report-card">
      <div className="webcare-report-bar">
        <h2><History size={19}/> {__('Scan history', 'webcare-pro-security')}</h2>
        <div className="webcare-report-actions">
          <button type="button" className={secondary} disabled={historyPending || clearing} onClick={reload}>
            <RefreshCw size={15}/>{historyError ? __('Retry', 'webcare-pro-security') : __('Refresh', 'webcare-pro-security')}
          </button>
          <a className={primary} href={scanUrl()}>{__('Choose a scan', 'webcare-pro-security')}</a>
        </div>
      </div>
      {historyPending && <p role="status">{__('Reading scan history…', 'webcare-pro-security')}</p>}
      {historyError && <p role="alert">{__('History is unavailable. Your saved reports may still exist.', 'webcare-pro-security')}
        {history && ' ' + __('Last loaded', 'webcare-pro-security') + ' ' + history.time.toLocaleTimeString()}</p>}
      {history && !runs.length && !historyError && !historyPending && <p>{__('No retained scans yet. Choose a scan to get started.', 'webcare-pro-security')}</p>}
      {history && !!runs.length && <>
        <p>{__('The list keeps the latest 50 past runs plus active scans at the next scan start.', 'webcare-pro-security')}
          {history.has_more && ' ' + __('Only the latest runs are shown.', 'webcare-pro-security')} {history.timezone}</p>
        <div className="webcare-report-bar">
          <strong>{number(rows.length)} {__('runs shown', 'webcare-pro-security')} · {number(incomplete)} {__('without confirmed full coverage', 'webcare-pro-security')}</strong>
          <label>{__('Started by', 'webcare-pro-security')} <select className="webcare-input" value={trigger} onChange={e => setTrigger(e.target.value)}>
            <option value="all">{__('All', 'webcare-pro-security')}</option>
            <option value="manual">{__('Owner', 'webcare-pro-security')}</option>
            <option value="scheduled">{__('Schedule', 'webcare-pro-security')}</option>
          </select></label>
        </div>
        <HistoryExport scans={rows} timezone={history.timezone} />
        {!rows.length && <p>{__('No runs match this filter.', 'webcare-pro-security')}</p>}
        <ol className="webcare-report-list">
          {rows.map(scan => {
            const active = Number(scan.id) === reportId;
            return <li className="webcare-run-row" key={scan.id}>
              <div><strong>#{scan.id} · {scope(scan)}</strong><span>{scan.created_at} · {scan.trigger_type}</span>
                <span>{scan.duration_formatted} · {__('Open findings', 'webcare-pro-security')} {number(scan.issues_found)}</span></div>
              <RunStatus scan={scan}/>
              <a className={secondary} href={buildAdminUrl(logs, 'scans', '', active ? {} : {scanresults: scan.id})}
                aria-expanded={active} onClick={event => {
                  if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
                  event.preventDefault();
                  select(active ? null : Number(scan.id), event.currentTarget);
                }}>
                <FileSearch size={16} /> {active ? __('Hide report', 'webcare-pro-security') : __('Inspect report', 'webcare-pro-security')}
                <span className="screen-reader-text"> #{scan.id}</span>
              </a>
            </li>;
          })}
        </ol>
        <details className="webcare-report-tools">
          <summary>{__('Manage retained scans', 'webcare-pro-security')}</summary>
          <button type="button" className={secondary} disabled={historyPending || historyError || clearing} onClick={() => void clearPast()}>
            {__('Clear past scans', 'webcare-pro-security')}
          </button>
        </details>
      </>}
    </section>
    {reportId !== null && <Report key={reportId} records={records} request={apiRequest} />}
  </div>;
}
