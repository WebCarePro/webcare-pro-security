import { useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { scanOutcome } from '../scanProgress';
import { readReport, type ReportRequest, type ReportFilters } from '../hooks/useScanRecords';
import type { NormalizedScanDetail } from '../utils/scanDetailHelpers';

export function saveReport(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.download = name;
  link.href = url;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function encode(rows: object[], format: string, name: string) {
  const quote = (value: unknown) => {
    const text = String(value ?? '');
    return '"' + (/^[\s]*[=+@-]/.test(text) ? "'" : '') + text.replaceAll('"', '""') + '"';
  };
  const text = format === 'csv'
    ? [Object.keys(rows[0]), ...rows.map(row => Object.values(row))].map(row => row.map(quote).join(',')).join('\r\n')
    : JSON.stringify(rows, null, 2);
  const mime = format === 'csv' ? 'text/csv' : 'application/json';
  saveReport(new Blob([text], {type: mime + ';charset=utf-8'}), name + '.' + format);
}

const summary = (scan: any) => ({
  scan: Number(scan.id), started: scan.created_at, scope: scan.scan_target, status: scan.status,
  outcome: scanOutcome(scan).state, processed: scan.scanned_files, queued: scan.total_files,
  fully_checked: scan.coverage?.complete_files ?? null, partial: scan.coverage?.partial_files ?? null,
  skipped: scan.coverage?.skipped_files ?? null, failed: scan.coverage?.error_files ?? null,
  reused_metadata: scan.coverage?.reused_metadata ?? null, reused_hash: scan.coverage?.reused_verified_bytes ?? null,
  checks_completed: scan.diagnostics?.engines_completed ?? null, open: scan.issues_found ?? null, records: scan.total_issues ?? null,
});

export function HistoryExport({ scans, timezone }: {scans: any[]; timezone: string}) {
  const [date, setDate] = useState('');
  const rows = scans.filter(scan => !date || scan.created_at?.slice(0, 10) === date);
  return <details className="webcare-report-tools">
    <summary>{__('Export history', 'webcare-pro-security')}</summary>
    <p>{__('Only runs in this list and the selected site date are included. Pruned records, paths, site details and evidence are excluded.', 'webcare-pro-security')}</p>
    <div className="webcare-report-actions">
      <label>{__('Site date (optional)', 'webcare-pro-security')} {timezone}
        <input type="date" className="webcare-input" value={date} onChange={event => setDate(event.target.value)} />
      </label>
      <strong aria-live="polite">{rows.length} / {scans.length} {__('runs selected', 'webcare-pro-security')}</strong>
      {['json', 'csv'].map(format => <button type="button" key={format} disabled={!rows.length} className="webcare-btn webcare-btn-secondary"
        onClick={() => encode(rows.map(scan => ({...summary(scan), timezone})), format, 'webcare-scan-history-' + rows.length)}>
        {__('Download', 'webcare-pro-security')} {format.toUpperCase()}
      </button>)}
    </div>
  </details>;
}

type Props = {request: ReportRequest; detail: NormalizedScanDetail; filters: ReportFilters; disabled: boolean};
export function FindingsExport({request, detail, filters, disabled}: Props) {
  const [progress, setProgress] = useState<number | null>(null);
  const [message, setMessage] = useState('');
  const active = useRef<AbortController | null>(null);
  const expected = detail.matching_issues ?? 0;
  const running = progress !== null;
  const tooLarge = expected > 25000;
  useEffect(() => {
    setMessage('');
    setProgress(null);
    return () => { active.current?.abort(); active.current = null; };
  }, [detail, filters, disabled]);

  async function downloadSummary() {
    if (active.current || disabled || !detail.snapshot) return;
    const ctrl = new AbortController();
    active.current = ctrl;
    const id = Number(detail.scan.id);
    setMessage('');
    setProgress(-1);
    try {
      const result = await request({
        path: '/webcare-pro-security/v1/reports/incident-response', method: 'POST',
        data: { scan_id: id, format: 'html', snapshot: detail.snapshot }, signal: ctrl.signal,
      });
      if (ctrl.signal.aborted) return;
      if (result?.success !== true || result.scan_id !== id || result.total !== detail.total_issues ||
        typeof result.html !== 'string' || !result.html.startsWith('<!doctype html>')) throw Error('changed');
      saveReport(new Blob([result.html], {type: 'text/html;charset=utf-8'}), 'webcare-scan-summary-' + id + '.html');
      setMessage(__('Summary prepared. Keep this report private.', 'webcare-pro-security'));
    } catch {
      if (!ctrl.signal.aborted) setMessage(__('Summary unavailable. Refresh this scan and try again.', 'webcare-pro-security'));
    } finally {
      if (active.current === ctrl) {
        active.current = null;
        setProgress(null);
      }
    }
  }

  async function download(format: string, pageOnly: boolean) {
    if (active.current || disabled || expected === 0) return;
    const ctrl = new AbortController();
    active.current = ctrl;
    const id = Number(detail.scan.id);
    const ids = new Set<number>();
    const rows: object[] = [];
    setMessage('');
    setProgress(0);
    try {
      let offset = 0;
      const target = pageOnly ? detail.issues.length : expected;
      const common = { ...summary(detail.scan), outcome: scanOutcome(detail.scan, detail).state, records: detail.total_issues,
        matching: expected, included: target, scope_of_export: pageOnly ? 'current_page' : 'filtered_results' };
      do {
        const part = pageOnly ? detail : await readReport(request, id, { ...filters, limit: 200 }, offset, detail.snapshot, ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (part.matching_issues !== expected || !part.issues.length || (!pageOnly && !detail.snapshot)) throw Error('changed');
        for (const row of part.issues) {
          const finding = Number(row.id);
          if (!Number.isSafeInteger(finding) || finding < 1 || ids.has(finding)) throw Error('changed');
          ids.add(finding);
          rows.push({ ...common, finding, severity: row.severity, status: row.status, type: row.type, engine: row.engine });
        }
        offset += part.issues.length;
        setProgress(offset);
      } while (offset < target);
      if (rows.length !== target) throw Error('changed');
      encode(rows, format, 'webcare-report-' + id + (pageOnly ? '-page-' + detail.offset : '-filtered'));
      setMessage(__('Download prepared. Keep this report private.', 'webcare-pro-security'));
    } catch {
      if (!ctrl.signal.aborted) setMessage(__('Export stopped. Refresh the report and try again. No partial file was saved.', 'webcare-pro-security'));
    } finally {
      if (active.current === ctrl) {
        active.current = null;
        setProgress(null);
      }
    }
  }

  return <details className="webcare-report-tools">
    <summary>{__('Export findings', 'webcare-pro-security')}</summary>
    <p>{__('Includes finding IDs, types, severity and status. Excludes paths, snippets, visitor details and server information.', 'webcare-pro-security')}</p>
    <p>{expected.toLocaleString()} {__('matching', 'webcare-pro-security')} / {detail.total_issues?.toLocaleString()} {__('total', 'webcare-pro-security')}</p>
    <p>{__('The printable summary covers the whole run, regardless of filters. It lists up to 50 findings.', 'webcare-pro-security')}</p>
    {tooLarge && <p>{__('Narrow your filters to 25,000 records or fewer, or download this page.', 'webcare-pro-security')}</p>}
    <div className="webcare-report-actions">
      <button type="button" className="webcare-btn webcare-btn-secondary" disabled={disabled || running || !detail.snapshot}
        onClick={() => void downloadSummary()}>{__('Whole scan summary', 'webcare-pro-security')} · HTML</button>
      {['csv','json'].map(format => <button key={format} type="button" className="webcare-btn webcare-btn-secondary"
        disabled={disabled || running || tooLarge || !detail.snapshot || !expected} onClick={() => void download(format, false)}>
        {__('All matching findings', 'webcare-pro-security')} · {format.toUpperCase()}
      </button>)}
      <button type="button" className="webcare-btn webcare-btn-secondary" disabled={disabled || running || !detail.issues.length}
        onClick={() => void download('csv', true)}>{__('This page only', 'webcare-pro-security')} · CSV ({detail.issues.length})</button>
      {running && <button type="button" className="webcare-btn" onClick={() => {active.current?.abort(); setMessage(__('Export canceled.', 'webcare-pro-security'));}}>
        {__('Cancel export', 'webcare-pro-security')}</button>}
    </div>
    <div role="status">{progress === -1 ? __('Preparing summary…', 'webcare-pro-security') : running ? progress + ' / ' + expected : message}</div>
  </details>;
}
