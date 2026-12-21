import { useEffect, useRef, useState } from '@wordpress/element';
import { normalizeScanLogDetail, type NormalizedScanDetail } from '../utils/scanDetailHelpers';
import { navigateToRoute } from '../utils/routeRegistry';

export type ReportRequest = (options: {path: string; method?: string; data?: any; signal?: AbortSignal; parse?: boolean}) => Promise<any>;
export type ReportFilters = {status: string; severity: string; category: string; search: string; limit: number};
const defaults: ReportFilters = { status: 'all', severity: 'all', category: 'all', search: '', limit: 100 };
const base = '/webcare-pro-security/v1/scan/history';

function requestedReport(): number | null {
  const raw = new URLSearchParams(window.location.search).get('scanresults');
  return raw && /^[1-9]\d*$/.test(raw) && Number.isSafeInteger(Number(raw)) ? Number(raw) : null;
}

export async function readReport(request: ReportRequest, id: number, filters: ReportFilters, offset: number, snapshot: string, signal: AbortSignal) {
  const params = { ...filters, offset, snapshot };
  const path = `${base}/${id}`;
  // Search text can contain a local filename. Keep it out of URLs.
  const res = await request(filters.search ? { path, signal, method: 'POST', data: params }
    : { path: `${path}?${new URLSearchParams({ ...filters, snapshot, offset: String(offset), limit: String(filters.limit) })}`, signal });
  if (res?.success !== true || Number(res.scan?.id) !== id || !Array.isArray(res.issues)) throw Error('report_unavailable');
  const result = normalizeScanLogDetail(res);
  if (result.offset !== offset || (snapshot && snapshot !== result.snapshot)) throw Error('report_changed');
  if (result.matching_issues === null || result.total_issues === null ||
      result.matching_issues > result.total_issues || result.issues.length < Math.min(filters.limit, Math.max(0, result.matching_issues - offset))) {
    throw Error('incomplete_page');
  }
  // Some cached responses may be larger than the requested window. Never render more than the page size.
  result.issues = result.issues.slice(0, filters.limit);
  return result;
}

export function useScanRecords(request: ReportRequest) {
  const [history, setHistory] = useState<{ scans: any[]; has_more: boolean; timezone: string; time: Date } | null>(null);
  const [historyPending, setHistoryPending] = useState(true);
  const [historyError, setHistoryError] = useState(false);
  const [revision, setRevision] = useState(0);
  const [reportId, setReportId] = useState(requestedReport);
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState(defaults);
  const [detail, setDetail] = useState<NormalizedScanDetail | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<'changed' | 'unavailable' | null>(null);
  const [refresh, setRefresh] = useState(0);
  const snapshot = useRef('');
  const opener = useRef<HTMLElement | null>(null);
  const focusReport = useRef(false);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setHistoryPending(true);
    void request({ path: base, signal }).then(res => {
      if (signal.aborted) return;
      if (res?.success !== true || !Array.isArray(res.scans)) throw Error('unavailable');
      setHistory({ scans: res.scans, has_more: res.has_more === true, timezone: res.timezone || '', time: new Date() });
      setHistoryError(false);
    }).catch(() => { if (!signal.aborted) setHistoryError(true); })
      .finally(() => { if (!signal.aborted) setHistoryPending(false); });
    return () => controller.abort();
  }, [request, revision]);

  useEffect(() => {
    function restore() {
      const next = requestedReport();
      if (next === reportId) return;
      focusReport.current = next !== null;
      if (!next && opener.current?.isConnected) opener.current.focus();
      snapshot.current = '';
      setReportId(next);
      setPage(1);
      setFilters(defaults);
      setDetail(null);
      setError(null);
      setPending(next !== null);
    }
    window.addEventListener('popstate', restore);
    window.addEventListener('webcare:route-change', restore);
    return () => {
      window.removeEventListener('popstate', restore);
      window.removeEventListener('webcare:route-change', restore);
    };
  }, [reportId]);

  useEffect(() => {
    if (!reportId) return;
    const controller = new AbortController();
    const { signal } = controller;
    setPending(true);
    setError(null);
    const timer = window.setTimeout(() => {
      void readReport(request, reportId, filters, (page - 1) * filters.limit, snapshot.current, signal)
        .then(result => {
          if (signal.aborted) return;
          snapshot.current = result.snapshot;
          setDetail(result);
          if (focusReport.current) {
            focusReport.current = false;
            requestAnimationFrame(() => {
              if (!signal.aborted) document.getElementById('webcare-scan-log-inspector')?.focus();
            });
          }
        })
        .catch(reason => {
          if (!signal.aborted) setError(reason?.code === 'report_changed' || reason?.message === 'report_changed' ? 'changed' : 'unavailable');
        })
        .finally(() => { if (!signal.aborted) setPending(false); });
    }, filters.search ? 240 : 0);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [reportId, filters, page, request, refresh]);

  function select(id: number | null, trigger?: HTMLElement) {
    if (trigger) opener.current = trigger;
    navigateToRoute('webcare-pro-logs', 'scans', '', id ? { scanresults: id } : {});
  }

  function reload() {
    snapshot.current = '';
    setPage(1);
    setRevision(n => n + 1);
    setRefresh(n => n + 1);
  }

  function changeFilters(patch: Partial<ReportFilters>) {
    setPage(1);
    setFilters(previous => ({ ...previous, ...patch }));
  }

  return { history, historyPending, historyError, reportId, select, detail, pending, error, reload, changeFilters, filters, page, setPage };
}
