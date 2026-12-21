import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import type { IssueData } from '../App';
import { reportCoverage } from '../scanProgress';
import { apiRequest } from '../utils/api';
import { normalizeScanLogDetail, type NormalizedScanDetail } from '../utils/scanDetailHelpers';
import { navigateToRoute, parseCurrentRoute } from '../utils/routeRegistry';
import type { ReportFilters } from './useScanRecords';

const defaults: ReportFilters = { status: 'open', severity: 'all', category: 'all', search: '', limit: 100 };
type Query = { id?: number; filters: ReportFilters; page: number; snapshot: string };
const start = (id?: number): Query => {
  const finding = selectedFinding();
  const filters = id && id === selectedId() && finding ? {...defaults, status: 'all', search: '#' + finding} : defaults;
  return {id, filters, page:1, snapshot:''};
};
function selectedFinding() {
  const finding = Number(new URLSearchParams(window.location.search).get('finding'));
  return Number.isSafeInteger(finding) && finding > 0 ? finding : undefined;
}
function selectedId() {
  const id = Number(new URLSearchParams(window.location.search).get('scan_id'));
  return Number.isSafeInteger(id) && id > 0 ? id : undefined;
}

interface Page extends NormalizedScanDetail {
  category_counts: Record<string, number>;
}

function readPage(res: any, query: Query): Page | null {
  if (res?.has_scan === false && !query.id && res.available_scans?.length === 0) return null;
  const page = normalizeScanLogDetail(res);
  const offset = (query.page - 1) * query.filters.limit;
  if (res?.has_scan !== true || !Number.isSafeInteger(page.scan?.id) || page.scan.id < 1 ||
      (query.id && page.scan.id !== query.id) || !page.issues_available || page.total_issues === null ||
      page.matching_issues === null || page.matching_issues > page.total_issues ||
      page.offset !== offset || !page.snapshot || page.enrichment_truncated ||
      (query.snapshot && query.snapshot !== page.snapshot) ||
      page.issues.length !== Math.min(query.filters.limit, Math.max(0, page.matching_issues - offset)) ||
      !Array.isArray(res.available_scans) ||
      page.issues.some(row => !Number.isSafeInteger(row?.id) || row.id < 1 || Number(row.scan_id) !== page.scan.id)) {
    throw Error('Unconfirmed report');
  }
  return {
    ...page,
    scan: {...page.scan, coverage: reportCoverage(res), diagnostics: page.diagnostics},
    category_counts: res.category_counts ?? {},
  };
}

export function useScannerReport(enabled: boolean) {
  const [detail, setDetail] = useState<Page | null>(null);
  const [available, setAvailable] = useState<any[]>([]);
  const [issues, setIssues] = useState<IssueData[]>([]);
  const [query, setQuery] = useState(() => start(selectedId()));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [checked, setChecked] = useState<Date | null>(null);
  const active = useRef<AbortController | null>(null);
  const timer = useRef<number | undefined>(undefined);
  const latest = useRef(query);
  const pendingFilters = useRef<ReportFilters>();
  const snapshot = useRef('');
  const loaded = useRef<number | undefined>(undefined);
  const fetchPage = useCallback(async (next: Query, debounce = false) => {
    active.current?.abort();
    window.clearTimeout(timer.current);
    const request = new AbortController();
    active.current = request;
    latest.current = next;
    setQuery(next);
    setLoading(true);
    setError('');
    const run = async () => {
      const {id, filters, page, snapshot: expected} = next;
      const args = {...filters, offset: (page - 1) * filters.limit, snapshot: expected, ...(id ? {scan_id: id} : {})};
      const timeout = window.setTimeout(() => {
        if (request.signal.aborted) return;
        request.abort();
        setLoading(false);
        setError(__('The report took too long to load. Retry or use a smaller page.', 'webcare-pro-security'));
      }, 30000);
      try {
        const path = '/scan/latest';
        const response: any = await apiRequest(filters.search
          ? {path, method: 'POST', data: args, signal: request.signal}
          : {path: path + '?' + new URLSearchParams(Object.entries(args).map(([k,v]) => [k, String(v)])), signal: request.signal});
        if (request.signal.aborted) return;
        const result = readPage(response, next);
        if (page > 1 && !result?.issues.length) {
          await fetchPage({...next, page: 1, snapshot: ''});
          return;
        }
        setDetail(result);
        setAvailable(response.available_scans);
        setIssues(result?.issues ?? []);
        snapshot.current = result?.snapshot ?? '';
        loaded.current = result?.scan.id;
        setChecked(new Date());
      } catch (exception: any) {
        if (request.signal.aborted) return;
        setError(exception?.code === 'report_changed'
          ? __('The report changed. Reload the first page to review current findings.', 'webcare-pro-security')
          : __('Report unavailable. Check private storage or open Scan History and try again.', 'webcare-pro-security'));
      } finally {
        window.clearTimeout(timeout);
        if (!request.signal.aborted) setLoading(false);
      }
    };
    if (debounce) timer.current = window.setTimeout(run, 260);
    else await run();
  }, []);

  useEffect(() => {
    if (!enabled) return;
    let id = selectedId();
    let finding = selectedFinding();
    void fetchPage(start(id));
    const update = () => {
      const next = selectedId();
      const target = selectedFinding();
      if (next !== id || target !== finding) {
        const filters = !target && next === id ? pendingFilters.current : undefined;
        pendingFilters.current = undefined;
        id = next;
        finding = target;
        const fresh = start(id);
        void fetchPage(filters ? {...fresh,filters} : fresh);
      }
    };
    window.addEventListener('popstate', update);
    window.addEventListener('webcare:route-change', update);
    return () => {
      active.current?.abort();
      window.clearTimeout(timer.current);
      window.removeEventListener('popstate', update);
      window.removeEventListener('webcare:route-change', update);
    };
  }, [enabled, fetchPage]);

  const reload = useCallback(async (id?: number) => {
    if (!enabled) return;
    const next = id ?? selectedId();
    if (id && id !== selectedId()) {
      navigateToRoute('webcare-pro-scanner', 'malware', parseCurrentRoute().section, {scan_id: id}, {replace: true});
      return;
    }
    return fetchPage(next && next !== loaded.current ? start(next) : {...latest.current, id: next, snapshot: ''});
  }, [enabled, fetchPage]);

  function changeFilters(patch: Partial<ReportFilters>) {
    const filters = { ...latest.current.filters, ...patch };
    const id = selectedId();
    if (id && selectedFinding() && patch.search !== undefined && patch.search !== '#' + selectedFinding()) {
      pendingFilters.current = filters;
      navigateToRoute('webcare-pro-scanner', 'malware', 'issues', {scan_id:id});
      return;
    }
    void fetchPage({id: loaded.current, page: 1, filters, snapshot: snapshot.current}, patch.search !== undefined && !!patch.search);
  }
  return {
    detail, available, loading, checked, error, issues, reload, query, changeFilters,
    select: (id: number) => navigateToRoute('webcare-pro-scanner', 'malware', parseCurrentRoute().section, {scan_id: id}),
    retry: () => fetchPage({...latest.current, id: selectedId() ?? loaded.current, page: 1, snapshot: ''}),
    setPage: (page: number) => fetchPage({...latest.current, id: loaded.current, page, snapshot: snapshot.current}),
  };
}
