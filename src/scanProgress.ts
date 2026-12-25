const stages: Record<string, string> = {
  database: 'Checking the database',
  database_tables: 'Checking database tables',
  uploads_audit: 'Checking uploads',
  posts_content: 'Checking posts',
  comments_content: 'Checking comments',
  wp_security: 'Checking WordPress security',
  finalizing: 'Finalizing the report',
};

const continuation: Record<string, string> = {
  recent_worker: 'A background worker reported activity recently.',
  scheduled: 'The next background step is scheduled.',
  cron_busy: 'A step is due and WordPress cron is busy.',
  due: 'The next step is due. Check WordPress cron if progress stops.',
  unscheduled: 'No scheduled step is visible. A worker may already be running.',
};

type Snapshot = {
  phase?: string;
  audit_stage?: string;
  continuation?: string;
  scanned_files?: number;
  total_files?: number;
};

// Display phase milestones. Polling frequency and elapsed time are not measures of work.
export function scanProgress(scan: Snapshot) {
  const done = scan.scanned_files;
  const total = scan.total_files;
  const known = typeof done === 'number' && Number.isSafeInteger(done) && done >= 0
    && typeof total === 'number' && Number.isSafeInteger(total) && total > 0 && done <= total;
  const deep = scan.phase === 'deep_audit';
  const stage = scan.audit_stage || '';
  const state = scan.continuation || '';
  return {
    percent: deep ? 90 : known ? Math.round(85 * done / total) : 0,
    label: deep ? (Object.hasOwn(stages, stage) ? stages[stage] : 'Running final checks')
      : known ? `File inspection (${done} of ${total} processed)` : 'Preparing file inspection',
    detail: Object.hasOwn(continuation, state) ? continuation[state] : '',
  };
}

export function historyStatus(response: any, scanId: number): string {
  return response?.success === true && Number.isSafeInteger(scanId) && scanId > 0
    && (response.scan?.id === scanId || response.scan?.id === String(scanId)) && typeof response.scan.status === 'string'
    ? response.scan.status : 'unknown';
}

export function reportCoverage(response: any) {
  const scan = response?.scan;
  const report = response?.manifest_summary;
  const counts = report?.coverage;
  if (scan?.status !== 'completed' || report?.is_finalized !== true || !Number.isSafeInteger(counts?.scan_id)
      || counts.scan_id <= 0 || counts.scan_id !== Number(scan.id)
      || report.files_count !== Number(scan.total_files) || report.files_count <= 0) return null;
  const buckets = ['complete_files', 'partial_files', 'error_files', 'skipped_files',
    'reused_metadata', 'reused_verified_bytes'];
  if (![...buckets, 'token_budget_files', 'token_size_files', 'incomplete_engines'].every(
    key => Number.isSafeInteger(counts[key]) && counts[key] >= 0
  ) || buckets.reduce((n, key) => n + counts[key], 0) !== report.files_count
    || counts.token_budget_files + counts.token_size_files > counts.partial_files) return null;
  return counts;
}

export type ScanState = 'running' | 'stopped' | 'unknown' | 'partial' | 'review' | 'clear';
export interface ScanOutcome {
  state: ScanState;
  complete: boolean;
  unchecked: number | null;
  open: number | null;
}

const measurement = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;

/** History carries the final compact counts. Detail views must confirm them against the actual report. */
export function scanOutcome(scan: any, detail?: any): ScanOutcome {
  const total = measurement(scan?.total_files);
  const checked = measurement(scan?.scanned_files);
  const open = measurement(scan?.issues_found);
  const unchecked = total && checked !== null && checked <= total ? total - checked : null;
  const result = (state: ScanState, complete = false): ScanOutcome => ({ state, complete, unchecked, open });
  if (!scan) return result('unknown');
  if (['running', 'pending', 'queued'].includes(scan.status)) return result('running');
  if (['aborted', 'interrupted', 'failed', 'cancelled'].includes(scan.status)) return result('stopped');
  if (scan.status !== 'completed' || !scan.completed_at || !total || unchecked === null) return result('unknown');

  const diag = detail?.diagnostics ?? scan.diagnostics;
  const coverage = detail ? reportCoverage(detail) : reportCoverage({
    scan, manifest_summary: { is_finalized: true, files_count: total, coverage: scan.coverage },
  });
  if (!coverage || !diag || diag.engine_status === 'unknown') return result('unknown');
  if (unchecked || coverage.complete_files !== total || coverage.incomplete_engines !== 0 ||
      diag.is_complete !== true || diag.engine_status !== 'complete' || !measurement(diag.engines_completed)) {
    return result('partial');
  }
  if (open === null) return result('unknown');
  if (detail) {
    const count = measurement(detail.total_issues);
    if (String(detail.scan?.id) !== String(scan.id) || detail.issues_available === false ||
        !Array.isArray(detail.issues) || count === null || count < detail.issues.length || count < open) {
      return result('unknown');
    }
    if (count > 0) return result('review', true);
    if (detail.truncated || detail.has_more || detail.enrichment_truncated) return result('partial');
  }
  return result(open > 0 ? 'review' : 'clear', true);
}

/** True only when every file was either freshly checked or matched a verified prior content hash. */
export function allFilesVerifiedWithReuse(scan: any, detail?: any): boolean {
  const total = measurement(scan?.total_files);
  const checked = measurement(scan?.scanned_files);
  if (!scan || scan.status !== 'completed' || !scan.completed_at || !total || checked !== total) {
    return false;
  }
  const diag = detail?.diagnostics ?? scan.diagnostics;
  const coverage = detail ? reportCoverage(detail) : reportCoverage({
    scan, manifest_summary: { is_finalized: true, files_count: total, coverage: scan.coverage },
  });
  const enginesCompleted = measurement(diag?.engines_completed);
  return Boolean(
    coverage && diag && diag.is_complete === true && diag.engine_status === 'complete'
    && enginesCompleted !== null && enginesCompleted > 0
    && coverage.incomplete_engines === 0
    && coverage.partial_files === 0
    && coverage.skipped_files === 0
    && coverage.error_files === 0
    && coverage.reused_metadata === 0
    && coverage.reused_verified_bytes > 0
    && coverage.complete_files + coverage.reused_verified_bytes === total
  );
}
