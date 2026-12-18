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
  if (scan?.status !== 'completed' || !Number.isSafeInteger(counts?.scan_id)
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
