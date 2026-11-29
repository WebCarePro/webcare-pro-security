/**
 * Shared normalizers and dossier builders for scan detail responses.
 * Preserves interruption forensics, flight-recorder traces, and manifest
 * metadata identically across App.tsx, standalone ScanLogsPage.tsx,
 * clipboard debug dumps, and report exports.
 */

export interface NormalizedScanDetail {
  scan: any;
  summary: any;
  issues: any[];
  files_count: number;
  diagnostics: any;
  interruption: Record<string, any> | null;
  execution_trace: any[];
  manifest_summary: Record<string, any> | null;
}

export interface ScanDebugDossier {
  scan_id: number | string | null;
  status: string | null;
  target: string | null;
  scanned_files: number | null;
  total_files: number | null;
  duration: number | null;
  interruption: Record<string, any> | null;
  execution_trace: any[];
  manifest_summary: Record<string, any> | null;
  diagnostics: any;
}

export function isPlainRecord(value: unknown): value is Record<string, any> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function resolveScanInterruptionRecord(detail: any): Record<string, any> {
  if (isPlainRecord(detail?.interruption)) {
    return detail.interruption;
  }
  if (isPlainRecord(detail?.scan?.interruption)) {
    return detail.scan.interruption;
  }
  return {};
}

export function resolveScanExecutionTrace(detail: any): any[] {
  if (Array.isArray(detail?.execution_trace) && detail.execution_trace.length > 0) {
    return detail.execution_trace;
  }
  const intObj = resolveScanInterruptionRecord(detail);
  if (Array.isArray(intObj.execution_trace) && intObj.execution_trace.length > 0) {
    return intObj.execution_trace;
  }
  if (Array.isArray(detail?.execution_trace)) {
    return detail.execution_trace;
  }
  if (Array.isArray(intObj.execution_trace)) {
    return intObj.execution_trace;
  }
  return [];
}

export function normalizeScanLogDetail(res: any, prev?: any): NormalizedScanDetail {
  const prevObj = isPlainRecord(prev) ? prev : null;
  const scan = isPlainRecord(res?.scan)
    ? res.scan
    : (isPlainRecord(prevObj?.scan) ? prevObj.scan : null);

  let interruption: Record<string, any> | null = null;
  if (isPlainRecord(res?.interruption)) {
    interruption = res.interruption;
  } else if (isPlainRecord(res?.scan?.interruption)) {
    interruption = res.scan.interruption;
  } else if (res?.interruption === undefined && prevObj && isPlainRecord(prevObj.interruption)) {
    interruption = prevObj.interruption;
  }

  let executionTrace: any[] = [];
  if (Array.isArray(res?.execution_trace) && res.execution_trace.length > 0) {
    executionTrace = res.execution_trace;
  } else if (Array.isArray(interruption?.execution_trace) && interruption.execution_trace.length > 0) {
    executionTrace = interruption.execution_trace;
  } else if (Array.isArray(res?.execution_trace)) {
    executionTrace = res.execution_trace;
  } else if (Array.isArray(interruption?.execution_trace)) {
    executionTrace = interruption.execution_trace;
  } else if (res?.execution_trace === undefined && prevObj && Array.isArray(prevObj.execution_trace)) {
    executionTrace = prevObj.execution_trace;
  }

  let manifestSummary: Record<string, any> | null = null;
  if (isPlainRecord(res?.manifest_summary)) {
    manifestSummary = res.manifest_summary;
  } else if (res?.manifest_summary === undefined && prevObj && isPlainRecord(prevObj.manifest_summary)) {
    manifestSummary = prevObj.manifest_summary;
  }

  const rawFilesCount = res?.files_count;
  const filesCount =
    typeof rawFilesCount === 'number' && Number.isFinite(rawFilesCount)
      ? rawFilesCount
      : (Number.isFinite(Number(rawFilesCount)) && rawFilesCount !== null && rawFilesCount !== undefined && rawFilesCount !== ''
          ? Number(rawFilesCount)
          : (typeof prevObj?.files_count === 'number' ? prevObj.files_count : 0));

  return {
    ...(prevObj || {}),
    scan,
    summary: isPlainRecord(res?.summary)
      ? res.summary
      : (isPlainRecord(prevObj?.summary) ? prevObj.summary : { score: 0, counts: {} }),
    issues: Array.isArray(res?.issues)
      ? res.issues
      : (Array.isArray(prevObj?.issues) ? prevObj.issues : []),
    files_count: filesCount,
    diagnostics: res?.diagnostics ?? scan?.diagnostics ?? prevObj?.diagnostics ?? null,
    interruption,
    execution_trace: executionTrace,
    manifest_summary: manifestSummary,
  };
}

export function buildScanDebugDossier(detail: any): ScanDebugDossier {
  const scan = isPlainRecord(detail?.scan) ? detail.scan : null;
  const interruption = isPlainRecord(detail?.interruption)
    ? detail.interruption
    : (isPlainRecord(scan?.interruption) ? scan.interruption : null);

  return {
    scan_id: scan?.id ?? null,
    status: scan?.status ?? null,
    target: scan?.scan_target ?? null,
    scanned_files: scan?.scanned_files ?? null,
    total_files: scan?.total_files ?? null,
    duration: scan?.duration ?? null,
    interruption,
    execution_trace: resolveScanExecutionTrace(detail),
    manifest_summary: isPlainRecord(detail?.manifest_summary) ? detail.manifest_summary : null,
    diagnostics: detail?.diagnostics ?? scan?.diagnostics ?? null,
  };
}
