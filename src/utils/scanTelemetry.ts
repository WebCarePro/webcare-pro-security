import { useState, useEffect, useRef, useCallback } from '@wordpress/element';
import { apiRequest } from './api';

export interface BehavioralRulesStatus<Rule> {
  rules: Rule[];
  autopilot_enabled: boolean;
  scan_progress?: BehavioralScanProgress;
}

export interface CodePreview {
  file: string;
  target_line: number;
  snippet: Array<{ number: number; code: string; is_target: boolean }>;
}

export interface BehavioralScanCounters {
  files_tokenized?: number;
  ajax_hooks_found?: number;
  unprotected_ajax_hooks?: number;
  rest_routes_found?: number;
  permissive_rest_routes?: number;
  missing_abspath_files?: number;
  tampered_files_found?: number;
  taint_sinks_found?: number;
  cve_vulnerabilities?: number;
  outdated_components?: number;
  abandoned_components?: number;
  rules_synthesized?: number;
}

export interface BehavioralScanProgress {
  success?: boolean;
  session_id?: string;
  busy?: boolean;
  status?: string;
  progress_pct?: number;
  current_phase?: number;
  phase_label?: string;
  phase_labels?: Record<string, string>;
  total_files?: number;
  processed_files?: number;
  remaining_files?: number;
  total_components?: number;
  components_scanned?: number;
  current_component?: string;
  current_file?: string;
  files_per_sec?: number;
  batch_files_per_sec?: number;
  last_batch_files?: number;
  last_batch_ms?: number;
  started_at?: number;
  completed_at?: number | null;
  elapsed_seconds?: number;
  estimated_remaining_seconds?: number | null;
  is_stale?: boolean;
  background_cron_scheduled?: boolean;
  updated_at?: number;
  counters?: BehavioralScanCounters;
  is_completed?: boolean;
  message?: string;
}

export const PHASE_STEPS: Array<{ id: number; shortLabel: string; label: string }> = [
  { id: 1, shortLabel: 'Census', label: 'Extension & Version Census' },
  { id: 2, shortLabel: 'Hooks & AST', label: 'Hook Registrations & functions.php AST' },
  { id: 3, shortLabel: 'REST Surface', label: 'REST API & Public Route Attack-Surface' },
  { id: 4, shortLabel: 'Taint & Sinks', label: 'Source-to-Sink Taint & Vulnerability Hunter' },
  { id: 5, shortLabel: 'Direct Scripts', label: 'Direct-Access Script & Missing ABSPATH Discovery' },
  { id: 6, shortLabel: 'Synthesis', label: 'Modular Firewall Rule Synthesis & Simulation' },
];

/**
 * Format elapsed seconds as crisp tabular duration (e.g. "00:24", "1m 14s", or "1h 05m 10s").
 */
export function formatDuration(totalSeconds: number): string {
  const clean = Math.max(0, Math.floor(totalSeconds));
  const hrs = Math.floor(clean / 3600);
  const mins = Math.floor((clean % 3600) / 60);
  const secs = clean % 60;
  const pad = (n: number) => String(n).padStart(2, '0');

  if (hrs > 0) {
    return `${hrs}h ${pad(mins)}m ${pad(secs)}s`;
  }
  if (mins > 0) {
    return `${mins}m ${pad(secs)}s`;
  }
  return `00:${pad(secs)}`;
}

/**
 * Format estimated time remaining for the live telemetry grid.
 */
export function formatEta(
  etaSeconds: number | null | undefined,
  isScanning: boolean,
  isCompleted: boolean,
  isPaused = false
): string {
  if (isCompleted) {
    return '00:00 (Done)';
  }
  if (!isScanning && !isPaused) {
    return 'Idle';
  }
  if (etaSeconds === null || etaSeconds === undefined || Number.isNaN(etaSeconds)) {
    return isPaused ? 'Paused' : 'Calculating...';
  }
  if (etaSeconds <= 1) {
    return isPaused ? '< 2s left (Paused)' : '< 2s left';
  }
  return isPaused ? `~${formatDuration(etaSeconds)} left (Paused)` : `~${formatDuration(etaSeconds)} left`;
}

interface UseBehavioralScanRunnerOptions {
  onScanComplete?: (finalProgress: BehavioralScanProgress) => Promise<void> | void;
  onScanError?: (message: string) => void;
}

/** Only a server-confirmed, nonempty run can produce a completion indicator. */
export function hasCompletedScan(progress?: BehavioralScanProgress | null): boolean {
  return Boolean(progress?.success && progress.is_completed &&
    (progress.status === 'completed' || progress.status === 'idle_with_results') &&
    Number(progress.total_files) > 0 && progress.processed_files === progress.total_files &&
    Number(progress.counters?.files_tokenized) > 0);
}

async function scanRequest(action: string, data: Record<string, unknown>): Promise<BehavioralScanProgress> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 90000);
  try {
    const result = await apiRequest({
      path: '/custom-rules/scan/' + action,
      method: 'POST',
      signal: controller.signal,
      data,
    });
    if (!result?.success) throw new Error(result?.message || 'Scan interrupted. Refresh to check the saved progress.');
    return result;
  } catch (error) {
    if (controller.signal.aborted) throw new Error('The server took too long. Refresh to check the saved progress.');
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export function useBehavioralScanRunner(options: UseBehavioralScanRunnerOptions = {}) {
  const [scanProgress, setScanProgress] = useState<BehavioralScanProgress | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [liveElapsedSeconds, setLiveElapsedSeconds] = useState(0);
  const [pending, setPending] = useState('');
  const revision = useRef(0);
  const pendingRef = useRef(false);
  const activeBatch = useRef<Promise<BehavioralScanProgress> | null>(null);
  const callbacks = useRef(options);
  callbacks.current = options;
  const mounted = useRef(false);
  const running = scanProgress?.status === 'running' && !scanProgress.is_stale && !scanError;
  const isPaused = scanProgress?.status === 'paused' || Boolean(scanProgress?.is_stale);
  const snapshotRevision = useCallback(() => revision.current, []);

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; revision.current++; };
  }, []);

  const fail = useCallback((error: unknown) => {
    const message = (error as { message?: string })?.message || 'Scan interrupted. Refresh to check the saved progress.';
    setScanError(message);
    callbacks.current.onScanError?.(message);
  }, []);

  // Ignore status requests issued before a more recent batch, start or control action.
  const syncProgressSnapshot = useCallback((next: BehavioralScanProgress | null, version: number) => {
    if (!mounted.current || pendingRef.current || version !== revision.current) return;
    revision.current++;
    setScanProgress(next);
    setLiveElapsedSeconds(Number(next?.elapsed_seconds || 0));
    if (next?.success === false || next?.status === 'interrupted') {
      setScanError(next.message || 'The last scan was interrupted. Run the scan again.');
    } else if ((next?.is_completed || next?.status === 'completed' || next?.status === 'idle_with_results') && !hasCompletedScan(next)) {
      setScanError('There are no verified scan results. Run the scan again.');
    } else {
      setScanError(null);
    }
  }, []);

  useEffect(() => {
    if (!running && pending !== 'start') return;
    const started = Date.now();
    const base = Number(scanProgress?.elapsed_seconds || 0);
    const ticker = setInterval(() => {
      if (!document.hidden) setLiveElapsedSeconds(base + (Date.now() - started) / 1000);
    }, 1000);
    return () => clearInterval(ticker);
  }, [running, pending, scanProgress]);

  const session = scanProgress?.session_id;
  const cursor = useRef(0);
  cursor.current = Number(scanProgress?.processed_files || 0);
  useEffect(() => {
    if (!running || pending) return;
    if (!session) {
      fail(new Error('The scan session is missing. Start a new scan.'));
      return;
    }
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    let stalls = 0;
    const step = async () => {
      if (cancelled || pendingRef.current || !mounted.current) return;
      try {
        const request = scanRequest('batch', { batch_size: 400, session_id: session });
        activeBatch.current = request;
        const result = await request;
        if (cancelled || !mounted.current || pendingRef.current) return;
        if (result.session_id !== session) throw new Error('The scan changed. Refresh to load the current session.');
        if (result.status === 'running') {
          stalls = Number(result.processed_files) > cursor.current ? 0 : stalls + 1;
          if (stalls >= 20) throw new Error('Progress has stopped. Refresh to check the saved session.');
        } else if (!hasCompletedScan(result) && result.status !== 'paused') {
          throw new Error('The scan stopped without verified results. Refresh or run it again.');
        }
        syncProgressSnapshot(result, revision.current);
        if (hasCompletedScan(result)) {
          await callbacks.current.onScanComplete?.(result);
        } else if (result.status === 'running' && !result.is_stale) {
          timer = setTimeout(step, result.busy || stalls ? 1000 : 140);
        }
      } catch (error) {
        if (!cancelled && mounted.current && !pendingRef.current) fail(error);
      } finally {
        activeBatch.current = null;
      }
    };
    timer = setTimeout(step, 0);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [running, pending, session, fail, syncProgressSnapshot]);

  const control = useCallback(async (action: 'start' | 'pause' | 'resume' | 'cancel') => {
    if (pendingRef.current) return null;
    pendingRef.current = true;
    revision.current++;
    setPending(action);
    setScanError(null);
    if (action === 'start') {
      setScanProgress(null);
      setLiveElapsedSeconds(0);
    }
    try {
      // Let the server finish the outstanding checkpoint before a pause or cancellation.
      const last = await activeBatch.current?.catch(() => null);
      if (!mounted.current) return null;
      const result = action !== 'start' && hasCompletedScan(last) && last
        ? last
        : await scanRequest(action, action === 'start' ? { force_rescan: true } : { session_id: session });
      if (!mounted.current) return null;
      if ((action === 'start' || action === 'resume') && !hasCompletedScan(result) &&
          (result.status !== 'running' || !result.session_id || !result.total_files)) {
        throw new Error(result.message || 'No scan queue was saved. Check private storage and run the scan again.');
      }
      pendingRef.current = false;
      syncProgressSnapshot(result, revision.current);
      if (hasCompletedScan(result)) await callbacks.current.onScanComplete?.(result);
      return result;
    } catch (error) {
      if (mounted.current) fail(error);
      return null;
    } finally {
      pendingRef.current = false;
      if (mounted.current) setPending('');
    }
  }, [session, syncProgressSnapshot, fail]);

  return {
    scanning: Boolean(running || pending),
    isPaused,
    scanProgress,
    snapshotRevision,
    syncProgressSnapshot,
    liveElapsedSeconds,
    scanError,
    startScan: () => control('start'),
    pauseScan: () => control('pause'),
    resumeScan: () => control('resume'),
    cancelScan: () => control('cancel'),
  };
}
