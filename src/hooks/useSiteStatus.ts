import { useCallback, useEffect, useRef, useState } from '@wordpress/element';
import { apiRequest } from '../utils/api';
import { observeVisible } from '../utils/observeVisible';
import { parseCurrentRoute } from '../utils/routeRegistry';

type Scan = {
  background?: import('../components/ScanMeter').BackgroundState;
  scan_id: number; scan_target: string; scanned_files: number; total_files: number;
  id?: number; status?: string; trigger_type?: string; remaining?: number; phase?: string; elapsed?: number;
  created_at?: string; completed_at?: string; issues_found?: number; total_issues?: number | null;
};

export interface SiteStatus {
  timestamp?: number;
  scan: Partial<Scan> & { is_running: boolean };
  backup?: {
    is_running: boolean;
    status?: string;
    session?: {
      state?: { tables_completed?: number; total_tables?: number; status?: string;
        stop_time?: number; start_time?: number; validation_status?: string };
      telemetry?: { overall_percent?: number };
    };
  };
  safe_mode?: { paused?: boolean; seconds_remaining?: number };
  containment?: boolean;
  protection?: { waf_enabled?: boolean; waf_mode?: string; strict_local_mode?: boolean; preload_active?: boolean };
  account?: { two_factor?: boolean; recovery_codes_remaining?: number };
  schedule?: { enabled?: boolean; next_run?: number };
  last_scan?: Partial<Scan> & { available?: boolean; has_scan?: boolean; coverage_complete?: boolean };
  advisory?: {
    has_snapshot?: boolean; snapshot_version?: string; sources?: string[]; generated_at?: number;
    source?: string; age_seconds?: number | null; imported_version?: string; withdrawn_count?: number;
    imported_at?: number; entry_count?: number; verified_signature?: boolean; stale?: boolean; coverage_status?: string;
  };
  storage_health?: { degraded?: boolean; vault_writable?: boolean };
  cloudflare?: { status?: string; confirmed_at?: number; pending_unban_count?: number };
}

export function useSiteStatus(enabled = true) {
  const [summary, setSummary] = useState<SiteStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const [checked, setChecked] = useState<Date | null>(null);
  const [checking, setChecking] = useState(false);
  const observer = useRef<ReturnType<typeof observeVisible> | null>(null);
  const refresh = useCallback(() => observer.current?.refresh(), []);

  useEffect(() => {
    if (!enabled) return;
    const databaseOpen = () => {
      const route = parseCurrentRoute();
      return route.page === 'webcare-pro-backups' && route.tab === 'database';
    };
    let delegated = databaseOpen();
    const subscription = observeVisible(async signal => {
      setChecking(true);
      // The database view follows its own durable job by ID and has a dedicated retry path.
      const path = '/webcare-pro-security/v1/status/summary' + (delegated ? '?omit_backup=1' : '');
      const result = await apiRequest<SiteStatus>({ path, signal });
      if (result?.success !== true || typeof result.scan?.is_running !== 'boolean' ||
          (result.scan.is_running && (!Number.isSafeInteger(result.scan.scan_id) || !result.scan.scan_id)) ||
          (!delegated && typeof result.backup?.is_running !== 'boolean')) throw new Error('Incomplete status');
      return result;
    }, result => {
      setSummary(result);
      setChecked(new Date());
      setChecking(false);
      setFailed(false);
      if (result.scan.is_running || (!delegated && result.backup?.is_running)) return 3000;
      return result.safe_mode?.paused ? 5000 : 30000;
    }, () => {
      setChecking(false);
      setFailed(true);
    });
    observer.current = subscription;
    const sync = () => {
      if (delegated === databaseOpen()) return;
      delegated = !delegated;
      subscription.refresh();
    };
    window.addEventListener('webcare:route-change', sync);
    window.addEventListener('popstate', sync);
    return () => {
      observer.current = null;
      subscription.stop();
      window.removeEventListener('webcare:route-change', sync);
      window.removeEventListener('popstate', sync);
    };
  }, [enabled]);

  return { summary, failed, checked, checking, refresh };
}
