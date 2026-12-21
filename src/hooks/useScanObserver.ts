import { useEffect, useRef, useState } from '@wordpress/element';
import { apiRequest } from '../utils/api';
import { observeVisible } from '../utils/observeVisible';

type Running = {
  background?: import('../components/ScanMeter').BackgroundState;
  is_running: boolean; scan_id: number; scan_target: string; trigger_type?: string;
  total_files?: number; scanned_files?: number; remaining?: number; elapsed?: number;
  lease_token?: string; phase?: string; last_file?: string; telemetry?: any;
  execution_trace?: unknown[]; worker_env?: unknown;
};

/** Idle and scheduled observations share one reader. Manual workers take over while running. */
export function useScanObserver(enabled: boolean, receive: (active: Running | null) => void) {
  const [unavailable, setUnavailable] = useState(false);
  const latest = useRef(receive);
  latest.current = receive;
  const watcher = useRef<ReturnType<typeof observeVisible> | null>(null);
  useEffect(() => {
    if (!enabled) {
      setUnavailable(false);
      return;
    }
    const reader = observeVisible(async signal => {
      const active = await apiRequest<Running>({ path: '/webcare-pro-security/v1/scan/active?from_browser=1', signal });
      if (typeof active?.is_running !== 'boolean' || (active.is_running &&
        (!Number.isSafeInteger(active.scan_id) || active.scan_id < 1 || !active.scan_target))) {
        throw new Error('Invalid scan status');
      }
      return active;
    }, active => {
      setUnavailable(false);
      latest.current(active.is_running ? active : null);
      return active.is_running ? 3000 : 30000;
    }, () => setUnavailable(true));
    watcher.current = reader;
    return () => {
      watcher.current = null;
      reader.stop();
    };
  }, [enabled]);
  return { unavailable, refresh: () => watcher.current?.refresh() };
}
