import { __ } from '@wordpress/i18n';

export function ScanMeter({ percent, stale = false }: { percent: number; stale?: boolean }) {
  const value = Math.min(100, Math.max(0, Math.round(percent)));
  return (
    <div className={`webcare-scan-meter${stale ? ' is-stale' : ''}`} role="progressbar"
      aria-label={stale ? __('Last confirmed scan progress', 'webcare-pro-security') : __('Scan progress', 'webcare-pro-security')}
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
      <span style={{width: `${value}%`}} />
    </div>
  );
}

export type BackgroundState = {
  enabled: boolean;
  next_step: number | null;
  last_progress: number | null;
  overdue: boolean;
  external_cron: boolean;
  local_only: boolean;
};

export function BackgroundStatus({ state }: { state?: BackgroundState | null }) {
  if (!state) return null;
  const clock = (seconds: number) => new Date(seconds * 1000).toLocaleTimeString();
  const warning = !state.enabled
    ? __('Background scanning is paused. Keep this tab open or enable the scan worker in Scheduled Tasks.', 'webcare-pro-security')
    : !state.next_step || state.overdue
    ? __('The next background check is missing or late. Keep Scanner open to continue. Ask your host to run WordPress cron every minute.', 'webcare-pro-security')
    : state.external_cron
    ? __('Automatic WordPress cron is off. A server schedule is needed after you close this tab.', 'webcare-pro-security')
    : '';
  return <div className="webcare-background-status">
    <strong>{__('Background scanning', 'webcare-pro-security')}</strong>
    {state.last_progress && <span>{__('Last saved by worker', 'webcare-pro-security')} {clock(state.last_progress)}</span>}
    {state.enabled && state.next_step && <span>{__('Scheduled for', 'webcare-pro-security')} {clock(state.next_step)}</span>}
    {state.local_only && <span>{__('Strict Local Mode skips HTTP loopbacks.', 'webcare-pro-security')}</span>}
    <small className={warning ? 'webcare-report-notice' : undefined}>
      {warning || __('After you close this tab, progress depends on site visits or a server schedule. Quiet sites may take longer.', 'webcare-pro-security')}
    </small>
  </div>;
}
