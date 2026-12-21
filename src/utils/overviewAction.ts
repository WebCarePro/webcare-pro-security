import { __, sprintf } from '@wordpress/i18n';
import { scanOutcome } from '../scanProgress';
import type { SiteStatus } from '../hooks/useSiteStatus';
import { buildAdminUrl } from './routeRegistry';
import { scanLink, reportLink, scanScope } from './scanScope';

const backups = buildAdminUrl('webcare-pro-backups', 'database');
const getHelp = buildAdminUrl('webcare-pro-settings', 'doctor');
export const setup = buildAdminUrl('webcare-pro-setup', 'studio', '', {mode: 'calm', step: 1});
export const risks = buildAdminUrl('webcare-pro-scanner', 'risks');

type Next = {
  title: string; reason: string; label?: string; url?: string; action?: 'rescue' | 'refresh';
  warning?: boolean; scan?: boolean;
};

export function overviewAction(data: SiteStatus | null): Next {
  if (!data) return {title: __('Checking site status…', 'webcare-pro-security'), reason: ''};
  const {backup, scan, last_scan: last, storage_health: storage} = data;
  if (data.containment) return {
    title: __('Lockdown is on', 'webcare-pro-security'),
    reason: __('Check which site features are restricted and how to restore access.', 'webcare-pro-security'),
    label: __('Review lockdown', 'webcare-pro-security'), url: buildAdminUrl('webcare-pro-settings', 'lockdown'), warning: true,
  };
  if (backup?.status === 'failed' || backup?.status === 'unavailable') return {
    title: backup.status === 'failed' ? __('Backup interrupted', 'webcare-pro-security') : __('Backup progress unavailable', 'webcare-pro-security'),
    reason: __('Check the last saved copy and available space before starting another backup.', 'webcare-pro-security'),
    label: __('Check backups', 'webcare-pro-security'), url: backups, warning: true,
  };
  if (data.safe_mode?.paused) return {
    title: __('Strict firewall checks are paused', 'webcare-pro-security'),
    reason: __('Review the temporary pause. Test the affected task before resuming protection.', 'webcare-pro-security'),
    label: __('Review and resume', 'webcare-pro-security'), action: 'rescue', warning: true,
  };
  if (scan.is_running) return {
    title: __('Scan in progress', 'webcare-pro-security'), reason: __('You can leave this page and check progress later.', 'webcare-pro-security'),
    label: __('View progress', 'webcare-pro-security'), url: scanLink(scan.scan_target, scan.scan_id),
  };
  if (backup?.is_running) return {
    title: __('Database backup in progress', 'webcare-pro-security'),
    reason: __('Check the saved progress before making changes to your database.', 'webcare-pro-security'),
    label: __('View backup progress', 'webcare-pro-security'), url: backups,
  };
  if (storage?.degraded || storage?.vault_writable === false) return {
    title: __('Check private storage', 'webcare-pro-security'),
    reason: __('WebCare Pro could not confirm write access. Reports or recovery copies may be incomplete.', 'webcare-pro-security'),
    label: __('Open Site Doctor', 'webcare-pro-security'), url: getHelp, warning: true,
  };
  if (last?.available === false) return {
    title: __('Scan history unavailable', 'webcare-pro-security'),
    reason: __('The last report could not be read. Try again or check private storage in Site Doctor.', 'webcare-pro-security'),
    label: __('Try again', 'webcare-pro-security'), action: 'refresh', warning: true,
  };
  if (last?.available === true && last.has_scan === false) return {
    title: __('Ready for your first scan?', 'webcare-pro-security'),
    reason: __('A quick scan checks your plugins and themes without changing any files.', 'webcare-pro-security'),
    label: __('Review quick setup', 'webcare-pro-security'), url: setup, scan: true,
  };
  const outcome = scanOutcome(last);
  const url = reportLink(last?.id);
  if (last?.has_scan && outcome.state === 'stopped') {
    const measured = outcome.unchecked !== null && typeof last.scanned_files === 'number' && typeof last.total_files === 'number';
    return {
      title: measured
        /* translators: 1: processed files, 2: files selected for inspection. */
        ? sprintf(__('Scan stopped after %1$d of %2$d files', 'webcare-pro-security'), Number(last.scanned_files), Number(last.total_files))
        : __('Scan stopped', 'webcare-pro-security'),
      reason: measured && outcome.unchecked
        /* translators: %d: number of files that the scan did not reach. */
        ? sprintf(__('%d files remain unchecked. Check what happened before you start again.', 'webcare-pro-security'), outcome.unchecked)
        : __('Some checks may be incomplete. Review the interruption before starting again.', 'webcare-pro-security'),
      label: __('See why it stopped', 'webcare-pro-security'), url, warning: true,
    };
  }
  if (!last?.has_scan || !outcome.complete || !last.coverage_complete) return {
    title: outcome.state === 'partial' ? __('Some checks were incomplete', 'webcare-pro-security') : __('Coverage unknown', 'webcare-pro-security'),
    reason: __('Review which files and checks were covered before relying on this result.', 'webcare-pro-security'),
    label: __('View scan history', 'webcare-pro-security'), url, warning: true,
  };
  if (outcome.state === 'review' || (last.total_issues ?? 0) > 0) return {
    title: __('Review scan findings', 'webcare-pro-security'),
    reason: __('Open the report to see what was flagged. You can review each item before making changes.', 'webcare-pro-security'),
    label: __('Review report', 'webcare-pro-security'), url, warning: true,
  };
  if (data.account?.two_factor && data.account.recovery_codes_remaining === 0) return {
    title: __('No sign-in recovery codes remain', 'webcare-pro-security'),
    reason: __('Review recovery options for your account while you have access.', 'webcare-pro-security'),
    label: __('Review login protection', 'webcare-pro-security'), url: buildAdminUrl('webcare-pro-login', '2fa'), warning: true,
  };
  if (data.advisory?.coverage_status !== 'verified' || !data.advisory.verified_signature ||
      data.advisory.stale !== false || !(Number(data.advisory.entry_count) > 0)) return {
    title: __('Your risk list needs a check', 'webcare-pro-security'),
    reason: __('The list of known plugin and theme issues may be missing recent updates.', 'webcare-pro-security'),
    label: __('Check the risk list', 'webcare-pro-security'), url: risks, warning: true,
  };
  return {
    title: __('No open findings in the last scan', 'webcare-pro-security'),
    reason: __('The report shows which files were checked and any that were skipped.', 'webcare-pro-security'),
    label: __('View report', 'webcare-pro-security'), url, scan: true,
  };
}
