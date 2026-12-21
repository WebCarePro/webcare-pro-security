import { __ } from '@wordpress/i18n';
import { buildAdminUrl } from './routeRegistry';

export function scanScope(scan?: {scan_target?: string; scan_target_name?: string} | null) {
  const names: Record<string, string> = {
    full: __('Full site', 'webcare-pro-security'),
    plugins_themes: __('Plugins and themes', 'webcare-pro-security'),
    custom: __('Custom scan', 'webcare-pro-security'),
    core_integrity: __('WordPress core files', 'webcare-pro-security'),
    suspicious_uploads: __('Uploads and media', 'webcare-pro-security'),
    database: __('Database', 'webcare-pro-security'),
    users: __('User accounts', 'webcare-pro-security'),
    vulnerabilities: __('Plugin and theme risks', 'webcare-pro-security'),
    seo_spam: __('Search spam and redirects', 'webcare-pro-security'),
    persistence: __('Scheduled tasks and persistence', 'webcare-pro-security'),
    fim_only: __('File changes', 'webcare-pro-security'),
    filesystem_only: __('Site files', 'webcare-pro-security'),
  };
  return names[scan?.scan_target ?? ''] || scan?.scan_target_name || scan?.scan_target || __('Scope unavailable', 'webcare-pro-security');
}

export function scanLink(target?: string, id?: number) {
  const tab = target && !['plugins_themes', 'custom', 'full'].includes(target) ? 'targeted' : 'malware';
  return buildAdminUrl('webcare-pro-scanner', tab, '', id ? {scan_id: id} : {});
}

export function reportLink(id?: number) {
  return buildAdminUrl('webcare-pro-logs', 'scans', '', id ? {scanresults: id} : {});
}
