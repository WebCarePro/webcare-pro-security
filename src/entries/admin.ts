import { applyWebCareTheme, getWebCareTheme } from '../utils/theme';
import { __ } from '@wordpress/i18n';

try {
  applyWebCareTheme(getWebCareTheme());
} catch {
  // Local storage may be disabled.
}

const dashboard = () => import('../index');
const screens = new Map<string, () => Promise<unknown>>([
  ['scan', () => import('./scan')],
  ['firewall', () => import('./firewall')],
  ['waf-logs', () => import('./waf-logs')],
  ['auth', () => import('./auth')],
  ['vault', () => import('./vault')],
  ['fim', () => import('./fim')],
  ['settings', () => import('./settings')],
  ['notifications', () => import('./notifications')],
  ['activity-logs', () => import('./activity-logs')],
  ['cron-manager', () => import('./cron-manager')],
  ['wizard', () => import('./wizard')],
  ['custom-rules', () => import('./modular-waf')],
]);

const settings = (window as Window & { webcareScannerSettings?: { bundle?: string } }).webcareScannerSettings;
const mount = screens.get(settings?.bundle ?? '') ?? dashboard;
const root = document.getElementById('webcare-scanner-root') ?? document.getElementById('webcare-pro-root');
if (root) {
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  status.textContent = __('Loading WebCare Pro…', 'webcare-pro-security');
  root.replaceChildren(status);
  void import('../utils/routeRegistry').then(({ initializeNavigation }) => {
    initializeNavigation();
    return mount();
  }).catch(() => {
    const reload = document.createElement('button');
    reload.type = 'button';
    reload.className = 'button';
    reload.textContent = __('Reload page', 'webcare-pro-security');
    reload.addEventListener('click', () => window.location.reload());
    status.setAttribute('role', 'alert');
    status.textContent = __('WebCare Pro could not load this page. Try reloading it.', 'webcare-pro-security');
    root.replaceChildren(status, reload);
  });
}
