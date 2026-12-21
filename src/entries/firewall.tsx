import { createRoot, render } from '@wordpress/element';
import { FirewallPage } from '../FirewallPage';
import { WebCareShell } from '../components/WebCareShell';
import { apiRequest } from '../utils/api';
import { PILLAR_MAP } from '../utils/routeRegistry';

function mountFirewall() {
  const container = document.getElementById('webcare-scanner-root') || document.getElementById('webcare-pro-root');
  if (!container) return;

  const urlParams = new URLSearchParams(window.location.search);
  const defaultTab = PILLAR_MAP['webcare-pro-firewall']?.default_tab || 'rules';
  const tabParam = (urlParams.get('tab') as any) || defaultTab;

  const app = (
    <WebCareShell activeTab="firewall">
      <FirewallPage
        apiRequest={apiRequest}
        initialSubTab={tabParam}
        onNavigateToDashboard={() => { window.location.href = 'admin.php?page=webcare-pro-security'; }}
        onNavigateToWafLogs={() => { window.location.href = 'admin.php?page=webcare-pro-logs&tab=firewall'; }}
        onNavigateToVpatch={() => { window.location.href = 'admin.php?page=webcare-pro-firewall&tab=virtual-patches'; }}
        onNavigateToSettings={(sub) => { window.location.href = `admin.php?page=webcare-pro-settings&tab=${sub}`; }}
        onNavigateToServerTelemetry={() => { window.location.href = 'admin.php?page=webcare-pro-firewall&tab=server'; }}
      />
    </WebCareShell>
  );

  if (typeof createRoot === 'function') {
    createRoot(container).render(app);
  } else if (typeof render === 'function') {
    render(app, container);
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', mountFirewall);
} else {
  mountFirewall();
}
