import { createRoot, render } from '@wordpress/element';
import { WebCareVaultPage } from '../WebCareVaultPage';
import { WebCareShell } from '../components/WebCareShell';
import { apiRequest } from '../utils/api';
import { navigateToRoute } from '../utils/routeRegistry';

function mountVault() {
  const container = document.getElementById('webcare-scanner-root') || document.getElementById('webcare-pro-root');
  if (!container) return;

  const app = (
    <WebCareShell activeTab="vault">
      <WebCareVaultPage
        apiRequest={apiRequest}
        onNavigateToDashboard={() => navigateToRoute('webcare-pro-security')}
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
  document.addEventListener('DOMContentLoaded', mountVault);
} else {
  mountVault();
}
