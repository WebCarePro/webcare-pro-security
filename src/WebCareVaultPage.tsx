import { __ } from '@wordpress/i18n';
import { useWebCareRoute } from './hooks/useWebCareRoute';
import type { ReportRequest } from './hooks/useScanRecords';
import { navigateToRoute } from './utils/routeRegistry';
import { lazyPanel } from './components/ui/lazyPanel';

const QuarantinePage = lazyPanel(async () => (await import('./QuarantinePage')).QuarantinePage);
const DatabaseBackupVault = lazyPanel(async () => (await import('./components/DatabaseBackupVault')).default);
const RemediationTransactionsCard = lazyPanel(async () => (await import('./components/RemediationTransactionsCard')).RemediationTransactionsCard);
const ServerTelemetryPage = lazyPanel(async () => (await import('./ServerTelemetryPage')).default);
const ForensicsPage = lazyPanel(async () => (await import('./ForensicsPage')).ForensicsPage);
const CredentialVault = lazyPanel(async () => (await import('./components/CredentialVault')).CredentialVault);

interface WebCareVaultPageProps {
  apiRequest: ReportRequest;
  onNavigateToDashboard?: () => void;
}

export function WebCareVaultPage({ apiRequest, onNavigateToDashboard }: WebCareVaultPageProps) {
  const { tab } = useWebCareRoute();
  return (
    <div className="webcare-container webcare-recovery">
      <h1 className="screen-reader-text">{__('Recovery', 'webcare-pro-security')}</h1>
      {tab === 'database' && <DatabaseBackupVault />}
      {tab === 'quarantine' && <QuarantinePage apiRequest={apiRequest} />}
      {tab === 'rollback' && <RemediationTransactionsCard apiRequest={apiRequest} />}
      {tab === 'secrets' && <CredentialVault request={apiRequest} />}
      {tab === 'diagnostics' && <ForensicsPage apiRequest={apiRequest}
        onNavigateToDashboard={onNavigateToDashboard || (() => navigateToRoute('webcare-pro-security'))} />}
      {tab === 'server' && <ServerTelemetryPage apiRequest={apiRequest}
        onNavigateToDashboard={onNavigateToDashboard}
        onNavigateToFirewall={tab => navigateToRoute('webcare-pro-firewall', tab)}
        onNavigateToSettings={tab => navigateToRoute('webcare-pro-settings', tab)} />}
    </div>
  );
}
