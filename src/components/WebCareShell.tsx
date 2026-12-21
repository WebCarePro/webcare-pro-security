import { BackgroundStatus, ScanMeter } from './ScanMeter';
import { scanProgress } from '../scanProgress';
import { __ } from '@wordpress/i18n';
import { useState, useEffect } from '@wordpress/element';
import type { ReactNode } from 'react';
import { 
  LayoutDashboard, 
  Radar, 
  Shield, 
  Users, 
  Server, 
  Settings as SettingsIcon,
  Grid,
  Sun, 
  Moon, 
  ShieldAlert, 
  ShieldCheck,
  Sparkles,
  SlidersHorizontal,
  Zap,
  Database,
  Loader2,
  Wrench,
  AlertTriangle,
  Search,
  ChevronRight,
  FileText,
  XCircle
} from 'lucide-react';
import { OwnerNavigation } from './OwnerNavigation';
import WelcomeModal from './WelcomeModal';
import { RescueAssistantModal } from './RescueAssistantModal';
import { applyWebCareTheme, getWebCareTheme } from '../utils/theme';
import { apiRequest } from '../utils/api';
import { useSiteStatus } from '../hooks/useSiteStatus';
import { scanLink, scanScope } from '../utils/scanScope';
import { toast } from '../utils/dialog';
import { confirmAction, ConfirmModalHost } from './ui/ConfirmModal';
import { useWorkspaceMode, AdvancedView } from '../hooks/useWorkspaceMode';
import { ToastProvider } from './ui/ToastProvider';
import { buildAdminUrl, navigateToRoute, parseCurrentRoute, PILLARS, PILLAR_MAP } from '../utils/routeRegistry';

interface WebCareShellProps {
  activeTab?: string;
  activePillarId?: string;
  children: ReactNode;
}

export const WebCareShell = ({ activeTab, activePillarId, children }: WebCareShellProps) => {
  const [themeMode, setThemeMode] = useState<'dark' | 'light'>(() => getWebCareTheme());
  const { isDeveloperMode } = useWorkspaceMode();

  const [routeState, setRouteState] = useState(() => parseCurrentRoute());
  const [visibleTool, setVisibleTool] = useState('');
  const advancedTool = routeState.activeTab?.mode === 'developer' || routeState.activeSection?.mode === 'developer';
  const showLocally = !isDeveloperMode && visibleTool === routeState.tab && advancedTool;
  useEffect(() => { setVisibleTool(''); }, [routeState.tab, isDeveloperMode]);

  // Listen to popstate and same-pillar custom route-change event
  useEffect(() => {
    const handleSync = () => {
      setRouteState(parseCurrentRoute());
    };
    window.addEventListener('popstate', handleSync);
    window.addEventListener('webcare:route-change', handleSync);
    return () => {
      window.removeEventListener('popstate', handleSync);
      window.removeEventListener('webcare:route-change', handleSync);
    };
  }, []);

  const [isWelcomeModalOpen, setIsWelcomeModalOpen] = useState(false);
  const [rescueModalOpen, setRescueModalOpen] = useState<boolean>(() => {
    try {
      return new URLSearchParams(window.location.search).get('rescue') === '1';
    } catch {
      return false;
    }
  });
  const status = useSiteStatus();
  const rescuePaused = status.summary?.safe_mode?.paused;
  useEffect(() => {
    const open = () => setRescueModalOpen(true);
    window.addEventListener('webcare:open-rescue', open);
    return () => window.removeEventListener('webcare:open-rescue', open);
  }, []);
  const [abortingScan, setAbortingScan] = useState(false);
  const active = status.summary?.scan;
  const progress = active?.is_running ? scanProgress(active).percent : 0;
  const backup = status.summary?.backup;
  const tables = backup?.session?.state;
  const backupProgress = backup?.session?.telemetry?.overall_percent;
  const activeBackupSession = backup?.is_running && !status.failed && tables ? {
    isRunning: true, tablesCompleted: tables.tables_completed ?? 0, totalTables: tables.total_tables ?? 0,
    percent: backupProgress,
  } : null;

  const handleAbortActiveScan = async () => {
    if (!active?.is_running || !active.scan_id || abortingScan || status.failed) return;
    const confirmed = await confirmAction({
      title: 'Stop Active Security Scan',
      message: 'Are you sure you want to stop and cancel the currently running scan? In-progress checks will be aborted immediately.',
      confirmLabel: 'Stop Scan',
      variant: 'danger',
    });
    if (!confirmed) return;

    setAbortingScan(true);
    try {
      const receipt = await apiRequest<{scan_id?: number}>({
        path: '/webcare-pro-security/v1/scan/abort',
        method: 'POST',
        data: { scan_id: active.scan_id },
      });
      if (receipt?.success !== true || receipt.scan_id !== active.scan_id) throw new Error(__('Scan stop was not confirmed. Refresh the status.', 'webcare-pro-security'));
      toast.info(__('Scan stopped.', 'webcare-pro-security'));
    } catch (err: any) {
      toast.error(err?.message || 'Failed to abort active scan.');
    } finally {
      status.refresh();
      setAbortingScan(false);
    }
  };

  const toggleThemeMode = () => {
    const next = themeMode === 'dark' ? 'light' : 'dark';
    setThemeMode(next);
    applyWebCareTheme(next);
    try {
      window.dispatchEvent(new CustomEvent('webcare_theme_changed', { detail: next }));
    } catch {}
  };


  useEffect(() => {
    applyWebCareTheme(themeMode);

    const handleStorage = (e: StorageEvent) => {
      if (e.key === 'webcare_theme_mode' && (e.newValue === 'light' || e.newValue === 'dark')) {
        setThemeMode(e.newValue);
        applyWebCareTheme(e.newValue);
      }
    };
    window.addEventListener('storage', handleStorage);
    return () => window.removeEventListener('storage', handleStorage);
  }, [themeMode]);

  return (
    <div className={`webcare-container webcare-scanner-app ${themeMode === 'dark' ? 'webcare-theme-dark' : 'webcare-theme-light'}`} style={{ minHeight: '100vh' }}>
      <OwnerNavigation dark={themeMode === 'dark'} toggleTheme={toggleThemeMode}
        guide={() => setIsWelcomeModalOpen(true)} locked={status.summary?.containment}
        backup={activeBackupSession}
        rescue={() => setRescueModalOpen(true)} />
      {rescuePaused && (
        <div className="webcare-rescue-banner">
          <AlertTriangle size={16} aria-hidden="true"/>
          <span>{__('Last check found strict firewall checks paused in Safe Mode.', 'webcare-pro-security')}</span>
          <button type="button" className="webcare-owner-button" onClick={() => setRescueModalOpen(true)}>
            {__('Review and resume', 'webcare-pro-security')}
          </button>
        </div>
      )}

      {status.failed && <div role="status" className="webcare-rescue-banner">
        <span>{__('Job status unavailable.', 'webcare-pro-security')} {status.checked && (
          <>{__('Last checked', 'webcare-pro-security')} <time dateTime={status.checked.toISOString()}>{status.checked.toLocaleString()}</time></>
        )}</span>
        <button type="button" className="webcare-owner-button" onClick={status.refresh} disabled={status.checking}>
          {__('Refresh status', 'webcare-pro-security')}
        </button>
      </div>}
      {active?.is_running && active.scan_id && (
        <div className="webcare-active-scan-banner">
          <div className="webcare-banner-progress">
            <strong>{status.failed ? __('Last seen running', 'webcare-pro-security') : __('Scan in progress', 'webcare-pro-security')}</strong>
            {' · '}{scanScope(active)}
            {typeof active.scanned_files === 'number' && !!active.total_files &&
              <span> · {active.scanned_files.toLocaleString()} / {active.total_files.toLocaleString()} {__('files', 'webcare-pro-security')}</span>}
            <strong> &middot; {progress}%</strong>
            <ScanMeter percent={progress} stale={status.failed}/>
            {!status.failed && <BackgroundStatus state={active.background}/>}
          </div>
          <div className="webcare-active-scan-actions">
            <a className="webcare-owner-button" href={scanLink(active.scan_target, active.scan_id)}>
              {__('View progress', 'webcare-pro-security')}
            </a>
            <button type="button" className="webcare-owner-button" disabled={abortingScan || status.failed} onClick={handleAbortActiveScan}>
              {abortingScan ? __('Stopping…', 'webcare-pro-security') : __('Stop scan', 'webcare-pro-security')}
            </button>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <main className="webcare-main-content" style={{ marginTop: '16px' }}>
        {advancedTool && !isDeveloperMode && !showLocally ? (
          <section className="webcare-card webcare-advanced-notice" aria-label="Advanced controls">
            <h2>{routeState.activeTab?.label}</h2>
            <p>{routeState.activeTab?.description} These controls are hidden in Simple mode. You can show them on this tab without changing your preference.</p>
            <button className="webcare-btn webcare-btn-primary" onClick={() => setVisibleTool(routeState.tab)}>Show advanced controls here</button>
            <a href={buildAdminUrl(routeState.page)}>Back to {routeState.pillar.menu_title}</a>
          </section>
        ) : <AdvancedView.Provider value={showLocally}>{children}</AdvancedView.Provider>}
      </main>

      {/* Welcome Guide & Pre-Flight Readiness Modal */}
      <WelcomeModal
        isOpen={isWelcomeModalOpen}
        onClose={() => setIsWelcomeModalOpen(false)}
        onStartScan={() => navigateToRoute('webcare-pro-scanner')}
      />

      <RescueAssistantModal
        isOpen={rescueModalOpen}
        onClose={() => setRescueModalOpen(false)}
        onPauseChange={status.refresh}
      />

      {/* Global In-Page Toast & Confirm Modal Providers */}
      <ToastProvider />
      <ConfirmModalHost />
    </div>
  );
};

export default WebCareShell;
