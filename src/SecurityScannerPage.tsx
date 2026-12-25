import { BackgroundStatus, type BackgroundState, ScanMeter } from './components/ScanMeter';
import { AccountFindingActions } from './components/AccountFindingActions';
import { ReportPager } from './components/ReportPager';
import { useWebCareRoute } from './hooks/useWebCareRoute';
import { buildAdminUrl, navigateToRoute } from './utils/routeRegistry';
import { __ } from '@wordpress/i18n';
import { reportLink, scanScope } from './utils/scanScope';
import { routeLabel } from './utils/routeLabels';
import { ScanFilePreview } from './components/ScanFilePreview';
import { RunStatus } from './components/RunStatus';
import type { useScannerReport } from './hooks/useScannerReport';
import { isCoverageNotice, isReviewOnly, canSurgicalClean } from './utils/scanRisk';
import React, { useState, useEffect, useMemo, Fragment } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Radar,
  Zap,
  Lock,
  Play,
  XCircle,
  RefreshCw,
  Clock,
  Activity,
  Cpu,
  FileText,
  Layers,
  Server,
  Sliders,
  CheckCircle2,
  Target,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  ChevronUp,
  Search,
  X,
  ExternalLink,
  FileCode,
  MessageSquare,
  UserCheck,
  Sparkles,
  Archive,
  Phone,
  ArrowUpRight,
  Wand2,
  Eye,
  Copy,
  Check,
  RotateCcw,
  Trash2,
  Loader2,
  Info,
  HelpCircle,
  Shield,
  Filter,
  CheckCircle,
  User,
  Database,
  Globe,
  Key,
  LifeBuoy,
  ArrowRight,
  RotateCw,
  SlidersHorizontal,
  Gauge,
  BookOpen,
  History,
} from 'lucide-react';


import { PersistenceSentinelCard } from './components/PersistenceSentinelCard';
import { AttackChainCard } from './components/AttackChainCard';
import { WhitelistManagerTab } from './components/WhitelistManagerTab';
import { BehavioralBaselineCard } from './components/BehavioralBaselineCard';
import { RemediationTransactionsCard } from './components/RemediationTransactionsCard';
import { FindingForensicsDrawer } from './components/FindingForensicsDrawer';
const QuarantinePage = lazyPanel(async () => (await import('./QuarantinePage')).QuarantinePage);
const ScanOptionsModal = lazyPanel(async () => (await import('./components/ScanOptionsModal')).ScanOptionsModal);
import { FindingsExport } from './components/ScanReportExports';
import { TabDocsBanner } from './components/ui/TabDocsBanner';
import { SafeErrorBoundary } from './App';
import {
  parseWpDate,
  formatRelativeTime,
  formatTelemetryTime,
  formatTelemetryDateFull
} from './timeUtils';
import type { IssueData, ScanTargetInfo, NavTab, UserRemediation, CommentAction } from './App';
import { getScanTargetInfo, getFindingDisplayTitle, canDeleteIssueFile, isUnconfirmedExtraExtensionFile, isDiffRestrictedSensitiveFile } from './App';
import { copyToClipboard } from './utils/clipboard';
import { lazyPanel } from './components/ui/lazyPanel';

import { allFilesVerifiedWithReuse, scanOutcome } from './scanProgress';

export interface SecurityScannerPageProps {
  apiRequest: import('./hooks/useScanRecords').ReportRequest;
  report: ReturnType<typeof useScannerReport>;
  scanStartError: string;
  background?: BackgroundState | null;
  scanning: boolean;
  progress: number;
  scanStage: string;
  currentFile: string;
  scanTelemetry: any;
  scanExecutionTrace?: any[];
  workerEnv?: {
    cron_enabled?: boolean;
    disable_wp_cron?: boolean;
    php_sapi?: string;
    max_exec_time?: number;
    early_flush?: string;
  } | null;
  scanElapsed: number;
  dbProgress: any;
  activeScanTrigger: string | null;
  scanTarget: 'plugins_themes' | 'full' | 'custom';
  setScanTarget: (target: 'plugins_themes' | 'full' | 'custom') => void;
  customScanOptions: Record<string, boolean>;
  onOpenCustomScanModal: () => void;
  onStartScan: (target?: 'plugins_themes' | 'full' | 'custom', options?: Record<string, boolean>) => Promise<void>;
  onAbortScan: () => void;
  onNavigateTab: (tab: NavTab, subTab?: string) => void;
  requestConfirmation: (config: any) => void;
  showGlobalToast: (type: 'success' | 'error' | 'info', message: string) => void;
  handleQuarantine: (issue: IssueData) => Promise<void>;
  handleRemediateUser: (issue: IssueData, action: UserRemediation, targetAdminId?: number) => void;
  handleDeleteCronHook: (issue: IssueData) => Promise<void>;
  handleModerateComment: (issue: IssueData, action: CommentAction) => Promise<void>;
  handleFixPermissions: (issue: IssueData, targetPerm?: string) => Promise<void>;
  handleAutoCureIssue: (issue: IssueData) => Promise<void>;
  handleAutoCurePlugin: (issue: IssueData) => Promise<void>;
  handleAutoCureCore: (issue: IssueData) => Promise<void>;
  handleAutoCureStrip: (issue: IssueData) => Promise<void>;
  handleDeleteRogueFile: (issue: IssueData) => Promise<void>;
  canQuarantineIssue?: (issue: IssueData | null | undefined) => boolean;
  handleDisableWpDebug: (issue: IssueData) => Promise<void>;
  onOpenVisualDiff: (filePath: string, issueId?: number) => void;
  onOpenFileViewer: (issue?: IssueData, filePath?: string) => void;
  onOpenChangelog?: (issue: IssueData) => void;
  onOpenWhitelistModal: (issue: IssueData) => void;
  onOpenCveModal: (issue: IssueData) => void;
  onOpenDbInspector: (issue: IssueData) => void;
}

export const formatElapsedTimer = (seconds: number): string => {
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`;
};

export const formatEtaRemaining = (seconds?: number | null): string => {
  if (seconds === undefined || seconds === null || seconds <= 0 || !isFinite(seconds)) {
    return 'Estimating...';
  }
  if (seconds < 60) return `~${Math.round(seconds)}s remaining`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `~${mins}m ${rem}s remaining`;
};

export const isUserIssue = (item: any): boolean => {
  if (!item) return false;
  return Boolean(
    item.is_user ||
    item.engine === 'wordpress-users' ||
    item.type?.startsWith('user_') ||
    item.type?.includes('user_capabilities') ||
    item.type?.includes('admin_user') ||
    item.type?.includes('app_password') ||
    item.type?.includes('application_password') ||
    item.type?.includes('weak_password') ||
    item.type === 'generic_admin_username' ||
    item.type === 'username_enumeration_risk' ||
    item.file_path?.startsWith('user:') ||
    item.file_path?.includes('_users:user_id_') ||
    item.file_path?.includes('_usermeta:user_id_') ||
    item.file_path?.includes('users.ID')
  );
};

export const SecurityScannerPage: React.FC<SecurityScannerPageProps> = ({
  apiRequest,
  report,
  scanStartError,
  background,
  scanning,
  progress,
  scanStage,
  currentFile,
  scanTelemetry,
  scanExecutionTrace = [],
  workerEnv = null,
  scanElapsed,
  dbProgress,
  activeScanTrigger,
  scanTarget,
  setScanTarget,
  customScanOptions,
  onOpenCustomScanModal,
  onStartScan,
  onAbortScan,
  onNavigateTab,
  requestConfirmation,
  showGlobalToast,
  handleQuarantine,
  handleRemediateUser,
  handleDeleteCronHook,
  handleModerateComment,
  handleFixPermissions,
  handleAutoCureIssue,
  handleAutoCurePlugin,
  handleAutoCureCore,
  handleAutoCureStrip,
  handleDeleteRogueFile,
  canQuarantineIssue,
  handleDisableWpDebug,
  onOpenVisualDiff,
  onOpenFileViewer,
  onOpenChangelog,
  onOpenWhitelistModal,
  onOpenCveModal,
  onOpenDbInspector,
}) => {
  // Navigation & Subtab State (URL-synced via &subtab= per Section 14)
  type DashboardSubTab = 'issues' | 'attack_chain' | 'persistence' | 'baseline' | 'transactions' | 'whitelist' | 'quarantine' | 'files';
  const route = useWebCareRoute();
  const dashboardSubTab = (route.tab === 'malware' ? route.section || 'issues' : 'issues') as DashboardSubTab;
  const {detail, query, loading, issues, available: availableScans, reload: onReloadLatestScan} = report;
  const currentScan = detail?.scan;
  const selectedDashboardScanId = currentScan?.id;
  const ready = detail && !loading && !report.error;
  const selected: Record<string, number> = query.id ? {scan_id: query.id} : {};
  const hub = React.useRef<HTMLDivElement>(null);
  const focusPage = React.useRef(false);
  function goToPage(page: number) {
    focusPage.current = true;
    void report.setPage(page);
  }
  const [isScanOptionsModalOpen, setIsScanOptionsModalOpen] = useState<boolean>(false);
  const [surgicalModal, setSurgicalModal] = useState<{
    isOpen: boolean;
    loading: boolean;
    applying: boolean;
    issue: IssueData | null;
    preview: any | null;
    error: string | null;
  }>({
    isOpen: false,
    loading: false,
    applying: false,
    issue: null,
    preview: null,
    error: null,
  });

  const handleOpenSurgicalPreview = async (issue: IssueData) => {
    if (!issue?.file_path) return;
    setSurgicalModal({
      isOpen: true,
      loading: true,
      applying: false,
      issue,
      preview: null,
      error: null,
    });
    try {
      const res = await apiRequest({
        path: '/webcare-pro-security/v1/remediation/surgical-preview',
        method: 'POST',
        data: { file_path: issue.file_path, issue_id: issue.id },
      });
      setSurgicalModal((prev) => ({
        ...prev,
        loading: false,
        preview: res,
        error: res?.success === false ? (res?.message || res?.error || 'Surgical preview could not isolate an injection.') : null,
      }));
    } catch (err: any) {
      setSurgicalModal((prev) => ({
        ...prev,
        loading: false,
        error: err?.message || 'Failed to run surgical disinfection preview.',
      }));
    }
  };

  const handleConfirmSurgicalApply = async () => {
    const issue = surgicalModal.issue;
    if (!issue?.file_path) return;
    setSurgicalModal((prev) => ({ ...prev, applying: true, error: null }));
    try {
      const res = await apiRequest({
        path: '/webcare-pro-security/v1/remediation/surgical-apply',
        method: 'POST',
        data: { file_path: issue.file_path, issue_id: issue.id || null, confirmed: true },
      });
      if (res?.success) {
        showGlobalToast('success', res?.message || 'Surgical disinfection applied with vault snapshot & Pulse verification.');
        setSurgicalModal({ isOpen: false, loading: false, applying: false, issue: null, preview: null, error: null });
        await onReloadLatestScan(selectedDashboardScanId || undefined);
      } else {
        setSurgicalModal((prev) => ({
          ...prev,
          applying: false,
          error: res?.message || res?.error || 'Surgical disinfection failed and was safely rolled back.',
        }));
      }
    } catch (err: any) {
      setSurgicalModal((prev) => ({
        ...prev,
        applying: false,
        error: err?.message || 'Network error during surgical disinfection.',
      }));
    }
  };

  const isQuarantinable = (iss: IssueData | null | undefined): boolean => {
    if (!iss || isReviewOnly(iss) || iss.type?.includes('missing_')) {
      return false;
    }
    if (typeof canQuarantineIssue === 'function') {
      return canQuarantineIssue(iss);
    }
    if (!iss || iss.status !== 'open') return false;
    if (
      iss.is_hook ||
      iss.is_db ||
      iss.is_db_table ||
      iss.engine === 'database-table' ||
      iss.is_user ||
      iss.is_post ||
      iss.is_comment ||
      iss.engine === 'content-comments' ||
      iss.is_software_update ||
      iss.is_dir ||
      iss.is_server_config ||
      iss.is_network ||
      iss.engine === 'ip-detection' ||
      iss.engine === 'waf-status' ||
      iss.engine === 'firewall' ||
      iss.engine === 'system-storage' ||
      iss.engine === 'reputation' ||
      iss.engine === 'nist-cve' ||
      iss.engine === 'scan-diagnostics' ||
      iss.type === 'scan_engine_degraded' ||
      iss.type === 'reverse_proxy_misconfigured' ||
      iss.type === 'plugin_checksums_unavailable' ||
      iss.type === 'theme_checksums_unavailable' ||
      iss.type?.includes('_checksums_unavailable') ||
      !iss.file_path ||
      iss.file_path.startsWith('cron:') ||
      iss.file_path.startsWith('wp_options:') ||
      /^[a-z0-9_]+options:/i.test(iss.file_path) ||
      iss.file_path.startsWith('ram:') ||
      iss.file_path.startsWith('domain:') ||
      iss.file_path.startsWith('ip:') ||
      iss.file_path.startsWith('system:') ||
      iss.file_path.startsWith('firewall:') ||
      iss.file_path.startsWith('cve:') ||
      iss.file_path.startsWith('engine:') ||
      iss.file_path.startsWith('db:') ||
      iss.file_path.startsWith('table:') ||
      iss.file_path.startsWith('user:') ||
      iss.file_path.startsWith('comment:') ||
      iss.file_path.startsWith('server:') ||
      (!iss.file_path.includes('/') && !iss.file_path.includes('\\') && iss.file_path.includes('.') && iss.file_path.includes('[ID:'))
    ) {
      return false;
    }
    const path = iss.file_path.toLowerCase().replace(/\\/g, '/');
    const protectedBasenames = [
      'wp-config.php',
      '.htaccess',
      'wp-settings.php',
      'wp-load.php',
      'wp-blog-header.php',
      'wp-login.php',
    ];
    return !protectedBasenames.some((b) => path.endsWith('/' + b) || path === b);
  };

  // Findings View Mode: Technical Table (Default) vs Simple Cards
  const [findingsViewMode, setFindingsViewMode] = useState<'simple' | 'technical'>(() => {
    try {
      return localStorage.getItem('webcare_findings_view_mode') === 'technical' ? 'technical' : 'simple';
    } catch { return 'simple'; }
  });

  // Telemetry HUD expansion toggle (collapsed by default for clean non-technical experience)
  const [showTechnicalHud, setShowTechnicalHud] = useState<boolean>(false);

  // Filters
  const {status: issueStatusFilter, severity: severityFilter, category: categoryFilter, search: issueSearch, limit: findingsPageSize} = query.filters;
  const findingsPage = query.page;
  const setIssueSearch = (search: string) => report.changeFilters({search});
  const [expandedIssue, setExpandedIssue] = useState<number | null>(null);
  const [copiedIssuePath, setCopiedIssuePath] = useState<string | null>(null);

  // Close open forensic drawer when pressing Escape
  useEffect(() => {
    if (!expandedIssue) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setExpandedIssue(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [expandedIssue]);

  // User Capabilities Search filter (for user accounts drawer)
  const [filterCapabilities, setFilterCapabilities] = useState<Record<number, string>>({});

  useEffect(() => {
    if (loading || scanning) setExpandedIssue(null);
    if (!loading && focusPage.current) {
      focusPage.current = false;
      hub.current?.focus({preventScroll: true});
      hub.current?.scrollIntoView({block: 'start'});
    }
  }, [loading, scanning]);

  useEffect(() => {
    setExpandedIssue(null);
  }, [selectedDashboardScanId]);

  const filteredIssues = issues;
  // Keep coverage in the filtered export, but avoid one heavy findings row per unverified package.
  const { coverage, findings } = useMemo(() => {
    const coverage: IssueData[] = [];
    const findings: IssueData[] = [];
    for (const item of filteredIssues) {
      (isCoverageNotice(item) ? coverage : findings).push(item);
    }
    return { coverage, findings };
  }, [filteredIssues]);
  const totalFindingsCount = detail?.matching_issues ?? 0;
  const totalFindingsPages = Math.max(1, Math.ceil(totalFindingsCount / findingsPageSize));
  const paginatedIssues = findings;
  const rowNumbers = useMemo(() => new Map(issues.map((issue, index) =>
    [issue.id, (detail?.offset ?? 0) + index + 1])), [issues, detail?.offset]);

  const handleCopyPath = (path: string) => {
    void copyToClipboard(path).then((copied) => {
      if (copied) {
        setCopiedIssuePath(path);
        setTimeout(() => setCopiedIssuePath(null), 2000);
      }
    });
  };

  // Concept D Smart Recommendation Guidance
  const getFindingRecommendationText = (issue: any): string => {
    if (isReviewOnly(issue)) return issue.description;
    if (issue.simple_action) return issue.simple_action;
    const isUser = isUserIssue(issue);
    if (issue.type === 'unused_admin_app_password_risk' || issue.type?.includes('app_password')) {
      return 'Privileged administrator account possesses an active Application Password that has never recorded usage. Review or revoke unused application passwords in WP-Admin > Users > Edit Profile.';
    }
    if (isUser || issue.type === 'weak_password_detected') {
      return 'Administrator account password is weak or predictable. Navigate to WP-Admin Users to generate a high-entropy passphrase or enroll a WebAuthn Passkey for instant brute-force protection.';
    }
    if (issue.type === 'unsafe_permissions') {
      return 'World-writable permissions detected. Click "Fix File Permissions" to enforce standard 0644 for files or 0755 for directories, preventing local write escalation.';
    }
    if (issue.engine === 'wordpress-updates' || issue.is_software_update || issue.type?.includes('outdated') || issue.type?.includes('vulnerable_')) {
      const vFrom = issue.installed_version ? `v${issue.installed_version}` : '';
      const vTo = issue.latest_version ? `v${issue.latest_version}` : '';
      const vDiff = vFrom && vTo ? ` (${vFrom} → ${vTo})` : (vTo ? ` (Available: ${vTo})` : '');
      if (issue.cves && issue.cves.length > 0) {
        return `Critical security vulnerabilities reported for this component${vDiff}. Update immediately via WordPress Updates or download the latest release from the developer.`;
      }
      return `Software component is outdated${vDiff}. Upgrading to the latest release ensures compatibility, patches potential security risks, and keeps your store secure.`;
    }
    if (issue.type?.includes('theme') || issue.engine === 'integrity-theme' || issue.file_path?.includes('/themes/')) {
      return 'Check whether your theme changes were intentional before reinstalling. Save any customizations first.';
    }
    if (issue.type?.includes('plugin') || issue.engine === 'integrity-plugin' || issue.file_path?.includes('/plugins/')) {
      return 'Compare the plugin changes with the official release and review reinstall options if needed.';
    }
    if (issue.type?.includes('core') || issue.engine === 'integrity-core' || issue.file_path?.includes('/wp-admin/') || issue.file_path?.includes('/wp-includes/')) {
      return 'Review the core file differences and use WordPress Updates to reinstall the current version if needed.';
    }
    if (issue.type?.includes('unknown') || issue.type?.includes('webshell') || issue.type?.includes('backdoor') || issue.type?.includes('malware') || issue.file_path?.endsWith('webcare-test-runner.php')) {
      return 'Unrecognized or standalone script in WordPress root directory. These scripts can be executed directly without authentication. Review quarantine to encrypt and isolate.';
    }
    if (issue.type?.includes('dropin') || issue.file_path?.includes('object-cache.php')) {
      return 'Custom drop-in script detected. If you do not have an active persistent object cache service, deactivate or mark as trusted.';
    }
    if (issue.engine?.includes('database') || issue.is_db_table || issue.file_path?.startsWith('wp_options:')) {
      return 'Suspicious database option or serialized table row detected. Inspect content to ensure no rogue redirect URLs or persistent scripts are stored.';
    }
    if (issue.is_comment || issue.is_post || issue.type?.includes('spam')) {
      return 'Unsolicited spam link or unauthorized content injection detected in comments/posts. Click Moderate or Delete to sanitize your database.';
    }
    return __('Review the evidence. If this change was intentional, review an exception. You can also keep the file in quarantine while you investigate.', 'webcare-pro-security');
  };

  const outcome = scanOutcome(currentScan, detail);
  const timestamp = currentScan?.completed_at || currentScan?.started_at || currentScan?.created_at;
  return (
    <Fragment>
      <section className="webcare-hero-status-card webcare-scan-hero">
        <div className="webcare-hero-status-left">
          <span className="webcare-hero-badge"><Radar size={15}/> {__('Malware detection', 'webcare-pro-security')}</span>
          <h2 className="webcare-hero-title">{__('Deep WordPress Security Scanner', 'webcare-pro-security')}</h2>
          <p className="webcare-hero-desc">{__('Check your site for suspicious files and unexpected changes. Review the findings before making repairs.', 'webcare-pro-security')}</p>
          <div className="webcare-hero-highlights">
            <span className="webcare-hero-highlight-pill"><ShieldCheck size={14}/> {__('Configurable checks', 'webcare-pro-security')}</span>
            <span className="webcare-hero-highlight-pill"><Sparkles size={14}/> {__('Live progress', 'webcare-pro-security')}</span>
            <span className="webcare-hero-highlight-pill"><Lock size={14}/> {__('Quarantine vault', 'webcare-pro-security')}</span>
          </div>
        </div>
        <div className="webcare-hero-gauge-box">
          <strong>{scanning ? __('Scan in progress', 'webcare-pro-security') : __('Selected scan status', 'webcare-pro-security')}</strong>
          {scanning ? <ScanMeter percent={progress}/>
            : detail ? <RunStatus scan={currentScan} detail={detail}/>
            : <span>{loading ? __('Loading report...', 'webcare-pro-security') : report.error ? __('Report unavailable', 'webcare-pro-security') : __('No saved scan', 'webcare-pro-security')}</span>}
          <a href={reportLink()}><History size={15}/> {__('Scan history', 'webcare-pro-security')}</a>
        </div>
      </section>
      {/* =========================================================
          RUN A SECURITY SCAN LAUNCHER CARD
          ========================================================= */}
      <div className="webcare-scan-launcher-card" style={{ marginBottom: '20px' }}>
        {scanStartError && !scanning && (
          <div role="alert" className="webcare-firewall-rule-card" style={{ padding: 16, marginBottom: 16, overflowWrap: 'anywhere' }}>
            <strong>{__('Scan start problem', 'webcare-pro-security')}</strong>
            <p style={{ marginBottom: 0, whiteSpace: 'pre-line' }}>{scanStartError}</p>
          </div>
        )}
        <div className="webcare-scan-heading">
          <h2>{__('Run a security scan', 'webcare-pro-security')}</h2>
          <div className="webcare-report-actions">
            <button type="button" disabled={scanning} className="webcare-btn webcare-btn-secondary" onClick={onOpenCustomScanModal}>
              <Sliders size={14}/> {__('Configure Engines', 'webcare-pro-security')}
            </button>
            <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => setIsScanOptionsModalOpen(true)}>
              <SlidersHorizontal size={14}/> {__('Scan Options', 'webcare-pro-security')}
            </button>
            {scanning ? <>
              <span role="status"><RotateCw size={15} className="webcare-spin-icon" /> {activeScanTrigger === 'scheduled'
                ? __('Scheduled scan running…', 'webcare-pro-security') : __('Scanning…', 'webcare-pro-security')}</span>
              <button type="button" className="webcare-btn webcare-btn-secondary" onClick={onAbortScan}>
                <XCircle size={15}/> {__('Stop Scan', 'webcare-pro-security')}
              </button>
            </> : (
              <button type="button" className="webcare-btn webcare-start-scan" onClick={() => onStartScan()}>
                <Play size={15}/> {scanTarget === 'custom'
                  ? __('Start Custom Scan', 'webcare-pro-security')
                  : scanTarget === 'full' ? __('Start Complete Website Scan', 'webcare-pro-security')
                  : __('Start Quick Scan', 'webcare-pro-security')}
              </button>
            )}
          </div>
        </div>
        <fieldset className="webcare-scopes" disabled={scanning}>
          <legend>{__('Choose what to check', 'webcare-pro-security')}</legend>
          <div className="webcare-scan-options-grid">
            {([
              ['plugins_themes', __('Quick Scan (Plugins & Themes)', 'webcare-pro-security'), __('Check installed extensions for suspicious files.', 'webcare-pro-security')],
              ['full', __('Complete Website Scan', 'webcare-pro-security'), __('Include WordPress core, uploads and database checks. Larger sites may take longer.', 'webcare-pro-security')],
              ['custom', __('Custom Scan', 'webcare-pro-security'), __('Pick individual checks in Configure Engines.', 'webcare-pro-security')],
            ] as const).map(([target, title, help]) =>
              <label className={`webcare-scan-option-pill ${target === scanTarget ? 'is-selected' : ''}`} key={target}>
                <span className={`webcare-scan-option-badge ${target === scanTarget ? 'badge-selected' : 'badge-unselected'}`}>
                  {target === 'plugins_themes' ? __('Quick check', 'webcare-pro-security') : target === 'full' ? __('Full site', 'webcare-pro-security') : __('Choose engines', 'webcare-pro-security')}
                </span>
                <span className="webcare-scan-option-title">
                  <input type="radio" name="webcare-scope" checked={scanTarget === target}
                    onChange={() => setScanTarget(target)} value={target}/>
                  {title}
                </span>
                <span className="webcare-scan-option-desc">{help}</span>
              </label>)}
          </div>
        </fieldset>
        {/* If scanning: show live progress area */}
        {scanning && (
          <div
            className="webcare-live-scan-progress-area"
            style={{
              marginTop: '20px',
              paddingTop: '16px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)'
            }}
          >
            {/* Stage & Progress Percentage Row */}
            <div className="webcare-live-scan-status-row" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px', fontSize: '13px' }}>
              <div className="webcare-live-scan-stage" style={{ display: 'flex', alignItems: 'center', gap: '8px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                <RotateCw size={14} className="webcare-spin-icon" color="var(--webcare-primary, #4f46e5)" />
                <span>{scanStage || 'Stage 1/2: Scanning Files & Malware Heuristics...'}</span>
              </div>
              <span className="webcare-live-scan-percent" style={{ color: 'var(--webcare-primary, #4f46e5)', fontFamily: 'monospace', fontWeight: 800 }}>
                {progress}%
              </span>
            </div>

            <ScanMeter percent={progress}/>
            <BackgroundStatus state={background}/>

            {/* Dynamic Governor / Turbo Headroom Status Strip */}
            <div
              className="webcare-governor-status-bar"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '10px',
                margin: '8px 0 10px 0',
                padding: '6px 12px',
                borderRadius: '8px',
                background: scanTelemetry?.governor?.status === 'critical_safe'
                  ? 'rgba(239, 68, 68, 0.08)'
                  : scanTelemetry?.governor?.status === 'throttled_safe'
                  ? 'rgba(245, 158, 11, 0.08)'
                  : 'rgba(16, 185, 129, 0.08)',
                border: '1px solid ' + (scanTelemetry?.governor?.status === 'critical_safe'
                  ? 'rgba(239, 68, 68, 0.25)'
                  : scanTelemetry?.governor?.status === 'throttled_safe'
                  ? 'rgba(245, 158, 11, 0.25)'
                  : 'rgba(16, 185, 129, 0.25)'),
                fontSize: '11px',
                flexWrap: 'wrap'
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px',
                    padding: '2px 8px',
                    borderRadius: '999px',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    letterSpacing: '0.04em',
                    fontSize: '10px',
                    background: scanTelemetry?.governor?.status === 'critical_safe'
                      ? '#ef4444'
                      : scanTelemetry?.governor?.status === 'throttled_safe'
                      ? '#f59e0b'
                      : '#10b981',
                    color: '#ffffff'
                  }}
                >
                  <Zap size={10} />
                  {scanTelemetry?.governor?.status === 'critical_safe'
                    ? 'Critical Visitor Protection'
                    : scanTelemetry?.governor?.status === 'throttled_safe'
                    ? 'Adaptive Visitor Throttle'
                    : 'Scan resources'}
                </span>
                <span style={{ color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 600 }}>
                  {scanTelemetry?.governor?.reason || 'Waiting for batch measurements…'}
                </span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                <span>Pause threshold <strong>{scanTelemetry?.governor?.max_safe_percent ?? '—'}%</strong></span>
                <span>•</span>
                <span>PHP memory remaining <strong>{scanTelemetry?.governor?.memory_free_mb ?? scanTelemetry?.memory_free_mb ?? '—'} MB</strong></span>
                {scanTelemetry?.governor?.throttle_delay_ms ? (
                  <>
                    <span>•</span>
                    <span style={{ color: '#f59e0b', fontWeight: 600 }}>+{scanTelemetry.governor.throttle_delay_ms}ms Visitor Pause</span>
                  </>
                ) : null}
              </div>
            </div>

            {/* Database Engine Inspection Progress (if active) */}
            {dbProgress && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                  margin: '0 0 12px 0',
                  padding: '10px 14px',
                  borderRadius: '8px',
                  background: 'rgba(79, 70, 229, 0.06)',
                  border: '1px solid rgba(79, 70, 229, 0.25)',
                  fontSize: '11.5px'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', minWidth: 0 }}>
                    <span
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                        padding: '2px 8px',
                        borderRadius: '6px',
                        background: '#4f46e5',
                        color: '#ffffff',
                        fontWeight: 700,
                        fontSize: '10.5px',
                        letterSpacing: '0.03em',
                        flexShrink: 0
                      }}
                    >
                      <Database size={11} /> MySQL Engine
                    </span>
                    <span style={{ color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 700, fontFamily: 'monospace' }}>
                      {dbProgress.current_table}
                    </span>
                    <span style={{ color: 'var(--webcare-text-muted, #64748b)', fontSize: '11px' }}>
                      (Table {dbProgress.table_index} of {dbProgress.total_tables})
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', color: 'var(--webcare-text-secondary, #475569)', flexWrap: 'wrap' }}>
                    <span>
                      Current Table: <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>{dbProgress.table_rows_scanned?.toLocaleString()}</strong>
                      {dbProgress.table_approx_rows > 0 && (
                        <span style={{ color: 'var(--webcare-text-muted, #64748b)' }}> / ~{dbProgress.table_approx_rows?.toLocaleString()} rows</span>
                      )}
                    </span>
                    {typeof dbProgress.overall_rows_scanned === 'number' && (
                      <>
                        <span>•</span>
                        <span>
                          Total DB Rows Scanned: <strong style={{ color: '#4f46e5' }}>{dbProgress.overall_rows_scanned?.toLocaleString()}</strong>
                          {dbProgress.overall_total_rows ? (
                            <span style={{ color: 'var(--webcare-text-muted, #64748b)' }}> / ~{dbProgress.overall_total_rows?.toLocaleString()}</span>
                          ) : null}
                        </span>
                      </>
                    )}
                    {typeof dbProgress.overall_rows_left === 'number' && dbProgress.overall_rows_left > 0 ? (
                      <>
                        <span>•</span>
                        <span style={{ padding: '1px 7px', borderRadius: '4px', background: 'rgba(234, 88, 12, 0.12)', color: '#ea580c', fontWeight: 700, fontSize: '10.5px' }}>
                          ~{dbProgress.overall_rows_left.toLocaleString()} rows left
                        </span>
                      </>
                    ) : dbProgress.completed ? (
                      <>
                        <span>•</span>
                        <span style={{ padding: '1px 7px', borderRadius: '4px', background: 'rgba(16, 185, 129, 0.15)', color: '#059669', fontWeight: 700, fontSize: '10.5px' }}>
                          ✓ Tables Complete
                        </span>
                      </>
                    ) : null}
                  </div>
                </div>
                {dbProgress.table_approx_rows > 0 && (
                  <div style={{ width: '100%', height: '4px', borderRadius: '2px', background: 'rgba(79, 70, 229, 0.15)', overflow: 'hidden' }}>
                    <div
                      style={{
                        height: '100%',
                        width: `${Math.min(100, Math.max(3, Math.round((dbProgress.table_rows_scanned / dbProgress.table_approx_rows) * 100)))}%`,
                        background: 'linear-gradient(90deg, #4f46e5, #06b6d4)',
                        borderRadius: '2px',
                        transition: 'width 0.2s ease-in-out'
                      }}
                    />
                  </div>
                )}
              </div>
            )}

            {/* Inspecting File Path */}
            {currentFile && (
              <div className="webcare-live-scan-inspecting-file" style={{ color: 'var(--webcare-text-muted, #64748b)', fontFamily: 'monospace', fontSize: '11px', marginTop: '8px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                <span>Currently Inspecting: </span>
                <span className="webcare-live-scan-file-path" style={{ color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 600 }}>{currentFile}</span>
              </div>
            )}

            {/* Real-Time Audit Telemetry & Resource Consumption HUD */}
            <div className="webcare-scan-hud-container" style={{ marginTop: '16px' }}>
              <div className="webcare-scan-hud-header">
                <div className="webcare-scan-hud-title">
                  <span className="webcare-scan-hud-pulse-dot">
                    <span className="webcare-scan-hud-pulse-ring" />
                    <span className="webcare-scan-hud-pulse-core" />
                  </span>
                  <span>Real-Time Audit Telemetry &amp; Resource Consumption</span>
                </div>
                <div className="webcare-scan-hud-specs">
                  <span>PHP {scanTelemetry?.php_version || '—'}</span>
                  <span>•</span>
                  <span>Limit: {scanTelemetry?.memory_limit_raw || '—'}</span>
                  {scanTelemetry?.cpu_cores ? (
                    <>
                      <span>•</span>
                      <span>{scanTelemetry.cpu_cores} Cores</span>
                    </>
                  ) : null}
                  <span>•</span>
                  Local scanning
                </div>
              </div>

              <div className="webcare-scan-hud-grid">
                {/* Card 1: Time Elapsed */}
                <div className="webcare-scan-hud-card">
                  <div className="webcare-scan-hud-card-label">
                    <Clock size={12} color="var(--webcare-primary, #4f46e5)" />
                    <span>Time Elapsed</span>
                  </div>
                  <div className="webcare-scan-hud-card-value">
                    {formatElapsedTimer(scanElapsed)}
                  </div>
                  <div className="webcare-scan-hud-card-sub webcare-scan-hud-sub-cyan">
                    {(() => {
                      const eta = scanTelemetry?.eta_seconds;
                      if (eta === null || eta === undefined || eta <= 0 || !isFinite(eta)) {
                        return 'Estimating…';
                      }
                      if (eta < 60) {
                        return `~${Math.round(eta)}s remaining`;
                      }
                      return `~${Math.floor(eta / 60)}m ${Math.round(eta % 60)}s remaining`;
                    })()}
                  </div>
                </div>

                {/* Card 2: PHP Memory */}
                <div className="webcare-scan-hud-card">
                  <div className="webcare-scan-hud-card-label" style={{ justifyContent: 'space-between' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
                      <Cpu size={12} color="#8b5cf6" />
                      <span>PHP Memory</span>
                    </div>
                    {scanTelemetry?.memory_percent != null && (
                      <span className={`webcare-scan-hud-pill ${scanTelemetry.memory_percent >= 70 ? 'webcare-pill-danger' : scanTelemetry.memory_percent >= 60 ? 'webcare-pill-warn' : 'webcare-pill-safe'}`}>
                        {scanTelemetry.memory_percent}%
                      </span>
                    )}
                  </div>
                  <div className="webcare-scan-hud-card-value">
                    {scanTelemetry?.memory_mb != null ? `${scanTelemetry.memory_mb} MB` : '—'}
                  </div>
                  <div className="webcare-scan-hud-card-sub">
                    Peak: <strong>{scanTelemetry?.memory_peak_mb ?? '—'} MB</strong>
                  </div>
                </div>

                {/* Card 3: CPU / Load */}
                <div className="webcare-scan-hud-card">
                  <div className="webcare-scan-hud-card-label">
                    <Activity size={12} color="#f59e0b" />
                    <span>CPU / Load</span>
                  </div>
                  <div className="webcare-scan-hud-card-value">
                    {scanTelemetry?.cpu_percent != null
                      ? `${scanTelemetry.cpu_percent}% CPU`
                      : '—'}
                  </div>
                  <div className="webcare-scan-hud-card-sub">
                    {scanTelemetry?.cpu_load?.['1m'] !== undefined ? (
                      <span>Load 1m: <strong>{scanTelemetry.cpu_load['1m']}</strong></span>
                    ) : (
                      <span>Load unavailable</span>
                    )}
                  </div>
                </div>

                {/* Card 4: Throughput */}
                <div className="webcare-scan-hud-card">
                  <div className="webcare-scan-hud-card-label">
                    <Gauge size={12} color="#10b981" />
                    <span>Throughput</span>
                  </div>
                  <div className="webcare-scan-hud-card-value">
                    {scanTelemetry?.files_per_sec !== undefined && scanTelemetry.files_per_sec > 0
                      ? `${scanTelemetry.files_per_sec} f/s`
                      : scanElapsed > 0 && scanTelemetry?.scanned_files
                      ? `${Math.round(scanTelemetry.scanned_files / Math.max(1, scanElapsed))} f/s`
                      : '—'}
                  </div>
                  <div className="webcare-scan-hud-card-sub">
                    {scanTelemetry?.total_files ? (
                      <span>{scanTelemetry.scanned_files || 0} / {scanTelemetry.total_files} files</span>
                    ) : (
                      <span>Waiting for file counts</span>
                    )}
                  </div>
                </div>

                {/* Card 5: Threats Flagged */}
                <div className="webcare-scan-hud-card">
                  <div className="webcare-scan-hud-card-label">
                    <ShieldAlert size={12} color={scanTelemetry?.issues_found ? '#ef4444' : '#10b981'} />
                    <span>Findings so far</span>
                  </div>
                  <div className="webcare-scan-hud-card-value">
                    {scanTelemetry?.issues_found ?? '—'}
                  </div>
                  <div className="webcare-scan-hud-card-sub">
                    {scanTelemetry?.issues_found ? 'Review after the scan' : 'Scan in progress'}
                  </div>
                </div>
              </div>

              {(scanExecutionTrace.length > 0 || workerEnv) && (() => {
                const traceIssues = scanExecutionTrace.filter((ev: any) =>
                  ['loopback_http_error', 'loopback_rejected', 'bg_batch_error', 'batch_ownership_lost', 'batch_shutdown_recovery'].includes(ev?.event)
                );
                const hasCronDisabled = workerEnv?.cron_enabled === false;
                return (
                  <details className="webcare-interruption-trace-box" style={{ marginTop: '12px' }} open={traceIssues.length > 0 || hasCronDisabled}>
                    <summary className="webcare-interruption-trace-toggle">
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                        <Clock size={13} />
                        <span>Live Background &amp; Loopback Timeline ({scanExecutionTrace.length} events)</span>
                        {workerEnv && (
                          <span className="webcare-interruption-trace-meta">
                            • {workerEnv.php_sapi || 'php'} • detach: {workerEnv.early_flush || 'none'}
                            {workerEnv.disable_wp_cron ? ' • DISABLE_WP_CRON=true' : ''}
                            {hasCronDisabled ? ' • Cron Task Paused' : ''}
                          </span>
                        )}
                        {traceIssues.length > 0 && (
                          <span className="webcare-log-reason-sub">
                            {traceIssues[traceIssues.length - 1]?.event}
                          </span>
                        )}
                      </span>
                      <button
                        type="button"
                        className="webcare-interruption-copy-btn"
                        onClick={async (e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          try {
                            const dump = JSON.stringify({
                              worker_env: workerEnv,
                              execution_trace: scanExecutionTrace,
                            }, null, 2);
                            const copied = await copyToClipboard(dump);
                            if (copied) {
                              showGlobalToast('success', 'Copied live scan execution trace JSON.');
                            } else {
                              showGlobalToast('error', 'Could not copy trace JSON.');
                            }
                          } catch {
                            showGlobalToast('error', 'Could not copy trace JSON.');
                          }
                        }}
                      >
                        <Copy size={12} />
                        <span>Copy Trace JSON</span>
                      </button>
                    </summary>
                    <div className="webcare-interruption-trace-list">
                      {scanExecutionTrace.length === 0 ? (
                        <div className="webcare-interruption-trace-row">
                          <span className="webcare-interruption-trace-meta">No trace events recorded yet for this scan.</span>
                        </div>
                      ) : scanExecutionTrace.map((ev: any, idx: number) => (
                        <div key={`${ev.ts || idx}-${idx}`} className="webcare-interruption-trace-row">
                          <span className="webcare-interruption-trace-ts">{ev.ts || ''}</span>
                          <span className="webcare-interruption-trace-ev">{ev.event || 'event'}</span>
                          <span>{ev.detail || ''}</span>
                          <span className="webcare-interruption-trace-meta">
                            {ev.sapi || ''}{ev.mem_mb ? ` • ${ev.mem_mb}MB` : ''}
                          </span>
                        </div>
                      ))}
                    </div>
                  </details>
                );
              })()}
            </div>
          </div>
        )}
      </div>

      <section className="webcare-reports webcare-scanner-result" aria-label={__('Scan result', 'webcare-pro-security')}>
        <div className="webcare-report-card">
          <div className="webcare-report-bar">
            <h2>{currentScan ? <>#{currentScan.id} · {scanScope(currentScan)}</> : __('Security scan', 'webcare-pro-security')}</h2>
          </div>
          {!detail && !loading && !report.error && <p>{__('Choose a scope above to run your first scan. You can review the results before making changes.', 'webcare-pro-security')}</p>}
          {detail && <>
            {timestamp && <p>{formatTelemetryDateFull(timestamp)}</p>}
            <p>{__('Fully checked', 'webcare-pro-security')} {currentScan.coverage?.complete_files ?? '—'}{(currentScan.coverage?.reused_verified_bytes ?? 0) > 0 && <> · {__('Verified unchanged', 'webcare-pro-security')} {currentScan.coverage.reused_verified_bytes}</>}{(currentScan.coverage?.reused_metadata ?? 0) > 0 && <> · {__('Reused metadata', 'webcare-pro-security')} {currentScan.coverage.reused_metadata}</>} · {__('Checks completed', 'webcare-pro-security')} {detail.diagnostics?.engines_completed ?? '—'} · {__('Open findings', 'webcare-pro-security')} {detail.status_counts.open ?? '—'}</p>
            {!outcome.complete && outcome.state !== 'running' && <p className="webcare-report-notice">
              {allFilesVerifiedWithReuse(currentScan, detail)
                ? __('No files were skipped or failed. Unchanged files matched verified content hashes from an earlier scan.', 'webcare-pro-security')
                : __('Some checks could not be confirmed. Open the report to see what needs another scan.', 'webcare-pro-security')}
            </p>}
            <div className="webcare-report-actions">
              <a className="webcare-btn webcare-btn-secondary" href={reportLink(currentScan.id)}>{__('Open full report', 'webcare-pro-security')}</a>
              {availableScans.length > 1 && <label>{__('Saved scan', 'webcare-pro-security')}{' '}
                <select className="webcare-input" value={currentScan.id}
                  onChange={event => report.select(Number(event.target.value))}>
                  {availableScans.map(scan => <option key={scan.id} value={scan.id}>#{scan.id} · {scanScope(scan)} · {scan.created_at}</option>)}
                </select>
              </label>}
              <button type="button" className="webcare-btn webcare-btn-secondary" disabled={loading}
                onClick={() => void report.reload()}><RefreshCw size={14}/> {__('Refresh', 'webcare-pro-security')}</button>
            </div>
          </>}
          {report.checked && <p>{__('Last confirmed', 'webcare-pro-security')} {report.checked.toLocaleString()}</p>}
        </div>
      </section>
      {/* =========================================================
          FINDINGS, QUARANTINE VAULT & AUDITED FILES HUB
          ========================================================= */}
      <div id="webcare-findings-hub-card" ref={hub} tabIndex={-1} className="webcare-findings-hub-card" style={{
        marginTop: '20px',
        borderRadius: '16px',
        boxShadow: '0 1px 3px rgba(0, 0, 0, 0.03)',
        overflow: 'visible',
        position: 'relative'
      }}>
        {/* Top Hub Header & Sub-Tab Switcher */}
        <div className="webcare-findings-hub-header" style={{
          padding: '16px 22px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: '12px'
        }}>
          <nav className="webcare-findings-subtabs" aria-label={__('Scan tools', 'webcare-pro-security')}>
            {route.activeTab?.sections?.map(section => (
              <a key={section.id} className={`webcare-findings-subtab-btn ${dashboardSubTab === section.id ? 'is-active' : ''}`}
                aria-current={dashboardSubTab === section.id ? 'page' : undefined}
                href={buildAdminUrl('webcare-pro-scanner', 'malware', section.id, selected)}
                onClick={event => {
                  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return;
                  event.preventDefault();
                  navigateToRoute('webcare-pro-scanner', 'malware', section.id, selected);
                }}>
                {routeLabel(section.label)}{section.id === 'issues' && detail && <> ({detail.total_issues})</>}
              </a>
            ))}
          </nav>

          {/* Right Search, Scope & View Mode Toolbar */}
          {dashboardSubTab === 'issues' && detail && (
            <div className="webcare-scan-controls">
              <div className="webcare-status-filter-group" role="group" aria-label={__('Finding status', 'webcare-pro-security')}>
                {[
                  ['open', __('Open', 'webcare-pro-security')],
                  ['ignored', __('Ignored', 'webcare-pro-security')],
                  ['all', __('All', 'webcare-pro-security')],
                ].map(([status, label]) =>
                  <button key={status} type="button"
                    className={`webcare-status-filter-btn ${issueStatusFilter === status ? 'is-active' : ''}`}
                    aria-pressed={issueStatusFilter === status} onClick={() => report.changeFilters({status})}>
                    {label} ({status === 'all' ? detail.total_issues : detail.status_counts[status] ?? '—'})
                  </button>)}
              </div>
              <div className="webcare-status-filter-group" role="group" aria-label={__('Display', 'webcare-pro-security')}>
                {(['simple','technical'] as const).map(mode =>
                  <button type="button" key={mode} aria-pressed={mode === findingsViewMode}
                    className={`webcare-status-filter-btn ${findingsViewMode === mode ? 'is-active' : ''}`}
                    onClick={() => {
                      setFindingsViewMode(mode);
                      try { localStorage.setItem('webcare_findings_view_mode', mode); } catch { /* Optional. */ }
                    }}>
                    {mode === 'simple' ? __('Cards', 'webcare-pro-security') : __('Table', 'webcare-pro-security')}
                  </button>)}
              </div>
              <select className="webcare-input" aria-label={__('Severity', 'webcare-pro-security')}
                value={severityFilter} onChange={e => report.changeFilters({severity: e.target.value})}>
                <option value="all">{__('All severities', 'webcare-pro-security')}</option>
                <option value="critical">{__('Critical', 'webcare-pro-security')}</option>
                <option value="high">{__('High', 'webcare-pro-security')}</option>
                <option value="medium">{__('Medium', 'webcare-pro-security')}</option>
                <option value="low">{__('Low', 'webcare-pro-security')}</option>
                <option value="info">{__('Information', 'webcare-pro-security')}</option>
              </select>
              <input type="search" className="webcare-input" value={issueSearch} autoComplete="off"
                aria-label={__('Search findings', 'webcare-pro-security')} maxLength={64}
                placeholder={__('Search or enter #finding ID', 'webcare-pro-security')}
                onChange={event => setIssueSearch(event.target.value)}/>
              <select className="webcare-input" aria-label={__('Findings per page', 'webcare-pro-security')}
                value={findingsPageSize} onChange={e => report.changeFilters({limit: Number(e.target.value)})}>
                {[25, 50, 100, 200].map(size => <option key={size} value={size}>{size} {__('per page', 'webcare-pro-security')}</option>)}
              </select>
              <FindingsExport request={apiRequest} detail={detail} filters={query.filters} disabled={!ready}/>
            </div>
          )}
        </div>

        {(dashboardSubTab === 'issues' || dashboardSubTab === 'files') && <>
          {loading && <p className="webcare-report-message" role="status">{__('Loading report…', 'webcare-pro-security')}</p>}
          {report.error && <div className="webcare-report-message" role="alert">
            <p>{report.error}</p>
            <button className="webcare-btn webcare-btn-secondary" type="button" onClick={() => void report.retry()}>
              {__('Retry from page one', 'webcare-pro-security')}
            </button>{' '}
            <a href={reportLink()}>{__('Open Scan History', 'webcare-pro-security')}</a>
          </div>}
          {!loading && !detail && !report.error && <p className="webcare-report-message">{__('No saved scan yet.', 'webcare-pro-security')}</p>}
        </>}
        {dashboardSubTab === 'issues' && detail && (
          <div className="webcare-category-filter-bar" role="group" aria-label={__('Categories across this scan', 'webcare-pro-security')}>
            <span>{__('Whole scan', 'webcare-pro-security')}</span>
            {[
              ['all', __('All categories', 'webcare-pro-security')],
              ['critical', __('Critical and high', 'webcare-pro-security')],
              ['fim', __('File integrity', 'webcare-pro-security')],
              ['cve', __('Advisories and warnings', 'webcare-pro-security')],
              ['spam', __('Content and spam', 'webcare-pro-security')],
              ['users', __('Accounts', 'webcare-pro-security')],
            ].map(([category, label]) =>
              <button type="button" key={category} aria-pressed={categoryFilter === category}
                className={`webcare-category-pill ${categoryFilter === category ? 'is-active' : ''}`}
                onClick={() => report.changeFilters({category})}>
                {label} ({detail.category_counts[category] ?? '—'})
              </button>)}
          </div>
        )}

        {ready && dashboardSubTab === 'issues' && issues.some(i => i.type === 'unsafe_permissions' && i.status === 'open') && (
          <p className="webcare-report-message">
            {__('Review the affected paths before changing file permissions.', 'webcare-pro-security')}{' '}
            <a href={buildAdminUrl('webcare-pro-scanner', 'file-changes', 'permissions')}>{__('Review file permissions', 'webcare-pro-security')}</a>
          </p>
        )}
        {/* Degraded / Incomplete Engine Diagnostic Banner */}
        {ready && dashboardSubTab === 'issues' && currentScan?.diagnostics?.engine_status === 'degraded' && Array.isArray(currentScan?.diagnostics?.degraded_engines) && currentScan.diagnostics.degraded_engines.length > 0 && (
          <div
            className="webcare-badge-warn"
            style={{
              margin: '16px 20px 0',
              padding: '12px 16px',
              borderRadius: '10px',
              display: 'flex',
              alignItems: 'flex-start',
              gap: '12px'
            }}
          >
            <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: '2px' }} />
            <div style={{ fontSize: '12.5px', lineHeight: 1.5 }}>
              <strong>
                Scan Completed With Incomplete Engine Coverage ({currentScan.diagnostics.degraded_engines.length} Degraded Engine{currentScan.diagnostics.degraded_engines.length === 1 ? '' : 's'})
              </strong>
              <div style={{ marginTop: '4px' }}>
                One or more deep-audit engines could not finish cleanly and are NOT marked as clean:{' '}
                {currentScan.diagnostics.degraded_engines
                  .map((d: any) => `${d.label || d.engine} (${d.reason || d.status || 'degraded'})`)
                  .join(' • ')}
              </div>
            </div>
          </div>
        )}

        {/* =========================================================
            SUBTAB 1: FINDINGS HUB (SIMPLE VIEW VS TECHNICAL VIEW)
            ========================================================= */}
        {dashboardSubTab === 'issues' && ready && detail && (
          <div>
            {totalFindingsCount > 0 && <ReportPager detail={detail} page={findingsPage} limit={findingsPageSize} onPage={goToPage}/>}
            {coverage.length > 0 && (
              <details className="webcare-firewall-section-group" style={{ padding: '14px 18px', margin: '12px 18px' }}>
                <summary style={{ cursor: 'pointer', fontWeight: 700 }}>
                  {__('Integrity checks unavailable on this page', 'webcare-pro-security')} ({coverage.length})
                </summary>
                <p>{__('Reference checksums were unavailable for these versions. Their integrity remains unverified.', 'webcare-pro-security')}</p>
                <ul style={{ maxHeight: '16rem', overflowY: 'auto', overflowWrap: 'anywhere' }}>
                  {coverage.map(item => (
                    <li key={item.id}>
                      <strong>{item.component_name || item.file_path || 'WordPress'}</strong>
                      {item.installed_version ? ' ' + item.installed_version : ''} &middot; {item.description}
                    </li>
                  ))}
                </ul>
              </details>
            )}
            {filteredIssues.length === 0 ? (
              <div className="webcare-report-message">
                {!detail.total_issues ? (
                  <p>{outcome.state === 'clear'
                    ? __('No findings were recorded in this scope.', 'webcare-pro-security')
                    : __('No findings were recorded. Some checks remain unconfirmed.', 'webcare-pro-security')}</p>
                ) : <>
                  <p>{__('No records match these filters.', 'webcare-pro-security')}</p>
                  <button type="button" className="webcare-btn webcare-btn-secondary"
                    onClick={() => report.changeFilters({status: 'all', severity: 'all', category: 'all', search: ''})}>
                    {__('Show all findings', 'webcare-pro-security')}
                  </button>
                </>}
              </div>
            ) : (
              <div>
                {/* Calm False-Positive Reassurance Banner */}
                <div
                  style={{
                    margin: '16px 20px 0',
                    padding: '12px 16px',
                    borderRadius: '8px',
                    background: '#eef2ff',
                    border: '1px solid #c7d2fe',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: '12px'
                  }}
                >
                  <ShieldCheck size={20} color="#4f46e5" style={{ flexShrink: 0, marginTop: '2px' }} />
                  <div style={{ fontSize: '13px', lineHeight: 1.5 }}>
                    <strong style={{ color: '#312e81', display: 'block', marginBottom: '2px' }}>
                      No need to panic — your firewall is actively protecting your site.
                    </strong>
                    <span style={{ color: '#4338ca' }}>
                      Some flagged items may be legitimate customizations or false positives. Review the file path, detection reason, and integrity checksum before marking an item as safe — a trusted plugin name alone does not guarantee file integrity.
                    </span>
                  </div>
                </div>

                {findingsViewMode === 'simple' ? (
              /* =======================================================
                 SIMPLE VIEW: NON-TECHNICAL AESTHETIC THREAT CARDS
                 ======================================================= */
              <div style={{ padding: '20px 22px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
                {paginatedIssues.map((issue, index) => {
                  const absoluteIndex = rowNumbers.get(issue.id);
                  const displayTitle = getFindingDisplayTitle(issue);
                  const isIgnored = issue.status === 'ignored';
                  const isQuarantined = issue.status === 'quarantined';
                  const isRepaired = issue.status === 'repaired';
                  const isExpanded = expandedIssue === issue.id;

                  const isOrphanedAuthor = Boolean(
                    issue.type === 'orphaned_post_author' ||
                    issue.file_path?.startsWith('author:')
                  );
                  const orphanedAuthorId = (issue.file_path && issue.file_path.match(/author:\s*(\d+)/i)?.[1]) || issue.author_id || '';

                  const isUser = isUserIssue(issue);
                  const isAppPasswordRisk = Boolean(issue.type?.includes('app_password') || issue.type?.includes('application_password'));
                  const rawUserId = (issue.file_path && issue.file_path.match(/user(?:_id)?[:_]\s*(\d+)/i)?.[1]) || issue.user_id || '';
                  const parsedUserId = Number(rawUserId);
                  const userId = Number.isInteger(parsedUserId) && parsedUserId > 0 ? parsedUserId : null;

                  const isComment = issue.is_comment || issue.engine === 'content-comments' || Boolean(issue.file_path && issue.file_path.startsWith('comment:'));
                  const commentId = issue.comment_id || (issue.file_path && issue.file_path.match(/comment:\s*(\d+)/i)?.[1]) || '';
                  const editCommentUrl = commentId ? `comment.php?action=editcomment&c=${commentId}` : 'edit-comments.php';

                  const isPost = !isComment && (issue.is_post || Boolean(issue.post_id) || issue.engine === 'content-spam' || issue.engine === 'content-posts' || issue.engine === 'database-posts' || Boolean(issue.file_path && issue.file_path.startsWith('post:')));
                  const postId = issue.post_id || (issue.file_path && issue.file_path.match(/post:\s*(\d+)/i)?.[1]) || '';
                  const isPage = Boolean(issue.post_type === 'page' || (issue.file_path && issue.file_path.toLowerCase().includes('(page)')));
                  const editPostUrl = issue.edit_url || (postId ? `post.php?post=${postId}&action=edit` : 'edit.php');

                  const isCronHook = issue.engine === 'wordpress-cron' || issue.file_path?.startsWith('cron:') || issue.type?.includes('cron_hook');
                  const isDbOption = issue.engine === 'database-options' || issue.file_path?.startsWith('wp_options:') || issue.file_path?.startsWith('wp_options.') || issue.type?.includes('option');
                  const isHook = issue.engine === 'lotl-hook-sentinel' || issue.engine === 'hook-sentinel' || issue.file_path?.startsWith('hook:') || isCronHook;
                  const isDbTable = !isUser && (issue.is_db_table || issue.engine === 'database-table');
                  const isDbRecord = !isUser && (isDbOption || isDbTable || issue.engine === 'database-scanner' || issue.engine === 'database-micro-anomaly' || issue.file_path?.startsWith('db:') || issue.file_path?.startsWith('table:'));

                  const isUpdate = Boolean(
                    issue.engine === 'wordpress-updates' ||
                    issue.is_software_update ||
                    issue.type === 'outdated_plugin' ||
                    issue.type === 'vulnerable_plugin' ||
                    issue.type === 'outdated_theme' ||
                    issue.type === 'vulnerable_theme' ||
                    issue.type === 'outdated_core' ||
                    issue.type === 'vulnerable_core'
                  );
                  const isDir = Boolean(issue.is_dir) ||
                    issue.type === 'plugin_checksums_unavailable' ||
                    issue.type === 'theme_checksums_unavailable' ||
                    issue.type?.includes('_checksums_unavailable') ||
                    (issue.engine === 'integrity-theme' && (issue.file_path?.includes('/themes/') || issue.file_path?.includes('\\themes\\')) && !issue.file_path?.match(/\.[a-zA-Z0-9]{2,5}$/)) ||
                    (issue.engine === 'integrity-plugin' && (issue.file_path?.includes('/plugins/') || issue.file_path?.includes('\\plugins\\')) && !issue.file_path?.match(/\.[a-zA-Z0-9]{2,5}$/));

                  const isUnknownFile = Boolean(
                    issue.type?.includes('unknown') ||
                    issue.type?.includes('unrecognized') ||
                    issue.type?.includes('extra') ||
                    issue.type?.includes('disguised') ||
                    issue.type?.includes('webshell') ||
                    issue.type?.includes('backdoor') ||
                    issue.type?.includes('malware') ||
                    issue.type?.includes('rogue') ||
                    issue.type?.includes('orphan') ||
                    issue.type?.includes('unexpected') ||
                    issue.type?.includes('unauthorized_dropin') ||
                    issue.engine?.includes('uploads')
                  );

                  const isNonPhysical = Boolean(
                    isHook ||
                    isCronHook ||
                    isDbRecord ||
                    isDbTable ||
                    isDbOption ||
                    isUser ||
                    isPost ||
                    isComment ||
                    isOrphanedAuthor ||
                    isUpdate ||
                    !issue.file_path ||
                    issue.file_path.startsWith('cron:') ||
                    issue.file_path.startsWith('wp_options:') ||
                    issue.file_path.startsWith('wp_options.') ||
                    issue.file_path.startsWith('db:') ||
                    issue.file_path.startsWith('table:') ||
                    issue.file_path.startsWith('user:') ||
                    issue.file_path.startsWith('comment:') ||
                    issue.file_path.startsWith('post:') ||
                    issue.file_path.startsWith('hook:') ||
                    issue.file_path.startsWith('author:') ||
                    issue.file_path.includes(' [ID:') ||
                    issue.file_path.includes('user_id_') ||
                    issue.file_path.includes('_usermeta:') ||
                    issue.file_path.includes('_users:') ||
                    issue.engine === 'database-table' ||
                    issue.engine === 'database-scanner' ||
                    issue.engine === 'database-micro-anomaly' ||
                    issue.engine === 'database-options' ||
                    issue.engine === 'content-spam' ||
                    issue.engine === 'content-comments' ||
                    issue.engine === 'content-posts' ||
                    issue.engine === 'wordpress-users' ||
                    issue.engine === 'wordpress-cron'
                  );
                  const isPhysicalFile = !isNonPhysical && !isDir && !isPost && !isUser && !isDbRecord && !isDbTable && !isDbOption && !isComment && !isCronHook && !isHook && !isOrphanedAuthor && !isUpdate && Boolean(issue.file_path) && !issue.file_path.startsWith('db:') && !issue.file_path.startsWith('post:') && !issue.file_path.startsWith('user:') && !issue.file_path.startsWith('comment:') && !issue.file_path.startsWith('cron:') && !issue.file_path.startsWith('hook:') && !issue.file_path.startsWith('table:') && !issue.file_path.startsWith('wp_options:') && !issue.file_path.startsWith('wp_options.') && (issue.file_path.includes('/') || issue.file_path.includes('\\') || issue.file_path.endsWith('.php') || issue.file_path.endsWith('.js') || issue.file_path.endsWith('.html'));

                  const isCustomOrPremium = Boolean(
                    issue.is_custom ||
                    issue.is_premium ||
                    issue.is_wporg === false ||
                    issue.component_meta?.is_wporg === false ||
                    issue.display_title?.toLowerCase().includes('custom') ||
                    issue.display_title?.toLowerCase().includes('premium') ||
                    issue.component_meta?.classification === 'premium_plugin' ||
                    issue.component_meta?.classification === 'custom_plugin' ||
                    issue.component_meta?.classification === 'premium_theme' ||
                    issue.component_meta?.classification === 'custom_theme' ||
                    issue.component_meta?.classification === 'custom_child_theme'
                  );

                  const isChecksumsUnavailable = Boolean(
                    isCustomOrPremium ||
                    issue.type === 'plugin_checksums_unavailable' ||
                    issue.type === 'theme_checksums_unavailable' ||
                    issue.type?.includes('_checksums_unavailable') ||
                    issue.description?.toLowerCase().includes('checksums unavailable')
                  );

                  const isModifiedFile = isPhysicalFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && (
                    issue.type?.includes('modified') ||
                    issue.type?.includes('missing') ||
                    issue.type?.includes('tampered') ||
                    issue.type?.includes('injected') ||
                    issue.type?.includes('mismatch') ||
                    issue.type === 'core_integrity' ||
                    issue.type === 'important_file_modified'
                  );

                  const isTheme = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/themes/') || issue.type?.includes('theme')));
                  const isCore = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/wp-admin/') || issue.file_path.includes('/wp-includes/') || issue.type?.includes('core')) && !issue.file_path.endsWith('wp-config.php') && !issue.file_path.endsWith('.htaccess'));
                  const isPlugin = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && issue.file_path.includes('/plugins/'));

                  const isFimEligible = isPhysicalFile && isModifiedFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && !isReviewOnly(issue) && !isDiffRestrictedSensitiveFile(issue.file_path);

                  const borderAccentColor =
                    issue.severity === 'critical' ? '#ef4444' :
                    issue.severity === 'high' ? '#ea580c' :
                    issue.severity === 'medium' ? '#d97706' : '#0284c7';

                  return (
                    <div
                      key={`concept-d-card-${issue.id}`}
                      className="webcare-simple-threat-card"
                      style={{
                        background: 'var(--webcare-bg-card, #ffffff)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        borderLeft: `4px solid ${borderAccentColor}`,
                        borderRadius: '14px',
                        padding: '18px 22px',
                        boxShadow: '0 2px 10px rgba(0, 0, 0, 0.03)',
                        transition: 'all 0.2s ease',
                      }}
                    >
                      {/* Concept D Header: Title, Severity, Category, & Target Pill */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '12px', marginBottom: '12px' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                          <span style={{ fontSize: '11px', fontWeight: 800, color: 'var(--webcare-text-muted, #64748b)', fontFamily: 'monospace' }}>
                            #{absoluteIndex}
                          </span>
                          <span className={`webcare-badge webcare-badge-${issue.severity}`} style={{ fontSize: '11px', padding: '3px 9px', textTransform: 'uppercase', fontWeight: 800 }}>
                            {issue.severity}
                          </span>
                          <h4 style={{ margin: 0, fontSize: '15px', fontWeight: 800, color: 'var(--webcare-text-primary, #0f172a)' }}>
                            {displayTitle}
                          </h4>
                          {isUser ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(99, 102, 241, 0.1)', color: '#6366f1', border: '1px solid rgba(99, 102, 241, 0.2)' }}>
                              {isAppPasswordRisk ? 'APP PASSWORD' : 'ACCOUNT DEFENSE'}
                            </span>
                          ) : isPost ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(2, 132, 199, 0.1)', color: '#0284c7', border: '1px solid rgba(2, 132, 199, 0.2)' }}>
                              {(issue.post_type || (isPage ? 'page' : 'post')).toUpperCase()}
                            </span>
                          ) : (isDbTable || isDbRecord || isDbOption) ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(126, 34, 206, 0.1)', color: '#7e22ce', border: '1px solid rgba(126, 34, 206, 0.2)' }}>
                              DATABASE ROW
                            </span>
                          ) : isComment ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(124, 58, 237, 0.1)', color: '#7c3aed', border: '1px solid rgba(124, 58, 237, 0.2)' }}>
                              COMMENT
                            </span>
                          ) : isUpdate ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(217, 119, 6, 0.1)', color: '#d97706', border: '1px solid rgba(217, 119, 6, 0.2)' }}>
                              SOFTWARE UPDATE
                            </span>
                          ) : isTheme ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(2, 132, 199, 0.1)', color: '#0284c7', border: '1px solid rgba(2, 132, 199, 0.2)' }}>
                              THEME INTEGRITY
                            </span>
                          ) : isPlugin ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(16, 185, 129, 0.1)', color: '#059669', border: '1px solid rgba(16, 185, 129, 0.2)' }}>
                              PLUGIN INTEGRITY
                            </span>
                          ) : isCore ? (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(217, 119, 6, 0.1)', color: '#d97706', border: '1px solid rgba(217, 119, 6, 0.2)' }}>
                              CORE FILESYSTEM
                            </span>
                          ) : (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'var(--webcare-bg-surface, #f1f5f9)', color: 'var(--webcare-text-secondary, #64748b)', border: '1px solid var(--webcare-border, #e2e8f0)' }}>
                              {issue.engine || 'SECURITY VECTOR'}
                            </span>
                          )}

                          {isIgnored && (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: '#ecfdf5', color: '#059669', border: '1px solid #a7f3d0' }}>
                              {__('Ignored for this scan', 'webcare-pro-security')}
                            </span>
                          )}
                          {isQuarantined && (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: '#fee2e2', color: '#b91c1c', border: '1px solid #fecaca' }}>
                              🔒 Quarantined in Vault
                            </span>
                          )}
                          {isRepaired && (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: '#f0fdf4', color: '#16a34a', border: '1px solid #86efac' }}>
                              ✓ Restored Pristine Copy
                            </span>
                          )}
                          {isUnconfirmedExtraExtensionFile(issue) && (
                            <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '4px', background: 'rgba(14, 165, 233, 0.1)', color: '#0284c7', border: '1px solid rgba(14, 165, 233, 0.25)' }}>
                              ✓ Clean Malware Scan · Verify Custom/Add-on Origin
                            </span>
                          )}
                        </div>

                        {/* Location Monospace Badge with 1-Click Copy or Update Recommendation Text */}
                        {isUpdate ? (
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                            <span style={{ fontSize: '12px', fontWeight: 600, color: '#b45309' }}>
                              {issue.component_type === 'theme' || issue.type?.includes('theme')
                                ? `The installed theme (${issue.component_name || 'Theme'}) is outdated. Please update the theme.`
                                : issue.component_type === 'core' || issue.type?.includes('core')
                                ? 'WordPress Core is outdated. Please update WordPress to the latest version.'
                                : `The installed plugin (${issue.component_name || 'Plugin'}) is outdated. Please update the plugin.`}
                            </span>
                          </div>
                        ) : issue.file_path && (
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                            <span
                              style={{
                                fontFamily: 'monospace',
                                fontSize: '11.5px',
                                background: 'var(--webcare-bg-surface, #f1f5f9)',
                                border: '1px solid var(--webcare-border, #e2e8f0)',
                                padding: '3px 8px',
                                borderRadius: '6px',
                                color: 'var(--webcare-text-primary, #0f172a)',
                                maxWidth: '380px',
                                overflow: 'hidden',
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap'
                              }}
                              title={issue.file_path}
                            >
                              {issue.file_path}
                            </span>
                            <button
                              type="button"
                              onClick={() => handleCopyPath(issue.file_path)}
                              style={{
                                background: 'none',
                                border: 'none',
                                cursor: 'pointer',
                                color: copiedIssuePath === issue.file_path ? '#16a34a' : 'var(--webcare-text-muted, #64748b)',
                                padding: '4px'
                              }}
                              title="Copy path to clipboard"
                            >
                              {copiedIssuePath === issue.file_path ? <Check size={14} color="#16a34a" /> : <Copy size={14} />}
                            </button>
                          </div>
                        )}
                      </div>

                      {/* Concept D Smart Recommendation Box */}
                      <div style={{
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: '10px',
                        padding: '12px 14px',
                        borderRadius: '10px',
                        background: 'var(--webcare-bg-surface, #f8fafc)',
                        border: '1px solid var(--webcare-border, #e2e8f0)',
                        fontSize: '12.5px',
                        color: 'var(--webcare-text-primary, #0f172a)',
                        lineHeight: '1.5',
                        marginBottom: '14px'
                      }}>
                        <span style={{ fontSize: '16px', lineHeight: 1 }}>💡</span>
                        <div>
                          <strong style={{ color: 'var(--webcare-primary, #4f46e5)' }}>Recommendation: </strong>
                          <span>{getFindingRecommendationText(issue)}</span>
                        </div>
                      </div>

                      {/* Remediation Action Toolbar (All Action Buttons + Old Expand Button) */}
                      <div style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        flexWrap: 'wrap',
                        gap: '10px',
                        paddingTop: '10px',
                        borderTop: '1px solid var(--webcare-border, #e2e8f0)'
                      }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                          {/* 1. Orphaned Author: Reassign Posts Action */}
                          {isOrphanedAuthor && issue.status === 'open' && (
                            <a
                              href={`edit.php?author=${orphanedAuthorId}`}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="webcare-btn"
                              style={{
                                background: '#4f46e5',
                                color: '#ffffff',
                                border: 'none',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                textDecoration: 'none',
                                boxShadow: '0 2px 6px rgba(79, 70, 229, 0.25)'
                              }}
                              title={`Open posts authored by deleted author #${orphanedAuthorId} to reassign attribution`}
                            >
                              <FileText size={13} />
                              <span>Reassign Posts in WP-Admin ↗</span>
                            </a>
                          )}

                          {/* 1b. User Password / Capability / App Password Action */}
                          {!isOrphanedAuthor && isUser && issue.status === 'open' && (
                            <a
                              href={
                                userId !== null
                                  ? (isAppPasswordRisk
                                      ? `user-edit.php?user_id=${userId}#application-passwords-section`
                                      : `user-edit.php?user_id=${userId}`)
                                  : 'users.php'
                              }
                              target="_blank"
                              rel="noopener noreferrer"
                              className="webcare-btn"
                              style={{
                                background: '#4f46e5',
                                color: '#ffffff',
                                border: 'none',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                textDecoration: 'none',
                                boxShadow: '0 2px 6px rgba(79, 70, 229, 0.25)'
                              }}
                              title={
                                isAppPasswordRisk
                                  ? 'Open user profile to review or revoke application passwords'
                                  : issue.type === 'user_missing_capabilities'
                                  ? 'Open user profile to review or assign role capabilities'
                                  : 'Open user profile in new tab to update password'
                              }
                            >
                              {isAppPasswordRisk ? <Key size={13} /> : issue.type === 'user_missing_capabilities' ? <UserCheck size={13} /> : <Key size={13} />}
                              <span>
                                {isAppPasswordRisk
                                  ? 'Manage App Passwords in WP-Admin ↗'
                                  : issue.type === 'user_missing_capabilities'
                                  ? 'Fix Capabilities in WP-Admin ↗'
                                  : issue.type === 'tampered_role_definition'
                                  ? 'Users & Roles in WP-Admin ↗'
                                  : 'Edit User in WP-Admin ↗'}
                              </span>
                            </a>
                          )}

                          <AccountFindingActions issue={issue} choose={handleRemediateUser} />

                          {/* 1c. Post / Page Action in Cards View */}
                          {isPost && issue.status === 'open' && (
                            <a
                              href={editPostUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="webcare-btn"
                              style={{
                                background: '#4f46e5',
                                color: '#ffffff',
                                border: 'none',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                textDecoration: 'none',
                                boxShadow: '0 2px 6px rgba(79, 70, 229, 0.25)'
                              }}
                              title={isPage ? `Open WordPress page editor for #${postId}` : `Open WordPress post editor for #${postId}`}
                            >
                              <ExternalLink size={13} />
                              <span>{isPage ? 'Edit Page in WP-Admin ↗' : 'Edit Post in WP-Admin ↗'}</span>
                            </a>
                          )}

                          {/* 1d. Comment Action in Cards View */}
                          {isComment && issue.status === 'open' && (
                            <a
                              href={editCommentUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="webcare-btn"
                              style={{
                                background: '#7c3aed',
                                color: '#ffffff',
                                border: 'none',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                textDecoration: 'none',
                                boxShadow: '0 2px 6px rgba(124, 58, 237, 0.25)'
                              }}
                              title={`Moderate comment #${commentId} in WordPress Admin`}
                            >
                              <ExternalLink size={13} />
                              <span>Moderate Comment in WP-Admin ↗</span>
                            </a>
                          )}

                          {/* 1e. Database Record Actions in Cards View */}
                          {(isDbTable || isDbRecord) && issue.db_primary_key && issue.status === 'open' && (
                            <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => onOpenDbInspector(issue)}>
                              {__('Review content field', 'webcare-pro-security')}
                            </button>
                          )}

                          {/* 1f. Cron Hook Action in Cards View */}
                          {isCronHook && issue.status === 'open' && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#fee2e2',
                                color: '#dc2626',
                                border: '1px solid #fca5a5',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleDeleteCronHook(issue)}
                              title="Delete and unschedule this cron hook from WordPress database"
                            >
                              <Trash2 size={13} />
                              <span>Delete Cron Hook</span>
                            </button>
                          )}

                          {/* 1b. Software Update Action */}
                          {isUpdate && issue.status === 'open' && (
                            <>
                              <a
                                href={issue.update_url || 'plugins.php'}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="webcare-btn"
                                style={{
                                  background: 'linear-gradient(135deg, #4f46e5 0%, #4338ca 100%)',
                                  color: '#ffffff',
                                  border: 'none',
                                  padding: '6px 14px',
                                  borderRadius: '7px',
                                  fontSize: '12px',
                                  fontWeight: 700,
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '6px',
                                  textDecoration: 'none',
                                  boxShadow: '0 2px 6px rgba(79, 70, 229, 0.25)'
                                }}
                                title={issue.latest_version ? `Update to latest version v${issue.latest_version} in WordPress` : 'Update software component in WordPress'}
                              >
                                <RefreshCw size={13} />
                                <span>Update to v{issue.latest_version || 'Latest'} ↗</span>
                              </a>

                              {onOpenChangelog && (
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  style={{
                                    background: 'rgba(2, 132, 199, 0.1)',
                                    color: '#0284c7',
                                    border: '1px solid rgba(2, 132, 199, 0.25)',
                                    padding: '6px 12px',
                                    borderRadius: '7px',
                                    fontSize: '12px',
                                    fontWeight: 600,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '6px',
                                    cursor: 'pointer'
                                  }}
                                  onClick={() => onOpenChangelog(issue)}
                                  title="View release notes and changelog history"
                                >
                                  <BookOpen size={13} />
                                  <span>View Changelog</span>
                                </button>
                              )}
                            </>
                          )}

                          {/* 2. Quarantine Action */}
                          {isQuarantinable(issue) && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
                                color: '#ffffff',
                                border: 'none',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer',
                                boxShadow: '0 2px 6px rgba(16, 185, 129, 0.25)'
                              }}
                              onClick={() => handleQuarantine(issue)}
                              title={
                                isUnconfirmedExtraExtensionFile(issue)
                                  ? 'Review the file before moving it to private quarantine. Removing a file may affect the site.'
                                  : 'Safely isolate this file into the encrypted quarantine vault'
                              }
                            >
                              <Archive size={13} />
                              <span>{isUnconfirmedExtraExtensionFile(issue) ? 'Quarantine (Reversible)' : 'Review quarantine'}</span>
                            </button>
                          )}

                          {/* 3. Auto-Cure Action */}
                          {issue.status === 'open' && !isUpdate && !isCustomOrPremium && !isChecksumsUnavailable && !isUnknownFile && !isReviewOnly(issue) && !issue.file_path?.endsWith('wp-config.php') && (isPlugin || isCore || isTheme) && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#f0fdf4',
                                color: '#16a34a',
                                border: '1px solid #86efac',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleAutoCureIssue(issue)}
                              title="Review reinstall options in WordPress"
                            >
                              <RotateCcw size={13} />
                              <span>Review reinstall</span>
                            </button>
                          )}

                          {/* 3.5 Preview-First Surgical Clean (explicit allowlist of malware/injection/modified findings only) */}
                          {isPhysicalFile && !isUpdate && canSurgicalClean(issue) && (
                            <button
                              type="button"
                              className="webcare-btn-micro"
                              onClick={() => handleOpenSurgicalPreview(issue)}
                              title="Preview surgical injection stripping before modifying file"
                            >
                              <Wand2 size={13} />
                              <span>Surgical Clean</span>
                            </button>
                          )}

                          {/* 4. Compare Visual Diff */}
                          {isFimEligible && (
                            <button
                              type="button"
                              className="webcare-btn-diff"
                              style={{
                                background: 'rgba(2, 132, 199, 0.1)',
                                color: '#0284c7',
                                border: '1px solid rgba(2, 132, 199, 0.25)',
                                padding: '6px 12px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => onOpenVisualDiff(issue.file_path, issue.id)}
                              title="Inspect side-by-side visual diff against official baseline"
                            >
                              <FileCode size={13} />
                              <span>Compare Visual Diff</span>
                            </button>
                          )}

                          {/* 5. Fix Permissions Action */}
                          {issue.status === 'open' && issue.type === 'unsafe_permissions' && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#fffbeb',
                                color: '#d97706',
                                border: '1px solid #fde68a',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleFixPermissions(issue)}
                            >
                              <Wand2 size={13} />
                              <span>Fix File Permissions</span>
                            </button>
                          )}

                          {/* 5.1 Disable WordPress Debugging */}
                          {issue.status === 'open' && (issue.type === 'wp_debug_enabled' || (Boolean(issue.file_path && issue.file_path.endsWith('wp-config.php')) && (issue.type?.includes('debug') || issue.description?.includes('WP_DEBUG')))) && handleDisableWpDebug && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#ecfdf5',
                                color: '#047857',
                                border: '1px solid #6ee7b7',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleDisableWpDebug(issue)}
                              title="Review debugging settings with your host"
                            >
                              <ShieldCheck size={13} color="#059669" />
                              <span>Review debugging</span>
                            </button>
                          )}

                          {/* 5.5 Delete Rogue / Unknown File (hidden for clean/unconfirmed extra plugin/theme files so non-tech owners never delete add-ons/custom assets) */}
                          {canDeleteIssueFile(issue) && isPhysicalFile && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#fee2e2',
                                color: '#b91c1c',
                                border: '1px solid #fecaca',
                                padding: '6px 14px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '6px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleDeleteRogueFile(issue)}
                              title="Permanently delete this unrecognized rogue file from server"
                            >
                              <Trash2 size={13} />
                              <span>Delete Rogue File</span>
                            </button>
                          )}

                          {(issue.status === 'open' || issue.status === 'ignored') && (
                            <button type="button" className="webcare-btn webcare-btn-secondary"
                              onClick={() => onOpenWhitelistModal(issue)}>
                              {issue.status === 'ignored' ? <RotateCcw size={13} aria-hidden="true" /> : <ShieldCheck size={13} aria-hidden="true" />}
                              <span>{issue.status === 'ignored' ? __('Reopen finding', 'webcare-pro-security') : __('Review exception', 'webcare-pro-security')}</span>
                            </button>
                          )}
                        </div>

                        {/* View Technical Details & Expand Button */}
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                          {isPhysicalFile && !issue.is_dir && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: 'none',
                                border: 'none',
                                color: 'var(--webcare-primary, #4f46e5)',
                                fontSize: '12px',
                                fontWeight: 700,
                                cursor: 'pointer',
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '4px'
                              }}
                              onClick={() => onOpenFileViewer(issue)}
                            >
                              <Eye size={13} />
                              <span>Inspect Source Code</span>
                              <ArrowRight size={13} />
                            </button>
                          )}

                          {/* Old Expand Details Toggle Button */}
                          <button
                            type="button"
                            className="webcare-btn webcare-btn-secondary"
                            style={{
                              background: isExpanded ? 'rgba(99, 102, 241, 0.15)' : 'var(--webcare-bg-surface, #f8fafc)',
                              color: isExpanded ? '#4f46e5' : 'var(--webcare-text-primary, #0f172a)',
                              border: '1px solid ' + (isExpanded ? 'rgba(99, 102, 241, 0.35)' : 'var(--webcare-border, #cbd5e1)'),
                              fontSize: '12px',
                              padding: '5px 12px',
                              borderRadius: '7px',
                              fontWeight: 600,
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '5px',
                              cursor: 'pointer'
                            }}
                            onClick={() => {
                              const nextExpanded = isExpanded ? null : issue.id;
                              setExpandedIssue(nextExpanded);
                            }}
                            title={isExpanded ? 'Collapse forensic details' : 'Show full technical forensic details'}
                          >
                            {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            <span>{isExpanded ? 'Hide Details' : 'Full Forensic Details'}</span>
                          </button>
                        </div>
                      </div>

                      {/* Expandable Forensic Drawer inside the Card */}
                      {isExpanded && (
                        <div style={{ marginTop: '16px' }}>
                          <FindingForensicsDrawer
                            issue={issue}
                            onOpenFileViewer={onOpenFileViewer}
                            onOpenChangelog={onOpenChangelog}
                            onOpenDbInspector={onOpenDbInspector}
                            onDeleteCronHook={handleDeleteCronHook}
                            onRemediateUser={handleRemediateUser}
                            onDisableWpDebug={handleDisableWpDebug}
                            onCopyPath={handleCopyPath}
                            copiedPath={copiedIssuePath}
                          />
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ) : (
              /* =======================================================
                 TECHNICAL VIEW: FULL DEVELOPER & SYSADMIN FORENSIC TABLE
                 ======================================================= */
              <div style={{ overflowX: 'auto' }}>
                <table className="webcare-threat-table">
                  <thead>
                    <tr>
                      <th style={{ width: '48px', textAlign: 'center' }}>#</th>
                      <th style={{ width: '110px' }}>Severity</th>
                      <th style={{ width: '240px' }}>Threat / Vector</th>
                      <th>Location &amp; Context</th>
                      <th style={{ width: '115px' }}>Status</th>
                      <th style={{ textAlign: 'right', minWidth: '320px' }}>Mitigation &amp; Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {paginatedIssues.map((issue, index) => {
                      const absoluteIndex = rowNumbers.get(issue.id);
                      const isExpanded = expandedIssue === issue.id;
                      const isComment = issue.is_comment || issue.engine === 'content-comments' || Boolean(issue.file_path && issue.file_path.startsWith('comment:'));
                      const commentId = issue.comment_id || (issue.file_path && issue.file_path.match(/comment:\s*(\d+)/i)?.[1]) || '';
                      const editCommentUrl = commentId ? `comment.php?action=editcomment&c=${commentId}` : 'edit-comments.php';

                      const isPost = !isComment && (issue.is_post || Boolean(issue.post_id) || issue.engine === 'content-spam' || issue.engine === 'content-posts' || issue.engine === 'database-posts' || Boolean(issue.file_path && issue.file_path.startsWith('post:')));
                      const postId = issue.post_id || (issue.file_path && issue.file_path.match(/post:\s*(\d+)/i)?.[1]) || '';
                      const isPage = Boolean(issue.post_type === 'page' || (issue.file_path && issue.file_path.toLowerCase().includes('(page)')));
                      const editPostUrl = issue.edit_url || (postId ? `post.php?post=${postId}&action=edit` : 'edit.php');

                      const isCronHook = issue.engine === 'wordpress-cron' || issue.file_path?.startsWith('cron:') || issue.type?.includes('cron_hook');
                      const isDbOption = issue.engine === 'database-options' || issue.file_path?.startsWith('wp_options:') || issue.file_path?.startsWith('wp_options.') || issue.type?.includes('option');
                      const isHook = issue.engine === 'lotl-hook-sentinel' || issue.engine === 'hook-sentinel' || issue.file_path?.startsWith('hook:') || isCronHook;
                      const isOrphanedAuthor = Boolean(
                        issue.type === 'orphaned_post_author' ||
                        issue.file_path?.startsWith('author:')
                      );
                      const orphanedAuthorId = (issue.file_path && issue.file_path.match(/author:\s*(\d+)/i)?.[1]) || issue.author_id || '';

                      const isUser = isUserIssue(issue);
                      const isAppPasswordRisk = Boolean(issue.type?.includes('app_password') || issue.type?.includes('application_password'));
                      const rawUserId = (issue.file_path && issue.file_path.match(/user(?:_id)?[:_]\s*(\d+)/i)?.[1]) || issue.user_id || '';
                      const parsedUserId = Number(rawUserId);
                      const userId = Number.isInteger(parsedUserId) && parsedUserId > 0 ? parsedUserId : null;
                      const isDbTable = !isUser && (issue.is_db_table || issue.engine === 'database-table');
                      const isDbRecord = !isUser && (isDbOption || isDbTable || issue.engine === 'database-scanner' || issue.engine === 'database-micro-anomaly' || issue.file_path?.startsWith('db:') || issue.file_path?.startsWith('table:'));
                      const isUpdate = Boolean(
                        issue.engine === 'wordpress-updates' ||
                        issue.is_software_update ||
                        issue.type === 'outdated_plugin' ||
                        issue.type === 'vulnerable_plugin' ||
                        issue.type === 'outdated_theme' ||
                        issue.type === 'vulnerable_theme' ||
                        issue.type === 'outdated_core' ||
                        issue.type === 'vulnerable_core'
                      );
                      const isDir = Boolean(issue.is_dir) ||
                        issue.type === 'plugin_checksums_unavailable' ||
                        issue.type === 'theme_checksums_unavailable' ||
                        issue.type?.includes('_checksums_unavailable') ||
                        (issue.engine === 'integrity-theme' && (issue.file_path?.includes('/themes/') || issue.file_path?.includes('\\themes\\')) && !issue.file_path?.match(/\.[a-zA-Z0-9]{2,5}$/)) ||
                        (issue.engine === 'integrity-plugin' && (issue.file_path?.includes('/plugins/') || issue.file_path?.includes('\\plugins\\')) && !issue.file_path?.match(/\.[a-zA-Z0-9]{2,5}$/));

                      const isNonPhysical = Boolean(
                        isHook ||
                        isCronHook ||
                        isDbRecord ||
                        isDbTable ||
                        isDbOption ||
                        isUser ||
                        isPost ||
                        isComment ||
                        isOrphanedAuthor ||
                        isUpdate ||
                        !issue.file_path ||
                        issue.file_path.startsWith('cron:') ||
                        issue.file_path.startsWith('wp_options:') ||
                        issue.file_path.startsWith('wp_options.') ||
                        issue.file_path.startsWith('db:') ||
                        issue.file_path.startsWith('table:') ||
                        issue.file_path.startsWith('user:') ||
                        issue.file_path.startsWith('comment:') ||
                        issue.file_path.startsWith('post:') ||
                        issue.file_path.startsWith('hook:') ||
                        issue.file_path.startsWith('author:') ||
                        issue.file_path.includes(' [ID:') ||
                        issue.file_path.includes('user_id_') ||
                        issue.file_path.includes('_usermeta:') ||
                        issue.file_path.includes('_users:') ||
                        issue.engine === 'database-table' ||
                        issue.engine === 'database-scanner' ||
                        issue.engine === 'database-micro-anomaly' ||
                        issue.engine === 'database-options' ||
                        issue.engine === 'content-spam' ||
                        issue.engine === 'content-comments' ||
                        issue.engine === 'content-posts' ||
                        issue.engine === 'wordpress-users' ||
                        issue.engine === 'wordpress-cron'
                      );
                      const isPhysicalFile = !isNonPhysical && !isDir && !isPost && !isUser && !isDbRecord && !isDbTable && !isDbOption && !isComment && !isCronHook && !isHook && !isOrphanedAuthor && !isUpdate && Boolean(issue.file_path) && !issue.file_path.startsWith('db:') && !issue.file_path.startsWith('post:') && !issue.file_path.startsWith('user:') && !issue.file_path.startsWith('comment:') && !issue.file_path.startsWith('cron:') && !issue.file_path.startsWith('hook:') && !issue.file_path.startsWith('table:') && !issue.file_path.startsWith('wp_options:') && !issue.file_path.startsWith('wp_options.') && (issue.file_path.includes('/') || issue.file_path.includes('\\') || issue.file_path.endsWith('.php') || issue.file_path.endsWith('.js') || issue.file_path.endsWith('.html'));
                      const isUnknownFile = Boolean(
                        issue.type?.includes('unknown') ||
                        issue.type?.includes('extra') ||
                        issue.type?.includes('disguised') ||
                        issue.type?.includes('webshell') ||
                        issue.type?.includes('backdoor') ||
                        issue.type?.includes('malware') ||
                        issue.engine?.includes('uploads')
                      );

                      const isCustomOrPremium = Boolean(
                        issue.is_custom ||
                        issue.is_premium ||
                        issue.is_wporg === false ||
                        issue.component_meta?.is_wporg === false ||
                        issue.display_title?.toLowerCase().includes('custom') ||
                        issue.display_title?.toLowerCase().includes('premium') ||
                        issue.component_meta?.classification === 'premium_plugin' ||
                        issue.component_meta?.classification === 'custom_plugin' ||
                        issue.component_meta?.classification === 'premium_theme' ||
                        issue.component_meta?.classification === 'custom_theme' ||
                        issue.component_meta?.classification === 'custom_child_theme'
                      );

                      const isChecksumsUnavailable = Boolean(
                        isCustomOrPremium ||
                        issue.type === 'plugin_checksums_unavailable' ||
                        issue.type === 'theme_checksums_unavailable' ||
                        issue.type?.includes('_checksums_unavailable') ||
                        issue.description?.toLowerCase().includes('checksums unavailable')
                      );

                      const isModifiedFile = isPhysicalFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && (
                        issue.type?.includes('modified') ||
                        issue.type?.includes('missing') ||
                        issue.type?.includes('tampered') ||
                        issue.type?.includes('injected') ||
                        issue.type?.includes('mismatch') ||
                        issue.type === 'core_integrity' ||
                        issue.type === 'important_file_modified'
                      );

                      const isPlugin = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && issue.file_path.includes('/plugins/'));
                      const isCore = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/wp-admin/') || issue.file_path.includes('/wp-includes/') || issue.type?.includes('core')) && !issue.file_path.endsWith('wp-config.php') && !issue.file_path.endsWith('.htaccess'));
                      const isTheme = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/themes/') || issue.type?.includes('theme')));
                      const isFimEligible = isPhysicalFile && isModifiedFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && !isReviewOnly(issue) && !isDiffRestrictedSensitiveFile(issue.file_path);
                      const isWebshell = Boolean(issue.code_snippet || issue.type?.includes('webshell') || issue.type?.includes('eval') || issue.type?.includes('injected') || issue.type?.includes('malware'));

                      const isEven = index % 2 === 0;
                      const rowSeverityClass =
                        issue.severity === 'critical'
                          ? (isEven ? 'is-critical-even' : 'is-critical-odd')
                          : issue.severity === 'high'
                          ? (isEven ? 'is-high-even' : 'is-high-odd')
                          : issue.severity === 'medium'
                          ? (isEven ? 'is-medium-even' : 'is-medium-odd')
                          : (isEven ? 'is-low-even' : 'is-low-odd');

                      return (
                        <Fragment key={`technical-finding-${issue.id}`}>
                          <tr key={`threat-row-${issue.id}`} className={`webcare-threat-row ${rowSeverityClass}`}>
                            <td style={{ textAlign: 'center', padding: '12px 6px' }}>
                              <button
                                type="button"
                                style={{
                                  background: 'none',
                                  border: 'none',
                                  cursor: 'pointer',
                                  padding: '4px',
                                  color: '#64748b',
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '3px',
                                  fontSize: '11px',
                                  fontWeight: 700,
                                  fontFamily: 'monospace'
                                }}
                                onClick={() => {
                                  const nextExpanded = isExpanded ? null : issue.id;
                                  setExpandedIssue(nextExpanded);
                                }}
                                title={isExpanded ? 'Collapse details' : 'Expand details'}
                              >
                                {isExpanded ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                                <span>{absoluteIndex}</span>
                              </button>
                            </td>

                            <td>
                              <span className={`webcare-badge webcare-badge-${issue.severity}`}>
                                {issue.severity}
                              </span>
                            </td>

                            <td>
                              <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                                  <span style={{ fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', fontSize: '13px' }}>
                                    {getFindingDisplayTitle(issue)}
                                  </span>
                                  {isComment ? (
                                    <span className="webcare-type-badge-comment" style={{ background: '#f5f3ff', color: '#7c3aed', border: '1px solid #ddd6fe', padding: '2px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700 }}>
                                      COMMENT
                                    </span>
                                  ) : isPost ? (
                                    <span className="webcare-type-badge-post">
                                      {(issue.post_type || (isPage ? 'page' : 'post')).toUpperCase()}
                                    </span>
                                  ) : isUser ? (
                                    <span className="webcare-type-badge-user" style={{ background: '#f0fdf4', color: '#15803d', border: '1px solid #bbf7d0', padding: '2px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700 }}>
                                      {isAppPasswordRisk ? 'APP PASSWORD' : 'USER'}
                                    </span>
                                  ) : (isDbTable || isDbRecord || isDbOption || issue.file_path?.startsWith('db:') || issue.file_path?.startsWith('table:')) ? (
                                    <span className="webcare-type-badge-db" style={{ background: '#faf5ff', color: '#7e22ce', border: '1px solid #e9d5ff', padding: '2px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700 }}>
                                      DB ROW
                                    </span>
                                  ) : isUpdate ? (
                                    <span className="webcare-type-badge-update" style={{ background: '#fffbeb', color: '#b45309', border: '1px solid #fde68a', padding: '2px 8px', borderRadius: '4px', fontSize: '11px', fontWeight: 700 }}>
                                      UPDATE
                                    </span>
                                  ) : (
                                    <span className="webcare-type-badge-file">FILE</span>
                                  )}

                                  {issue.cves && issue.cves.length > 0 && (
                                    <button
                                      type="button"
                                      className="webcare-cve-pill-btn"
                                      onClick={() => onOpenCveModal(issue)}
                                      title={`View ${issue.cves.length} CVEs`}
                                    >
                                      <ShieldAlert size={11} />
                                      <span>{issue.cves.length} CVEs</span>
                                    </button>
                                  )}
                                </div>
                                <span style={{ fontSize: '11px', color: '#64748b' }}>Engine: {issue.engine}</span>
                              </div>
                            </td>

                            <td>
                              {isUpdate ? (
                                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                  <span style={{ fontSize: '12px', fontWeight: 600, color: '#b45309' }}>
                                    {issue.component_type === 'theme' || issue.type?.includes('theme')
                                      ? `The installed theme (${issue.component_name || 'Theme'}) is outdated. Please update the theme.`
                                      : issue.component_type === 'core' || issue.type?.includes('core')
                                      ? 'WordPress Core is outdated. Please update WordPress to the latest version.'
                                      : `The installed plugin (${issue.component_name || 'Plugin'}) is outdated. Please update the plugin.`}
                                  </span>
                                </div>
                              ) : (
                                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                  <span style={{ fontFamily: 'monospace', fontSize: '12px', color: 'var(--webcare-text-primary, #0f172a)', wordBreak: 'break-all' }}>
                                    {issue.file_path || 'N/A'}
                                  </span>
                                  {issue.file_path && (
                                    <button
                                      type="button"
                                      onClick={() => handleCopyPath(issue.file_path)}
                                      style={{ background: 'none', border: 'none', cursor: 'pointer', color: copiedIssuePath === issue.file_path ? '#16a34a' : '#64748b', padding: '2px' }}
                                      title="Copy path"
                                    >
                                      {copiedIssuePath === issue.file_path ? <Check size={12} color="#16a34a" /> : <Copy size={12} />}
                                    </button>
                                  )}
                                </div>
                              )}
                            </td>

                            <td>
                              <span className="webcare-badge" style={{
                                background: issue.status === 'open' ? '#fee2e2' : '#ecfdf5',
                                color: issue.status === 'open' ? '#b91c1c' : '#047857'
                              }}>
                                {issue.status}
                              </span>
                            </td>

                            <td style={{ textAlign: 'right' }}>
                              <div style={{ display: 'inline-flex', gap: '6px', alignItems: 'center', justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                                {/* 1. Orphaned Author: Reassign Posts in WP-Admin */}
                                {isOrphanedAuthor && issue.status === 'open' && (
                                  <a
                                    href={`edit.php?author=${orphanedAuthorId}`}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="webcare-btn"
                                    style={{
                                      background: '#eef2ff',
                                      color: '#4f46e5',
                                      border: '1px solid #c7d2fe',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 700,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      textDecoration: 'none'
                                    }}
                                    title={`View posts belonging to deleted author #${orphanedAuthorId}`}
                                  >
                                    <FileText size={12} />
                                    <span>Reassign Posts ↗</span>
                                  </a>
                                )}

                                {/* 1b. User account / weak password / app password: Update Password, Manage App Passwords or Fix Capabilities */}
                                {!isOrphanedAuthor && isUser && issue.status === 'open' && (
                                  <a
                                    href={
                                      userId !== null
                                        ? (isAppPasswordRisk
                                            ? `user-edit.php?user_id=${userId}#application-passwords-section`
                                            : `user-edit.php?user_id=${userId}`)
                                        : 'users.php'
                                    }
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="webcare-btn"
                                    style={{
                                      background: '#eef2ff',
                                      color: '#4f46e5',
                                      border: '1px solid #c7d2fe',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 700,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      textDecoration: 'none'
                                    }}
                                    title={
                                      isAppPasswordRisk
                                        ? 'Open user profile to review or revoke application passwords'
                                        : issue.type === 'user_missing_capabilities'
                                        ? 'Open user profile to review or assign role capabilities'
                                        : 'Open user profile in new tab to update password or manage credentials'
                                    }
                                  >
                                    {isAppPasswordRisk ? <Key size={12} /> : issue.type === 'user_missing_capabilities' ? <UserCheck size={12} /> : <Key size={12} />}
                                    <span>
                                      {isAppPasswordRisk
                                        ? 'Manage App Passwords ↗'
                                        : issue.type === 'user_missing_capabilities'
                                        ? 'Fix Capabilities ↗'
                                        : issue.type === 'tampered_role_definition'
                                        ? 'Users & Roles ↗'
                                        : 'Edit User ↗'}
                                    </span>
                                  </a>
                                )}

                                <AccountFindingActions issue={issue} choose={handleRemediateUser} />

                                {/* 1c. Post / Page Action */}
                                {isPost && issue.status === 'open' && (
                                  <a
                                    href={editPostUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="webcare-btn"
                                    style={{
                                      background: '#eef2ff',
                                      color: '#4f46e5',
                                      border: '1px solid #c7d2fe',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 700,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      textDecoration: 'none'
                                    }}
                                    title={isPage ? `Open WordPress page editor for #${postId}` : `Open WordPress post editor for #${postId}`}
                                  >
                                    <ExternalLink size={12} />
                                    <span>{isPage ? 'Edit Page ↗' : 'Edit Post ↗'}</span>
                                  </a>
                                )}

                                {/* 1d. Comment Action */}
                                {isComment && issue.status === 'open' && (
                                  <a
                                    href={editCommentUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="webcare-btn"
                                    style={{
                                      background: '#f5f3ff',
                                      color: '#7c3aed',
                                      border: '1px solid #ddd6fe',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 700,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      textDecoration: 'none'
                                    }}
                                    title={`Moderate comment #${commentId} in WordPress Admin`}
                                  >
                                    <ExternalLink size={12} />
                                    <span>Moderate Comment ↗</span>
                                  </a>
                                )}

                                {/* 1e. Database Record Actions */}
                                {(isDbTable || isDbRecord) && issue.db_primary_key && issue.status === 'open' && (
                                  <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => onOpenDbInspector(issue)}>
                                    {__('Review content field', 'webcare-pro-security')}
                                  </button>
                                )}

                                {/* 1f. Cron Hook Action */}
                                {isCronHook && issue.status === 'open' && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#fee2e2',
                                      color: '#dc2626',
                                      border: '1px solid #fca5a5',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      cursor: 'pointer'
                                    }}
                                    onClick={() => handleDeleteCronHook(issue)}
                                    title="Delete and unschedule this cron hook from WordPress database"
                                  >
                                    <Trash2 size={12} />
                                    <span>Delete Hook</span>
                                  </button>
                                )}

                                {/* 1b. Software Update Action */}
                                {isUpdate && issue.status === 'open' && (
                                  <>
                                    <a
                                      href={issue.update_url || 'plugins.php'}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="webcare-btn"
                                      style={{
                                        background: 'linear-gradient(135deg, #4f46e5 0%, #4338ca 100%)',
                                        color: '#ffffff',
                                        border: 'none',
                                        fontSize: '12px',
                                        padding: '4px 10px',
                                        borderRadius: '6px',
                                        fontWeight: 700,
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '4px',
                                        textDecoration: 'none'
                                      }}
                                      title={issue.latest_version ? `Update to latest version v${issue.latest_version} in WordPress` : 'Update software component in WordPress'}
                                    >
                                      <RefreshCw size={12} />
                                      <span>Update to v{issue.latest_version || 'Latest'} ↗</span>
                                    </a>

                                    {onOpenChangelog && (
                                      <button
                                        type="button"
                                        className="webcare-btn"
                                        style={{
                                          background: 'rgba(2, 132, 199, 0.1)',
                                          color: '#0284c7',
                                          border: '1px solid rgba(2, 132, 199, 0.25)',
                                          fontSize: '12px',
                                          padding: '4px 10px',
                                          borderRadius: '6px',
                                          fontWeight: 600,
                                          display: 'inline-flex',
                                          alignItems: 'center',
                                          gap: '4px',
                                          cursor: 'pointer'
                                        }}
                                        onClick={() => onOpenChangelog(issue)}
                                        title="View release notes and changelog history"
                                      >
                                        <BookOpen size={12} />
                                        <span>View Changelog</span>
                                      </button>
                                    )}
                                  </>
                                )}

                                {/* 2. Auto-Cure: 1-Click Review reinstall */}
                                {issue.status === 'open' && !isUpdate && !isCustomOrPremium && !isChecksumsUnavailable && !isUnknownFile && !isReviewOnly(issue) && !issue.file_path?.endsWith('wp-config.php') && (isPlugin || isCore || isTheme) && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#ecfdf5',
                                      color: '#047857',
                                      border: '1px solid #a7f3d0',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px'
                                    }}
                                    onClick={() => handleAutoCureIssue(issue)}
                                    title="Review reinstall options in WordPress"
                                  >
                                    <RotateCcw size={12} />
                                    <span>Review reinstall</span>
                                  </button>
                                )}

                                {/* 3. Quarantine (Physical file) */}
                                {isQuarantinable(issue) && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#fee2e2',
                                      color: '#b91c1c',
                                      border: '1px solid #fecaca',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px'
                                    }}
                                    onClick={() => handleQuarantine(issue)}
                                    title={
                                      isUnconfirmedExtraExtensionFile(issue)
                                        ? 'Review the file before moving it to private quarantine.'
                                        : 'Move file to AES-256 encrypted quarantine vault'
                                    }
                                  >
                                    <Archive size={12} />
                                    <span>Quarantine</span>
                                  </button>
                                )}

                                {/* 3.5 Delete Rogue / Unknown File (only for confirmed rogues or malware-corroborated files; never clean/unconfirmed plugin/theme extras) */}
                                {canDeleteIssueFile(issue) && isPhysicalFile && (['unknown_core_file', 'unknown_plugin_file', 'unknown_theme_file', 'unbundled_file', 'quarantined_suspected_file'].includes(String(issue.type || '')) || Boolean(issue.malware_corroborated)) && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#fee2e2',
                                      color: '#dc2626',
                                      border: '1px solid #fca5a5',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px'
                                    }}
                                    onClick={() => handleDeleteRogueFile(issue)}
                                    title="Permanently delete this unrecognized rogue file from server"
                                  >
                                    <Trash2 size={12} />
                                    <span>Delete</span>
                                  </button>
                                )}

                                {/* 3.6 Preview-First Surgical Clean */}
                                {isPhysicalFile && !isUpdate && canSurgicalClean(issue) && (
                                  <button
                                    type="button"
                                    className="webcare-btn-micro"
                                    onClick={() => handleOpenSurgicalPreview(issue)}
                                    title="Preview surgical malware disinfection (dry-run)"
                                  >
                                    <Wand2 size={12} />
                                    <span>Surgical Clean</span>
                                  </button>
                                )}

                                {/* 4. Fix Permissions */}
                                {issue.status === 'open' && issue.type === 'unsafe_permissions' && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#fffbeb',
                                      color: '#d97706',
                                      border: '1px solid #fde68a',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px'
                                    }}
                                    onClick={() => handleFixPermissions(issue)}
                                    title="Enforce standard 0644/0755 file permissions"
                                  >
                                    <Wand2 size={12} />
                                    <span>Fix Perms</span>
                                  </button>
                                )}

                                {/* 4.1 Disable WordPress Debugging */}
                                {issue.status === 'open' && (issue.type === 'wp_debug_enabled' || (Boolean(issue.file_path && issue.file_path.endsWith('wp-config.php')) && (issue.type?.includes('debug') || issue.description?.includes('WP_DEBUG')))) && handleDisableWpDebug && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: '#ecfdf5',
                                      color: '#047857',
                                      border: '1px solid #6ee7b7',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600,
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px'
                                    }}
                                    onClick={() => handleDisableWpDebug(issue)}
                                    title="Review debugging settings with your host"
                                  >
                                    <ShieldCheck size={12} color="#059669" />
                                    <span>Review debugging</span>
                                  </button>
                                )}

                                {/* 5. Compare Visual Diff */}
                                {isFimEligible && !issue.type?.includes('missing_') && (
                                  <button
                                    type="button"
                                    className="webcare-btn-diff"
                                    onClick={() => onOpenVisualDiff(issue.file_path, issue.id)}
                                    title="Inspect side-by-side visual diff against official baseline"
                                  >
                                    <FileCode size={12} />
                                    <span>Visual Diff</span>
                                  </button>
                                )}

                                {/* 6. View Code */}
                                {isPhysicalFile && !issue.is_dir && !issue.type?.includes('missing_') && (
                                  <button
                                    type="button"
                                    className="webcare-btn webcare-btn-view-file"
                                    onClick={() => onOpenFileViewer(issue)}
                                    title="Inspect file source code"
                                  >
                                    <Eye size={12} />
                                    <span>View Code</span>
                                  </button>
                                )}

                                {(issue.status === 'open' || issue.status === 'ignored') && (
                                  <button type="button" className="webcare-btn webcare-btn-secondary"
                                    onClick={() => onOpenWhitelistModal(issue)}>
                                    {issue.status === 'ignored' ? <RotateCcw size={13} aria-hidden="true" /> : <ShieldCheck size={13} aria-hidden="true" />}
                                    <span>{issue.status === 'ignored' ? __('Reopen finding', 'webcare-pro-security') : __('Review exception', 'webcare-pro-security')}</span>
                                  </button>
                                )}
                                {/* 9. Dedicated Old Expand Button */}
                                <button
                                  type="button"
                                  className="webcare-btn webcare-btn-secondary"
                                  style={{
                                    background: isExpanded ? 'rgba(99, 102, 241, 0.15)' : 'var(--webcare-bg-surface, #f8fafc)',
                                    color: isExpanded ? '#4f46e5' : 'var(--webcare-text-primary, #0f172a)',
                                    border: '1px solid ' + (isExpanded ? 'rgba(99, 102, 241, 0.35)' : 'var(--webcare-border, #cbd5e1)'),
                                    fontSize: '12px',
                                    padding: '4px 10px',
                                    borderRadius: '6px',
                                    fontWeight: 600,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '4px'
                                  }}
                                  onClick={() => {
                                    const nextExpanded = isExpanded ? null : issue.id;
                                    setExpandedIssue(nextExpanded);
                                  }}
                                  title={isExpanded ? 'Collapse forensic details' : 'Show full forensic details'}
                                >
                                  {isExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                                  <span>{isExpanded ? 'Hide' : 'Details'}</span>
                                </button>
                              </div>
                            </td>
                          </tr>

                          {/* Technical Expanded Row Drawer with Unified Forensic Dossier */}
                          {isExpanded && (
                            <tr className="webcare-threat-expanded-row">
                              <td colSpan={6} style={{ padding: '14px 20px', background: 'transparent' }}>
                                <FindingForensicsDrawer
                                  issue={issue}
                                  onOpenFileViewer={onOpenFileViewer}
                                  onOpenChangelog={onOpenChangelog}
                                  onOpenDbInspector={onOpenDbInspector}
                                  onDeleteCronHook={handleDeleteCronHook}
                                  onRemediateUser={handleRemediateUser}
                                  onDisableWpDebug={handleDisableWpDebug}
                                  onCopyPath={handleCopyPath}
                                  copiedPath={copiedIssuePath}
                                />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {totalFindingsPages > 1 && <ReportPager detail={detail} page={findingsPage} limit={findingsPageSize} onPage={goToPage}/>}
              </div>
            )}
          </div>
        )}

        {/* Behavioral Attack-Chain Correlation View */}
        {dashboardSubTab === 'attack_chain' && (
          <div style={{ padding: '20px' }}>
            {ready && selectedDashboardScanId && <AttackChainCard apiRequest={apiRequest} scanId={selectedDashboardScanId}/>}
            {!loading && !ready && !report.error && <p>{__('Save a scan first to review related findings.', 'webcare-pro-security')}</p>}
          </div>
        )}

        {/* Persistence & Self-Healing Sentinel View */}
        {dashboardSubTab === 'persistence' && (
          <div style={{ padding: '20px' }}>
            <PersistenceSentinelCard
              apiRequest={apiRequest}
              onPersistenceUpdated={() => {
                onReloadLatestScan();
              }}
            />
          </div>
        )}

        {/* Behavioral Baseline Engine View */}
        {dashboardSubTab === 'baseline' && (
          <div style={{ padding: '20px' }}>
            <BehavioralBaselineCard apiRequest={apiRequest} />
          </div>
        )}

        {/* Attack-Chain Remediation Snapshots & Safe Rollback View */}
        {dashboardSubTab === 'transactions' && (
          <div style={{ padding: '20px' }}>
            <RemediationTransactionsCard
              apiRequest={apiRequest}
              onRollbackComplete={() => {
                onReloadLatestScan();
              }}
            />
          </div>
        )}

        {/* Whitelist & False-Positive Suppression View */}
        {dashboardSubTab === 'whitelist' && (
          <div style={{ padding: '20px' }}>
            <WhitelistManagerTab
              apiRequest={apiRequest}
              onRefreshFindings={() => {
                onReloadLatestScan();
              }}
            />
          </div>
        )}

        {dashboardSubTab === 'quarantine' && (
          <QuarantinePage apiRequest={apiRequest} onChange={() => void onReloadLatestScan()}/>
        )}

        <ScanFilePreview key={selectedDashboardScanId} scanId={selectedDashboardScanId}
          active={dashboardSubTab === 'files' && Boolean(ready)} request={apiRequest} open={onOpenFileViewer}/>
      </div>

      {/* Scan Options & Governor Settings Modal */}
      {isScanOptionsModalOpen && <ScanOptionsModal
        isOpen={isScanOptionsModalOpen}
        onClose={() => setIsScanOptionsModalOpen(false)}
        apiRequest={apiRequest}
        onStartScan={onStartScan}
        showGlobalToast={showGlobalToast}
        isScanning={scanning}
      />}

      {/* Preview-First Surgical Disinfection Modal */}
      {surgicalModal.isOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(9, 13, 22, 0.78)',
            backdropFilter: 'blur(4px)',
            zIndex: 999999,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '20px',
          }}
        >
          <div className="webcare-firewall-rule-card" style={{ width: '100%', maxWidth: '720px', maxHeight: '88vh', display: 'flex', flexDirection: 'column', overflow: 'hidden', padding: 0 }}>
            <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--webcare-border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Wand2 size={18} color="#6366f1" />
                <strong style={{ fontSize: '15px', color: 'var(--webcare-text-main)' }}>Surgical Malware Disinfection Preview</strong>
              </div>
              <button
                type="button"
                className="webcare-btn-micro"
                onClick={() => !surgicalModal.applying && setSurgicalModal({ isOpen: false, loading: false, applying: false, issue: null, preview: null, error: null })}
              >
                <X size={14} />
              </button>
            </div>

            <div style={{ padding: '18px 20px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div style={{ fontFamily: 'monospace', fontSize: '12px', color: 'var(--webcare-text-muted)', wordBreak: 'break-all' }}>
                Target: {surgicalModal.issue?.file_path}
              </div>

              {surgicalModal.loading && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '20px 0', color: 'var(--webcare-text-muted)' }}>
                  <Loader2 size={16} className="webcare-spin-icon" />
                  <span>Running dry-run AST token &amp; delimiter syntax preview...</span>
                </div>
              )}

              {surgicalModal.error && (
                <div className="webcare-badge-pill webcare-badge-danger" style={{ padding: '10px 14px', borderRadius: '8px' }}>
                  {surgicalModal.error}
                </div>
              )}

              {surgicalModal.preview && (
                <div className="webcare-firewall-section-group" style={{ padding: '14px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                    {typeof surgicalModal.preview.syntax_valid === 'boolean' && (
                      <span className={`webcare-badge-pill ${surgicalModal.preview.syntax_valid ? 'webcare-badge-success' : 'webcare-badge-danger'}`}>
                        PHP Syntax: {surgicalModal.preview.syntax_valid ? 'Valid (TOKEN_PARSE)' : 'Invalid'}
                      </span>
                    )}
                    <span className="webcare-badge-pill webcare-badge-info">
                      Injections Matched: {surgicalModal.preview.stripped_count ?? surgicalModal.preview.removed_blocks?.length ?? surgicalModal.preview.removed_regions?.length ?? 0}
                    </span>
                    {typeof surgicalModal.preview.bytes_removed === 'number' && surgicalModal.preview.bytes_removed > 0 && (
                      <span className="webcare-badge-pill webcare-badge-info">
                        Bytes Stripped: {surgicalModal.preview.bytes_removed}
                      </span>
                    )}
                  </div>
                  {(surgicalModal.preview.diff_preview || surgicalModal.preview.cleaned_preview) && (
                    <pre style={{ margin: 0, padding: '12px', borderRadius: '6px', overflowX: 'auto', fontSize: '11.5px', maxHeight: '260px', background: 'var(--webcare-bg-deep)', color: 'var(--webcare-text-main)' }}>
                      {String(surgicalModal.preview.diff_preview || surgicalModal.preview.cleaned_preview)}
                    </pre>
                  )}
                  <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted)' }}>
                    {surgicalModal.preview?.can_apply
                      ? 'Applying saves a private snapshot and checks the site for errors. If the check fails, the original file is restored.'
                      : 'Reinstall the affected component through WordPress or restore the file from a trusted backup.'}
                  </div>
                </div>
              )}
            </div>

            <div style={{ padding: '14px 20px', borderTop: '1px solid var(--webcare-border)', display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
              <button
                type="button"
                className="webcare-btn-micro"
                disabled={surgicalModal.applying}
                onClick={() => setSurgicalModal({ isOpen: false, loading: false, applying: false, issue: null, preview: null, error: null })}
              >
                Cancel
              </button>
              <button
                type="button"
                className="webcare-firewall-rule-save-btn"
                disabled={surgicalModal.loading || surgicalModal.applying || !surgicalModal.preview?.success || !surgicalModal.preview?.cleanable || !surgicalModal.preview?.syntax_valid || !surgicalModal.preview?.can_apply}
                title={
                  surgicalModal.loading
                    ? 'Analyzing file...'
                    : (!surgicalModal.preview?.success || !surgicalModal.preview?.cleanable)
                    ? 'Cannot apply: no safe injectable block could be isolated (use Code Diff, Quarantine, or Review reinstall)'
                    : surgicalModal.preview?.can_apply
                      ? 'Apply surgical disinfection with automatic rollback protection'
                      : 'Direct repair is unavailable for this file'
                }
                onClick={handleConfirmSurgicalApply}
              >
                {surgicalModal.applying ? 'Applying & Checking Pulse...' : 'Confirm & Apply Surgical Clean'}
              </button>
            </div>
          </div>
        </div>
      )}
    </Fragment>
  );
};
