import { isCoverageNotice, isReviewOnly } from './utils/scanRisk';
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
import { ScanOptionsModal } from './components/ScanOptionsModal';
import ExportResultsDropdown from './ExportResultsDropdown';
import { TabDocsBanner } from './components/ui/TabDocsBanner';
import { SafeErrorBoundary } from './App';
import {
  parseWpDate,
  formatRelativeTime,
  formatTelemetryTime,
  formatTelemetryDateFull
} from './timeUtils';
import type { IssueData, ScanTargetInfo, NavTab, UserRemediation, RowRemediation, CommentAction } from './App';
import { getScanTargetInfo, getFindingDisplayTitle, canDeleteIssueFile, isUnconfirmedExtraExtensionFile, isDiffRestrictedSensitiveFile } from './App';
import { copyToClipboard } from './utils/clipboard';
import { lazyPanel } from './components/ui/lazyPanel';

const ScanLogsPage = lazyPanel(async () => (await import('./ScanLogsPage')).ScanLogsPage);

export interface SecurityScannerPageProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  currentScan: any;
  scanStartError: string;
  availableScans: any[];
  selectedDashboardScanId: number | null;
  setSelectedDashboardScanId: (id: number) => void;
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
  onReloadLatestScan: (scanId?: number) => Promise<void>;
  onNavigateTab: (tab: NavTab, subTab?: string) => void;
  quarantinedFiles: any[];
  scannedFiles: any[];
  issues: IssueData[];
  setIssues: React.Dispatch<React.SetStateAction<IssueData[]>>;
  summary: any;
  loading: boolean;
  requestConfirmation: (config: any) => void;
  showGlobalToast: (type: 'success' | 'error' | 'info', message: string) => void;
  handleQuarantine: (issue: IssueData) => Promise<void>;
  handleRestoreQuarantine: (id: number) => Promise<void>;
  handleDeleteQuarantine: (record: any) => Promise<void>;
  handleRemediateUser: (issue: IssueData, action: UserRemediation, role?: string, targetAdminId?: number) => Promise<void>;
  handleRemediateDbRow: (issue: IssueData, action: RowRemediation) => Promise<void>;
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
  handleUpdateIssue: (id: number | string, status: string) => Promise<void>;
  onOpenVisualDiff: (filePath: string, issueId?: number) => void;
  onOpenFileViewer: (issue?: IssueData, filePath?: string) => void;
  onOpenChangelog?: (issue: IssueData) => void;
  onOpenWhitelistModal: (issue: IssueData) => void;
  onOpenCveModal: (issue: IssueData) => void;
  dbRowCache: Record<number, { loading: boolean; row: Record<string, any> | null; error: string | null }>;
  loadDbRow: (issue: IssueData) => Promise<void>;
  onOpenDbInspector?: (issue: IssueData) => Promise<void> | void;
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

export const isCveOrWarningIssue = (item: IssueData) =>
  Boolean(
    !isUserIssue(item) &&
    !item.is_comment &&
    !item.is_post &&
    ((item.cves && item.cves.length > 0) ||
      item.is_software_update ||
      item.engine === 'wordpress-updates' ||
      ((item.severity === 'medium' || item.severity === 'low' || item.type?.includes('warning')) &&
        !item.type?.includes('modified') &&
        !item.type?.includes('integrity') &&
        !item.engine?.includes('fim')))
  );

export const SecurityScannerPage: React.FC<SecurityScannerPageProps> = ({
  apiRequest,
  currentScan,
  scanStartError,
  availableScans,
  selectedDashboardScanId,
  setSelectedDashboardScanId,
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
  onReloadLatestScan,
  onNavigateTab,
  quarantinedFiles,
  scannedFiles,
  issues,
  setIssues,
  summary,
  loading,
  requestConfirmation,
  showGlobalToast,
  handleQuarantine,
  handleRestoreQuarantine,
  handleDeleteQuarantine,
  handleRemediateUser,
  handleRemediateDbRow,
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
  handleUpdateIssue,
  onOpenVisualDiff,
  onOpenFileViewer,
  onOpenChangelog,
  onOpenWhitelistModal,
  onOpenCveModal,
  dbRowCache,
  loadDbRow,
  onOpenDbInspector,
}) => {
  const handleDeleteUser = async (issueId: number | string, userId: number, userLogin?: string | null) => {
    const label = userLogin ? `${userLogin} (ID: ${userId})` : `User #${userId}`;
    if (!window.confirm(`Permanently delete WordPress user ${label}? Their posts will be reassigned to your account.`)) {
      return;
    }
    try {
      const restBase = (window as any).webcareScannerSettings?.root || '/wp-json/webcare-pro-security/v1';
      const nonce = (window as any).webcareScannerSettings?.nonce || '';
      const res = await fetch(`${restBase.replace(/\/$/, '')}/scanner/delete-user`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-WP-Nonce': nonce,
        },
        body: JSON.stringify({ issue_id: issueId, user_id: userId }),
      });
      const data = await res.json();
      if (!res.ok || !data?.success) {
        window.alert(data?.message || 'Failed to delete user.');
        return;
      }
      window.location.reload();
    } catch {
      window.alert('Network error while deleting user.');
    }
  };
  // Navigation & Subtab State (URL-synced via &subtab= per Section 14)
  type DashboardSubTab = 'issues' | 'attack_chain' | 'persistence' | 'baseline' | 'transactions' | 'whitelist' | 'quarantine' | 'files' | 'logs';
  const VALID_SUBTABS: DashboardSubTab[] = ['issues', 'attack_chain', 'persistence', 'baseline', 'transactions', 'whitelist', 'quarantine', 'files', 'logs'];
  const [dashboardSubTab, setDashboardSubTab] = useState<DashboardSubTab>(() => {
    try {
      const sub = new URLSearchParams(window.location.search).get('subtab') as DashboardSubTab | null;
      if (sub && VALID_SUBTABS.includes(sub)) {
        return sub;
      }
    } catch {}
    return 'issues';
  });

  const selectDashboardSubTab = (nextTab: DashboardSubTab) => {
    setDashboardSubTab(nextTab);
    try {
      const url = new URL(window.location.href);
      url.searchParams.set('subtab', nextTab);
      window.history.pushState({ subtab: nextTab }, '', url.toString());
    } catch {}
  };

  useEffect(() => {
    const onPopState = () => {
      try {
        const sub = new URLSearchParams(window.location.search).get('subtab') as DashboardSubTab | null;
        if (sub && VALID_SUBTABS.includes(sub)) {
          setDashboardSubTab(sub);
        } else {
          setDashboardSubTab('issues');
        }
      } catch {}
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);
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
        data: { file_path: issue.file_path },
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
    return (localStorage.getItem('webcare_findings_view_mode') as 'simple' | 'technical') || 'technical';
  });

  // Telemetry HUD expansion toggle (collapsed by default for clean non-technical experience)
  const [showTechnicalHud, setShowTechnicalHud] = useState<boolean>(false);

  // Filters
  const [issueStatusFilter, setIssueStatusFilter] = useState<'open' | 'ignored' | 'all'>('open');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [issueSearch, setIssueSearch] = useState<string>('');
  const [fileFilter, setFileFilter] = useState<string>('');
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

  // Pagination
  const [findingsPage, setFindingsPage] = useState<number>(1);
  const [findingsPageSize, setFindingsPageSize] = useState<number>(100);

  // Bulk Permissions State
  const [isFixingAllPerms, setIsFixingAllPerms] = useState<boolean>(false);

  // User Capabilities Search filter (for user accounts drawer)
  const [filterCapabilities, setFilterCapabilities] = useState<Record<number, string>>({});

  // Reset page when filters change
  useEffect(() => {
    setFindingsPage(1);
  }, [issueStatusFilter, severityFilter, categoryFilter, issueSearch, findingsPageSize]);

  // Unique issues deduplicated
  const uniqueIssues = useMemo(() => {
    const seen = new Set<string>();
    return issues.filter((item) => {
      const key = `${item.engine || ''}|${item.type || ''}|${item.file_path || ''}|${item.line_number || ''}|${item.description || ''}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [issues]);

  const openIssuesCount = useMemo(
    () => uniqueIssues.filter((i) => i.status !== 'ignored' && !i.is_whitelisted && i.status !== 'repaired' && i.status !== 'quarantined').length,
    [uniqueIssues]
  );

  const ignoredIssuesCount = useMemo(
    () => uniqueIssues.filter((i) => i.status === 'ignored' || Boolean(i.is_whitelisted)).length,
    [uniqueIssues]
  );

  // Filtered issues based on status, severity, category, and search text
  const filteredIssues = useMemo(() => {
    return uniqueIssues.filter((item) => {
      const isIgnored = item.status === 'ignored' || Boolean(item.is_whitelisted);
      const matchesStatus =
        issueStatusFilter === 'all' ||
        (issueStatusFilter === 'open' && !isIgnored && item.status !== 'repaired' && item.status !== 'quarantined') ||
        (issueStatusFilter === 'ignored' && isIgnored);

      if (!matchesStatus) return false;

      if (severityFilter !== 'all' && item.severity !== severityFilter) {
        return false;
      }

      if (categoryFilter === 'critical') {
        if (item.severity !== 'critical' && item.severity !== 'high') return false;
      } else if (categoryFilter === 'fim') {
        const isFim = item.type.includes('modified') || item.type.includes('integrity') || isCoverageNotice(item) || item.engine?.includes('fim');
        if (!isFim) return false;
      } else if (categoryFilter === 'cve') {
        if (!isCveOrWarningIssue(item)) return false;
      } else if (categoryFilter === 'spam') {
        const isSpam = item.is_comment || item.is_post || item.engine?.includes('comment') || item.engine === 'database-scanner' || item.engine?.includes('spam') || item.type.includes('spam') || (item.file_path && item.file_path.startsWith('comment:'));
        if (!isSpam) return false;
      } else if (categoryFilter === 'users') {
        if (!isUserIssue(item)) return false;
      }

      if (issueSearch.trim()) {
        const q = issueSearch.toLowerCase().trim();
        const pathMatch = item.file_path?.toLowerCase().includes(q);
        const descMatch = item.description?.toLowerCase().includes(q);
        const typeMatch = item.type?.toLowerCase().includes(q);
        const engineMatch = item.engine?.toLowerCase().includes(q);
        const authorMatch = (item.author_name || item.author_email || item.user_login || item.user_email)?.toLowerCase().includes(q);
        if (!pathMatch && !descMatch && !typeMatch && !engineMatch && !authorMatch) return false;
      }

      return true;
    });
  }, [uniqueIssues, issueStatusFilter, severityFilter, categoryFilter, issueSearch]);

  // Keep coverage in the filtered export, but avoid one heavy findings row per unverified package.
  const { coverage, findings } = useMemo(() => {
    const coverage: IssueData[] = [];
    const findings: IssueData[] = [];
    for (const item of filteredIssues) {
      (isCoverageNotice(item) ? coverage : findings).push(item);
    }
    return { coverage, findings };
  }, [filteredIssues]);
  const totalFindingsCount = findings.length;
  const totalFindingsPages = Math.max(1, Math.ceil(totalFindingsCount / findingsPageSize));
  const paginatedIssues = useMemo(() => {
    const start = (findingsPage - 1) * findingsPageSize;
    return findings.slice(start, start + findingsPageSize);
  }, [findings, findingsPage, findingsPageSize]);

  // Scanned files filter
  const filteredFiles = useMemo(() => {
    if (!fileFilter.trim()) return scannedFiles;
    const q = fileFilter.toLowerCase().trim();
    return scannedFiles.filter((item) => item.file_path.toLowerCase().includes(q));
  }, [scannedFiles, fileFilter]);

  // Bulk harden permissions handler
  const handleFixAllDetectedPermissions = async () => {
    const permIssues = uniqueIssues.filter(i => i.type === 'unsafe_permissions' && i.status === 'open');
    if (permIssues.length === 0) return;

    requestConfirmation({
      title: 'Bulk Harden All Permissions',
      message: `Are you sure you want to 1-Click Fix all ${permIssues.length} file and folder permissions across your WordPress installation? This will enforce standard 0755 for directories and 0644 for files, securing world-writable items immediately.`,
      confirmLabel: 'Harden All Permissions',
      variant: 'warning',
      onConfirm: async () => {
        setIsFixingAllPerms(true);
        try {
          const res: any = await apiRequest({
            path: '/webcare-pro-security/v1/permissions/fix-all',
            method: 'POST',
          });
          if (res?.success) {
            showGlobalToast('success', res.message || 'Permissions successfully hardened!');
            onReloadLatestScan();
          } else {
            showGlobalToast('error', res?.message || 'Failed to harden permissions.');
          }
        } catch (err: any) {
          showGlobalToast('error', err?.message || 'Network error fixing permissions.');
        } finally {
          setIsFixingAllPerms(false);
        }
      }
    });
  };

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
      return 'Unrecognized or standalone script in WordPress root directory. These scripts can be executed directly without authentication. Move to Safe Quarantine to encrypt and isolate.';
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
    return 'Review this security finding. If verified as benign or intentional, mark as Trusted Whitelist; otherwise, isolate with Safe Quarantine.';
  };

  const totalThreats = Math.max(Number(currentScan?.issues_found) || 0, openIssuesCount || 0);
  const finished = currentScan?.status === 'completed' && Boolean(currentScan.completed_at);
  const complete = finished && currentScan.diagnostics?.is_complete === true
    && currentScan.diagnostics?.engine_status === 'complete'
    && Number(currentScan.scanned_files) === Number(currentScan.total_files)
    && currentScan.coverage?.complete_files === Number(currentScan.total_files)
    && currentScan.coverage?.incomplete_engines === 0;
  const running = scanning || currentScan?.status === 'running';
  const auditStatus = running ? 'Scan in progress'
    : !currentScan ? 'No scan results'
    : !finished ? 'Scan incomplete'
    : !complete ? 'Coverage incomplete'
    : totalThreats ? 'Review findings' : 'Scan completed';

  return (
    <Fragment>
      <TabDocsBanner
        slug="memory-safe-malware-scanner-and-auto-cure"
        title="Using the Memory-Safe Malware Scanner & Recovery Guidance"
        description="Runs progressive file, database, and heuristic threat audits within safe memory ceilings—always preview code diffs or create a backup snapshot before quarantining unfamiliar files."
      />
      {/* =========================================================
          HERO STATUS CARD & LATEST AUDIT GAUGE
          ========================================================= */}
      <div className="webcare-hero-status-card" style={{ marginBottom: '20px' }}>
        <div className="webcare-hero-status-left">
          <div
            className="webcare-hero-badge"
            style={{
              background: 'rgba(6, 182, 212, 0.08)',
              border: '1px solid rgba(6, 182, 212, 0.3)',
              color: '#0284c7'
            }}
          >
            <Radar size={13} color="#0284c7" />
            <span>FULL-STACK SECURITY AUDIT &amp; MALWARE DETECTION</span>
          </div>

          <h2 className="webcare-hero-title">
            Deep WordPress Security Scanner
          </h2>

          <p className="webcare-hero-desc">
            Audit all WordPress core files, installed plugins, themes, database tables, and user comments for webshells, obfuscated malware, backdoors, and known CVE vulnerabilities.
          </p>

          <div className="webcare-hero-highlights">
            <span className="webcare-hero-highlight-pill">
              <ShieldCheck size={13} color="#10b981" />
              <span>Configurable security checks</span>
            </span>
            <span className="webcare-hero-highlight-pill">
              <Sparkles size={13} color="#0284c7" />
              <span>Real-Time Telemetry &amp; Resource HUD</span>
            </span>
            <span className="webcare-hero-highlight-pill">
              <Lock size={13} color="#8b5cf6" />
              <span>Safe 1-Click Vault Quarantine</span>
            </span>
          </div>
        </div>

        <div className="webcare-hero-gauge-box">
          <span className="webcare-gauge-label" style={{ fontSize: '10.5px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '8px' }}>
            LATEST AUDIT STATUS
          </span>
          <div
            className="webcare-gauge-status"
            style={{
              fontSize: '22px',
              fontWeight: 900,
              lineHeight: 1.2,
              marginBottom: '4px',
              color: running || !currentScan ? 'var(--webcare-text-primary)' : !complete || totalThreats ? 'var(--webcare-warning)' : 'var(--webcare-success)'
            }}
          >
            {auditStatus}
          </div>
          {!running && currentScan && (
            <div className="webcare-gauge-sub">
              {totalThreats > 0 ? `${totalThreats.toLocaleString()} to review` : complete ? 'No open findings' : 'Review scan details'}
              {currentScan.scanned_files > 0 && ` / ${currentScan.scanned_files.toLocaleString()} files processed`}
            </div>
          )}
          {!running && finished && !complete && (
            <div className="webcare-gauge-sub" role="status">
              {!currentScan.coverage ? 'File coverage could not be verified. Review the scan report.'
                : <>Fully inspected files: {currentScan.coverage.complete_files} of {currentScan.total_files}.
                  {currentScan.coverage.token_size_files > 0 && <> Large files checked in sections: {currentScan.coverage.token_size_files}. Full PHP analysis was unavailable.</>}
                  {' '}Review incomplete checks in the report.</>}
            </div>
          )}
          {!running && finished && (
            <div className="webcare-gauge-time">Completed {formatTelemetryTime(currentScan.completed_at)}</div>
          )}
        </div>
      </div>

      {/* =========================================================
          RUN A SECURITY SCAN LAUNCHER CARD
          ========================================================= */}
      <div className="webcare-scan-launcher-card" style={{ marginBottom: '20px' }}>
        {scanStartError && !scanning && (
          <div role="alert" className="webcare-firewall-rule-card" style={{ padding: 16, marginBottom: 16, overflowWrap: 'anywhere' }}>
            <strong>Scan start problem</strong>
            <p style={{ marginBottom: 0 }}>{scanStartError}</p>
          </div>
        )}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px', marginBottom: '6px' }}>
          <div>
            <h3 style={{ margin: '0 0 4px 0', fontSize: '18px', fontWeight: 800 }}>
              Run a Security Scan
            </h3>
            <p style={{ margin: 0, fontSize: '13px' }}>
              Choose a scan mode below to verify your website for hidden viruses, hacked files, and security risks.
            </p>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="webcare-btn"
              onClick={() => setIsScanOptionsModalOpen(true)}
              style={{
                background: 'var(--webcare-bg-surface, #f8fafc)',
                border: '1px solid var(--webcare-border, #cbd5e1)',
                borderRadius: '8px',
                padding: '8px 14px',
                fontSize: '12.5px',
                fontWeight: 600,
                color: 'var(--webcare-text-primary, #334155)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                cursor: 'pointer'
              }}
              title="Configure Scan Options & Memory Governor Settings"
            >
              <SlidersHorizontal size={14} color="#0284c7" />
              <span>Scan Options</span>
            </button>

            <button
              type="button"
              className="webcare-btn"
              onClick={onOpenCustomScanModal}
              style={{
                background: 'var(--webcare-bg-surface, #f8fafc)',
                border: '1px solid var(--webcare-border, #cbd5e1)',
                borderRadius: '8px',
                padding: '8px 14px',
                fontSize: '12.5px',
                fontWeight: 600,
                color: 'var(--webcare-text-primary, #334155)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                cursor: 'pointer'
              }}
              title="Configure Detection Engines"
            >
              <Sliders size={14} color="#7e22ce" />
              <span>Configure Engines</span>
            </button>

            {scanning ? (
              <>
                <button
                  type="button"
                  disabled
                  style={{
                    background: 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
                    color: '#ffffff',
                    border: 'none',
                    borderRadius: '8px',
                    padding: '9px 18px',
                    fontSize: '13px',
                    fontWeight: 700,
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '8px',
                    cursor: 'default',
                    boxShadow: '0 4px 14px rgba(16, 185, 129, 0.35)'
                  }}
                >
                  <RotateCw size={15} className="webcare-spin-icon" />
                  <span>{activeScanTrigger === 'scheduled' ? 'Scheduled Scan Running...' : 'Scanning Website...'}</span>
                </button>

                <button
                  key="btn-abort-active-scan"
                  type="button"
                  onClick={onAbortScan}
                  style={{
                    background: '#fef2f2',
                    color: '#dc2626',
                    border: '1px solid #fecaca',
                    borderRadius: '8px',
                    padding: '9px 16px',
                    fontSize: '13px',
                    fontWeight: 700,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    boxShadow: '0 1px 3px rgba(220, 38, 38, 0.08)'
                  }}
                  title="Abort active security scan"
                >
                  <XCircle size={15} />
                  <span>Stop Scan</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => onStartScan()}
                style={{
                  background: 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
                  color: '#ffffff',
                  border: 'none',
                  borderRadius: '8px',
                  padding: '9px 18px',
                  fontSize: '13px',
                  fontWeight: 700,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '8px',
                  cursor: 'pointer',
                  boxShadow: '0 4px 14px rgba(16, 185, 129, 0.3)',
                  transition: 'all 0.15s ease'
                }}
              >
                <Play size={15} fill="#ffffff" />
                <span>
                  {scanTarget === 'custom'
                    ? `Start Custom Scan (${Object.values(customScanOptions).filter(Boolean).length} Engines)`
                    : scanTarget === 'full'
                      ? 'Start Complete Website Scan'
                      : 'Start Quick Scan'}
                </span>
              </button>
            )}
          </div>
        </div>

        {/* 3 Profile Option Cards */}
        <div className="webcare-scan-options-grid">
          {/* Option 1: Quick Scan */}
          <div
            className={`webcare-scan-option-pill ${scanTarget === 'plugins_themes' ? 'is-selected' : ''}`}
            onClick={() => !scanning && setScanTarget('plugins_themes')}
          >
            <div>
              <div
                className={`webcare-scan-option-badge ${scanTarget === 'plugins_themes' ? 'badge-selected' : 'badge-unselected'}`}
              >
                RECOMMENDED DAILY <span className="webcare-dot-bullet" /> FAST (~10S)
              </div>
              <div className="webcare-scan-option-title">
                <input
                  type="radio"
                  name="scan_target_profile"
                  checked={scanTarget === 'plugins_themes'}
                  onChange={() => setScanTarget('plugins_themes')}
                  disabled={scanning}
                  style={{ accentColor: '#0284c7', margin: 0 }}
                />
                <span>Quick Scan (Plugins &amp; Themes)</span>
              </div>
              <div className="webcare-scan-option-desc">
                Checks installed plugins and themes for suspicious files.
              </div>
            </div>
          </div>

          {/* Option 2: Complete Scan */}
          <div
            className={`webcare-scan-option-pill ${scanTarget === 'full' ? 'is-selected' : ''}`}
            onClick={() => !scanning && setScanTarget('full')}
          >
            <div>
              <div
                className={`webcare-scan-option-badge ${scanTarget === 'full' ? 'badge-selected' : 'badge-unselected'}`}
              >
                DEEPEST AUDIT <span className="webcare-dot-bullet" /> FULL PROTECTION
              </div>
              <div className="webcare-scan-option-title">
                <input
                  type="radio"
                  name="scan_target_profile"
                  checked={scanTarget === 'full'}
                  onChange={() => setScanTarget('full')}
                  disabled={scanning}
                  style={{ accentColor: '#0284c7', margin: 0 }}
                />
                <span>Complete Website Scan</span>
              </div>
              <div className="webcare-scan-option-desc">
                Comprehensive audit across all WordPress core files, media uploads, database options, and user comments.
              </div>
            </div>
          </div>

          {/* Option 3: Custom Scan */}
          <div
            className={`webcare-scan-option-pill ${scanTarget === 'custom' ? 'is-selected' : ''}`}
            onClick={() => !scanning && setScanTarget('custom')}
          >
            <div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                <span
                  className={`webcare-scan-option-badge ${scanTarget === 'custom' ? 'badge-custom-selected' : 'badge-unselected'}`}
                  style={{ margin: 0 }}
                >
                  {Object.values(customScanOptions).filter(Boolean).length} ENGINES SELECTED
                </span>
                <span
                  style={{
                    fontSize: '11px',
                    color: '#0284c7',
                    fontWeight: 600,
                    cursor: 'pointer',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '4px'
                  }}
                  onClick={(e) => {
                    e.stopPropagation();
                    onOpenCustomScanModal();
                  }}
                >
                  <span>Configure</span>
                  <ArrowRight size={12} />
                </span>
              </div>
              <div className="webcare-scan-option-title">
                <input
                  type="radio"
                  name="scan_target_profile"
                  checked={scanTarget === 'custom'}
                  onChange={() => setScanTarget('custom')}
                  disabled={scanning}
                  style={{ accentColor: '#7e22ce', margin: 0 }}
                />
                <span>Custom Security Engines</span>
              </div>
              <div className="webcare-scan-option-desc">
                Pick exact engines: backdoor heuristics, trojans, SQL injections, CVEs, or suspicious admin users.
              </div>
            </div>
          </div>
        </div>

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

            {/* Sleek Progress Bar */}
            <div className="webcare-progress-bar-bg" style={{ height: '6px', borderRadius: '999px', background: 'rgba(99, 102, 241, 0.15)', overflow: 'hidden' }}>
              <div
                className="webcare-progress-fill"
                style={{
                  width: `${progress}%`,
                  height: '100%',
                  background: 'linear-gradient(90deg, #4f46e5 0%, #7c3aed 100%)',
                  borderRadius: '999px',
                  transition: 'width 0.25s ease'
                }}
              />
            </div>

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

      {/* =========================================================
          HISTORICAL TELEMETRY RIBBON (2-ROW SYSTEM HUD)
          ========================================================= */}
      {currentScan && (
        <div className="webcare-telemetry-ribbon" style={{
          borderRadius: '14px',
          padding: '14px 20px',
          display: 'flex',
          flexDirection: 'column',
          gap: '12px',
          fontSize: '12px',
          marginTop: '16px',
          background: 'var(--webcare-bg-surface, #f8fafc)',
          border: '1px solid var(--webcare-border, #e2e8f0)'
        }}>
          {/* ROW 1: Run Select, Profile, Timestamps & RAM */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Switch Scan Run Audit ID">
                <ShieldCheck size={14} color="#0284c7" />
                <span style={{ fontWeight: 600 }}>Scan Run:</span>
                <select
                  className="webcare-ribbon-select"
                  value={selectedDashboardScanId || currentScan?.id || ''}
                  onChange={(e) => {
                    const sid = parseInt(e.target.value, 10);
                    if (sid) {
                      setSelectedDashboardScanId(sid);
                      onReloadLatestScan(sid);
                    }
                  }}
                  disabled={loading || scanning}
                  title="Select Scan Run ID to switch audit view"
                >
                  {availableScans && availableScans.length > 0 ? (
                    availableScans.map((s) => {
                      const tInfo = getScanTargetInfo(s.scan_target);
                      return (
                        <option key={s.id} value={s.id}>
                          #{s.id} ({tInfo.shortName} - {s.issues_found || 0} issues)
                        </option>
                      );
                    })
                  ) : (
                    <option value={currentScan?.id || ''}>#{currentScan?.id || 'Latest'}</option>
                  )}
                </select>
              </div>

              {currentScan.scan_target && (() => {
                const currTargetInfo = getScanTargetInfo(currentScan.scan_target);
                return (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title={`Scan Profile: ${currTargetInfo.name}`}>
                    {currTargetInfo.category === 'custom' ? (
                      <Sliders size={14} color="#7e22ce" />
                    ) : currTargetInfo.category === 'targeted' ? (
                      <Target size={14} color="#0891b2" />
                    ) : (
                      <Layers size={14} color="#0284c7" />
                    )}
                    <span style={{ fontWeight: 600 }}>Profile:</span>
                    <strong className="webcare-ribbon-profile-badge" style={{
                      color: currTargetInfo.badgeColor,
                      background: currTargetInfo.badgeBg,
                      border: `1px solid ${currTargetInfo.badgeBorder}`,
                      padding: '2px 9px',
                      borderRadius: '6px',
                      fontSize: '11px',
                      letterSpacing: '0.02em',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}>
                      {currTargetInfo.name}
                    </strong>
                  </div>
                );
              })()}

              {currentScan.started_at && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title={`Scan Started: ${formatTelemetryDateFull(currentScan.started_at)}`}>
                  <Play size={13} color="#10b981" />
                  <span style={{ fontWeight: 600 }}>Started:</span>
                  <strong className="webcare-ribbon-val" style={{ fontFamily: 'monospace' }}>
                    {formatTelemetryTime(currentScan.started_at)}
                  </strong>
                </div>
              )}

              {currentScan.completed_at && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title={`Scan Finished: ${formatTelemetryDateFull(currentScan.completed_at)}`}>
                  <Clock size={13} color="#0284c7" />
                  <span style={{ fontWeight: 600 }}>Ended:</span>
                  <strong className="webcare-ribbon-val" style={{ fontFamily: 'monospace' }}>
                    {formatTelemetryTime(currentScan.completed_at)}
                  </strong>
                </div>
              )}

              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Total duration of audit execution">
                <Clock size={14} color="#0284c7" />
                <span style={{ fontWeight: 600 }}>Duration:</span>
                <strong className="webcare-ribbon-val">
                  {currentScan.diagnostics?.duration_formatted || (currentScan.duration_formatted ? currentScan.duration_formatted : (currentScan.duration ? `${currentScan.duration}s` : 'N/A'))}
                </strong>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="PHP Peak RAM consumed during audit execution">
                <Zap size={14} color="#8b5cf6" />
                <span style={{ fontWeight: 600 }}>Peak RAM:</span>
                <strong className="webcare-ribbon-val">
                  {currentScan.diagnostics?.peak_memory_fmt || 'N/A'}
                </strong>
                {currentScan.diagnostics?.memory_limit_raw && (
                  <span className="webcare-ribbon-sub" style={{ fontSize: '11px', color: '#64748b' }}>
                    / {currentScan.diagnostics.memory_limit_raw} ({currentScan.diagnostics.memory_percent}%)
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* ROW 2: Throughput, CPU Load, Files, Threats, System Pills, Reload */}
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '14px', paddingTop: '8px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Audit throughput processing speed">
                <Activity size={14} color="#10b981" />
                <span style={{ fontWeight: 600 }}>Throughput:</span>
                <strong className="webcare-ribbon-val">
                  {currentScan.diagnostics?.files_per_second != null ? `${currentScan.diagnostics.files_per_second} files/sec` : 'Unavailable'}
                </strong>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Server CPU Load Average">
                <Cpu size={14} color="#f59e0b" />
                <span style={{ fontWeight: 600 }}>CPU Load:</span>
                <strong className="webcare-ribbon-val" style={{ fontFamily: 'monospace' }}>
                  {(() => {
                    const load = currentScan.diagnostics?.cpu_load;
                    if (!load) return '0.1';
                    if (typeof load === 'object') {
                      return load['1m'] ?? (Array.isArray(load) ? load[0] : '0.1');
                    }
                    return String(load);
                  })()}
                </strong>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Total files audited in this scan">
                <FileText size={13} color="#0284c7" />
                <span style={{ fontWeight: 600 }}>Files:</span>
                <strong className="webcare-ribbon-val" style={{ fontFamily: 'monospace' }}>
                  {currentScan.scanned_files?.toLocaleString() || 0}
                </strong>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }} title="Threats and security issues detected in this scan">
                <ShieldAlert size={13} color={(currentScan.issues_found || 0) > 0 ? '#ef4444' : '#10b981'} />
                <span style={{ fontWeight: 600 }}>Threats:</span>
                <strong
                  className={`webcare-ribbon-threat-badge ${(currentScan.issues_found || 0) > 0 ? 'is-danger' : 'is-clean'}`}
                  style={{
                    padding: '1px 8px',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontWeight: 800,
                    background: (currentScan.issues_found || 0) > 0 ? '#fee2e2' : '#ecfdf5',
                    color: (currentScan.issues_found || 0) > 0 ? '#dc2626' : '#059669',
                    border: `1px solid ${(currentScan.issues_found || 0) > 0 ? '#fca5a5' : '#a7f3d0'}`
                  }}
                >
                  {currentScan.issues_found || 0}
                </strong>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '11px' }}>
              <span className="webcare-ribbon-php-pill" style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                padding: '3px 10px',
                borderRadius: '6px',
                background: 'rgba(2, 132, 199, 0.08)',
                color: '#0284c7',
                border: '1px solid rgba(2, 132, 199, 0.2)',
                fontWeight: 600
              }}>
                <Server size={11} />
                PHP {currentScan.diagnostics?.php_version || '8.3.36'} ({currentScan.diagnostics?.php_sapi || 'fpm-fcgi'})
              </span>

              {currentScan.diagnostics?.engine_status === 'degraded' && Array.isArray(currentScan.diagnostics?.degraded_engines) && currentScan.diagnostics.degraded_engines.length > 0 ? (
                <span
                  className="webcare-badge-pill webcare-badge-warn"
                  title={currentScan.diagnostics.degraded_engines.map((d: any) => `${d.label || d.engine}: ${d.reason || d.status}`).join(' | ')}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    padding: '3px 10px',
                    borderRadius: '6px',
                    fontWeight: 700
                  }}
                >
                  <AlertTriangle size={11} />
                  {currentScan.diagnostics.degraded_engines.length} checks skipped or incomplete
                </span>
              ) : (
                <span className="webcare-ribbon-engines-pill" style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  padding: '3px 10px',
                  borderRadius: '6px',
                  background: 'var(--webcare-bg-panel)',
                  color: 'var(--webcare-text-secondary)',
                  border: '1px solid var(--webcare-border)',
                  fontWeight: 600
                }}>
                  {currentScan.diagnostics?.engines_active ? `${currentScan.diagnostics.engines_active} checks completed` : 'No engine counts reported'}
                </span>
              )}

              <button
                type="button"
                className="webcare-ribbon-reload-btn"
                onClick={() => onReloadLatestScan()}
                disabled={loading || scanning}
                title="Reload Most Recent Audit"
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '5px',
                  padding: '4px 10px',
                  borderRadius: '6px',
                  background: 'var(--webcare-bg-surface, #ffffff)',
                  border: '1px solid var(--webcare-border, #cbd5e1)',
                  color: 'var(--webcare-text-primary, #334155)',
                  fontSize: '11px',
                  fontWeight: 600,
                  cursor: 'pointer'
                }}
              >
                <RefreshCw size={11} className={loading ? 'webcare-spin-icon' : ''} color="#0284c7" />
                <span>Latest</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =========================================================
          SOLO SPECIALIST EXPERT ASSISTANCE BANNER (MIR ALAMIN)
          ========================================================= */}
      <div style={{
        marginTop: '16px',
        padding: '14px 20px',
        borderRadius: '12px',
        background: 'linear-gradient(135deg, #090d16 0%, #1e293b 100%)',
        border: '1px solid #334155',
        borderLeft: '4px solid #0284c7',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: '14px',
        boxShadow: '0 4px 12px rgba(15, 23, 42, 0.15)'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{ width: '38px', height: '38px', borderRadius: '8px', background: 'rgba(2, 132, 199, 0.15)', color: '#38bdf8', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
            <LifeBuoy size={20} />
          </div>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 700, color: '#f8fafc' }}>
              Need 1-on-1 Help Remediating These Findings?
            </div>
            <div style={{ fontSize: '12px', color: '#94a3b8' }}>
              Get direct, personal assistance from Mir Alamin (WebCare Pro) to safely eradicate webshells, restore tampered code, and harden your server.
            </div>
          </div>
        </div>

        <button
          type="button"
          className="webcare-btn"
          style={{
            background: 'linear-gradient(135deg, #0284c7 0%, #2563eb 100%)',
            color: '#ffffff',
            border: 'none',
            fontSize: '12px',
            fontWeight: 700,
            padding: '8px 16px',
            borderRadius: '8px',
            display: 'inline-flex',
            alignItems: 'center',
            gap: '6px',
            cursor: 'pointer',
            boxShadow: '0 4px 12px rgba(37, 99, 235, 0.3)'
          }}
          onClick={() => onNavigateTab('settings', 'support')}
        >
          <span>Connect With Mir Alamin Directly</span>
          <ArrowUpRight size={13} />
        </button>
      </div>

      {/* =========================================================
          FINDINGS, QUARANTINE VAULT & AUDITED FILES HUB
          ========================================================= */}
      <div id="webcare-findings-hub-card" className="webcare-findings-hub-card" style={{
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
          {/* Main Subtabs */}
          <div className="webcare-findings-subtabs" style={{ display: 'flex', padding: '3px', borderRadius: '10px', gap: '4px' }}>
            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'issues' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('issues')}
            >
              <AlertTriangle size={14} color={dashboardSubTab === 'issues' ? '#ef4444' : '#64748b'} />
              <span>Security Findings ({uniqueIssues.length})</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'quarantine' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('quarantine')}
            >
              <Archive size={14} color={dashboardSubTab === 'quarantine' ? '#3b82f6' : '#64748b'} />
              <span>Safe Quarantine ({quarantinedFiles.filter(q => q.status === 'quarantined').length})</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'files' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('files')}
            >
              <FileText size={14} color={dashboardSubTab === 'files' ? '#0284c7' : '#64748b'} />
              <span>Scanned Files ({scannedFiles.length})</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'whitelist' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('whitelist')}
            >
              <ShieldCheck size={14} color={dashboardSubTab === 'whitelist' ? '#10b981' : '#64748b'} />
              <span>Whitelist</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'baseline' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('baseline')}
            >
              <Activity size={14} color={dashboardSubTab === 'baseline' ? '#8b5cf6' : '#64748b'} />
              <span>Baselines</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'transactions' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('transactions')}
            >
              <Clock size={14} color={dashboardSubTab === 'transactions' ? '#f59e0b' : '#64748b'} />
              <span>Audit History</span>
            </button>

            <button
              type="button"
              className={`webcare-findings-subtab-btn ${dashboardSubTab === 'logs' ? 'is-active' : ''}`}
              onClick={() => selectDashboardSubTab('logs')}
            >
              <History size={14} color={dashboardSubTab === 'logs' ? '#4f46e5' : '#64748b'} />
              <span>Scan Logs & History</span>
            </button>

            {/* Direct Gateway to Dedicated System Forensics Page */}
            <button
              type="button"
              className="webcare-forensics-gateway-btn"
              onClick={() => onNavigateTab('forensics', 'persistence')}
              title="Open dedicated System Forensics & Deep Diagnostics page"
            >
              <Sparkles size={14} color="#2563eb" />
              <span>System Forensics Hub</span>
              <ExternalLink size={13} style={{ marginLeft: '2px', opacity: 0.85 }} />
            </button>
          </div>

          {/* Right Search, Scope & View Mode Toolbar */}
          {dashboardSubTab === 'issues' && (
            <div style={{ display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' }}>
              {/* Status Scope Selector */}
              <div className="webcare-status-filter-group" style={{ display: 'inline-flex', padding: '3px', borderRadius: '8px' }}>
                <button
                  type="button"
                  className={`webcare-status-filter-btn ${issueStatusFilter === 'open' ? 'is-active is-open' : ''}`}
                  onClick={() => setIssueStatusFilter('open')}
                  title="Show active, open threats requiring remediation"
                >
                  <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#dc2626' }} />
                  <span>Active ({openIssuesCount})</span>
                </button>
                <button
                  type="button"
                  className={`webcare-status-filter-btn ${issueStatusFilter === 'ignored' ? 'is-active is-ignored' : ''}`}
                  onClick={() => setIssueStatusFilter('ignored')}
                  title="Show suppressed and whitelisted findings"
                >
                  <ShieldCheck size={12} color="#059669" />
                  <span>Ignored ({ignoredIssuesCount})</span>
                </button>
                <button
                  type="button"
                  className={`webcare-status-filter-btn ${issueStatusFilter === 'all' ? 'is-active' : ''}`}
                  onClick={() => setIssueStatusFilter('all')}
                  title="Show all findings"
                >
                  <span>All ({uniqueIssues.length})</span>
                </button>
              </div>

              {/* Table View vs Smart Cards View Mode Switcher */}
              <div className="webcare-status-filter-group webcare-findings-view-mode-toggle" style={{ display: 'inline-flex', padding: '3px', borderRadius: '8px' }}>
                <button
                  type="button"
                  className={`webcare-status-filter-btn ${findingsViewMode === 'technical' ? 'is-active' : ''}`}
                  onClick={() => {
                    setFindingsViewMode('technical');
                    localStorage.setItem('webcare_findings_view_mode', 'technical');
                  }}
                  title="Interactive security table with instant 1-click mitigations and expandable forensic drawers"
                >
                  📊 Table View
                </button>
                <button
                  type="button"
                  className={`webcare-status-filter-btn ${findingsViewMode === 'simple' ? 'is-active' : ''}`}
                  onClick={() => {
                    setFindingsViewMode('simple');
                    localStorage.setItem('webcare_findings_view_mode', 'simple');
                  }}
                  title="Concept D Smart Impact Cards with tailored plain-English recommendations"
                >
                  🗂️ Cards View
                </button>
              </div>

              {/* Severity Filter */}
              <select
                className="webcare-filter-select"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>

              {/* Search Bar */}
              <div style={{ position: 'relative' }}>
                <Search size={14} color="#94a3b8" style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)' }} />
                <input
                  type="text"
                  className="webcare-filter-search-input"
                  placeholder="Search paths or vectors..."
                  value={issueSearch}
                  onChange={(e) => setIssueSearch(e.target.value)}
                  style={{ paddingLeft: '32px' }}
                />
                {issueSearch && (
                  <button
                    type="button"
                    onClick={() => setIssueSearch('')}
                    style={{ position: 'absolute', right: '8px', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: '#94a3b8' }}
                  >
                    <X size={12} />
                  </button>
                )}
              </div>

              {/* Page Size */}
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                <span style={{ fontSize: '11px', color: '#64748b', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.4px' }}>Per Page:</span>
                <select
                  className="webcare-filter-select"
                  value={findingsPageSize}
                  onChange={(e) => setFindingsPageSize(Number(e.target.value))}
                  style={{ padding: '6px 10px', fontSize: '12px', minWidth: '95px' }}
                >
                  <option value={100}>100 / page</option>
                  <option value={200}>200 / page</option>
                  <option value={500}>500 / page</option>
                </select>
              </div>

              {/* Export Results */}
              <ExportResultsDropdown
                issues={filteredIssues}
                allIssues={uniqueIssues}
                scan={currentScan}
                summary={summary}
                diagnostics={currentScan?.diagnostics}
              />
            </div>
          )}
        </div>

        {/* Smart Category Filter Pills (When viewing Findings) */}
        {dashboardSubTab === 'issues' && (
          <div className="webcare-category-filter-bar" style={{
            padding: '10px 22px',
            display: 'flex',
            gap: '8px',
            alignItems: 'center',
            flexWrap: 'wrap'
          }}>
            <span className="webcare-category-label" style={{ fontSize: '11px', fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.5px', marginRight: '4px' }}>
              Category:
            </span>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'all' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('all')}
            >
              All ({uniqueIssues.length})
            </button>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'critical' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('critical')}
            >
              <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#ef4444' }} />
              Critical &amp; High ({uniqueIssues.filter(i => i.severity === 'critical' || i.severity === 'high').length})
            </button>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'fim' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('fim')}
            >
              <FileCode size={12} color="#0284c7" />
              Integrity &amp; FIM ({uniqueIssues.filter(i => i.type.includes('modified') || i.type.includes('integrity') || isCoverageNotice(i) || i.engine?.includes('fim')).length})
            </button>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'cve' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('cve')}
            >
              <ShieldAlert size={12} color="#f59e0b" />
              CVEs &amp; Warnings ({uniqueIssues.filter(isCveOrWarningIssue).length})
            </button>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'spam' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('spam')}
            >
              <MessageSquare size={12} color="#8b5cf6" />
              Comments &amp; Spam ({uniqueIssues.filter(i => i.is_comment || i.is_post || i.engine?.includes('comment') || i.engine === 'database-scanner' || i.engine?.includes('spam') || i.type.includes('spam') || (i.file_path && i.file_path.startsWith('comment:'))).length})
            </button>

            <button
              type="button"
              className={`webcare-category-pill ${categoryFilter === 'users' ? 'is-active' : ''}`}
              onClick={() => setCategoryFilter('users')}
            >
              <UserCheck size={12} color="#ea580c" />
              User Accounts ({uniqueIssues.filter(isUserIssue).length})
            </button>
          </div>
        )}

        {/* Unsafe Permissions Bulk Remediation Strip */}
        {dashboardSubTab === 'issues' && uniqueIssues.filter(i => i.type === 'unsafe_permissions' && i.status === 'open').length > 0 && (
          <div style={{
            margin: '14px 22px 0 22px',
            padding: '12px 18px',
            background: '#fff1f2',
            border: '1px solid #fecdd3',
            borderRadius: '8px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: '12px'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <ShieldAlert size={18} color="#e11d48" />
              <div>
                <strong style={{ fontSize: '13px', color: '#9f1239' }}>
                  {uniqueIssues.filter(i => i.type === 'unsafe_permissions' && i.status === 'open').length} Unsafe File/Folder Permissions Detected
                </strong>
                <span style={{ fontSize: '12px', color: '#be123c', marginLeft: '8px' }}>
                  Insecure world-writable (0777/0666) permissions violate WordPress security benchmarks.
                </span>
              </div>
            </div>
            <button
              type="button"
              className="webcare-btn"
              disabled={isFixingAllPerms}
              onClick={handleFixAllDetectedPermissions}
              style={{
                background: '#e11d48',
                color: '#ffffff',
                border: 'none',
                fontSize: '12px',
                padding: '6px 14px',
                borderRadius: '6px',
                fontWeight: 700,
                display: 'flex',
                alignItems: 'center',
                gap: '6px',
                cursor: isFixingAllPerms ? 'wait' : 'pointer'
              }}
            >
              <Wand2 size={13} />
              {isFixingAllPerms ? 'Hardening Permissions...' : `1-Click Fix All Permissions (${uniqueIssues.filter(i => i.type === 'unsafe_permissions' && i.status === 'open').length})`}
            </button>
          </div>
        )}

        {/* Degraded / Incomplete Engine Diagnostic Banner */}
        {currentScan?.diagnostics?.engine_status === 'degraded' && Array.isArray(currentScan?.diagnostics?.degraded_engines) && currentScan.diagnostics.degraded_engines.length > 0 && (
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
        {dashboardSubTab === 'issues' && (
          <div>
            {coverage.length > 0 && (
              <details className="webcare-firewall-section-group" style={{ padding: '14px 18px', margin: '12px 18px' }}>
                <summary style={{ cursor: 'pointer', fontWeight: 700 }}>
                  Integrity checks unavailable ({coverage.length})
                </summary>
                <p>Reference checksums were unavailable for these versions. Their integrity remains unverified. These notices do not reduce the health score.</p>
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
              <div className="webcare-empty-state-clean">
                <div className="webcare-empty-state-icon-wrap">
                  {!complete ? (
                    <AlertTriangle size={36} color="#d97706" />
                  ) : (
                    <ShieldCheck size={36} color="#10b981" />
                  )}
                </div>
                <h4 className="webcare-empty-state-title">
                  {uniqueIssues.length === 0
                    ? (currentScan?.diagnostics?.engine_status === 'degraded'
                        ? 'Scan Incomplete · Review Degraded Engine Diagnostics'
                        : (currentScan?.completed_at && !scanning
                            ? (complete ? 'No findings in the completed checks' : 'Coverage incomplete. Review scan details.')
                            : 'No Findings Recorded'))
                    : 'No Findings Match Active Filters'}
                </h4>
                <p className="webcare-empty-state-desc">
                  {uniqueIssues.length === 0
                    ? (currentScan?.diagnostics?.engine_status === 'degraded'
                        ? 'At least one audit engine encountered a database or runtime error and could not complete inspection. Check the diagnostic banner above and re-run the scan.'
                        : (currentScan?.completed_at && !scanning
                            ? 'Review scan coverage and any excluded files before making changes.'
                            : 'Run a security check to inspect your core files, themes, and plugins for potential vulnerabilities.'))
                    : 'Try resetting your search query or category filters to inspect all security records.'}
                </p>
                {uniqueIssues.length > 0 && (
                  <button
                    type="button"
                    className="webcare-btn webcare-btn-primary"
                    style={{ marginTop: '16px', fontSize: '12px', padding: '6px 14px' }}
                    onClick={() => {
                      setSeverityFilter('all');
                      setCategoryFilter('all');
                      setIssueSearch('');
                    }}
                  >
                    Reset All Filters
                  </button>
                )}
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
                  const absoluteIndex = (findingsPage - 1) * findingsPageSize + index + 1;
                  const displayTitle = getFindingDisplayTitle(issue);
                  const isIgnored = issue.status === 'ignored' || Boolean(issue.is_whitelisted);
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
                  const isDbTable = !isUser && (issue.is_db_table || issue.engine === 'database-table' || Boolean(issue.file_path && !issue.file_path.includes('/') && !issue.file_path.includes('\\') && (issue.file_path.includes('.') || issue.file_path.includes(' [ID:'))));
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
                    issue.type === 'important_file_modified' ||
                    issue.file_path.endsWith('wp-config.php')
                  );

                  const isTheme = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/themes/') || issue.type?.includes('theme')));
                  const isCore = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/wp-admin/') || issue.file_path.includes('/wp-includes/') || issue.type?.includes('core')) && !issue.file_path.endsWith('wp-config.php') && !issue.file_path.endsWith('.htaccess'));
                  const isPlugin = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && issue.file_path.includes('/plugins/'));

                  const isFimEligible = isPhysicalFile && isModifiedFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && !isDiffRestrictedSensitiveFile(issue.file_path);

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
                              ✓ Whitelisted / Ignored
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

                          {!isOrphanedAuthor && isUser && issue.status === 'open' && userId !== null && Number(userId) !== Number((window as any).webcareScannerSettings?.currentUserId || 0) && ['rogue_admin', 'hidden_admin', 'unauthorized_admin', 'suspicious_user', 'backdoor_user'].includes(String(issue.type || '')) && (
                            <button
                              type="button"
                              onClick={() => handleDeleteUser(issue.id, userId, issue.user_login)}
                              className="webcare-btn"
                              style={{
                                background: '#fef2f2',
                                color: '#dc2626',
                                border: '1px solid #fecaca',
                                padding: '6px 12px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 700,
                                cursor: 'pointer',
                              }}
                              title="Permanently delete this WordPress user account"
                            >
                              Delete User
                            </button>
                          )}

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
                          {(isDbTable || isDbRecord) && issue.status === 'open' && (
                            <>
                              <button
                                type="button"
                                className="webcare-btn"
                                style={{
                                  background: '#6d28d9',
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
                                  boxShadow: '0 2px 6px rgba(109, 40, 217, 0.25)'
                                }}
                                onClick={() => (onOpenDbInspector || loadDbRow)(issue)}
                                title="Inspect complete database row data and columns"
                              >
                                <FileText size={13} />
                                <span>Inspect Database Row</span>
                              </button>
                              <button
                                type="button"
                                className="webcare-btn"
                                style={{
                                  background: '#fee2e2',
                                  color: '#dc2626',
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
                                onClick={() => handleRemediateDbRow(issue, 'delete_row')}
                                title="Safely backup to Quarantine Vault and delete or cleanse this row"
                              >
                                <Trash2 size={13} />
                                <span>Delete Row</span>
                              </button>
                            </>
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
                                  ? 'Reversibly isolate in Safe Quarantine (caution: if this belongs to a premium add-on, custom feature, or built script, disabling it may affect features; 1-click Restore is available)'
                                  : 'Safely isolate this file into the encrypted quarantine vault'
                              }
                            >
                              <Archive size={13} />
                              <span>{isUnconfirmedExtraExtensionFile(issue) ? 'Quarantine (Reversible)' : 'Move to Safe Quarantine'}</span>
                            </button>
                          )}

                          {/* 3. Auto-Cure Action */}
                          {issue.status === 'open' && !isUpdate && !isCustomOrPremium && !isChecksumsUnavailable && !isUnknownFile && !issue.file_path?.endsWith('wp-config.php') && (isPlugin || isCore || isTheme) && (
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

                          {/* 3.5 Preview-First Surgical Clean (for PHP malware/taint/modified findings; exclude pure config/permissions warnings) */}
                          {issue.status === 'open' && isPhysicalFile && !isUpdate && !isChecksumsUnavailable && issue.engine !== 'wordpress-config' && issue.type !== 'unsafe_permissions' && !String(issue.type || '').startsWith('wp_debug') && !String(issue.type || '').includes('missing_') && String(issue.file_path || '').toLowerCase().endsWith('.php') && (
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

                          {/* 6. Whitelist / Mark Safe */}
                          {issue.status === 'open' && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: 'var(--webcare-bg-surface, #f8fafc)',
                                color: 'var(--webcare-text-secondary, #475569)',
                                border: '1px solid var(--webcare-border, #cbd5e1)',
                                padding: '6px 12px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                                cursor: 'pointer'
                              }}
                              onClick={() => onOpenWhitelistModal(issue)}
                              title="Mark this finding as safe and suppress future warnings"
                            >
                              <ShieldCheck size={13} color="#059669" />
                              <span>Mark as Trusted (Whitelist)</span>
                            </button>
                          )}

                          {/* 7. Re-Open Finding */}
                          {isIgnored && (
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: 'var(--webcare-bg-surface, #f8fafc)',
                                color: 'var(--webcare-text-secondary, #475569)',
                                border: '1px solid var(--webcare-border, #cbd5e1)',
                                padding: '6px 12px',
                                borderRadius: '7px',
                                fontSize: '12px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px',
                                cursor: 'pointer'
                              }}
                              onClick={() => handleUpdateIssue(issue.id, 'open')}
                            >
                              <RotateCcw size={12} />
                              <span>Re-Open Finding</span>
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
                            onOpenDbInspector={onOpenDbInspector || loadDbRow}
                            onRemediateDbRow={handleRemediateDbRow}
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
                      const absoluteIndex = (findingsPage - 1) * findingsPageSize + index + 1;
                      const isExpanded = expandedIssue === issue.id;
                      const isIgnored = issue.status === 'ignored' || Boolean(issue.is_whitelisted);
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
                      const isDbTable = !isUser && (issue.is_db_table || issue.engine === 'database-table' || Boolean(issue.file_path && !issue.file_path.includes('/') && !issue.file_path.includes('\\') && (issue.file_path.includes('.') || issue.file_path.includes(' [ID:'))));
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
                        issue.type === 'important_file_modified' ||
                        issue.file_path.endsWith('wp-config.php')
                      );

                      const isPlugin = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && issue.file_path.includes('/plugins/'));
                      const isCore = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/wp-admin/') || issue.file_path.includes('/wp-includes/') || issue.type?.includes('core')) && !issue.file_path.endsWith('wp-config.php') && !issue.file_path.endsWith('.htaccess'));
                      const isTheme = !isUpdate && isPhysicalFile && isModifiedFile && !isUnknownFile && !isChecksumsUnavailable && Boolean(issue.file_path && (issue.file_path.includes('/themes/') || issue.type?.includes('theme')));
                      const isFimEligible = isPhysicalFile && isModifiedFile && !isUpdate && !isCustomOrPremium && !isUnknownFile && !isChecksumsUnavailable && !isDiffRestrictedSensitiveFile(issue.file_path);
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
                                  if (nextExpanded && isDbTable && !issue.db_row && !dbRowCache[issue.id]) {
                                    loadDbRow(issue);
                                  }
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

                                {!isOrphanedAuthor && isUser && issue.status === 'open' && userId !== null && Number(userId) !== Number((window as any).webcareScannerSettings?.currentUserId || 0) && ['rogue_admin', 'hidden_admin', 'unauthorized_admin', 'suspicious_user', 'backdoor_user'].includes(String(issue.type || '')) && (
                                  <button
                                    type="button"
                                    onClick={() => handleDeleteUser(issue.id, userId, issue.user_login)}
                                    className="webcare-btn"
                                    style={{
                                      background: '#fef2f2',
                                      color: '#dc2626',
                                      border: '1px solid #fecaca',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 700,
                                      cursor: 'pointer',
                                    }}
                                    title="Permanently delete this WordPress user account"
                                  >
                                    Delete User
                                  </button>
                                )}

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
                                {(isDbTable || isDbRecord) && issue.status === 'open' && (
                                  <Fragment>
                                    <button
                                      type="button"
                                      className="webcare-btn"
                                      style={{
                                        background: '#f5f3ff',
                                        color: '#6d28d9',
                                        border: '1px solid #ddd6fe',
                                        fontSize: '12px',
                                        padding: '4px 10px',
                                        borderRadius: '6px',
                                        fontWeight: 600,
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '4px',
                                        cursor: 'pointer'
                                      }}
                                      onClick={() => (onOpenDbInspector || loadDbRow)(issue)}
                                      title="Inspect complete database row data and columns"
                                    >
                                      <FileText size={12} />
                                      <span>Inspect Row</span>
                                    </button>
                                    <button
                                      type="button"
                                      className="webcare-btn"
                                      style={{
                                        background: '#fee2e2',
                                        color: '#dc2626',
                                        border: '1px solid #fecaca',
                                        fontSize: '12px',
                                        padding: '4px 10px',
                                        borderRadius: '6px',
                                        fontWeight: 600,
                                        display: 'inline-flex',
                                        alignItems: 'center',
                                        gap: '4px',
                                        cursor: 'pointer'
                                      }}
                                      onClick={() => handleRemediateDbRow(issue, 'delete_row')}
                                      title="Safely backup to Quarantine Vault and delete or cleanse this row"
                                    >
                                      <Trash2 size={12} />
                                      <span>Delete Row</span>
                                    </button>
                                  </Fragment>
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
                                {issue.status === 'open' && !isUpdate && !isCustomOrPremium && !isChecksumsUnavailable && !isUnknownFile && !issue.file_path?.endsWith('wp-config.php') && (isPlugin || isCore || isTheme) && (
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
                                        ? 'Reversibly isolate in Safe Quarantine (caution: may affect plugin/theme features if part of a custom/pro add-on)'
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
                                {issue.status === 'open' && isPhysicalFile && !isUpdate && !isChecksumsUnavailable && issue.engine !== 'wordpress-config' && issue.type !== 'unsafe_permissions' && !String(issue.type || '').startsWith('wp_debug') && !String(issue.type || '').includes('missing_') && String(issue.file_path || '').toLowerCase().endsWith('.php') && (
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

                                {/* 7. Mark as Whitelisted / Ignored */}
                                {issue.status === 'open' && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: 'var(--webcare-bg-surface, #f8fafc)',
                                      color: 'var(--webcare-text-secondary, #64748b)',
                                      border: '1px solid var(--webcare-border, #cbd5e1)',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600
                                    }}
                                    onClick={() => onOpenWhitelistModal(issue)}
                                    title="Mark this finding as trusted whitelist"
                                  >
                                    <ShieldCheck size={12} color="#059669" />
                                    <span>Ignore</span>
                                  </button>
                                )}

                                {/* 8. Re-Open Finding */}
                                {isIgnored && (
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    style={{
                                      background: 'var(--webcare-bg-surface, #f8fafc)',
                                      color: '#475569',
                                      border: '1px solid #cbd5e1',
                                      fontSize: '12px',
                                      padding: '4px 10px',
                                      borderRadius: '6px',
                                      fontWeight: 600
                                    }}
                                    onClick={() => handleUpdateIssue(issue.id, 'open')}
                                  >
                                    <RotateCcw size={12} />
                                    <span>Re-Open</span>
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
                                    if (nextExpanded && isDbTable && !issue.db_row && !dbRowCache[issue.id]) {
                                      loadDbRow(issue);
                                    }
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
                                  onOpenDbInspector={onOpenDbInspector || loadDbRow}
                                  onRemediateDbRow={handleRemediateDbRow}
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

            {/* Findings Pagination Controls Bar */}
            {totalFindingsCount > 0 && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '12px 22px',
                  borderTop: '1px solid var(--webcare-border, #e2e8f0)',
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  borderBottomLeftRadius: '16px',
                  borderBottomRightRadius: '16px',
                  flexWrap: 'wrap',
                  gap: '12px',
                  fontSize: '12px'
                }}
              >
                <div style={{ color: 'var(--webcare-text-muted, #64748b)' }}>
                  Showing findings <strong>{(findingsPage - 1) * findingsPageSize + 1}</strong> &ndash; <strong>{Math.min(totalFindingsCount, findingsPage * findingsPageSize)}</strong> of <strong>{totalFindingsCount.toLocaleString()}</strong> total threats
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <button
                    type="button"
                    className="webcare-btn-micro"
                    disabled={findingsPage <= 1}
                    onClick={() => {
                      setFindingsPage(prev => Math.max(1, prev - 1));
                      const el = document.getElementById('webcare-findings-hub-card');
                      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', cursor: findingsPage <= 1 ? 'not-allowed' : 'pointer' }}
                  >
                    <ChevronLeft size={14} /> Previous
                  </button>

                  <span style={{ fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)', padding: '0 6px', fontWeight: 600 }}>
                    Page {findingsPage} of {totalFindingsPages}
                  </span>

                  <button
                    type="button"
                    className="webcare-btn-micro"
                    disabled={findingsPage >= totalFindingsPages}
                    onClick={() => {
                      setFindingsPage(prev => Math.min(totalFindingsPages, prev + 1));
                      const el = document.getElementById('webcare-findings-hub-card');
                      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', cursor: findingsPage >= totalFindingsPages ? 'not-allowed' : 'pointer' }}
                  >
                    Next <ChevronRight size={14} />
                  </button>
                </div>
              </div>
            )}
              </div>
            )}
          </div>
        )}

        {/* Behavioral Attack-Chain Correlation View */}
        {dashboardSubTab === 'attack_chain' && (
          <div style={{ padding: '20px' }}>
            <AttackChainCard
              apiRequest={apiRequest}
              onChainRemediated={() => {
                onReloadLatestScan();
              }}
              onNavigateToSupport={() => onNavigateTab('settings', 'support')}
            />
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

        {/* Quarantine Vault Table */}
        {dashboardSubTab === 'quarantine' && (
          <div style={{ width: '100%', overflowX: 'auto', background: 'var(--webcare-bg-card, #ffffff)', borderRadius: '12px', border: '1px solid var(--webcare-border, #e2e8f0)' }}>
            <div style={{ padding: '14px 20px', borderBottom: '1px solid var(--webcare-border, #e2e8f0)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
              <div style={{ fontSize: '13px', color: 'var(--webcare-text-secondary, #64748b)', fontWeight: 600 }}>
                Threat Isolation Vault ({quarantinedFiles.filter(q => q.status === 'quarantined').length} active, {quarantinedFiles.filter(q => q.status === 'restored').length} restored)
              </div>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => onNavigateTab('quarantine')}
                style={{
                  background: '#0284c7',
                  color: '#ffffff',
                  border: 'none',
                  padding: '6px 14px',
                  borderRadius: '6px',
                  fontSize: '12px',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  cursor: 'pointer',
                }}
                title="Open full dedicated Quarantine Vault page with AES-256-GCM AEAD encryption telemetry"
              >
                <Archive size={13} />
                <span>Open Dedicated Quarantine Vault</span>
                <ExternalLink size={12} />
              </button>
            </div>
            {quarantinedFiles.length === 0 ? (
              <div style={{ padding: '48px', textAlign: 'center', color: '#64748b' }}>
                <Archive size={48} color="#94a3b8" style={{ margin: '0 auto 12px auto' }} />
                <h4 style={{ margin: '0 0 6px 0', fontSize: '18px', color: 'var(--webcare-text-primary, #1e293b)' }}>Quarantine Vault is Empty</h4>
                <p style={{ margin: 0, fontSize: '14px' }}>
                  Files quarantined from security findings will appear here with cryptographic SHA256 hashes and 1-click restore options.
                </p>
              </div>
            ) : (
              <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse', minWidth: '780px' }}>
                <thead>
                  <tr style={{ background: 'var(--webcare-bg-surface, #f8fafc)', borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                    <th style={{ padding: '12px 18px', fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                      Quarantined File &amp; Storage Hash
                    </th>
                    <th style={{ padding: '12px 16px', fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)', textTransform: 'uppercase', letterSpacing: '0.05em', width: '100px' }}>
                      Size
                    </th>
                    <th style={{ padding: '12px 16px', fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)', textTransform: 'uppercase', letterSpacing: '0.05em', width: '160px' }}>
                      Quarantined At
                    </th>
                    <th style={{ padding: '12px 16px', fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)', textTransform: 'uppercase', letterSpacing: '0.05em', width: '130px' }}>
                      Status
                    </th>
                    <th style={{ padding: '12px 18px', fontSize: '11px', fontWeight: 700, color: 'var(--webcare-text-secondary, #475569)', textTransform: 'uppercase', letterSpacing: '0.05em', textAlign: 'right', width: '230px' }}>
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {quarantinedFiles.map((q, idx) => {
                    const isEven = idx % 2 === 0;
                    return (
                      <tr
                        key={q.id}
                        style={{
                          background: isEven ? 'var(--webcare-bg-card, #ffffff)' : 'var(--webcare-bg-surface, #f8fafc)',
                          borderBottom: '1px solid var(--webcare-border, #f1f5f9)',
                          transition: 'background 0.15s ease',
                        }}
                      >
                        <td style={{ padding: '14px 18px' }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                              <div
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '6px',
                                  background: 'var(--webcare-bg-surface, #f1f5f9)',
                                  border: '1px solid var(--webcare-border, #e2e8f0)',
                                  borderRadius: '6px',
                                  padding: '4px 10px',
                                  fontFamily: 'monospace',
                                  fontSize: '12px',
                                  fontWeight: 600,
                                  color: 'var(--webcare-text-primary, #0f172a)',
                                  wordBreak: 'break-all',
                                }}
                              >
                                <span>{q.original_path}</span>
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    handleCopyPath(q.original_path);
                                  }}
                                  style={{
                                    background: 'none',
                                    border: 'none',
                                    padding: '2px',
                                    cursor: 'pointer',
                                    color: copiedIssuePath === q.original_path ? '#16a34a' : '#64748b',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                  }}
                                  title="Copy original file path"
                                >
                                  {copiedIssuePath === q.original_path ? (
                                    <Check size={12} color="#16a34a" />
                                  ) : (
                                    <Copy size={12} />
                                  )}
                                </button>
                              </div>
                            </div>

                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: '10px',
                                fontSize: '11px',
                                color: '#64748b',
                                flexWrap: 'wrap',
                              }}
                            >
                              <span
                                style={{
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '4px',
                                  fontFamily: 'monospace',
                                  background: 'var(--webcare-bg-surface, #f8fafc)',
                                  border: '1px solid var(--webcare-border, #e2e8f0)',
                                  padding: '2px 6px',
                                  borderRadius: '4px',
                                }}
                                title={`Isolated Vault Filename: ${q.quarantine_filename}`}
                              >
                                <Archive size={11} color="#64748b" />
                                <span>{q.quarantine_filename}</span>
                              </span>

                              {q.sha256 && (
                                <span
                                  style={{
                                    fontFamily: 'monospace',
                                    fontSize: '10px',
                                    background: '#0f172a',
                                    color: '#38bdf8',
                                    padding: '2px 6px',
                                    borderRadius: '4px',
                                  }}
                                  title={`Cryptographic SHA-256: ${q.sha256}`}
                                >
                                  SHA: {q.sha256.substring(0, 16)}...
                                </span>
                              )}
                            </div>
                          </div>
                        </td>

                        <td style={{ padding: '14px 16px', fontSize: '12px', color: 'var(--webcare-text-primary, #334155)', fontWeight: 600, whiteSpace: 'nowrap' }}>
                          {(q.file_size / 1024).toFixed(1)} KB
                        </td>

                        <td style={{ padding: '14px 16px', fontSize: '12px', color: '#64748b', whiteSpace: 'nowrap' }}>
                          {q.quarantined_at}
                        </td>

                        <td style={{ padding: '14px 16px', whiteSpace: 'nowrap' }}>
                          <span
                            className="webcare-badge"
                            style={{
                              background: q.status === 'quarantined' ? '#fee2e2' : '#ecfdf5',
                              color: q.status === 'quarantined' ? '#b91c1c' : '#047857',
                              border: q.status === 'quarantined' ? '1px solid #fecaca' : '1px solid #a7f3d0',
                              padding: '3px 9px',
                              borderRadius: '9999px',
                              fontSize: '11px',
                              fontWeight: 700,
                              textTransform: 'uppercase',
                              display: 'inline-flex',
                              alignItems: 'center',
                              gap: '4px',
                            }}
                          >
                            {q.status === 'quarantined' ? (
                              <Fragment>
                                <Archive size={11} />
                                <span>QUARANTINED</span>
                              </Fragment>
                            ) : (
                              <Fragment>
                                <Check size={11} />
                                <span>RESTORED</span>
                              </Fragment>
                            )}
                          </span>
                        </td>

                        <td style={{ padding: '14px 18px', textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <div style={{ display: 'inline-flex', gap: '8px', alignItems: 'center', justifyContent: 'flex-end' }}>
                            {q.status === 'quarantined' ? (
                              <>
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  style={{
                                    background: '#ecfdf5',
                                    color: '#047857',
                                    border: '1px solid #a7f3d0',
                                    padding: '5px 12px',
                                    fontSize: '12px',
                                    fontWeight: 600,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '5px',
                                    borderRadius: '6px',
                                    cursor: 'pointer',
                                  }}
                                  onClick={() => handleRestoreQuarantine(q.id)}
                                  title="Restore this file back to its original location"
                                >
                                  <RotateCcw size={12} />
                                  <span>Restore</span>
                                </button>
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  style={{
                                    background: '#fef2f2',
                                    color: '#dc2626',
                                    border: '1px solid #fecaca',
                                    padding: '5px 12px',
                                    fontSize: '12px',
                                    fontWeight: 600,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '5px',
                                    borderRadius: '6px',
                                    cursor: 'pointer',
                                  }}
                                  onClick={() => handleDeleteQuarantine(q)}
                                  title="Permanently delete this file from storage vault"
                                >
                                  <Trash2 size={12} />
                                  <span>Delete</span>
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="webcare-btn"
                                style={{
                                  background: 'var(--webcare-bg-surface, #f8fafc)',
                                  color: '#64748b',
                                  border: '1px solid var(--webcare-border, #cbd5e1)',
                                  padding: '5px 12px',
                                  fontSize: '12px',
                                  fontWeight: 600,
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '5px',
                                  borderRadius: '6px',
                                  cursor: 'pointer',
                                }}
                                onClick={() => handleDeleteQuarantine(q)}
                                title="Remove this log entry from the vault history"
                              >
                                <Trash2 size={12} color="#94a3b8" />
                                <span>Clear Log</span>
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Scanned Files List Sub-Tab */}
        {dashboardSubTab === 'files' && (
          <div>
            <div style={{ padding: '12px 20px', borderBottom: '1px solid var(--webcare-border, #e2e8f0)', display: 'flex', justifyContent: 'flex-end' }}>
              <input
                type="text"
                placeholder="Filter scanned paths..."
                value={fileFilter}
                onChange={(e) => setFileFilter(e.target.value)}
                style={{
                  padding: '6px 12px',
                  borderRadius: '6px',
                  border: '1px solid var(--webcare-border, #cbd5e1)',
                  width: '280px',
                  background: 'var(--webcare-bg-surface, #ffffff)',
                  color: 'var(--webcare-text-primary, #0f172a)'
                }}
              />
            </div>
            <div style={{ maxHeight: '440px', overflowY: 'auto' }}>
              <table className="webcare-table">
                <thead>
                  <tr>
                    <th>Path</th>
                    <th>Size</th>
                    <th>Status</th>
                    <th>Time</th>
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFiles.slice(0, 150).map((file) => (
                    <tr key={file.id}>
                      <td style={{ fontFamily: 'monospace', fontSize: '12px' }}>{file.file_path}</td>
                      <td>{(file.file_size / 1024).toFixed(1)} KB</td>
                      <td>
                        <span className="webcare-badge" style={{ background: file.status === 'threat' ? '#fee2e2' : '#ecfdf5', color: file.status === 'threat' ? '#b91c1c' : '#047857' }}>
                          {file.status}
                        </span>
                      </td>
                      <td style={{ fontSize: '12px', color: '#64748b' }}>{file.scanned_at}</td>
                      <td style={{ textAlign: 'right' }}>
                        <button
                          type="button"
                          className="webcare-btn-inline-view"
                          onClick={() => onOpenFileViewer(undefined, file.file_path)}
                          title="Inspect file source code in popup"
                        >
                          <Eye size={12} /> View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Scan Logs & History Clone Sub-Tab */}
        {dashboardSubTab === 'logs' && (
          <div style={{ padding: '20px' }}>
            <SafeErrorBoundary fallbackTitle="Scan Logs & History Error">
              <ScanLogsPage
                apiRequest={apiRequest}
                scanning={scanning}
                handleNavTabChange={onNavigateTab}
                setVisualDiffModal={(modal) => {
                  if (modal?.isOpen && modal?.filePath) {
                    onOpenVisualDiff(modal.filePath, modal.issueId);
                  }
                }}
                handleOpenFileViewer={(issue) => onOpenFileViewer(issue)}
                handleOpenChangelog={onOpenChangelog}
                canQuarantineIssue={canQuarantineIssue}
                handleQuarantine={handleQuarantine}
                handleRemediateUser={handleRemediateUser}
                handleRemediateDbRow={handleRemediateDbRow}
                handleDeleteCronHook={handleDeleteCronHook}
                handleModerateComment={handleModerateComment}
                handleFixPermissions={handleFixPermissions}
                handleDisableWpDebug={handleDisableWpDebug}
                setWhitelistModal={(modal) => {
                  if (modal?.isOpen && modal?.issue) {
                    onOpenWhitelistModal(modal.issue);
                  }
                }}
                setCveModal={(modal) => {
                  if (modal?.isOpen && modal?.issue) {
                    onOpenCveModal(modal.issue);
                  }
                }}
                handleUpdateIssue={handleUpdateIssue}
                dbRowCache={dbRowCache}
                loadDbRow={loadDbRow}
                onNavigateToScanner={() => selectDashboardSubTab('issues')}
              />
            </SafeErrorBoundary>
          </div>
        )}
      </div>

      {/* Scan Options & Governor Settings Modal */}
      <ScanOptionsModal
        isOpen={isScanOptionsModalOpen}
        onClose={() => setIsScanOptionsModalOpen(false)}
        apiRequest={apiRequest}
        onStartScan={onStartScan}
        showGlobalToast={showGlobalToast}
        isScanning={scanning}
      />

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
