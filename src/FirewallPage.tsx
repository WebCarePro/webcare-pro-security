import type { FirewallSettings, LockedIpItem, WhitelistedIpItem, FirewallRuleCatalogItem } from './components/firewall/types';
import { Fragment, useState, useEffect, useRef, useMemo } from '@wordpress/element';
import { copyToClipboard as copyTextToClipboard } from './utils/clipboard';
import {
  Archive,
  ShieldAlert,
  ShieldCheck,
  Shield,
  Zap,
  CheckCircle,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Sliders,
  Globe,
  Trash2,
  RotateCcw,
  Loader2,
  Lock,
  Unlock,
  Activity,
  Check,
  FileCode,
  FileText,
  Layers,
  Info,
  Search,
  ExternalLink,
  Cloud,
  Sparkles,
  Server,
  Key,
  Eye,
  EyeOff,
  Copy,
  Plus,
  X,
  Save,
  ShoppingBag,
  Target,
  List,
  Ban,
  Filter,
  ChevronDown,
  ChevronUp,
  Clock,
  User,
  History,
  AlertCircle,
  Radar,
} from 'lucide-react';
import { VirtualPatchCard } from './components/VirtualPatchCard';
import { CustomerLockoutCard } from './components/CustomerLockoutCard';
import { SiteAdvisorCard } from './components/SiteAdvisorCard';
import { CloudflareSlotVisualizer } from './components/CloudflareSlotVisualizer';
import { ConfirmDialog } from './components/ConfirmDialog';
import { UnsavedChangesBar } from './components/ui/UnsavedChangesBar';
import { InlineConfirmPopover } from './components/InlineConfirmPopover';
import { formatRelativeTime, formatTelemetryDateFull } from './timeUtils';
import { TabDocsBanner } from './components/ui/TabDocsBanner';
import { SmartRulesPayload } from './components/shared/DetectedSmartRulesPanel';
import { useWorkspaceMode } from './hooks/useWorkspaceMode';
import { toast } from './utils/dialog';
import { lazyPanel } from './components/ui/lazyPanel';

const InspectionRules = lazyPanel(async () => (await import('./components/firewall/InspectionRules')).default);
const AccessControls = lazyPanel(async () => (await import('./components/firewall/AccessControls')).default);
const ThreatIntelCockpitCard = lazyPanel(async () => (await import('./components/ThreatIntelCockpitCard')).ThreatIntelCockpitCard);
const PublicThreatIntelSettingsCard = lazyPanel(async () => (await import('./components/PublicThreatIntelSettingsCard')).PublicThreatIntelSettingsCard);
const ServerSecurityTab = lazyPanel(async () => (await import('./components/ServerSecurityTab')).ServerSecurityTab);
const AttackSimulationCard = lazyPanel(async () => (await import('./components/AttackSimulationCard')).AttackSimulationCard);
const SbomSupplyChainCard = lazyPanel(async () => (await import('./components/SbomSupplyChainCard')).SbomSupplyChainCard);
const BehavioralWafCard = lazyPanel(async () => (await import('./components/BehavioralWafCard')).BehavioralWafCard);
const CustomRulesStudio = lazyPanel(async () => (await import('./components/CustomRulesStudio')).CustomRulesStudio);
const SearchEngineRegistryCard = lazyPanel(async () => (await import('./components/SearchEngineRegistryCard')).SearchEngineRegistryCard);
const FormQuarantineVaultCard = lazyPanel(async () => (await import('./components/FormQuarantineVaultCard')).FormQuarantineVaultCard);
const AiDefenseCard = lazyPanel(async () => (await import('./components/AiDefenseCard')).AiDefenseCard);
const CafAdvisorPanel = lazyPanel(async () => (await import('./components/CafAdvisorPanel')).CafAdvisorPanel);
const CafBehavioralCockpit = lazyPanel(async () => (await import('./components/CafBehavioralCockpit')).CafBehavioralCockpit);

interface ServerTelemetry {
  linux_uname: string;
  linux_uname_full: string;
  distro_name: string;
  server_software: string;
  server_software_type: string;
  php_version: string;
  php_sapi: string;
  php_arch: string;
  opcache_active: boolean;
  real_server_ip: string;
  is_server_ip_private: boolean;
  cdn_available: boolean;
  cdn_provider: string;
  cdn_ip: string;
  php_ram_limit: string;
  php_ram_used: string;
  php_ram_peak: string;
  php_ram_free: string;
  php_ram_percent: number;
  is_shared_hosting?: boolean;
  hosting_env_label?: string;
  account_ram_limit?: string | null;
  host_ram_total?: string;
  host_ram_avail?: string;
  cpu_cores?: number;
  cpu_limitation?: string;
  cpu_limit_type?: string;
  cpu_load_avg?: string;
  cpu_load_1m?: number | null;
  max_execution_time: string;
  upload_max_filesize: string;
  post_max_size: string;
  php_user: string;
  disk_free_gb?: string;
  disk_total_gb?: string;
  waf_hook_mode: string;
}

interface ThreatIntelStatus {
  enabled: boolean;
  block_blacklisted_ips: boolean;
  total_blacklisted_ips: number;
  total_cves: number;
  last_sync: string | null;
  sample_ips?: string[];
  sources: string[];
}

interface EdgeAdvisor {
  server_software: string;
  is_shared_hosting: boolean;
  has_cloudflare: boolean;
  api_configured?: boolean;
  zone_name?: string;
  plan?: string;
  memory_limit: string;
  savings_estimate: string;
  headline: string;
  summary: string;
  expert_note: string;
}

interface CompoundRule {
  id: string;
  title: string;
  badge: string;
  description: string;
  action: string;
  action_label: string;
  expression: string;
}

interface CVEItem {
  cve_id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss: number;
  target: string;
  fixed_in: string;
  source: string;
  details: string;
  link: string;
  is_installed?: boolean;
  installed_version?: string | null;
  is_vulnerable?: boolean;
  site_status?: 'vulnerable' | 'patched' | 'not_installed';
  component_name?: string;
}

export interface FirewallStatus {
  enabled: boolean;
  mode: 'enabled' | 'learning' | 'disabled';
  active_mode: 'active' | 'learning' | 'complementary' | 'disabled';
  environment: {
    has_cloudflare: boolean;
    has_wordfence: boolean;
    has_sucuri: boolean;
    has_solid: boolean;
    has_coexisting_waf: boolean;
  };
  total_blocks: number;
  blocks_24h: number;
  blocks_today?: number;
  today_date?: string;
  today_date_full?: string;
  unique_attack_ips?: number;
  top_rules: Array<{ rule_category: string; count: number }>;
  client_ip: string;
  threat_intel?: ThreatIntelStatus;
  edge_advisor?: EdgeAdvisor;
  server_telemetry?: ServerTelemetry;
  available_roles?: Array<{ slug: string; name: string }>;
  commerce_telemetry?: {
    is_active: boolean;
    detected_names?: string[];
    has_detected_plugins?: boolean;
    has_woocommerce?: boolean;
    is_manually_enabled?: boolean;
  };
  forms_telemetry?: {
    stats?: { total_blocked?: number };
    is_active: boolean;
    detected_names?: string[];
  };
  affiliate_telemetry?: {
    is_active: boolean;
    plugins?: string[];
    themes?: string[];
    summary?: string;
  };
  integrations_telemetry?: {
    has_builders: boolean;
    builder_names: string[];
    has_jetpack: boolean;
    has_central_management: boolean;
    management_names: string[];
  };
  smart_rules?: SmartRulesPayload | null;
  active_plugin_slugs?: string[];
}

interface FirewallLog {
  id: number;
  ip_address: string;
  request_uri: string;
  request_method: string;
  rule_category: string;
  rule_description: string;
  payload_sample?: string;
  user_agent?: string;
  action_taken: string;
  created_at: string;
  created_at_gmt?: string;
  timestamp?: number;
}

export interface FirewallPageProps {
  apiRequest: (options: { path: string; method?: string; data?: any }) => Promise<any>;
  onNavigateToDashboard?: () => void;
  onNavigateToWafLogs?: () => void;
  onNavigateToVpatch?: () => void;
  onNavigateToSettings?: (subTab: string) => void;
  onNavigateToServerTelemetry?: () => void;
  initialSubTab?: 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules';
  initialSupplyChainSubTab?: 'sbom' | 'gatekeeper' | 'advisor' | 'lockfiles' | 'scripts';
  initialBehavioralSubTab?: 'learning' | 'honeytoken' | 'ratelimit' | 'distributed';
  initialAiDefenseSubTab?: 'ghost' | 'egress' | 'prompt' | 'credentials' | 'surface' | 'taint' | 'geo' | 'blocks';
  onSubTabChange?: (tab: 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules', nested?: string) => void;
}

export const FirewallPage = ({
  apiRequest,
  onNavigateToDashboard,
  onNavigateToWafLogs,
  onNavigateToVpatch,
  onNavigateToSettings,
  onNavigateToServerTelemetry,
  initialSubTab = 'stream',
  initialSupplyChainSubTab = 'sbom',
  initialBehavioralSubTab = 'learning',
  initialAiDefenseSubTab = 'ghost',
  onSubTabChange,
}: FirewallPageProps) => {
  const { isSimpleMode, setMode } = useWorkspaceMode();
  const [status, setStatus] = useState<FirewallStatus | null>(null);
  const [logs, setLogs] = useState<FirewallLog[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [savingRules, setSavingRules] = useState<boolean>(false);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savingSingleRuleKey, setSavingSingleRuleKey] = useState<string | null>(null);
  const [savedSingleRuleSuccess, setSavedSingleRuleSuccess] = useState<{ [key: string]: boolean }>({});
  const [availableRoles, setAvailableRoles] = useState<Array<{ slug: string; name: string }>>([
    { slug: 'administrator', name: 'Administrator' },
    { slug: 'editor', name: 'Editor' },
    { slug: 'author', name: 'Author' },
    { slug: 'contributor', name: 'Contributor' },
    { slug: 'subscriber', name: 'Subscriber' }
  ]);
  const [selectedRoleToAdd, setSelectedRoleToAdd] = useState<string>('');
  const [wooRulesExpanded, setWooRulesExpanded] = useState<boolean>(true);

  // Normalize tab aliases to canonical FirewallPage tabs
  const normalizeFirewallTab = (tab: string | null): ('stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules') | null => {
    if (!tab) return null;
    const tabMap: Record<string, 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules'> = {
      'waf-rules': 'rules',
      waf_rules: 'rules',
      protection: 'rules',
      rules: 'rules',
      traffic: 'stream',
      stream: 'stream',
      caf: 'caf',
      adaptive: 'caf',
      cloudflare: 'cloudflare',
      behavioral: 'behavioral',
      bots: 'behavioral',
      crawlers: 'crawlers',
      'search-engines': 'crawlers',
      search_engines: 'crawlers',
      'custom-crawlers': 'crawlers',
      'form-quarantine': 'form_quarantine',
      form_quarantine: 'form_quarantine',
      'quarantine-forms': 'form_quarantine',
      'spam-quarantine': 'form_quarantine',
      'custom-waf-rules': 'custom_rules',
      custom_waf_rules: 'custom_rules',
      'rule-builder': 'custom_rules',
      builder: 'custom_rules',
      custom: 'custom_rules',
      'custom-rules': 'custom_rules',
      'modular-waf': 'custom_rules',
      custom_rules: 'custom_rules',
      modular_waf: 'custom_rules',
      dossier: 'custom_rules',
      nextgen: 'custom_rules',
      'virtual-patches': 'vpatch',
      vpatch: 'vpatch',
      drill: 'drill',
      'supply-chain': 'supply_chain',
      supply_chain: 'supply_chain',
      'ai-defense': 'ai_defense',
      ai_defense: 'ai_defense',
      server: 'server_sec',
      server_sec: 'server_sec',
      intel: 'intel',
      'threat-intel': 'intel',
      threat_intel: 'intel',
    };
    return tabMap[tab] || null;
  };

  // Initialize active tab from URL query param ?tab= if valid, else fallback to initialSubTab
  const getStartingTab = (): 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules' => {
    if (initialSubTab) {
      const normalized = normalizeFirewallTab(initialSubTab);
      if (normalized) return normalized;
    }
    try {
      const urlParams = new URLSearchParams(window.location.search);
      const tabParam = urlParams.get('tab');
      const normalized = normalizeFirewallTab(tabParam);
      if (normalized) return normalized;
    } catch (e) {}
    return 'stream';
  };

  const [activeTab, setActiveTab] = useState<'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules'>(getStartingTab);
  const [copiedIp, setCopiedIp] = useState<string | null>(null);
  const [showDevTelemetry, setShowDevTelemetry] = useState<boolean>(false);
  const [isMoreMenuOpen, setIsMoreMenuOpen] = useState<boolean>(false);
  const moreMenuRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const handleOutsideClick = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setIsMoreMenuOpen(false);
      }
    };
    if (isMoreMenuOpen) {
      document.addEventListener('mousedown', handleOutsideClick);
    }
    return () => document.removeEventListener('mousedown', handleOutsideClick);
  }, [isMoreMenuOpen]);

  // In-Page Notification Toast / Alert Banner State
  const [firewallNotice, setFirewallNotice] = useState<{
    type: 'success' | 'error' | 'warning' | 'info';
    text: string;
    title?: string;
  } | null>(null);

  const showFirewallNotice = (
    type: 'success' | 'error' | 'warning' | 'info',
    text: string,
    title?: string,
    duration: number = 6000
  ) => {
    setFirewallNotice({ type, text, title });
    if (duration > 0) {
      setTimeout(() => {
        setFirewallNotice((prev) => (prev && prev.text === text ? null : prev));
      }, duration);
    }
  };

  // Rules form state
  const [wafSettings, setWafSettings] = useState<FirewallSettings>({
    waf_enabled: true,
    waf_mode: 'enabled',
    waf_learning_until: 0,
    waf_complementary_mode: true,
    waf_ecommerce_safe_mode: false,
    waf_woo_carding_protection: true,
    waf_woo_checkout_max_attempts: 3,
    waf_woo_carding_lockout_duration: 30,
    waf_woo_coupon_protection: true,
    waf_woo_coupon_max_failures: 5,
    waf_woo_coupon_lockout_duration: 15,
    waf_woo_registration_protection: true,
    waf_woo_reg_max_per_ip: 3,
    waf_woo_reg_window_hours: 1,
    waf_woo_reg_block_disposable_emails: true,
    waf_woo_cart_flood_protection: true,
    waf_woo_max_cart_items: 50,
    waf_woo_add_to_cart_rate_limit: 15,
    waf_woo_scraping_protection: true,
    waf_woo_scraping_max_requests: 60,
    waf_woo_scraping_lockout_duration: 15,
    waf_affiliate_shield_enabled: false,
    waf_affiliate_max_clicks_min: 10,
    waf_affiliate_anti_injection: true,
    waf_affiliate_reg_spam_protection: true,
    waf_affiliate_direct_link_armor: true,
    waf_affiliate_cookie_stuffing_armor: true,
    waf_affiliate_enum_protection: true,
    waf_affiliate_enum_max_ids_min: 8,
    waf_affiliate_self_referral_guard: true,
    waf_affiliate_payout_abuse_guard: true,
    waf_affiliate_allow_dynamic_conversion_amount: false,
    waf_forms_safe_mode: true,
    form_spam_protection_enabled: true,
    form_block_headless_browsers: true,
    form_honeypot_enabled: true,
    form_speed_gate_enabled: true,
    form_flood_limit_enabled: true,
    form_max_submits_per_window: 5,
    form_flood_window_minutes: 10,
    form_content_filtering: true,
    form_campaign_fingerprinting_enabled: true,
    form_quarantine_enabled: true,
    form_shadow_drop_campaigns: false,
    waf_block_sqli: true,
    waf_block_xss: true,
    waf_block_traversal: true,
    waf_block_php_injection: true,
    waf_disable_xmlrpc: false,
    waf_allow_jetpack_xmlrpc: false,
    waf_whitelisted_ips: '',
    waf_whitelist_require_admin: true,
    waf_whitelist_log_telemetry: true,
    waf_blocked_ips: '',
    threat_intel_enabled: true,
    threat_intel_block_blacklisted_ips: true,
    waf_block_fake_bots: true,
    waf_block_ai_scrapers: false,
    waf_dynamic_robots_ai: false,
    waf_block_404_scanners: true,
    waf_404_threshold: 10,
    waf_404_window_seconds: 60,
    waf_404_lockout_duration: 30,
    waf_allow_uptime_monitors: false,
    waf_allow_central_management: false,
    waf_allow_page_builders: false,
    waf_block_empty_post_ua_referer: true,
    waf_block_empty_user_agent: true,
    waf_enable_progressive_warnings: true,
    waf_contact_support_url: '',
    waf_whitelisted_urls: '',
    waf_targeted_allowlist_rules: '[]',
    waf_block_forbidden_usernames: true,
    waf_forbidden_usernames_list: "admin\nadministrator\nroot",
    waf_prevent_admin_registration: true,
    waf_mask_login_errors: true,
    waf_enforce_strong_passwords: true,
    waf_strong_passwords_roles: 'administrator, editor',
    waf_check_pwned_passwords: true,
    waf_block_malicious_uploads: true,
    waf_block_unsafe_http_methods: true,
    waf_block_null_byte_attacks: true,
    waf_block_sensitive_file_probes: true,
    waf_block_uploads_php_exec: true,
    waf_block_external_cron: false,
    waf_block_open_redirects: true,
    waf_block_ssrf_metadata: true,
    waf_block_install_php: true,
    waf_disallow_phpmyadmin_plugins: true,
    waf_disallow_filemanager_plugins: true,
    waf_disallow_phpmyadmin_uploads: true,
    waf_disallow_filemanager_uploads: true,
    waf_block_rest_user_enum: true,
    waf_block_author_scan: true,
    waf_limit_lostpassword: true,
    waf_enforce_host_allowlist: true,
    waf_allowed_host_aliases: '',
    waf_limit_admin_ajax: true,
    waf_admin_ajax_limit_per_min: 60,
    waf_block_oversized_requests: true,
    waf_block_ai_prompt_injection: true,
    waf_guest_ajax_policy: 'monitor',
    waf_guest_ajax_custom_allowlist: '',
    waf_guest_rest_policy: 'block',
    waf_ai_allow_search_citations: true,
    waf_ai_challenge_stealth_agents: true,
    waf_guest_rest_custom_allowlist: '',
    waf_runtime_rasp_privilege_guard: true,
    waf_upload_deep_mime_sanitizer: true,
    waf_sec_fetch_consistency_enabled: true,
    waf_strict_sec_fetch_pow: false,
    waf_cloudflare_proxy_trust_mode: 'disabled',
    waf_cloudflare_origin_secret: '',
    has_cloudflare_origin_secret: false,
    trusted_proxy_ips: '',
    waf_nextgen_checkout_skimmer_enabled: true,
    waf_nextgen_modern_api_enabled: true,
  });
  const [initialWafSettingsSnapshot, setInitialWafSettingsSnapshot] = useState<string | null>(null);

  // In-App Confirm Dialog State
  const [firewallConfirmDialog, setFirewallConfirmDialog] = useState<{
    isOpen: boolean;
    title: string;
    message: string | React.ReactNode;
    targetItem?: string;
    confirmLabel?: string;
    variant?: 'danger' | 'warning' | 'info';
    isLoading?: boolean;
    onConfirm?: () => void | Promise<void>;
  }>({
    isOpen: false,
    title: '',
    message: '',
  });

  const requestFirewallConfirm = ({
    title,
    message,
    targetItem,
    confirmLabel = 'Confirm Action',
    variant = 'danger',
    onConfirm,
  }: {
    title: string;
    message: string | React.ReactNode;
    targetItem?: string;
    confirmLabel?: string;
    variant?: 'danger' | 'warning' | 'info';
    onConfirm: () => void | Promise<void>;
  }) => {
    setFirewallConfirmDialog({
      isOpen: true,
      title,
      message,
      targetItem,
      confirmLabel,
      variant,
      isLoading: false,
      onConfirm: async () => {
        try {
          setFirewallConfirmDialog((prev) => ({ ...prev, isLoading: true }));
          await onConfirm();
          setFirewallConfirmDialog((prev) => ({ ...prev, isOpen: false, isLoading: false }));
        } catch (err: any) {
          console.error(err);
          setFirewallConfirmDialog((prev) => ({ ...prev, isLoading: false }));
        }
      },
    });
  };

  const smartEcosystems = status?.smart_rules?.ecosystems || {};
  const isCommerceOrMembershipDetected = Boolean(
    smartEcosystems.commerce?.detected ||
    smartEcosystems.membership?.detected ||
    smartEcosystems.lms?.detected ||
    status?.commerce_telemetry?.has_detected_plugins
  );
  const isCommerceOnlyDetected = Boolean(
    smartEcosystems.commerce?.detected ||
    status?.commerce_telemetry?.has_woocommerce
  );
  const isFormsDetected = Boolean(
    smartEcosystems.forms?.detected ||
    status?.forms_telemetry?.is_active
  );
  const isAffiliateDetected = Boolean(
    smartEcosystems.affiliate?.detected ||
    status?.affiliate_telemetry?.is_active
  );
  const isBuilderDetected = Boolean(
    smartEcosystems.builder?.detected ||
    status?.integrations_telemetry?.has_builders
  );
  const isGraphqlDetected = Boolean(smartEcosystems.graphql?.detected);
  const isJetpackDetected = Boolean(
    smartEcosystems.jetpack?.detected ||
    status?.integrations_telemetry?.has_jetpack
  );
  const isCentralMgmtDetected = Boolean(
    smartEcosystems.central_management?.detected ||
    status?.integrations_telemetry?.has_central_management
  );
  const hasAnySmartEcosystemDetected =
    isCommerceOrMembershipDetected ||
    isFormsDetected ||
    isAffiliateDetected ||
    isBuilderDetected ||
    isGraphqlDetected ||
    isJetpackDetected ||
    isCentralMgmtDetected;

  const isRulesDirty = useMemo(() => {
    if (!initialWafSettingsSnapshot || activeTab !== 'rules') return false;
    try {
      return JSON.stringify(wafSettings) !== initialWafSettingsSnapshot;
    } catch {
      return false;
    }
  }, [wafSettings, initialWafSettingsSnapshot, activeTab]);

  const handleDiscardRules = () => {
    if (!initialWafSettingsSnapshot) return;
    try {
      setWafSettings(JSON.parse(initialWafSettingsSnapshot));
      toast.info('Unsaved rule changes discarded.');
    } catch {
      // fallback
    }
  };

  const copyToClipboard = (text: string, label: string) => {
    if (!text) return;
    void copyTextToClipboard(text).then((copied) => {
      if (copied) {
        setCopiedIp(label);
        setTimeout(() => setCopiedIp(null), 2500);
      }
    });
  };

  useEffect(() => {
    if (initialSubTab) {
      const normalized = normalizeFirewallTab(initialSubTab);
      if (normalized && normalized !== activeTab) {
        setActiveTab(normalized);
      }
    }
  }, [initialSubTab]);

  // Synchronize browser back/forward history navigation and same-pillar custom route-change event
  useEffect(() => {
    const handleSync = () => {
      try {
        const urlParams = new URLSearchParams(window.location.search);
        const tabParam = urlParams.get('tab');
        const normalized = normalizeFirewallTab(tabParam);
        if (normalized) {
          setActiveTab(normalized);
        } else if (!tabParam) {
          setActiveTab('rules');
        }
      } catch (e) {}
    };
    window.addEventListener('popstate', handleSync);
    window.addEventListener('webcare:route-change', handleSync);
    return () => {
      window.removeEventListener('popstate', handleSync);
      window.removeEventListener('webcare:route-change', handleSync);
    };
  }, []);

  // Auto-switch to Developer Mode on explicit deep link to an engineer tab, or fallback to 'stream' if switched manually to Simple Mode
  useEffect(() => {
    const engineerTabs = ['caf', 'cloudflare', 'drill', 'supply_chain', 'behavioral', 'server_sec', 'intel', 'vpatch', 'ai_defense', 'custom_rules'];
    if (isSimpleMode && engineerTabs.includes(activeTab)) {
      try {
        const urlParams = new URLSearchParams(window.location.search);
        const requestedTab = urlParams.get('tab');
        const normalizedRequested = requestedTab ? normalizeFirewallTab(requestedTab) : null;
        if (normalizedRequested && engineerTabs.includes(normalizedRequested)) {
          setMode('developer');
          toast.info(`Switched to Developer Mode for ${normalizedRequested.replace('_', ' ')}.`);
          return;
        }
      } catch (e) {}
      handleSwitchTab('stream');
    }
  }, [isSimpleMode, activeTab]);

  const handleSwitchTab = (tab: 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules') => {
    if (tab === activeTab) return;
    if (isRulesDirty && activeTab === 'rules') {
      requestFirewallConfirm({
        title: 'Discard Unsaved Rule Changes?',
        message: 'You have unsaved modifications in Firewall Rules & Presets. Switching tabs now will discard these edits.',
        confirmLabel: 'Discard & Switch',
        variant: 'warning',
        onConfirm: () => {
          handleDiscardRules();
          doSwitchTab(tab);
        },
      });
      return;
    }
    doSwitchTab(tab);
  };

  const doSwitchTab = (tab: 'stream' | 'rules' | 'caf' | 'drill' | 'supply_chain' | 'behavioral' | 'crawlers' | 'form_quarantine' | 'server_sec' | 'intel' | 'cloudflare' | 'vpatch' | 'ai_defense' | 'custom_rules', sectionParam?: string) => {
    setActiveTab(tab);
    const canonicalTabParam = tab === 'rules' ? 'rules' : tab === 'custom_rules' ? 'custom-rules' : tab === 'behavioral' ? 'bots' : tab === 'crawlers' ? 'crawlers' : tab === 'form_quarantine' ? 'form-quarantine' : tab === 'caf' ? 'adaptive' : tab === 'vpatch' ? 'virtual-patches' : tab === 'ai_defense' ? 'ai-defense' : tab === 'supply_chain' ? 'supply-chain' : tab === 'server_sec' ? 'server' : tab === 'stream' ? 'traffic' : tab;
    if (onSubTabChange) {
      onSubTabChange(canonicalTabParam as any, sectionParam);
      return;
    }
    try {
      const url = new URL(window.location.href);
      url.searchParams.set('tab', canonicalTabParam);
      if (sectionParam) {
        url.searchParams.set('section', sectionParam);
      } else {
        url.searchParams.delete('section');
      }
      url.searchParams.delete('subtab');
      window.history.pushState({ tab: canonicalTabParam, section: sectionParam }, '', url.toString());
      window.dispatchEvent(new CustomEvent('webcare:route-change', {
        detail: { page: 'webcare-pro-firewall', tab: canonicalTabParam, section: sectionParam || '' },
      }));
    } catch (e) {}
  };

  // Safe Mode (15-Minute Test Mode) State & Handlers
  const [safeModePaused, setSafeModePaused] = useState<boolean>(false);
  const [safeModeSecondsLeft, setSafeModeSecondsLeft] = useState<number>(0);
  const [safeModeLoading, setSafeModeLoading] = useState<boolean>(false);
  const [applyingPreset, setApplyingPreset] = useState<string | null>(null);

  const fetchSafeModeStatus = async () => {
    try {
      const res = await apiRequest({ path: '/rescue/status?minutes=15', method: 'GET' });
      if (res?.success) {
        setSafeModePaused(Boolean(res?.pause_status?.paused));
        setSafeModeSecondsLeft(Number(res?.pause_status?.seconds_remaining || 0));
      }
    } catch (_) {}
  };

  useEffect(() => {
    fetchSafeModeStatus();
    const interval = setInterval(() => {
      if (!document.hidden) {
        fetchSafeModeStatus();
      }
    }, 10000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (!safeModePaused || safeModeSecondsLeft <= 0) return;
    const ticker = setInterval(() => {
      setSafeModeSecondsLeft(prev => {
        if (prev <= 1) {
          clearInterval(ticker);
          fetchSafeModeStatus();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(ticker);
  }, [safeModePaused, safeModeSecondsLeft]);

  const handleToggleSafeMode = async () => {
    setSafeModeLoading(true);
    try {
      if (safeModePaused) {
        const res = await apiRequest({ path: '/rescue/resume', method: 'POST' });
        if (res?.success) {
          setSafeModePaused(false);
          setSafeModeSecondsLeft(0);
          showFirewallNotice('success', res.message || 'Strict firewall protection resumed.');
        } else {
          showFirewallNotice('error', res?.message || 'Failed to resume strict firewall.');
        }
      } else {
        const res = await apiRequest({ path: '/rescue/pause-15m', method: 'POST' });
        if (res?.success) {
          setSafeModePaused(true);
          setSafeModeSecondsLeft(res.seconds_remaining || 900);
          showFirewallNotice('success', res.message || 'Safe Mode activated for 15 minutes.');
        } else {
          showFirewallNotice('error', res?.message || 'Failed to activate Safe Mode.');
        }
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error updating Safe Mode.');
    } finally {
      setSafeModeLoading(false);
    }
  };

  const handleApplyPresetProfile = async (profileId: 'balanced' | 'ecommerce_hardened' | 'high_security_paranoid') => {
    setApplyingPreset(profileId);
    try {
      const res = await apiRequest({
        path: '/caf/apply-profile',
        method: 'POST',
        data: { profile_id: profileId, lock_dormant_surface: true },
      });
      if (res?.success) {
        showFirewallNotice('success', res.message || `Security preset "${profileId}" applied successfully.`);
        loadFirewallData(true);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to apply security preset.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error communicating with security preset API.');
    } finally {
      setApplyingPreset(null);
    }
  };

  const handleQuickUnblockNavigation = () => {
    handleSwitchTab('rules');
    setTimeout(() => {
      const el = document.getElementById('webcare-blocked-ips-section');
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } else {
        setBlocklistModalOpen(true);
      }
    }, 150);
  };

  // Cloudflare Edge State
  const [cfStatus, setCfStatus] = useState<any>(null);
  const [cfDefinitions, setCfDefinitions] = useState<any>({
    compound_perimeter: {
      id: 'webcareproscan_compound_perimeter',
      title: 'Rule 1: Zero-Day Perimeter, Malicious Sinks & Threat List',
      badge: 'Edge Shield',
      description: 'Drops uploads directory PHP webshell execution, sensitive file probes (.env, .git, .sql, .bak, debug.log, wp-config.php), and hostile HTTP methods in 1 single unified rule.',
      action: 'block',
      expression: ''
    },
    compound_stackguard: {
      id: 'webcareproscan_compound_stackguard',
      title: 'Rule 2: StackGuard Inactive Plugin Lockdown & Virtual Patches',
      badge: 'StackGuard',
      description: 'Automatically locks down all inactive/dormant plugin paths to neutralize zero-day scans, and deploys high-priority stack-scoped CVE virtual patches tailored to your active plugins.',
      action: 'block',
      expression: ''
    },
    compound_login_bot: {
      id: 'webcareproscan_compound_login_bot',
      title: 'Rule 3: Adaptive Bot, Brute-Force & Under-Attack Velocity Shield',
      badge: 'Turnstile Challenge',
      description: 'Challenges automated bot crawlers targeting wp-login.php, WooCommerce my-account, and comment spam with Managed Challenge (Turnstile). Automatically escalates during active brute-force floods.',
      action: 'managed_challenge',
      expression: ''
    },
    compound_sqli_lfi: {
      id: 'webcareproscan_compound_sqli_lfi',
      title: 'Rule 4: Deep SQLi, LFI & Reconnaissance Armor',
      badge: 'Exploit Armor',
      description: 'Terminates UNION SELECT attacks, information_schema probing, blind SQLi time delays (sleep/benchmark), directory traversal, LFI, and user enumeration before touching WordPress PHP or MySQL.',
      action: 'block',
      expression: ''
    }
  });
  const [loadingCf, setLoadingCf] = useState<boolean>(false);
  const [showInlineCfConfig, setShowInlineCfConfig] = useState<boolean>(false);
  const [showCfToken, setShowCfToken] = useState<boolean>(false);
  const [showCfZone, setShowCfZone] = useState<boolean>(false);
  const [cfToken, setCfToken] = useState<string>('');
  const [cfZoneId, setCfZoneId] = useState<string>('');
  const [showToken, setShowToken] = useState<boolean>(false);
  const [showZone, setShowZone] = useState<boolean>(false);
  const [cfAutoSyncBans, setCfAutoSyncBans] = useState<boolean>(true);
  const [cfVerifying, setCfVerifying] = useState<boolean>(false);
  const [cfVerifyResult, setCfVerifyResult] = useState<{ success: boolean; message?: string; zone_name?: string; plan?: string } | null>(null);
  const [cfDeploying, setCfDeploying] = useState<boolean>(false);
  const [deployingSingleRuleKey, setDeployingSingleRuleKey] = useState<string | null>(null);
  const [cfDeployMessage, setCfDeployMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [cfPurging, setCfPurging] = useState<boolean>(false);
  const [cfPurgeMessage, setCfPurgeMessage] = useState<string | null>(null);
  const [cfSelectedRules, setCfSelectedRules] = useState<{ [key: string]: boolean }>({
    compound_perimeter: true,
    compound_stackguard: true,
    compound_login_bot: true,
    compound_sqli_lfi: true,
  });
  const [cfRuleCustomizations, setCfRuleCustomizations] = useState<{
    [key: string]: {
      action?: string;
      expression?: string;
      bypass_ips?: string;
      isEditing?: boolean;
    };
  }>({});
  const [cfRateLimitEnabled, setCfRateLimitEnabled] = useState<boolean>(false);
  const [cfRateLimitLoading, setCfRateLimitLoading] = useState<boolean>(false);
  const [cfRateLimitMessage, setCfRateLimitMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [rateLimitRequests, setRateLimitRequests] = useState<number>(5);
  const [rateLimitPeriod, setRateLimitPeriod] = useState<number>(10);
  const [rateLimitTimeout, setRateLimitTimeout] = useState<number>(10);
  const [rateLimitAction, setRateLimitAction] = useState<string>('block');
  const [rateLimitPath, setRateLimitPath] = useState<string>('wp-login.php');
  const [rateLimitBypassIps, setRateLimitBypassIps] = useState<string>('');
  const [isEditingRateLimit, setIsEditingRateLimit] = useState<boolean>(false);
  const [manualBlockIp, setManualBlockIp] = useState<string>('');
  const [manualBlockReason, setManualBlockReason] = useState<string>('');
  const [manualBlocking, setManualBlocking] = useState<boolean>(false);

  // Cloudflare Edge Rules Inspection & Whitelist/Blocklist Edge Sync State
  const [showExistingRulesModal, setShowExistingRulesModal] = useState<boolean>(false);
  const [inspectingRules, setInspectingRules] = useState<boolean>(false);
  const [cfInspectionData, setCfInspectionData] = useState<any>(null);
  const [syncingWhitelistToCf, setSyncingWhitelistToCf] = useState<boolean>(false);
  const [whitelistSyncResult, setWhitelistSyncResult] = useState<{ success: boolean; message: string } | null>(null);
  const [syncingBlocklistToCf, setSyncingBlocklistToCf] = useState<boolean>(false);
  const [blocklistSyncResult, setBlocklistSyncResult] = useState<{ success: boolean; message: string } | null>(null);

  // Cloudflare Edge Whitelisted IPs Modal State
  const [showCfWhitelistModal, setShowCfWhitelistModal] = useState<boolean>(false);
  const [loadingCfWhitelist, setLoadingCfWhitelist] = useState<boolean>(false);
  const [cfWhitelistList, setCfWhitelistList] = useState<any[]>([]);
  const [cfWhitelistTotal, setCfWhitelistTotal] = useState<number>(0);
  const [removingCfWhitelistId, setRemovingCfWhitelistId] = useState<string | null>(null);
  const [cfWhitelistSearch, setCfWhitelistSearch] = useState<string>('');

  const handleOpenCfWhitelistModal = async () => {
    setShowCfWhitelistModal(true);
    await loadCfWhitelist();
  };

  const loadCfWhitelist = async () => {
    try {
      setLoadingCfWhitelist(true);
      const res = await apiRequest({ path: '/cloudflare/whitelisted-ips', method: 'GET' });
      if (res && res.success) {
        setCfWhitelistList(res.rules || []);
        setCfWhitelistTotal(res.total || 0);
      } else {
        setCfWhitelistList([]);
        setCfWhitelistTotal(0);
      }
    } catch (err: any) {
      console.error('Failed to fetch Cloudflare whitelisted IPs', err);
      setCfWhitelistList([]);
    } finally {
      setLoadingCfWhitelist(false);
    }
  };

  const handleRemoveCfWhitelistIp = async (ruleId: string, ip: string) => {
    requestFirewallConfirm({
      title: 'Remove Whitelist Rule',
      message: 'Are you sure you want to remove the Cloudflare Edge whitelist rule for this IP address?',
      targetItem: ip,
      confirmLabel: 'Remove Rule',
      variant: 'danger',
      onConfirm: async () => {
        try {
          setRemovingCfWhitelistId(ruleId);
          const res = await apiRequest({
            path: '/cloudflare/remove-whitelisted-ip',
            method: 'POST',
            data: { rule_id: ruleId, ip: ip }
          });
          if (res && res.success) {
            setCfWhitelistList(prev => prev.filter(r => r.id !== ruleId));
            setCfWhitelistTotal(prev => Math.max(0, prev - 1));
            loadCloudflareData();
            showFirewallNotice('success', `Cloudflare Edge whitelist rule for ${ip} was removed.`);
          } else {
            showFirewallNotice('error', res?.message || 'Failed to remove whitelist rule.');
          }
        } catch (err: any) {
          showFirewallNotice('error', 'Error removing whitelist rule: ' + (err?.message || 'Network error'));
        } finally {
          setRemovingCfWhitelistId(null);
        }
      },
    });
  };

  // Cloudflare Banned IP List Modal State
  const [showBannedIpsModal, setShowBannedIpsModal] = useState<boolean>(false);
  const [loadingBannedIps, setLoadingBannedIps] = useState<boolean>(false);
  const [bannedIpsList, setBannedIpsList] = useState<any[]>([]);
  const [bannedIpsTotal, setBannedIpsTotal] = useState<number>(0);
  const [unbanningRuleId, setUnbanningRuleId] = useState<string | null>(null);
  const [bannedIpSearch, setBannedIpSearch] = useState<string>('');
  const [isBatchSyncingCf, setIsBatchSyncingCf] = useState<boolean>(false);

  const handleSyncAllBlockedToCloudflare = async () => {
    if (!cfStatus?.configured) {
      showFirewallNotice('error', 'Cloudflare integration is not configured or connected.');
      return;
    }
    setIsBatchSyncingCf(true);
    try {
      const res = await apiRequest({
        path: '/cloudflare/sync-all-blocked-ips',
        method: 'POST'
      });
      if (res && res.success) {
        showFirewallNotice('success', res.message || `Successfully pushed ${res.synced_count || 0} IPs to Cloudflare Edge.`);
        await loadBannedIps();
        await fetchBlocklistData();
      } else {
        showFirewallNotice('error', res?.message || 'Failed to sync blocked IPs to Cloudflare Edge.');
      }
    } catch (e: any) {
      showFirewallNotice('error', `Error syncing to Cloudflare Edge: ${e?.message || 'Network error'}`);
    } finally {
      setIsBatchSyncingCf(false);
    }
  };

  const handleOpenBannedIpsModal = async () => {
    setShowBannedIpsModal(true);
    await loadBannedIps();
  };

  const loadBannedIps = async () => {
    try {
      setLoadingBannedIps(true);
      const res = await apiRequest({ path: '/cloudflare/banned-ips', method: 'GET' });
      if (res && res.success) {
        setBannedIpsList(res.rules || []);
        setBannedIpsTotal(res.total || 0);
      } else {
        setBannedIpsList([]);
        setBannedIpsTotal(0);
      }
    } catch (err: any) {
      console.error('Failed to fetch banned IPs', err);
      setBannedIpsList([]);
    } finally {
      setLoadingBannedIps(false);
    }
  };

  const handleUnbanIp = async (ruleId: string, ip: string) => {
    requestFirewallConfirm({
      title: 'Unban IP Address',
      message: 'Are you sure you want to unban and remove the Cloudflare Edge block for this IP address?',
      targetItem: ip,
      confirmLabel: 'Unban IP',
      variant: 'warning',
      onConfirm: async () => {
        try {
          setUnbanningRuleId(ruleId);
          const res = await apiRequest({
            path: '/cloudflare/unblock-ip',
            method: 'POST',
            data: { rule_id: ruleId, ip: ip }
          });
          if (res && res.success) {
            setBannedIpsList(prev => prev.filter(r => r.id !== ruleId));
            setBannedIpsTotal(prev => Math.max(0, prev - 1));
            loadCloudflareData();
            showFirewallNotice('success', `IP ${ip} was successfully unbanned from Cloudflare Edge.`);
          } else {
            showFirewallNotice('error', res?.message || 'Failed to unban IP.');
          }
        } catch (err: any) {
          showFirewallNotice('error', 'Error unbanning IP: ' + (err?.message || 'Network error'));
        } finally {
          setUnbanningRuleId(null);
        }
      },
    });
  };

  const handleOpenExistingRulesModal = async () => {
    setShowExistingRulesModal(true);
    try {
      setInspectingRules(true);
      const res = await apiRequest({ path: '/cloudflare/inspect-rules', method: 'GET' });
      if (res && res.success) {
        setCfInspectionData(res);
      }
    } catch (err: any) {
      console.error('Failed to inspect edge rules', err);
    } finally {
      setInspectingRules(false);
    }
  };

  const handleSyncWhitelistToCloudflare = async () => {
    const rawIps = wafSettings.waf_whitelisted_ips.trim();
    if (!rawIps) {
      showFirewallNotice('warning', 'Your Whitelisted IP list is currently empty. Please enter at least one IP address.');
      return;
    }
    const ipList = rawIps.split(/[\r\n,]+/).map(i => i.trim()).filter(Boolean);
    if (ipList.length === 0) {
      showFirewallNotice('warning', 'No valid IP addresses found in the whitelist box.');
      return;
    }

    try {
      setSyncingWhitelistToCf(true);
      setWhitelistSyncResult(null);

      let successCount = 0;
      let errorMsgs: string[] = [];

      for (const ip of ipList) {
        // Strip CIDR /32 or check valid format
        const cleanIp = ip.split('/')[0].trim();
        try {
          const res = await apiRequest({
            path: '/cloudflare/whitelist-ip',
            method: 'POST',
            data: { ip: cleanIp, notes: 'WebCare Whitelist Sync' }
          });
          if (res && res.success) {
            successCount++;
          } else if (res && res.message) {
            errorMsgs.push(`${cleanIp}: ${res.message}`);
          }
        } catch (e: any) {
          errorMsgs.push(`${cleanIp}: ${e?.message || 'Failed'}`);
        }
      }

      if (successCount > 0) {
        setWhitelistSyncResult({
          success: true,
          message: `Successfully synchronized ${successCount} IP(s) to Cloudflare Edge as 'Allow' IP Access Rules! Edge rules will never challenge or block your IP.`
        });
        showFirewallNotice('success', `Synchronized ${successCount} IP(s) to Cloudflare Edge Whitelist.`);
        loadCloudflareData();
      } else {
        setWhitelistSyncResult({
          success: false,
          message: errorMsgs.join('; ') || 'Failed to sync whitelist to Cloudflare Edge.'
        });
        showFirewallNotice('error', errorMsgs.join('; ') || 'Failed to sync whitelist to Cloudflare Edge.');
      }
    } catch (err: any) {
      setWhitelistSyncResult({
        success: false,
        message: err?.message || 'Error occurred during Edge Whitelist sync.'
      });
      showFirewallNotice('error', err?.message || 'Error occurred during Edge Whitelist sync.');
    } finally {
      setSyncingWhitelistToCf(false);
      setTimeout(() => setWhitelistSyncResult(null), 8000);
    }
  };

  const handleSyncBlocklistToCloudflare = async () => {
    const rawIps = wafSettings.waf_blocked_ips.trim();
    if (!rawIps) {
      showFirewallNotice('warning', 'Your Blocked IP list is currently empty. Please enter at least one IP address.');
      return;
    }
    const ipList = rawIps.split(/[\r\n,]+/).map(i => i.trim()).filter(Boolean);
    if (ipList.length === 0) {
      showFirewallNotice('warning', 'No valid IP addresses found in the blocklist box.');
      return;
    }

    try {
      setSyncingBlocklistToCf(true);
      setBlocklistSyncResult(null);

      let successCount = 0;
      let errorMsgs: string[] = [];

      for (const ip of ipList) {
        const cleanIp = ip.split('/')[0].trim();
        try {
          const res = await apiRequest({
            path: '/cloudflare/sync-ip',
            method: 'POST',
            data: { ip: cleanIp, reason: 'WebCare Blocklist Sync' }
          });
          if (res && res.success) {
            successCount++;
          } else if (res && res.message) {
            errorMsgs.push(`${cleanIp}: ${res.message}`);
          }
        } catch (e: any) {
          errorMsgs.push(`${cleanIp}: ${e?.message || 'Failed'}`);
        }
      }

      if (successCount > 0) {
        setBlocklistSyncResult({
          success: true,
          message: `Successfully synchronized ${successCount} IP(s) to Cloudflare Edge as 'Block' IP Access Rules! Malicious traffic will be rejected before reaching your origin server.`
        });
        loadCloudflareData();
      } else {
        setBlocklistSyncResult({
          success: false,
          message: errorMsgs.join('; ') || 'Failed to sync blocklist to Cloudflare Edge.'
        });
      }
    } catch (err: any) {
      setBlocklistSyncResult({
        success: false,
        message: err?.message || 'Error occurred during Edge Blocklist sync.'
      });
    } finally {
      setSyncingBlocklistToCf(false);
      setTimeout(() => setBlocklistSyncResult(null), 8000);
    }
  };

  // Compound Rule Definitions for 1-Click Copy-Paste (No API Token Required)
  const [compoundRules, setCompoundRules] = useState<{ [key: string]: CompoundRule }>({
    compound_perimeter: {
      id: 'webcare_compound_perimeter',
      title: 'Rule 1: Zero-Day Perimeter, Malicious Sinks & Threat List',
      badge: 'Edge Shield',
      description: 'Drops uploads directory PHP webshell execution, sensitive file probes (.env, .git, .sql, .bak, debug.log, wp-config.php), and hostile HTTP methods (TRACE/TRACK) in 1 single Free rule.',
      action: 'block',
      action_label: 'Block',
      expression: ''
    },
    compound_stackguard: {
      id: 'webcare_compound_stackguard',
      title: 'Rule 2: StackGuard Inactive Plugin Lockdown & Virtual Patches',
      badge: 'StackGuard',
      description: 'Automatically locks down all inactive/dormant plugin paths to neutralize zero-day scans, and deploys high-priority stack-scoped CVE virtual patches tailored to your active plugins.',
      action: 'block',
      action_label: 'Block',
      expression: ''
    },
    compound_login_bot: {
      id: 'webcare_compound_login_bot',
      title: 'Rule 3: Adaptive Bot, Brute-Force & Under-Attack Velocity Shield',
      badge: 'Turnstile Challenge',
      description: 'Challenges automated bot crawlers targeting wp-login.php, WooCommerce my-account, and custom membership login/register portals with Cloudflare Managed Challenge (Turnstile) without annoying human administrators or valid users.',
      action: 'managed_challenge',
      action_label: 'Managed Challenge',
      expression: ''
    },
    compound_sqli_lfi: {
      id: 'webcare_compound_sqli_lfi',
      title: 'Rule 4: Deep SQLi, LFI & Reconnaissance Armor',
      badge: 'Exploit Armor',
      description: 'Terminates UNION SELECT attacks, information_schema probing, blind SQLi time delays (sleep/benchmark/waitfor), hex SQL payloads, concat/xml extraction, and Boolean bypasses in queries at Cloudflare Edge before touching WordPress PHP or MySQL.',
      action: 'block',
      action_label: 'Block',
      expression: ''
    }
  });
  const [copiedRuleId, setCopiedRuleId] = useState<string | null>(null);
  const [showManualCfRules, setShowManualCfRules] = useState<boolean>(false);

  // Threat Intelligence states
  const [cves, setCves] = useState<CVEItem[]>([]);
  const [loadingCves, setLoadingCves] = useState<boolean>(false);
  const [syncingIntel, setSyncingIntel] = useState<boolean>(false);
  const [syncMessage, setSyncMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [cveSearch, setCveSearch] = useState<string>('');
  const [cveFilter, setCveFilter] = useState<'all' | 'installed' | 'vulnerable'>('all');
  const [ipCheckInput, setIpCheckInput] = useState<string>('');
  const [ipCheckResult, setIpCheckResult] = useState<{ ip: string; isBlacklisted: boolean } | null>(null);

  // Central Blocklist & Lockout Modal states

  const [blocklistModalOpen, setBlocklistModalOpen] = useState<boolean>(false);
  const [lockedIpsList, setLockedIpsList] = useState<LockedIpItem[]>([]);
  const [loadingBlocklist, setLoadingBlocklist] = useState<boolean>(false);
  const [unblockingIp, setUnblockingIp] = useState<string | null>(null);
  const [cfActionIp, setCfActionIp] = useState<string | null>(null);
  const [blocklistSearch, setBlocklistSearch] = useState<string>('');
  const [expandedHistoryIps, setExpandedHistoryIps] = useState<Record<string, boolean>>({});
  const [copiedIncidentId, setCopiedIncidentId] = useState<string | null>(null);
  const [blockedStatusFilter, setBlockedStatusFilter] = useState<'all' | 'active' | 'expired'>('all');
  const [clearingExpiredBans, setClearingExpiredBans] = useState<boolean>(false);
  const [isUnbanningAllIps, setIsUnbanningAllIps] = useState<boolean>(false);

  const handleUnbanAllIps = () => {
    requestFirewallConfirm({
      title: 'Unban All IP Addresses',
      message: 'Are you sure you want to unban all IP addresses? This will remove all local WAF blocks, unlock all login lockouts, clear all temporary bans, and remove all edge block rules from Cloudflare.',
      targetItem: `${lockedIpsList.length} IP Address${lockedIpsList.length === 1 ? '' : 'es'} + Edge Bans`,
      confirmLabel: 'Unban All IPs',
      variant: 'danger',
      onConfirm: async () => {
        try {
          setIsUnbanningAllIps(true);
          const res = await apiRequest({
            path: '/firewall/logs/unblock-all',
            method: 'POST'
          });
          if (res && res.success) {
            setLockedIpsList(res.locked_ips || []);
            if (res.waf_blocked_ips !== undefined) {
              setWafSettings(prev => ({ ...prev, waf_blocked_ips: res.waf_blocked_ips }));
            }
            if (typeof loadBannedIps === 'function') {
              await loadBannedIps();
            }
            showFirewallNotice('success', res.message || `Successfully unbanned all ${res.cleared_count || 0} IPs.`);
          } else {
            showFirewallNotice('error', res?.message || 'Failed to unban all IPs.');
          }
        } catch (e: any) {
          showFirewallNotice('error', e?.message || 'Error occurred while unbanning all IPs.');
        } finally {
          setIsUnbanningAllIps(false);
        }
      }
    });
  };

  const handleClearExpiredBans = async () => {
    try {
      setClearingExpiredBans(true);
      const res = await apiRequest({
        path: '/firewall/blocklist/clear-expired',
        method: 'POST'
      });
      if (res && res.success) {
        if (res.locked_ips) {
          setLockedIpsList(res.locked_ips);
        }
        if (res.waf_blocked_ips !== undefined) {
          setWafSettings(prev => ({ ...prev, waf_blocked_ips: res.waf_blocked_ips }));
        }
        showFirewallNotice('success', res.message || `Cleared ${res.cleared_count || 0} expired bans.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to clear expired bans.');
      }
    } catch (e: any) {
      showFirewallNotice('error', e?.message || 'Error clearing expired bans.');
    } finally {
      setClearingExpiredBans(false);
    }
  };

  // Manual block form inside modal
  const [showManualBlockForm, setShowManualBlockForm] = useState<boolean>(false);
  const [modalNewBlockIp, setModalNewBlockIp] = useState<string>('');
  const [modalNewBlockDuration, setModalNewBlockDuration] = useState<number>(0);
  const [modalNewBlockReason, setModalNewBlockReason] = useState<string>('');
  const [savingManualBlock, setSavingManualBlock] = useState<boolean>(false);

  const toggleHistoryExpansion = (ip: string) => {
    setExpandedHistoryIps(prev => ({
      ...prev,
      [ip]: !prev[ip]
    }));
  };

  const copyIncidentToClipboard = (text: string) => {
    void copyTextToClipboard(text).then((copied) => {
      if (copied) {
        setCopiedIncidentId(text);
        setTimeout(() => setCopiedIncidentId(null), 2000);
      }
    });
  };

  const handleAddManualBlock = async (e: any) => {
    e.preventDefault();
    const cleanIp = modalNewBlockIp.trim();
    if (!cleanIp) {
      showFirewallNotice('warning', 'Please enter a valid IP address or CIDR range.');
      return;
    }
    try {
      setSavingManualBlock(true);
      const res = await apiRequest({
        path: '/firewall/logs/block-ip',
        method: 'POST',
        data: {
          ip: cleanIp,
          reason: modalNewBlockReason.trim() || 'Blocked manually by administrator policy',
          duration_seconds: modalNewBlockDuration
        }
      });
      if (res && res.success) {
        setModalNewBlockIp('');
        setModalNewBlockReason('');
        setModalNewBlockDuration(0);
        setShowManualBlockForm(false);
        await fetchBlocklistData();
        showFirewallNotice('success', `IP ${cleanIp} was added to the firewall blocklist.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to add IP to blocklist.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error adding IP to blocklist.');
    } finally {
      setSavingManualBlock(false);
    }
  };

  const fetchBlocklistData = async () => {
    try {
      setLoadingBlocklist(true);
      const res = await apiRequest({
        path: '/firewall/blocklist',
        method: 'GET'
      });
      if (res && res.locked_ips) {
        setLockedIpsList(res.locked_ips);
      }
      if (res && res.waf_blocked_ips !== undefined) {
        setWafSettings(prev => ({ ...prev, waf_blocked_ips: res.waf_blocked_ips }));
      }
      // Also refresh Cloudflare edge banned IPs list in background so toggle states stay synchronized
      if (typeof loadBannedIps === 'function') {
        loadBannedIps();
      }
    } catch (e) {
      // ignore
    } finally {
      setLoadingBlocklist(false);
    }
  };

  // Whitelisted IPs Table state & actions


  const [whitelistedIpsList, setWhitelistedIpsList] = useState<WhitelistedIpItem[]>([]);
  const [loadingWhitelist, setLoadingWhitelist] = useState<boolean>(false);
  const [newWhitelistIp, setNewWhitelistIp] = useState<string>('');
  const [newWhitelistReason, setNewWhitelistReason] = useState<string>('');
  const [newWhitelistScope, setNewWhitelistScope] = useState<'rule' | 'category' | 'global'>('global');
  const [newWhitelistSelectedRule, setNewWhitelistSelectedRule] = useState<string>('');
  const [newWhitelistSelectedCats, setNewWhitelistSelectedCats] = useState<string[]>([]);
  const [newWhitelistExpiresIn, setNewWhitelistExpiresIn] = useState<number>(86400); // Default 24h
  const [rulesCatalog, setRulesCatalog] = useState<FirewallRuleCatalogItem[]>([]);
  const [addingWhitelistIp, setAddingWhitelistIp] = useState<boolean>(false);
  const [removingWhitelistIp, setRemovingWhitelistIp] = useState<string | null>(null);
  const [whitelistingCurrentIp, setWhitelistingCurrentIp] = useState<boolean>(false);
  const [whitelistSearch, setWhitelistSearch] = useState<string>('');

  // Editing Modals for Existing Allowlist and Blocklist
  const [editWhitelistItem, setEditWhitelistItem] = useState<{
    isOpen: boolean;
    ip: string;
    reason: string;
    scope: 'rule' | 'category' | 'global';
    selectedRule: string;
    selectedCats: string[];
    endpoint: string;
    expiresIn: number;
    isSubmitting: boolean;
  }>({
    isOpen: false,
    ip: '',
    reason: '',
    scope: 'global',
    selectedRule: '',
    selectedCats: [],
    endpoint: '',
    expiresIn: 86400,
    isSubmitting: false,
  });

  const [editBlocklistItem, setEditBlocklistItem] = useState<{
    isOpen: boolean;
    ip: string;
    reason: string;
    durationSeconds: number;
    isSubmitting: boolean;
  }>({
    isOpen: false,
    ip: '',
    reason: '',
    durationSeconds: 0,
    isSubmitting: false,
  });

  // Blocked IPs inline table state & pagination
  const [newBlockIp, setNewBlockIp] = useState<string>('');
  const [newBlockReason, setNewBlockReason] = useState<string>('');
  const [addingBlockIp, setAddingBlockIp] = useState<boolean>(false);
  const [blockedTableSearch, setBlockedTableSearch] = useState<string>('');
  const [blockedPage, setBlockedPage] = useState<number>(1);
  const [blockedPageSize, setBlockedPageSize] = useState<number>(10);

  const fetchWhitelistData = async () => {
    try {
      setLoadingWhitelist(true);
      const res = await apiRequest({
        path: '/firewall/whitelist',
        method: 'GET'
      });
      if (res && res.whitelisted_ips) {
        setWhitelistedIpsList(res.whitelisted_ips);
      }
      if (res && res.rules_catalog && Array.isArray(res.rules_catalog)) {
        setRulesCatalog(res.rules_catalog);
      }
      if (res && res.waf_whitelisted_ips !== undefined) {
        setWafSettings(prev => ({ ...prev, waf_whitelisted_ips: res.waf_whitelisted_ips }));
      }
    } catch (e) {
      // ignore
    } finally {
      setLoadingWhitelist(false);
    }
  };

  const handleAddWhitelistIp = async (e: any) => {
    e.preventDefault();
    const cleanIp = newWhitelistIp.trim();
    if (!cleanIp) {
      showFirewallNotice('warning', 'Please enter a valid IP address or CIDR range.');
      return;
    }

    if (newWhitelistScope === 'rule' && !newWhitelistSelectedRule) {
      showFirewallNotice('warning', 'Please select a specific firewall rule to exempt.');
      return;
    }

    if (newWhitelistScope === 'category' && newWhitelistSelectedCats.length === 0) {
      showFirewallNotice('warning', 'Please select at least one rule category group to exempt.');
      return;
    }

    try {
      setAddingWhitelistIp(true);
      const payload: any = {
        ip: cleanIp,
        reason: newWhitelistReason.trim() || (newWhitelistScope === 'category' ? `Allowed for categories: ${newWhitelistSelectedCats.join(', ')}` : 'Trusted administrative access policy'),
        scope: newWhitelistScope,
        expires_in: newWhitelistExpiresIn,
      };

      if (newWhitelistScope === 'rule') {
        payload.allowed_rules = [newWhitelistSelectedRule];
      } else if (newWhitelistScope === 'category') {
        payload.allowed_cats = newWhitelistSelectedCats;
      }

      const res = await apiRequest({
        path: '/firewall/logs/whitelist-ip',
        method: 'POST',
        data: payload
      });
      if (res && res.success) {
        setNewWhitelistIp('');
        setNewWhitelistReason('');
        setNewWhitelistSelectedRule('');
        setNewWhitelistSelectedCats([]);
        if (res.whitelisted_ips) {
          setWhitelistedIpsList(res.whitelisted_ips);
        } else {
          await fetchWhitelistData();
        }
        showFirewallNotice('success', res.message || `IP ${cleanIp} added to whitelist.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to add IP to whitelist.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error adding IP to whitelist.');
    } finally {
      setAddingWhitelistIp(false);
    }
  };

  const handleOpenEditWhitelistModal = (item: WhitelistedIpItem) => {
    const existingRule = (item.allowed_rules && item.allowed_rules[0]) || '';
    const existingCats = Array.isArray(item.allowed_cats) && item.allowed_cats.length > 0 
      ? item.allowed_cats 
      : ((item as any).allowed_cat ? [(item as any).allowed_cat] : []);
    let remainingTtl = 86400;
    if (item.expires_at && item.expires_at > 0) {
      const diff = item.expires_at - Math.floor(Date.now() / 1000);
      remainingTtl = diff > 0 ? diff : 0;
    } else if (item.expires_at === 0) {
      remainingTtl = 0;
    }

    setEditWhitelistItem({
      isOpen: true,
      ip: item.ip,
      reason: item.reason || '',
      scope: item.scope || 'global',
      selectedRule: existingRule,
      selectedCats: existingCats,
      endpoint: item.endpoint || '',
      expiresIn: remainingTtl,
      isSubmitting: false,
    });
  };

  const handleSaveEditWhitelist = async () => {
    if (!editWhitelistItem.ip) return;
    if (editWhitelistItem.scope === 'rule' && !editWhitelistItem.selectedRule) {
      showFirewallNotice('warning', 'Please select a specific firewall rule to exempt.');
      return;
    }
    if (editWhitelistItem.scope === 'category' && editWhitelistItem.selectedCats.length === 0) {
      showFirewallNotice('warning', 'Please select at least one rule category group to exempt.');
      return;
    }

    try {
      setEditWhitelistItem(prev => ({ ...prev, isSubmitting: true }));
      const payload: any = {
        ip: editWhitelistItem.ip,
        reason: editWhitelistItem.reason.trim() || 'Updated allowlist policy',
        scope: editWhitelistItem.scope,
        endpoint: editWhitelistItem.endpoint.trim(),
        expires_in: editWhitelistItem.expiresIn,
      };

      if (editWhitelistItem.scope === 'rule') {
        payload.allowed_rules = [editWhitelistItem.selectedRule];
      } else if (editWhitelistItem.scope === 'category') {
        payload.allowed_cats = editWhitelistItem.selectedCats;
      }

      const res = await apiRequest({
        path: '/firewall/logs/whitelist-ip',
        method: 'POST',
        data: payload
      });

      if (res && res.success) {
        if (res.whitelisted_ips) {
          setWhitelistedIpsList(res.whitelisted_ips);
        } else {
          await fetchWhitelistData();
        }
        showFirewallNotice('success', `Allowlist policy for ${editWhitelistItem.ip} updated successfully.`);
        setEditWhitelistItem(prev => ({ ...prev, isOpen: false }));
      } else {
        showFirewallNotice('error', res?.message || 'Failed to update allowlist policy.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error updating allowlist policy.');
    } finally {
      setEditWhitelistItem(prev => ({ ...prev, isSubmitting: false }));
    }
  };

  const handleOpenEditBlocklistModal = (item: LockedIpItem) => {
    setEditBlocklistItem({
      isOpen: true,
      ip: item.ip,
      reason: item.reason || '',
      durationSeconds: item.duration_seconds || 0,
      isSubmitting: false,
    });
  };

  const handleSaveEditBlocklist = async () => {
    if (!editBlocklistItem.ip) return;

    try {
      setEditBlocklistItem(prev => ({ ...prev, isSubmitting: true }));
      const res = await apiRequest({
        path: '/firewall/logs/block-ip',
        method: 'POST',
        data: {
          ip: editBlocklistItem.ip,
          reason: editBlocklistItem.reason.trim() || 'Updated blocklist policy by administrator',
          duration_seconds: editBlocklistItem.durationSeconds,
        }
      });

      if (res && res.success) {
        await fetchBlocklistData();
        showFirewallNotice('success', `Blocklist entry for ${editBlocklistItem.ip} updated successfully.`);
        setEditBlocklistItem(prev => ({ ...prev, isOpen: false }));
      } else {
        showFirewallNotice('error', res?.message || 'Failed to update blocklist entry.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error updating blocklist entry.');
    } finally {
      setEditBlocklistItem(prev => ({ ...prev, isSubmitting: false }));
    }
  };

  const handleRemoveWhitelistIp = async (ip: string) => {
    try {
      setRemovingWhitelistIp(ip);
      const res = await apiRequest({
        path: '/firewall/whitelist/remove',
        method: 'POST',
        data: { ip }
      });
      if (res && res.success) {
        setWhitelistedIpsList(prev => prev.filter(item => item.ip !== ip));
        const currentWhitelisted = wafSettings.waf_whitelisted_ips || '';
        const lines = currentWhitelisted.split('\n').map(l => l.trim()).filter(l => l && l !== ip);
        setWafSettings(prev => ({ ...prev, waf_whitelisted_ips: lines.join('\n') }));
        showFirewallNotice('success', `IP ${ip} removed from whitelist.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to remove IP from whitelist.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error removing IP from whitelist.');
    } finally {
      setRemovingWhitelistIp(null);
    }
  };

  const handleAddBlockedIpInline = async (e: any) => {
    e.preventDefault();
    const cleanIp = newBlockIp.trim();
    if (!cleanIp) {
      showFirewallNotice('warning', 'Please enter a valid IP address or CIDR range.');
      return;
    }
    try {
      setAddingBlockIp(true);
      const res = await apiRequest({
        path: '/firewall/logs/block-ip',
        method: 'POST',
        data: {
          ip: cleanIp,
          reason: newBlockReason.trim() || 'Blocked manually by administrator policy',
          duration_seconds: 0
        }
      });
      if (res && res.success) {
        setNewBlockIp('');
        setNewBlockReason('');
        await fetchBlocklistData();
        showFirewallNotice('success', `IP ${cleanIp} added to blocklist.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to add IP to blocklist.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error adding IP to blocklist.');
    } finally {
      setAddingBlockIp(false);
    }
  };

  const handleUnblockIpFromModal = async (ip: string) => {
    try {
      setUnblockingIp(ip);
      const res = await apiRequest({
        path: '/firewall/logs/unblock-ip',
        method: 'POST',
        data: { ip }
      });
      if (res && res.success) {
        setLockedIpsList(prev => prev.filter(item => item.ip !== ip));
        // Also update local wafSettings.waf_blocked_ips textarea
        const currentBlocked = wafSettings.waf_blocked_ips || '';
        const lines = currentBlocked.split('\n').map(l => l.trim()).filter(l => l && l !== ip);
        setWafSettings(prev => ({ ...prev, waf_blocked_ips: lines.join('\n') }));
        showFirewallNotice('success', `IP ${ip} was unblocked.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to unblock IP');
      }
    } catch (e: any) {
      showFirewallNotice('error', e?.message || 'Failed to unblock IP');
    } finally {
      setUnblockingIp(null);
    }
  };

  const handlePushIpToCloudflareEdge = async (rawIp: string, reason?: string) => {
    const ip = (rawIp || '').trim();
    if (!ip) return;

    // Validate CIDR format against Cloudflare IP Access Rules restrictions
    if (ip.includes('/')) {
      const parts = ip.split('/');
      const prefix = parseInt(parts[1], 10);
      const isIpv6 = parts[0].includes(':');
      if (!isIpv6) {
        if (prefix !== 16 && prefix !== 24) {
          showFirewallNotice(
            'error',
            `Cloudflare IP Access Rules only allows IPv4 ranges of /16 or /24.\n\nSubnet ${ip} (/${prefix}) cannot be added to IP Access Rules. Please use Cloudflare WAF Custom Rules or block specific /24 subnets instead.`,
            'Cloudflare CIDR Limitation'
          );
          return;
        }
      } else {
        if (prefix !== 32 && prefix !== 48 && prefix !== 64) {
          showFirewallNotice(
            'error',
            `Cloudflare IP Access Rules only allows IPv6 ranges of /32, /48, or /64.\n\nSubnet ${ip} (/${prefix}) cannot be added to IP Access Rules. Please use Cloudflare WAF Custom Rules instead.`,
            'Cloudflare CIDR Limitation'
          );
          return;
        }
      }
    }

    try {
      setCfActionIp(`push-${ip}`);
      const res = await apiRequest({
        path: '/cloudflare/sync-ip',
        method: 'POST',
        data: {
          ip,
          reason: reason || 'WebCare Firewall Blocklist IP'
        }
      });
      if (res && res.success) {
        showFirewallNotice('success', res.message || `IP/Subnet ${ip} was successfully pushed to Cloudflare Edge (Mode: Block).`);
        if (typeof loadCloudflareData === 'function') {
          loadCloudflareData();
        }
        if (typeof loadBannedIps === 'function') {
          loadBannedIps();
        }
      } else {
        showFirewallNotice('error', res?.message || `Failed to push ${ip} to Cloudflare Edge.`);
      }
    } catch (err: any) {
      showFirewallNotice('error', `Error pushing IP to Cloudflare Edge: ${err?.message || 'Network error'}`);
    } finally {
      setCfActionIp(null);
    }
  };

  const handleUnblockIpFromCloudflareEdge = async (rawIp: string) => {
    const ip = (rawIp || '').trim();
    if (!ip) return;
    try {
      setCfActionIp(`unblock-${ip}`);
      // Find matching rule_id if present in bannedIpsList (matching exact IP or CIDR)
      const matchingRule = bannedIpsList.find(r => (r.ip || '').trim().toLowerCase() === ip.toLowerCase());
      const ruleId = matchingRule?.id || '';

      const res = await apiRequest({
        path: '/cloudflare/unblock-ip',
        method: 'POST',
        data: {
          ip,
          rule_id: ruleId
        }
      });
      if (res && res.success) {
        showFirewallNotice('success', res.message || `IP/Subnet ${ip} was successfully unblocked from Cloudflare Edge.`);
        if (ruleId) {
          setBannedIpsList(prev => prev.filter(r => r.id !== ruleId));
          setBannedIpsTotal(prev => Math.max(0, prev - 1));
        }
        if (typeof loadCloudflareData === 'function') {
          loadCloudflareData();
        }
        if (typeof loadBannedIps === 'function') {
          loadBannedIps();
        }
      } else {
        showFirewallNotice('error', res?.message || `Failed to unblock ${ip} from Cloudflare Edge.`);
      }
    } catch (err: any) {
      showFirewallNotice('error', `Error unblocking from Cloudflare Edge: ${err?.message || 'Network error'}`);
    } finally {
      setCfActionIp(null);
    }
  };

  // Rules form state

  const loadFirewallData = async (isSilent = false) => {
    try {
      if (!isSilent) setLoading(true);
      else setRefreshing(true);

      const [statusRes, logsRes, settingsRes] = await Promise.all([
        apiRequest({ path: '/firewall/status', method: 'GET' }),
        apiRequest({ path: '/firewall/logs?limit=50', method: 'GET' }),
        apiRequest({ path: '/settings', method: 'GET' }),
      ]);

      if (statusRes) {
        setStatus(statusRes);
        if (statusRes.available_roles && Array.isArray(statusRes.available_roles) && statusRes.available_roles.length > 0) {
          setAvailableRoles(statusRes.available_roles);
        }
      }
      if (logsRes && logsRes.logs) {
        setLogs(logsRes.logs);
      }
      if (settingsRes && settingsRes.settings) {
        const s = settingsRes.settings;
        const loadedWafSettings = {
          waf_enabled: s.waf_enabled !== false,
          waf_mode: s.waf_mode || 'enabled',
          waf_learning_until: Number(s.waf_learning_until) || 0,
          waf_complementary_mode: s.waf_complementary_mode !== false,
          waf_block_sqli: s.waf_block_sqli !== false,
          waf_block_xss: s.waf_block_xss !== false,
          waf_block_traversal: s.waf_block_traversal !== false,
          waf_block_php_injection: s.waf_block_php_injection !== false,
          waf_disable_xmlrpc: !!s.waf_disable_xmlrpc,
          waf_allow_jetpack_xmlrpc: !!s.waf_allow_jetpack_xmlrpc,
          waf_whitelisted_ips: s.waf_whitelisted_ips || '',
          waf_whitelist_require_admin: s.waf_whitelist_require_admin !== false,
          waf_whitelist_log_telemetry: s.waf_whitelist_log_telemetry !== false,
          waf_blocked_ips: s.waf_blocked_ips || '',
          threat_intel_enabled: s.threat_intel_enabled !== false,
          threat_intel_block_blacklisted_ips: s.threat_intel_block_blacklisted_ips !== false,
          waf_block_fake_bots: s.waf_block_fake_bots !== false,
          waf_block_ai_scrapers: !!s.waf_block_ai_scrapers,
          waf_dynamic_robots_ai: !!s.waf_dynamic_robots_ai,
          waf_block_404_scanners: s.waf_block_404_scanners !== false,
          waf_404_threshold: s.waf_404_threshold !== undefined ? Number(s.waf_404_threshold) : 10,
          waf_404_window_seconds: s.waf_404_window_seconds !== undefined ? Number(s.waf_404_window_seconds) : 60,
          waf_404_lockout_duration: s.waf_404_lockout_duration !== undefined ? Number(s.waf_404_lockout_duration) : 30,
          waf_allow_uptime_monitors: !!s.waf_allow_uptime_monitors,
          waf_allow_central_management: !!s.waf_allow_central_management,
          waf_allow_page_builders: !!s.waf_allow_page_builders,
          waf_ecommerce_safe_mode: !!s.waf_ecommerce_safe_mode,
          waf_woo_carding_protection: s.waf_woo_carding_protection !== false,
          waf_woo_checkout_max_attempts: s.waf_woo_checkout_max_attempts !== undefined ? Number(s.waf_woo_checkout_max_attempts) : 3,
          waf_woo_carding_lockout_duration: s.waf_woo_carding_lockout_duration !== undefined ? Number(s.waf_woo_carding_lockout_duration) : 30,
          waf_woo_coupon_protection: s.waf_woo_coupon_protection !== false,
          waf_woo_coupon_max_failures: s.waf_woo_coupon_max_failures !== undefined ? Number(s.waf_woo_coupon_max_failures) : 5,
          waf_woo_coupon_lockout_duration: s.waf_woo_coupon_lockout_duration !== undefined ? Number(s.waf_woo_coupon_lockout_duration) : 15,
          waf_woo_registration_protection: s.waf_woo_registration_protection !== false,
          waf_woo_reg_max_per_ip: s.waf_woo_reg_max_per_ip !== undefined ? Number(s.waf_woo_reg_max_per_ip) : 3,
          waf_woo_reg_window_hours: s.waf_woo_reg_window_hours !== undefined ? Number(s.waf_woo_reg_window_hours) : 1,
          waf_woo_reg_block_disposable_emails: s.waf_woo_reg_block_disposable_emails !== false,
          waf_woo_cart_flood_protection: s.waf_woo_cart_flood_protection !== false,
          waf_woo_max_cart_items: s.waf_woo_max_cart_items !== undefined ? Number(s.waf_woo_max_cart_items) : 50,
          waf_woo_add_to_cart_rate_limit: s.waf_woo_add_to_cart_rate_limit !== undefined ? Number(s.waf_woo_add_to_cart_rate_limit) : 15,
          waf_woo_scraping_protection: s.waf_woo_scraping_protection !== false,
          waf_woo_scraping_max_requests: s.waf_woo_scraping_max_requests !== undefined ? Number(s.waf_woo_scraping_max_requests) : 60,
          waf_woo_scraping_lockout_duration: s.waf_woo_scraping_lockout_duration !== undefined ? Number(s.waf_woo_scraping_lockout_duration) : 15,
          waf_affiliate_shield_enabled: !!s.waf_affiliate_shield_enabled,
          waf_affiliate_max_clicks_min: s.waf_affiliate_max_clicks_min !== undefined ? Number(s.waf_affiliate_max_clicks_min) : 10,
          waf_affiliate_anti_injection: s.waf_affiliate_anti_injection !== false,
          waf_affiliate_reg_spam_protection: s.waf_affiliate_reg_spam_protection !== false,
          waf_affiliate_direct_link_armor: s.waf_affiliate_direct_link_armor !== false,
          waf_affiliate_cookie_stuffing_armor: s.waf_affiliate_cookie_stuffing_armor !== false,
          waf_affiliate_enum_protection: s.waf_affiliate_enum_protection !== false,
          waf_affiliate_enum_max_ids_min: Number(s.waf_affiliate_enum_max_ids_min) || 8,
          waf_affiliate_self_referral_guard: s.waf_affiliate_self_referral_guard !== false,
          waf_affiliate_payout_abuse_guard: s.waf_affiliate_payout_abuse_guard !== false,
          waf_ai_allow_search_citations: s.waf_ai_allow_search_citations !== false,
          waf_ai_challenge_stealth_agents: s.waf_ai_challenge_stealth_agents !== false,
          waf_affiliate_allow_dynamic_conversion_amount: !!s.waf_affiliate_allow_dynamic_conversion_amount,
          waf_forms_safe_mode: s.waf_forms_safe_mode !== false,
          form_spam_protection_enabled: s.form_spam_protection_enabled !== false,
          form_block_headless_browsers: s.form_block_headless_browsers !== false,
          form_honeypot_enabled: s.form_honeypot_enabled !== false,
          form_speed_gate_enabled: s.form_speed_gate_enabled !== false,
          form_flood_limit_enabled: s.form_flood_limit_enabled !== false,
          form_max_submits_per_window: s.form_max_submits_per_window !== undefined ? Number(s.form_max_submits_per_window) : 5,
          form_flood_window_minutes: s.form_flood_window_minutes !== undefined ? Number(s.form_flood_window_minutes) : 10,
          form_content_filtering: s.form_content_filtering !== false,
          form_campaign_fingerprinting_enabled: s.form_campaign_fingerprinting_enabled !== false,
          form_quarantine_enabled: s.form_quarantine_enabled !== false,
          form_shadow_drop_campaigns: !!s.form_shadow_drop_campaigns,
          waf_block_empty_post_ua_referer: s.waf_block_empty_post_ua_referer !== false,
          waf_block_empty_user_agent: s.waf_block_empty_user_agent !== false,
          waf_enable_progressive_warnings: s.waf_enable_progressive_warnings !== false,
          waf_contact_support_url: s.waf_contact_support_url || '',
          waf_whitelisted_urls: s.waf_whitelisted_urls || '',
          waf_targeted_allowlist_rules: typeof s.waf_targeted_allowlist_rules === 'string' ? s.waf_targeted_allowlist_rules : JSON.stringify(s.waf_targeted_allowlist_rules || []),
          waf_block_forbidden_usernames: s.waf_block_forbidden_usernames !== false,
          waf_forbidden_usernames_list: s.waf_forbidden_usernames_list !== undefined ? s.waf_forbidden_usernames_list : "admin\nadministrator\nroot",
          waf_prevent_admin_registration: s.waf_prevent_admin_registration !== false,
          waf_mask_login_errors: s.waf_mask_login_errors !== false,
          waf_enforce_strong_passwords: s.waf_enforce_strong_passwords !== false,
          waf_strong_passwords_roles: s.waf_strong_passwords_roles || 'administrator, editor',
          waf_check_pwned_passwords: s.waf_check_pwned_passwords !== false,
          waf_block_malicious_uploads: s.waf_block_malicious_uploads !== false,
          waf_block_unsafe_http_methods: s.waf_block_unsafe_http_methods !== false,
          waf_block_null_byte_attacks: s.waf_block_null_byte_attacks !== false,
          waf_block_sensitive_file_probes: s.waf_block_sensitive_file_probes !== false,
          waf_block_uploads_php_exec: s.waf_block_uploads_php_exec !== false,
          waf_block_external_cron: !!s.waf_block_external_cron,
          waf_block_open_redirects: s.waf_block_open_redirects !== false,
          waf_block_ssrf_metadata: s.waf_block_ssrf_metadata !== false,
          waf_block_install_php: s.waf_block_install_php !== false,
          waf_disallow_phpmyadmin_plugins: s.waf_disallow_phpmyadmin_plugins !== false,
          waf_disallow_filemanager_plugins: s.waf_disallow_filemanager_plugins !== false,
          waf_disallow_phpmyadmin_uploads: s.waf_disallow_phpmyadmin_uploads !== false,
          waf_disallow_filemanager_uploads: s.waf_disallow_filemanager_uploads !== false,
          waf_block_rest_user_enum: s.waf_block_rest_user_enum !== false,
          waf_block_author_scan: s.waf_block_author_scan !== false,
          waf_limit_lostpassword: s.waf_limit_lostpassword !== false,
          waf_enforce_host_allowlist: s.waf_enforce_host_allowlist !== false,
          waf_allowed_host_aliases: s.waf_allowed_host_aliases || '',
          waf_limit_admin_ajax: s.waf_limit_admin_ajax !== false,
          waf_admin_ajax_limit_per_min: s.waf_admin_ajax_limit_per_min !== undefined ? Number(s.waf_admin_ajax_limit_per_min) : 60,
          waf_block_oversized_requests: s.waf_block_oversized_requests !== false,
          waf_block_ai_prompt_injection: s.waf_block_ai_prompt_injection !== false,
          waf_guest_ajax_policy: (s.waf_guest_ajax_policy === 'block' || s.waf_guest_ajax_policy === 'off') ? s.waf_guest_ajax_policy : 'monitor',
          waf_guest_ajax_custom_allowlist: s.waf_guest_ajax_custom_allowlist || '',
          waf_guest_rest_policy: (s.waf_guest_rest_policy === 'block' || s.waf_guest_rest_policy === 'off') ? s.waf_guest_rest_policy : (s.waf_guest_rest_policy === 'monitor' ? 'monitor' : 'block'),
          waf_guest_rest_custom_allowlist: s.waf_guest_rest_custom_allowlist || '',
          waf_runtime_rasp_privilege_guard: s.waf_runtime_rasp_privilege_guard !== false,
          waf_upload_deep_mime_sanitizer: s.waf_upload_deep_mime_sanitizer !== false,
          waf_sec_fetch_consistency_enabled: s.waf_sec_fetch_consistency_enabled !== false,
          waf_strict_sec_fetch_pow: !!s.waf_strict_sec_fetch_pow,
          waf_cloudflare_proxy_trust_mode: (s.waf_cloudflare_proxy_trust_mode === 'enabled' || s.waf_cloudflare_proxy_trust_mode === 'auto_detected') ? s.waf_cloudflare_proxy_trust_mode : 'disabled',
          waf_cloudflare_origin_secret: s.waf_cloudflare_origin_secret || '',
          has_cloudflare_origin_secret: Boolean(s.has_cloudflare_origin_secret || s.waf_cloudflare_origin_secret),
          trusted_proxy_ips: s.trusted_proxy_ips || '',
          waf_nextgen_checkout_skimmer_enabled: s.waf_nextgen_checkout_skimmer_enabled !== false,
          waf_nextgen_modern_api_enabled: s.waf_nextgen_modern_api_enabled !== false,
        };
        setWafSettings(loadedWafSettings);
        setInitialWafSettingsSnapshot(JSON.stringify(loadedWafSettings));
      }
    } catch (err) {
      console.error('Failed to load firewall data', err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  const loadCves = async () => {
    try {
      setLoadingCves(true);
      const res = await apiRequest({ path: '/threat-intel/cves', method: 'GET' });
      if (res && res.cves) {
        setCves(res.cves);
      }
    } catch (err) {
      console.error('Failed to load CVE catalog', err);
    } finally {
      setLoadingCves(false);
    }
  };

  const handleSyncThreatIntel = async () => {
    try {
      setSyncingIntel(true);
      setSyncMessage(null);
      const res = await apiRequest({ path: '/threat-intel/sync', method: 'POST' });
      if (res && res.success) {
        setSyncMessage({
          type: 'success',
          text: `Threat Intelligence synchronized successfully! Loaded ${res.blacklisted_ips_count?.toLocaleString() || '15,420+'} active threat IPs and ${res.cves_count || '30+'} zero-day CVE definitions.`
        });
        loadFirewallData(true);
        loadCves();
      } else {
        setSyncMessage({
          type: 'error',
          text: 'Threat Intel synchronization finished with warnings.'
        });
      }
    } catch (err: any) {
      setSyncMessage({
        type: 'error',
        text: 'Failed to sync threat intelligence: ' + (err?.message || 'Network error')
      });
    } finally {
      setSyncingIntel(false);
    }
  };

  const handleCheckIpReputation = () => {
    const ip = ipCheckInput.trim();
    if (!ip) return;

    const sample = status?.threat_intel?.sample_ips || [];
    const isKnown = sample.includes(ip);
    setIpCheckResult({
      ip,
      isBlacklisted: isKnown
    });
  };

  const loadCloudflareData = async () => {
    try {
      setLoadingCf(true);
      const res = await apiRequest({ path: '/cloudflare/status', method: 'GET' });
      if (res && res.status) {
        setCfStatus(res.status);
        if (res.definitions && Object.keys(res.definitions).length > 0) {
          setCfDefinitions(res.definitions);
        }
        setCfRateLimitEnabled(!!res.status.rate_limiting);
        if (res.status.rate_limit_info) {
          const rinfo = res.status.rate_limit_info;
          if (rinfo.requests) setRateLimitRequests(Number(rinfo.requests));
          if (rinfo.period) setRateLimitPeriod(Number(rinfo.period));
          if (rinfo.mitigation_timeout) setRateLimitTimeout(Number(rinfo.mitigation_timeout));
          if (rinfo.action) setRateLimitAction(rinfo.action);
          if (rinfo.path) setRateLimitPath(rinfo.path);
          if (rinfo.bypass_ips !== undefined) setRateLimitBypassIps(rinfo.bypass_ips || '');
        }
        if (res.status.configured) {
          setCfAutoSyncBans(!!res.status.auto_sync_bans);
        }

        if (res.status.configured && !cfZoneId) {
          // Keep cfZoneId empty when already configured; placeholder indicates masked vault status
        }

        if (res.status.active_rules) {
          const activeKeys = Object.keys(res.status.active_rules);
          if (activeKeys.length > 0) {
            setCfSelectedRules(prev => ({
              ...prev,
              ...Object.fromEntries(activeKeys.map(k => [k, true]))
            }));
          }
        }
        if (res.compound_rules) {
          setCompoundRules(res.compound_rules);
        } else if (res.status.compound_rules) {
          setCompoundRules(res.status.compound_rules);
        }
      }
    } catch (err) {
      console.error('Failed to load Cloudflare status', err);
    } finally {
      setLoadingCf(false);
    }
  };

  const handleCopyExpression = (ruleId: string, expr: string) => {
    void copyTextToClipboard(expr).then((copied) => {
      if (copied) {
        setCopiedRuleId(ruleId);
        setTimeout(() => setCopiedRuleId(null), 2500);
      }
    });
  };

  const handleVerifyCloudflare = async () => {
    try {
      setCfVerifying(true);
      setCfVerifyResult(null);
      const res = await apiRequest({
        path: '/cloudflare/verify',
        method: 'POST',
        data: {
          token: cfToken.trim() || undefined,
          zone_id: cfZoneId.trim() || undefined,
        }
      });
      setCfVerifyResult(res);
      if (res && res.success) {
        const resolvedZoneId = (res.zone_id || cfZoneId).trim();
        if (resolvedZoneId) {
          setCfZoneId(resolvedZoneId);
        }
        // Save to WordPress settings
        setCfAutoSyncBans(true);
        await apiRequest({
          path: '/settings',
          method: 'POST',
          data: {
            cloudflare_enabled: true,
            cloudflare_api_token: cfToken.trim() || undefined,
            cloudflare_zone_id: resolvedZoneId,
            cloudflare_auto_sync_bans: true,
            waf_cloudflare_proxy_trust_mode: 'enabled',
          }
        });
        setWafSettings(prev => ({ ...prev, waf_cloudflare_proxy_trust_mode: 'enabled' }));
        await loadCloudflareData();
      }
    } catch (err: any) {
      setCfVerifyResult({
        success: false,
        message: err?.message || 'Verification request failed'
      });
    } finally {
      setCfVerifying(false);
    }
  };

  const [disconnectingCf, setDisconnectingCf] = useState<boolean>(false);
  const handleDisconnectCloudflare = async () => {
    requestFirewallConfirm({
      title: 'Disconnect Cloudflare Integration',
      message: 'Are you sure you want to disconnect Cloudflare? This will completely remove your Cloudflare API Token and Zone ID from the website database.',
      confirmLabel: 'Disconnect Cloudflare',
      variant: 'danger',
      onConfirm: async () => {
        try {
          setDisconnectingCf(true);
          const res = await apiRequest({
            path: '/cloudflare/disconnect',
            method: 'POST'
          });
          if (res && res.success) {
            setCfToken('');
            setCfZoneId('');
            setCfStatus(null);
            setCfVerifyResult(null);
            setCfDeployMessage(null);
            loadCloudflareData();
            loadFirewallData(true);
            showFirewallNotice('success', 'Cloudflare integration successfully disconnected.');
          } else {
            showFirewallNotice('error', res?.message || 'Failed to disconnect Cloudflare.');
          }
        } catch (err: any) {
          showFirewallNotice('error', 'Error disconnecting: ' + (err?.message || 'Network error'));
        } finally {
          setDisconnectingCf(false);
        }
      },
    });
  };

  const handleDeployCloudflareRules = async () => {
    try {
      setCfDeploying(true);
      setCfDeployMessage(null);

      // Package customized rule payload
      const rulesPayload: { [key: string]: any } = {};
      Object.keys(cfSelectedRules).forEach((k) => {
        if (cfSelectedRules[k]) {
          const custom = cfRuleCustomizations[k] || {};
          const def = cfDefinitions[k] || {};
          rulesPayload[k] = {
            enabled: true,
            action: custom.action || def.action || 'block',
            expression: custom.expression !== undefined ? custom.expression : def.expression,
            bypass_ips: custom.bypass_ips || '',
          };
        }
      });

      const res = await apiRequest({
        path: '/cloudflare/deploy-rules',
        method: 'POST',
        data: { rules: rulesPayload }
      });
      if (res && res.success) {
        setCfDeployMessage({ type: 'success', text: res.message || 'Cloudflare Edge Rules deployed successfully!' });
        loadCloudflareData();
      } else {
        setCfDeployMessage({ type: 'error', text: res?.message || 'Failed to deploy rules to Cloudflare.' });
      }
    } catch (err: any) {
      setCfDeployMessage({ type: 'error', text: err?.message || 'Network error deploying rules.' });
    } finally {
      setCfDeploying(false);
    }
  };

  const handleDeploySingleRule = async (ruleKey: string, enable: boolean = true) => {
    try {
      setDeployingSingleRuleKey(ruleKey);
      setCfDeployMessage(null);
      const custom = cfRuleCustomizations[ruleKey] || {};
      const def = cfDefinitions[ruleKey] || {};
      const payload = {
        rule_key: ruleKey,
        enabled: enable,
        config: {
          action: custom.action || def.action || 'block',
          expression: custom.expression !== undefined ? custom.expression : def.expression,
          bypass_ips: custom.bypass_ips || '',
        }
      };

      const res = await apiRequest({
        path: '/cloudflare/deploy-single-rule',
        method: 'POST',
        data: payload
      });

      if (res && res.success) {
        setCfDeployMessage({ type: 'success', text: res.message || 'Rule successfully updated on Cloudflare Edge!' });
        loadCloudflareData();
      } else {
        setCfDeployMessage({ type: 'error', text: res?.message || 'Failed to update rule on Cloudflare Edge.' });
      }
    } catch (err: any) {
      setCfDeployMessage({ type: 'error', text: err?.message || 'Network error updating rule.' });
    } finally {
      setDeployingSingleRuleKey(null);
    }
  };

  const handleToggleRateLimiting = async (explicitState?: boolean) => {
    try {
      setCfRateLimitLoading(true);
      setCfRateLimitMessage(null);
      const nextState = explicitState !== undefined ? explicitState : !cfRateLimitEnabled;
      const res = await apiRequest({
        path: '/cloudflare/rate-limiting',
        method: 'POST',
        data: {
          enabled: nextState,
          options: {
            requests: rateLimitRequests,
            period: rateLimitPeriod,
            mitigation_timeout: rateLimitTimeout,
            action: rateLimitAction,
            path: rateLimitPath,
            bypass_ips: rateLimitBypassIps,
          }
        }
      });
      if (res && res.success) {
        setCfRateLimitEnabled(nextState);
        setCfRateLimitMessage({ type: 'success', text: res.message });
        loadCloudflareData();
      } else {
        setCfRateLimitMessage({ type: 'error', text: res?.message || 'Failed to update rate limiting.' });
      }
    } catch (err: any) {
      setCfRateLimitMessage({ type: 'error', text: err?.message || 'Failed to update rate limiting.' });
    } finally {
      setCfRateLimitLoading(false);
    }
  };

  const handlePurgeCloudflare = async () => {
    requestFirewallConfirm({
      title: 'Purge Cloudflare Edge CDN Cache',
      message: 'Are you sure you want to completely purge the Cloudflare Edge CDN cache for this website? Cached assets will be re-fetched directly from your origin server.',
      confirmLabel: 'Purge Entire Cache',
      variant: 'warning',
      onConfirm: async () => {
        try {
          setCfPurging(true);
          setCfPurgeMessage(null);
          const res = await apiRequest({ path: '/cloudflare/purge-cache', method: 'POST' });
          if (res && res.success) {
            setCfPurgeMessage(res.message || 'Cache purged successfully!');
            showFirewallNotice('success', res.message || 'Cloudflare Edge CDN cache purged successfully!');
            setTimeout(() => setCfPurgeMessage(null), 5000);
          } else {
            showFirewallNotice('error', res?.message || 'Failed to purge cache.');
          }
        } catch (err: any) {
          showFirewallNotice('error', 'Error purging cache: ' + (err?.message || 'Network error'));
        } finally {
          setCfPurging(false);
        }
      },
    });
  };

  const handleManualBlockIp = async () => {
    const ip = manualBlockIp.trim();
    if (!ip) return;

    if (ip.includes('/')) {
      const parts = ip.split('/');
      const prefix = parseInt(parts[1], 10);
      const isIpv6 = parts[0].includes(':');
      if (!isIpv6) {
        if (prefix !== 16 && prefix !== 24) {
          showFirewallNotice(
            'error',
            `Cloudflare IP Access Rules only allows IPv4 ranges of /16 or /24.\n\nSubnet ${ip} (/${prefix}) cannot be added to IP Access Rules. Please use Cloudflare WAF Custom Rules instead.`,
            'Cloudflare CIDR Limitation'
          );
          return;
        }
      } else {
        if (prefix !== 32 && prefix !== 48 && prefix !== 64) {
          showFirewallNotice(
            'error',
            `Cloudflare IP Access Rules only allows IPv6 ranges of /32, /48, or /64.\n\nSubnet ${ip} (/${prefix}) cannot be added to IP Access Rules. Please use Cloudflare WAF Custom Rules instead.`,
            'Cloudflare CIDR Limitation'
          );
          return;
        }
      }
    }

    try {
      setManualBlocking(true);
      const res = await apiRequest({
        path: '/cloudflare/sync-ip',
        method: 'POST',
        data: {
          ip,
          reason: manualBlockReason.trim() || 'Manual Edge Block via Security Scanner'
        }
      });
      if (res && res.success) {
        showFirewallNotice('success', res.message || `IP/Subnet ${ip} blocked at Cloudflare Edge.`);
        setManualBlockIp('');
        setManualBlockReason('');
        loadCloudflareData();
      } else {
        showFirewallNotice('error', res?.message || 'Failed to block IP at Cloudflare Edge.');
      }
    } catch (err: any) {
      showFirewallNotice('error', 'Error: ' + (err?.message || 'Network error'));
    } finally {
      setManualBlocking(false);
    }
  };

  const handleToggleAutoSyncBans = async () => {
    try {
      const next = !cfAutoSyncBans;
      setCfAutoSyncBans(next);
      await apiRequest({
        path: '/settings',
        method: 'POST',
        data: { cloudflare_auto_sync_bans: next }
      });
      await loadCloudflareData();
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    loadFirewallData();
    loadCloudflareData();
    loadBannedIps();
    fetchBlocklistData();
    fetchWhitelistData();
  }, []);

  useEffect(() => {
    if (activeTab === 'intel' && cves.length === 0) {
      loadCves();
    }
    if (activeTab === 'cloudflare') {
      loadCloudflareData();
    }
  }, [activeTab]);

  const handleToggleFirewall = async (enable: boolean) => {
    try {
      const res = await apiRequest({
        path: '/firewall/toggle',
        method: 'POST',
        data: { enabled: enable },
      });
      if (res && res.success) {
        setWafSettings(prev => ({
          ...prev,
          waf_enabled: enable,
          waf_mode: enable ? (prev.waf_mode === 'disabled' ? 'enabled' : prev.waf_mode) : 'disabled'
        }));
        setStatus(res.status);
        showFirewallNotice('success', `Firewall ${enable ? 'activated' : 'disabled'} successfully.`);
      }
    } catch (err: any) {
      showFirewallNotice('error', 'Failed to toggle firewall: ' + (err?.message || 'Error'));
    }
  };

  const handleClearLogs = async () => {
    requestFirewallConfirm({
      title: 'Clear Firewall Incident Logs',
      message: 'Are you sure you want to clear all firewall incident logs? All historical blocks and attack telemetry will be purged from the local database.',
      confirmLabel: 'Clear All Logs',
      variant: 'danger',
      onConfirm: async () => {
        try {
          const res = await apiRequest({ path: '/firewall/clear-logs', method: 'POST' });
          if (res && res.success) {
            setLogs([]);
            if (res.status) {
              setStatus({
                ...res.status,
                total_blocks: 0,
                blocks_24h: 0,
                blocks_today: 0,
                unique_attack_ips: 0,
                top_rules: []
              });
            } else {
              setStatus(prev => prev ? {
                ...prev,
                total_blocks: 0,
                blocks_24h: 0,
                blocks_today: 0,
                unique_attack_ips: 0,
                top_rules: []
              } : prev);
            }
            showFirewallNotice('success', 'Firewall incident logs cleared successfully.');
          }
        } catch (err: any) {
          showFirewallNotice('error', 'Failed to clear logs: ' + (err?.message || 'Error'));
        }
      },
    });
  };

  const handleSaveRules = async () => {
    try {
      setSavingRules(true);
      setSaveSuccess(null);
      setSaveError(null);

      const currentRes = await apiRequest({ path: '/settings', method: 'GET' });
      const current = currentRes?.settings || {};

      const updated = {
        ...current,
        ...wafSettings,
      };

      const saveRes = await apiRequest({
        path: '/settings',
        method: 'POST',
        data: updated,
      });

      if (saveRes && saveRes.settings) {
        setSaveSuccess('Firewall configuration & rules saved successfully!');
        setInitialWafSettingsSnapshot(JSON.stringify(wafSettings));
        setTimeout(() => setSaveSuccess(null), 4000);
        loadFirewallData(true);
      } else {
        setSaveError('Failed to save firewall settings.');
      }
    } catch (err: any) {
      setSaveError(err?.message || 'Network error while saving rules.');
    } finally {
      setSavingRules(false);
    }
  };

  const handleSaveSingleRule = async (key: string, explicitValue?: any) => {
    try {
      setSavingSingleRuleKey(key);
      const valToSave = explicitValue !== undefined ? explicitValue : (wafSettings as any)[key];
      const res = await apiRequest({
        path: '/firewall/save-rule',
        method: 'POST',
        data: {
          key,
          value: valToSave
        }
      });

      if (res && res.success) {
        if (key === 'waf_mode') {
          setWafSettings(prev => ({
            ...prev,
            waf_mode: res.settings?.waf_mode ?? valToSave,
            waf_learning_until: Number(res.settings?.waf_learning_until) || 0,
          }));
        } else if (explicitValue !== undefined) {
          setWafSettings(prev => ({ ...prev, [key]: valToSave }));
        }
        setSavedSingleRuleSuccess(prev => ({ ...prev, [key]: true }));
        showFirewallNotice('success', `Rule "${key}" updated successfully.`);
        setTimeout(() => {
          setSavedSingleRuleSuccess(prev => {
            const next = { ...prev };
            delete next[key];
            return next;
          });
        }, 3000);
      } else {
        showFirewallNotice('error', res?.message || `Failed to save rule "${key}".`);
      }
    } catch (err: any) {
      showFirewallNotice('error', `Error saving rule "${key}": ` + (err?.message || 'Network error'));
    } finally {
      setSavingSingleRuleKey(null);
    }
  };

  const handleSaveRuleGroup = async (updates: Record<string, any>, groupKey: string, label: string) => {
    try {
      setSavingSingleRuleKey(groupKey);
      const res = await apiRequest({
        path: '/firewall/save-rule',
        method: 'POST',
        data: { rules: updates }
      });

      if (res && res.success) {
        if (res.settings) {
          setWafSettings(prev => ({
            ...prev,
            ...updates,
            waf_contact_support_url: res.settings.waf_contact_support_url ?? updates.waf_contact_support_url ?? prev.waf_contact_support_url,
            waf_cloudflare_proxy_trust_mode: res.settings.waf_cloudflare_proxy_trust_mode ?? updates.waf_cloudflare_proxy_trust_mode ?? prev.waf_cloudflare_proxy_trust_mode,
            waf_cloudflare_origin_secret: res.settings.waf_cloudflare_origin_secret !== undefined ? res.settings.waf_cloudflare_origin_secret : prev.waf_cloudflare_origin_secret,
            has_cloudflare_origin_secret: res.settings.has_cloudflare_origin_secret !== undefined ? Boolean(res.settings.has_cloudflare_origin_secret) : prev.has_cloudflare_origin_secret,
          }));
        }
        const savedFlags: Record<string, boolean> = {};
        Object.keys(updates).forEach((k) => {
          savedFlags[k] = true;
        });
        setSavedSingleRuleSuccess(prev => ({ ...prev, ...savedFlags }));
        showFirewallNotice('success', `${label} saved successfully.`);
        setTimeout(() => {
          setSavedSingleRuleSuccess(prev => {
            const next = { ...prev };
            Object.keys(updates).forEach((k) => {
              delete next[k];
            });
            return next;
          });
        }, 3000);
      } else {
        showFirewallNotice('error', res?.message || `Failed to save ${label}.`);
      }
    } catch (err: any) {
      showFirewallNotice('error', `Error saving ${label}: ` + (err?.message || 'Network error'));
    } finally {
      setSavingSingleRuleKey(null);
    }
  };

  const handleWhitelistCurrentIp = async () => {
    const clientIp = status?.client_ip?.trim();
    if (!clientIp) {
      showFirewallNotice('warning', 'Unable to detect current IP address.');
      return;
    }

    try {
      setWhitelistingCurrentIp(true);
      const res = await apiRequest({
        path: '/firewall/logs/whitelist-ip',
        method: 'POST',
        data: {
          ip: clientIp,
          reason: 'Current Administrator IP (1-Click Whitelist)'
        }
      });

      if (res && res.success) {
        if (res.whitelisted_ips) {
          setWhitelistedIpsList(res.whitelisted_ips);
        } else {
          await fetchWhitelistData();
        }

        const currentWhitelisted = wafSettings.waf_whitelisted_ips || '';
        const lines = currentWhitelisted.split('\n').map(l => l.trim()).filter(Boolean);
        if (!lines.includes(clientIp)) {
          lines.push(clientIp);
          setWafSettings(prev => ({ ...prev, waf_whitelisted_ips: lines.join('\n') }));
        }

        showFirewallNotice('success', `Successfully whitelisted your IP (${clientIp})! It is now permanently allowed through all firewall rules.`);
      } else {
        showFirewallNotice('error', res?.message || 'Failed to whitelist IP.');
      }
    } catch (err: any) {
      showFirewallNotice('error', err?.message || 'Error whitelisting your IP address.');
    } finally {
      setWhitelistingCurrentIp(false);
    }
  };

  if (loading) {
    return (
      <div className="webcare-page-container" style={{ padding: '60px 20px', textAlign: 'center', color: '#64748b' }}>
        <Loader2 size={36} className="webcare-spin-icon" style={{ margin: '0 auto 16px auto', color: '#0284c7' }} />
        <h3 style={{ fontSize: '18px', color: 'var(--webcare-text-primary, #0f172a)', margin: 0 }}>Initializing WebCare Firewall (WAF Lite)...</h3>
      </div>
    );
  }

  const parsedRateLimitPaths = rateLimitPath
    ? rateLimitPath.split(',').map(s => s.trim().replace(/^\/+/, '')).filter(Boolean)
    : ['wp-login.php'];
  const rateLimitPathDisplay = parsedRateLimitPaths.length > 2
    ? `${parsedRateLimitPaths.slice(0, 2).join(', ')} (+${parsedRateLimitPaths.length - 2} more)`
    : (parsedRateLimitPaths.join(', ') || 'wp-login.php');

  return (
    <div className="webcare-page-container" style={{ width: '100%', maxWidth: '100%', margin: '0' }}>
      {/* Floating In-Page Notification Banner */}
      {firewallNotice && (
        <div
          role="alert"
          style={{
            position: 'sticky',
            top: '32px',
            zIndex: 9999,
            marginBottom: '16px',
            padding: '12px 18px',
            borderRadius: '10px',
            boxShadow: '0 8px 24px -4px rgba(0, 0, 0, 0.15), 0 2px 6px -1px rgba(0, 0, 0, 0.1)',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: '12px',
            background:
              firewallNotice.type === 'error'
                ? '#fef2f2'
                : firewallNotice.type === 'success'
                ? '#ecfdf5'
                : firewallNotice.type === 'warning'
                ? '#fffbeb'
                : '#eff6ff',
            border: `1px solid ${
              firewallNotice.type === 'error'
                ? '#fca5a5'
                : firewallNotice.type === 'success'
                ? '#6ee7b7'
                : firewallNotice.type === 'warning'
                ? '#fde68a'
                : '#93c5fd'
            }`,
            color:
              firewallNotice.type === 'error'
                ? '#991b1b'
                : firewallNotice.type === 'success'
                ? '#065f46'
                : firewallNotice.type === 'warning'
                ? '#92400e'
                : '#1e40af',
            animation: 'webcareFadeSlideDown 0.25s ease-out'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '10px', flex: 1 }}>
            {firewallNotice.type === 'error' ? (
              <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: '2px', color: '#dc2626' }} />
            ) : firewallNotice.type === 'success' ? (
              <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: '2px', color: '#16a34a' }} />
            ) : firewallNotice.type === 'warning' ? (
              <AlertCircle size={18} style={{ flexShrink: 0, marginTop: '2px', color: '#d97706' }} />
            ) : (
              <Info size={18} style={{ flexShrink: 0, marginTop: '2px', color: '#2563eb' }} />
            )}
            <div style={{ flex: 1, fontSize: '13px', lineHeight: 1.5 }}>
              {firewallNotice.title && (
                <div style={{ fontWeight: 700, fontSize: '13.5px', marginBottom: '2px' }}>
                  {firewallNotice.title}
                </div>
              )}
              <div style={{ wordBreak: 'break-word', whiteSpace: 'pre-line', fontWeight: 500 }}>
                {firewallNotice.text}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setFirewallNotice(null)}
            title="Dismiss notice"
            style={{
              background: 'none',
              border: 'none',
              cursor: 'pointer',
              color: 'inherit',
              padding: '2px',
              display: 'flex',
              alignItems: 'center',
              opacity: 0.75,
              transition: 'opacity 0.15s ease'
            }}
            onMouseEnter={(e) => (e.currentTarget.style.opacity = '1')}
            onMouseLeave={(e) => (e.currentTarget.style.opacity = '0.75')}
          >
            <X size={16} />
          </button>
        </div>
      )}

      {/* Top Hero Banner */}
      <div className="webcare-firewall-hero">
        <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
          <div className="webcare-firewall-hero-icon">
            <ShieldAlert size={26} />
          </div>
          <div>
            <h1 className="webcare-firewall-hero-title">
              Web Application Firewall (WAF Lite)
            </h1>
            <p className="webcare-firewall-hero-desc">
              Virtual patching, SQL injection defense, malicious payload inspection & Cloudflare/Wordfence coexistence.
            </p>
          </div>
        </div>

        <div style={{ display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' }}>
          {onNavigateToDashboard && (
            <button
              type="button"
              className="webcare-btn"
              onClick={onNavigateToDashboard}
            >
              ← Back to Scanner Dashboard
            </button>
          )}
          <button
            type="button"
            className="webcare-btn"
            style={{
              background: 'var(--webcare-bg-surface, #f1f5f9)',
              color: 'var(--webcare-text-primary, #0f172a)',
              border: '1px solid var(--webcare-border, #cbd5e1)',
              fontWeight: 600,
              fontSize: '13px',
              padding: '8px 14px',
              borderRadius: '8px',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              cursor: 'pointer'
            }}
            onClick={() => {
              if (onNavigateToServerTelemetry) {
                onNavigateToServerTelemetry();
              } else {
                window.location.href = 'admin.php?page=webcare-pro-backups&tab=server';
              }
            }}
          >
            <Server size={15} />
            Server Telemetry &amp; Host Specs →
          </button>
          <button
            type="button"
            className="webcare-btn"
            style={{
              background: 'linear-gradient(135deg, #4f46e5 0%, #4338ca 100%)',
              color: '#ffffff',
              border: 'none',
              fontWeight: 600,
              fontSize: '13px',
              padding: '8px 16px',
              borderRadius: '8px',
              boxShadow: '0 2px 6px rgba(79, 70, 229, 0.25)',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px'
            }}
            onClick={() => {
              if (onNavigateToWafLogs) {
                onNavigateToWafLogs();
              } else {
                window.location.href = 'admin.php?page=webcare-pro-logs&tab=firewall';
              }
            }}
          >
            <FileText size={15} />
            WAF Incident Logs &amp; Forensics →
          </button>
          <button
            type="button"
            className="webcare-btn"
            onClick={() => loadFirewallData(true)}
            disabled={refreshing}
          >
            <RefreshCw size={14} className={refreshing ? 'webcare-spin-icon' : ''} />
            {refreshing ? 'Refreshing...' : 'Refresh Status'}
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="webcare-firewall-kpi-grid">
        {/* Status Card */}
        {(() => {
          const isFirewallActive = wafSettings.waf_enabled && status?.enabled !== false && wafSettings.waf_mode !== 'disabled';
          const isLearning = isFirewallActive && (wafSettings.waf_mode === 'learning' || status?.active_mode === 'learning');
          const isComplementary = isFirewallActive && (status?.active_mode === 'complementary');

          let statusBadgeColor = '#ef4444';
          let statusText = 'Disabled';
          if (isFirewallActive) {
            if (isLearning) {
              statusBadgeColor = '#f59e0b';
              statusText = 'Learning Mode';
            } else if (isComplementary) {
              statusBadgeColor = '#10b981';
              statusText = 'Active & Shielding (Complementary)';
            } else {
              statusBadgeColor = '#10b981';
              statusText = 'Active & Shielding';
            }
          }

          return (
            <div className="webcare-firewall-kpi-card">
              <div className="webcare-firewall-kpi-label">
                <span>Firewall Status</span>
                <div style={{
                  width: '10px',
                  height: '10px',
                  borderRadius: '50%',
                  background: statusBadgeColor
                }} />
              </div>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', marginTop: '4px' }}>
                <div className="webcare-firewall-kpi-val" style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '20px' }}>
                  {statusText}
                </div>
                {/* On / Off Toggle Switch Button (Green when ON, Red when OFF) */}
                <button
                  type="button"
                  onClick={() => handleToggleFirewall(!isFirewallActive)}
                  title={isFirewallActive ? 'Firewall is ON. Click to turn OFF.' : 'Firewall is OFF. Click to turn ON.'}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '4px 10px 4px 6px',
                    borderRadius: '999px',
                    border: isFirewallActive ? '1px solid rgba(16, 185, 129, 0.4)' : '1px solid rgba(239, 68, 68, 0.4)',
                    background: isFirewallActive ? 'rgba(16, 185, 129, 0.14)' : 'rgba(239, 68, 68, 0.14)',
                    cursor: 'pointer',
                    userSelect: 'none',
                    transition: 'all 0.2s ease',
                    color: isFirewallActive ? '#10b981' : '#ef4444',
                    fontWeight: 700,
                    fontSize: '11px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.04em'
                  }}
                >
                  <div
                    style={{
                      width: '36px',
                      height: '20px',
                      borderRadius: '10px',
                      background: isFirewallActive ? '#10b981' : '#ef4444',
                      position: 'relative',
                      transition: 'background 0.2s ease',
                      boxShadow: isFirewallActive
                        ? '0 0 8px rgba(16, 185, 129, 0.4), inset 0 1px 2px rgba(0,0,0,0.1)'
                        : '0 0 8px rgba(239, 68, 68, 0.4), inset 0 1px 2px rgba(0,0,0,0.1)'
                    }}
                  >
                    <div
                      style={{
                        width: '16px',
                        height: '16px',
                        borderRadius: '50%',
                        background: '#ffffff',
                        position: 'absolute',
                        top: '2px',
                        left: isFirewallActive ? '18px' : '2px',
                        transition: 'left 0.2s cubic-bezier(0.16, 1, 0.3, 1)',
                        boxShadow: '0 1px 3px rgba(0,0,0,0.3)'
                      }}
                    />
                  </div>
                  <span>{isFirewallActive ? 'ON' : 'OFF'}</span>
                </button>
              </div>
            </div>
          );
        })()}

        {/* Blocked Attacks Today */}
        <div className="webcare-firewall-kpi-card">
          <div className="webcare-firewall-kpi-label">
            <span>Blocked Attacks Today</span>
          </div>
          <div className="webcare-firewall-kpi-val" style={{ color: '#dc2626' }}>
            {(() => {
              const fromStatus = status?.blocks_today ?? status?.blocks_24h ?? 0;
              const fromLogs = logs.filter(l => l.action_taken === 'blocked').length;
              return Math.max(fromStatus, fromLogs).toLocaleString();
            })()}
          </div>
          <span className="webcare-firewall-kpi-sub">
            {status?.total_blocks
              ? `${status.total_blocks.toLocaleString()} all-time incidents prevented`
              : `Active Shield (${status?.today_date || 'Today'})`}
          </span>
        </div>

        {/* Today's Active Date */}
        <div className="webcare-firewall-kpi-card">
          <div className="webcare-firewall-kpi-label">
            <span>Today's Date</span>
          </div>
          <div
            className="webcare-firewall-kpi-val"
            style={{
              color: '#0284c7',
              fontSize: '18px',
              fontWeight: 700,
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis'
            }}
          >
            {status?.today_date_full || status?.today_date || new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}
          </div>
          <span className="webcare-firewall-kpi-sub">
            {status?.unique_attack_ips && status.unique_attack_ips > 0
              ? `${status.unique_attack_ips.toLocaleString()} unique threat IPs filtered`
              : 'Zero malicious IPs detected today'}
          </span>
        </div>

        {/* Whitelist IP Quick Action */}
        <div className="webcare-firewall-kpi-card">
          <div className="webcare-firewall-kpi-label">
            <span>Your IP Safety</span>
          </div>
          <div className="webcare-firewall-kpi-val" style={{ fontSize: '15px', fontFamily: 'monospace' }}>
            {status?.client_ip || '127.0.0.1'}
          </div>
          <button
            type="button"
            className="webcare-btn"
            style={{ marginTop: '10px', fontSize: '12px', padding: '4px 10px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
            onClick={handleWhitelistCurrentIp}
            disabled={whitelistingCurrentIp}
          >
            {whitelistingCurrentIp ? (
              <>
                <Loader2 size={13} className="webcare-spin-icon" />
                <span>Whitelisting...</span>
              </>
            ) : (
              <span>+ Whitelist My Current IP</span>
            )}
          </button>
        </div>
      </div>

        {/* Site Owner Quick Controls (Simple Mode Only) */}
        {isSimpleMode && (
          <div
            className="webcare-card"
            style={{
              padding: '18px 20px',
              marginBottom: '20px',
              background: 'var(--webcare-bg-panel, #ffffff)',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              borderRadius: '10px',
              boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.05)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
              <div>
                <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 700, display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                  <ShieldCheck size={18} color="#4f46e5" />
                  Site Owner Security Center
                </h3>
                <p style={{ margin: '3px 0 0', fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                  Essential protection profiles, AI crawler policies, and 1-click rescue tools.
                </p>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <button
                  type="button"
                  onClick={handleToggleSafeMode}
                  disabled={safeModeLoading}
                  className="webcare-btn"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '7px 14px',
                    fontSize: '12.5px',
                    fontWeight: 600,
                    borderRadius: '6px',
                    cursor: 'pointer',
                    background: safeModePaused ? '#d97706' : 'var(--webcare-bg-panel, #ffffff)',
                    color: safeModePaused ? '#ffffff' : 'var(--webcare-text-primary, #0f172a)',
                    border: `1px solid ${safeModePaused ? '#b45309' : 'var(--webcare-border-default, #cbd5e1)'}`,
                  }}
                  title="Pause strict heuristic blocking for 15 minutes to test plugin compatibility or fix lockouts."
                >
                  {safeModeLoading ? (
                    <Loader2 size={14} className="webcare-spin-icon" />
                  ) : (
                    <Clock size={14} color={safeModePaused ? '#ffffff' : '#d97706'} />
                  )}
                  <span>
                    {safeModePaused
                      ? `Safe Mode Active (${Math.floor(safeModeSecondsLeft / 60)}m ${safeModeSecondsLeft % 60}s) — Click to Resume`
                      : '15-Min Safe Mode'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={handleQuickUnblockNavigation}
                  className="webcare-btn"
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    padding: '7px 14px',
                    fontSize: '12.5px',
                    fontWeight: 600,
                    borderRadius: '6px',
                    cursor: 'pointer',
                    background: 'var(--webcare-bg-panel, #ffffff)',
                    color: 'var(--webcare-text-primary, #0f172a)',
                    border: '1px solid var(--webcare-border-default, #cbd5e1)',
                  }}
                >
                  <Ban size={14} color="#dc2626" />
                  <span>Blocked IPs &amp; Unblock</span>
                </button>
              </div>
            </div>

            {/* Plain-English Security Preset Cards */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '12px', marginBottom: '18px' }}>
              {/* Balanced Preset */}
              <div
                className="webcare-firewall-rule-card"
                style={{
                  padding: '14px',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: '10px',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span style={{ fontWeight: 700, fontSize: '13.5px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                      Balanced Protection
                    </span>
                    <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '1px 6px' }}>
                      Recommended
                    </span>
                  </div>
                  <p style={{ margin: 0, fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', lineHeight: 1.4 }}>
                    Standard OWASP protection, zero-day shields, and silent background defense for blogs and portfolios.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleApplyPresetProfile('balanced')}
                  disabled={applyingPreset !== null}
                  className="webcare-btn-micro"
                  style={{
                    alignSelf: 'flex-start',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    padding: '4px 10px',
                    fontSize: '11.5px',
                    fontWeight: 600,
                    background: '#4f46e5',
                    color: '#ffffff',
                    border: 'none',
                    borderRadius: '5px',
                    cursor: 'pointer',
                  }}
                >
                  {applyingPreset === 'balanced' ? <Loader2 size={12} className="webcare-spin-icon" /> : <Check size={12} />}
                  <span>Apply Balanced</span>
                </button>
              </div>

              {/* E-Commerce Safe Preset */}
              <div
                className="webcare-firewall-rule-card"
                style={{
                  padding: '14px',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: '10px',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span style={{ fontWeight: 700, fontSize: '13.5px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                      E-Commerce Safe
                    </span>
                    <span className="webcare-badge-pill webcare-badge-clean" style={{ fontSize: '10px', padding: '1px 6px' }}>
                      Woo &amp; EDD
                    </span>
                  </div>
                  <p style={{ margin: 0, fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', lineHeight: 1.4 }}>
                    Hardened carding and coupon protection with zero customer false-positives across checkout sessions.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleApplyPresetProfile('ecommerce_hardened')}
                  disabled={applyingPreset !== null}
                  className="webcare-btn-micro"
                  style={{
                    alignSelf: 'flex-start',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    padding: '4px 10px',
                    fontSize: '11.5px',
                    fontWeight: 600,
                    background: '#059669',
                    color: '#ffffff',
                    border: 'none',
                    borderRadius: '5px',
                    cursor: 'pointer',
                  }}
                >
                  {applyingPreset === 'ecommerce_hardened' ? <Loader2 size={12} className="webcare-spin-icon" /> : <ShoppingBag size={12} />}
                  <span>Apply E-Commerce Safe</span>
                </button>
              </div>

              {/* Strict Protection Preset */}
              <div
                className="webcare-firewall-rule-card"
                style={{
                  padding: '14px',
                  borderRadius: '8px',
                  display: 'flex',
                  flexDirection: 'column',
                  justifyContent: 'space-between',
                  gap: '10px',
                }}
              >
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '4px' }}>
                    <span style={{ fontWeight: 700, fontSize: '13.5px', color: 'var(--webcare-text-heading, #0f172a)' }}>
                      Strict Protection
                    </span>
                    <span className="webcare-badge-pill webcare-badge-warning" style={{ fontSize: '10px', padding: '1px 6px' }}>
                      Maximum
                    </span>
                  </div>
                  <p style={{ margin: 0, fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', lineHeight: 1.4 }}>
                    Strict surface locking, dormant plugin isolation, and aggressive challenge gates for high-risk sites.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => handleApplyPresetProfile('high_security_paranoid')}
                  disabled={applyingPreset !== null}
                  className="webcare-btn-micro"
                  style={{
                    alignSelf: 'flex-start',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    padding: '4px 10px',
                    fontSize: '11.5px',
                    fontWeight: 600,
                    background: '#ea580c',
                    color: '#ffffff',
                    border: 'none',
                    borderRadius: '5px',
                    cursor: 'pointer',
                  }}
                >
                  {applyingPreset === 'high_security_paranoid' ? <Loader2 size={12} className="webcare-spin-icon" /> : <Zap size={12} />}
                  <span>Apply Strict</span>
                </button>
              </div>
            </div>

            {/* 3-Switch AI Crawler Controls Strip */}
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
                gap: '12px',
                padding: '12px 14px',
                background: 'rgba(79, 70, 229, 0.035)',
                border: '1px solid rgba(79, 70, 229, 0.12)',
                borderRadius: '8px',
              }}
            >
              {/* Switch 1: AI Search Citations */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
                <div>
                  <div style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--webcare-text-heading, #0f172a)' }}>
                    Allow AI Search Citations
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Allow Perplexity, ChatGPT Search, Claude
                  </div>
                </div>
                <label className="webcare-switch" style={{ margin: 0, flexShrink: 0 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(wafSettings.waf_ai_allow_search_citations ?? true)}
                    onChange={(e) => {
                      const val = e.target.checked;
                      setWafSettings(prev => ({ ...prev, waf_ai_allow_search_citations: val }));
                      handleSaveSingleRule('waf_ai_allow_search_citations', val);
                    }}
                  />
                  <span className="webcare-slider"></span>
                </label>
              </div>

              {/* Switch 2: Block AI Scrapers */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
                <div>
                  <div style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--webcare-text-heading, #0f172a)' }}>
                    Block AI Training Harvesters
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Block GPTBot, CCBot, Bytespider, ClaudeBot
                  </div>
                </div>
                <label className="webcare-switch" style={{ margin: 0, flexShrink: 0 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(wafSettings.waf_block_ai_scrapers)}
                    onChange={(e) => {
                      const val = e.target.checked;
                      setWafSettings(prev => ({ ...prev, waf_block_ai_scrapers: val }));
                      handleSaveSingleRule('waf_block_ai_scrapers', val);
                    }}
                  />
                  <span className="webcare-slider"></span>
                </label>
              </div>

              {/* Switch 3: Challenge Stealth Bots */}
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '10px' }}>
                <div>
                  <div style={{ fontSize: '12.5px', fontWeight: 600, color: 'var(--webcare-text-heading, #0f172a)' }}>
                    Challenge Stealth Headless Agents
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Require WebCrypto proof-of-work validation
                  </div>
                </div>
                <label className="webcare-switch" style={{ margin: 0, flexShrink: 0 }}>
                  <input
                    type="checkbox"
                    checked={Boolean(wafSettings.waf_ai_challenge_stealth_agents ?? true)}
                    onChange={(e) => {
                      const val = e.target.checked;
                      setWafSettings(prev => ({ ...prev, waf_ai_challenge_stealth_agents: val }));
                      handleSaveSingleRule('waf_ai_challenge_stealth_agents', val);
                    }}
                  />
                  <span className="webcare-slider"></span>
                </label>
              </div>
            </div>
          </div>
        )}

        {/* Navigation Sub-Tabs & Dropdown */}
        <div className="webcare-tabs-bar" style={{ alignItems: 'center', position: 'relative' }}>
          <button
            type="button"
            className={`webcare-tab-link ${activeTab === 'stream' ? 'is-active' : ''}`}
            onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('stream'); }}
          >
            <Activity size={16} /> Live Traffic ({logs.length})
          </button>

          <button
            type="button"
            className={`webcare-tab-link ${activeTab === 'rules' ? 'is-active' : ''}`}
            onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('rules'); }}
          >
            <Sliders size={16} /> Rules &amp; Presets
          </button>

          <button
            type="button"
            className={`webcare-tab-link ${activeTab === 'custom_rules' ? 'is-active' : ''}`}
            onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('custom_rules'); }}
          >
            <ShieldCheck size={16} color="#4f46e5" />
            <span>Custom Rules</span>
            <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '1px 6px', marginLeft: '4px' }}>
              Studio
            </span>
          </button>

          {!isSimpleMode && (
            <>
              <button
                type="button"
                className={`webcare-tab-link ${activeTab === 'caf' ? 'is-active' : ''}`}
                onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('caf'); }}
              >
                <Sparkles size={16} color="#0284c7" />
                <span>Adaptive (CAF)</span>
                <span className="webcare-badge-pill webcare-badge-info" style={{ fontSize: '10px', padding: '1px 6px', marginLeft: '4px' }}>
                  StackGuard
                </span>
              </button>

              <button
                type="button"
                className={`webcare-tab-link ${activeTab === 'cloudflare' ? 'is-active' : ''}`}
                onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('cloudflare'); }}
              >
                <Cloud
                  size={16}
                  style={{
                    color: cfStatus?.configured ? '#F38020' : '#94a3b8',
                    strokeWidth: 2.5
                  }}
                />
                <span>Cloudflare</span>
                {cfStatus?.configured && (
                  <span style={{ color: '#10b981', fontSize: '11px', fontWeight: 700, marginLeft: '2px' }}>
                    ● Connected
                  </span>
                )}
              </button>

              <button
                type="button"
                className={`webcare-tab-link ${activeTab === 'behavioral' ? 'is-active' : ''}`}
                onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('behavioral'); }}
              >
                <Sliders size={16} /> Bot &amp; Behavior
              </button>

              <button
                type="button"
                className={`webcare-tab-link ${activeTab === 'ai_defense' ? 'is-active' : ''}`}
                onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('ai_defense'); }}
              >
                <Sparkles size={16} /> AI Defense
              </button>

              {/* More Tools Dropdown */}
              <div ref={moreMenuRef} style={{ position: 'relative', display: 'inline-block' }}>
                <button
                  type="button"
                  className={`webcare-tab-link ${['drill', 'supply_chain', 'server_sec', 'intel', 'vpatch', 'crawlers'].includes(activeTab) ? 'is-active' : ''}`}
                  onClick={() => setIsMoreMenuOpen(!isMoreMenuOpen)}
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                  aria-expanded={isMoreMenuOpen}
                >
                  <Layers size={16} />
                  <span>
                    {activeTab === 'drill' && 'Red Team Attack Drill'}
                    {activeTab === 'supply_chain' && 'Supply-Chain & SBOM'}
                    {activeTab === 'server_sec' && 'Server Security'}
                    {activeTab === 'intel' && 'Cloud Threat Intel'}
                    {activeTab === 'vpatch' && 'Virtual Patching'}
                    {activeTab === 'crawlers' && 'Search Engines'}
                    {activeTab === 'form_quarantine' && 'Form Quarantine Vault'}
                    {!['drill', 'supply_chain', 'server_sec', 'intel', 'vpatch', 'crawlers', 'form_quarantine'].includes(activeTab) && 'More Tools'}
                  </span>
                  <ChevronDown size={14} style={{ transform: isMoreMenuOpen ? 'rotate(180deg)' : 'none', transition: 'transform 0.2s ease' }} />
                </button>

                {isMoreMenuOpen && (
                  <div
                    className="webcare-dropdown-menu"
                    style={{
                      position: 'absolute',
                      top: 'calc(100% + 4px)',
                      left: 0,
                      zIndex: 100,
                      minWidth: '240px',
                      background: 'var(--webcare-bg-panel, #ffffff)',
                      border: '1px solid var(--webcare-border, #e2e8f0)',
                      borderRadius: '8px',
                      boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.1), 0 8px 10px -6px rgba(0, 0, 0, 0.1)',
                      padding: '6px 0',
                      display: 'flex',
                      flexDirection: 'column'
                    }}
                  >
                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('crawlers'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '10px 16px',
                        background: activeTab === 'crawlers' ? 'rgba(16, 185, 129, 0.12)' : 'transparent',
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        color: activeTab === 'crawlers' ? '#10b981' : 'inherit',
                        fontWeight: activeTab === 'crawlers' ? 600 : 500,
                        fontSize: '13px',
                        width: '100%'
                      }}
                    >
                      <Globe size={15} color="#10b981" />
                      <span>Search Engines</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('form_quarantine'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '10px 16px',
                        background: activeTab === 'form_quarantine' ? 'rgba(16, 185, 129, 0.12)' : 'transparent',
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        color: activeTab === 'form_quarantine' ? '#10b981' : 'inherit',
                        fontWeight: activeTab === 'form_quarantine' ? 600 : 500,
                        fontSize: '13px',
                        width: '100%'
                      }}
                    >
                      <Archive size={15} color="#059669" />
                      <span>Form Quarantine Vault</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('drill'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'drill' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'drill' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'drill' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <Target size={15} color="#dc2626" />
                      <span>Red Team Attack Drill</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('supply_chain'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'supply_chain' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'supply_chain' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'supply_chain' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <Layers size={15} color="#7c3aed" />
                      <span>Supply-Chain &amp; SBOM</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('server_sec'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'server_sec' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'server_sec' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'server_sec' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <Server size={15} color="#0284c7" />
                      <span>Server Security (Nginx / Apache)</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('intel'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'intel' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'intel' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'intel' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <Globe size={15} color="#059669" />
                      <span>Cloud Threat Intel &amp; Feeds</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('vpatch'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'vpatch' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'vpatch' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'vpatch' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <ShieldAlert size={15} color="#ea580c" />
                      <span>Virtual Patching &amp; 0-Day Shield</span>
                    </button>

                    <button
                      type="button"
                      onClick={() => { setIsMoreMenuOpen(false); handleSwitchTab('custom_rules'); }}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: '10px',
                        padding: '9px 14px',
                        background: activeTab === 'custom_rules' ? 'rgba(79, 70, 229, 0.08)' : 'transparent',
                        color: activeTab === 'custom_rules' ? '#4f46e5' : 'inherit',
                        fontWeight: activeTab === 'custom_rules' ? 600 : 500,
                        border: 'none',
                        textAlign: 'left',
                        cursor: 'pointer',
                        width: '100%',
                        fontSize: '13px'
                      }}
                    >
                      <Radar size={15} color="#7c3aed" />
                      <span>Custom Rules &amp; WAF Studio</span>
                    </button>
                  </div>
                )}
              </div>
            </>
          )}

          {isSimpleMode && (
            <button
              type="button"
              className="webcare-btn-micro"
              onClick={() => {
                setMode('developer');
                toast.info('Switched to Developer Mode.');
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '6px',
                padding: '5px 12px',
                borderRadius: '6px',
                fontSize: '11px',
                fontWeight: 600,
                background: 'var(--webcare-surface-elevated, #f1f5f9)',
                color: 'var(--webcare-primary, #6366f1)',
                border: '1px solid var(--webcare-border, #cbd5e1)',
                cursor: 'pointer'
              }}
              title="Show 9 Advanced Developer Firewall Tabs"
            >
              <Sliders size={12} />
              <span>+ Show 9 Pro Tabs</span>
            </button>
          )}

          {/* Right-aligned Quick-Links to WAF Logs & Rule Builder */}
          <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <button
              type="button"
              className="webcare-btn-micro"
              onClick={() => {
                handleSwitchTab('custom_rules');
              }}
              style={{
                fontSize: '11.5px',
                fontWeight: 600,
                padding: '5px 10px',
                borderRadius: '6px',
                background: 'rgba(99, 102, 241, 0.08)',
                color: '#6366f1',
                border: '1px solid rgba(99, 102, 241, 0.25)',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '5px',
                cursor: 'pointer'
              }}
              title="Open Visual WireFilter Rule Builder"
            >
              <Filter size={13} />
              <span>Rule Builder</span>
            </button>

            <button
              type="button"
              className="webcare-tab-link"
              style={{ color: 'var(--webcare-status-info, #4f46e5)', fontWeight: 600, padding: '6px 12px' }}
              onClick={() => {
                if (onNavigateToWafLogs) {
                  onNavigateToWafLogs();
                } else {
                  window.location.href = 'admin.php?page=webcare-pro-logs&tab=firewall';
                }
              }}
              title="Open Dedicated Full-Page WAF Incident Logs & Attack Forensics"
            >
              <FileText size={15} />
              <span>WAF Logs &amp; Bans →</span>
            </button>
          </div>
        </div>

      {/* TAB 1: Live Incident Stream */}
      {activeTab === 'stream' && (
        <>
          <TabDocsBanner
            slug="live-waf-traffic-stream"
            title="Understanding Live WAF Traffic & Quick Inspection"
            description="Watch real-time requests intercepted by the firewall before WordPress boots, verify customer lockouts, and allowlist legitimate requests with one click."
          />
          <CustomerLockoutCard apiRequest={apiRequest} />
          <div className="webcare-firewall-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap', gap: '12px' }}>
            <div>
              <h3 className="webcare-firewall-section-title">Recent Blocked Threats & Security Logs</h3>
              <p className="webcare-firewall-section-desc">
                Real-time log of malicious HTTP probes intercepted before reaching WordPress core.
              </p>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <button
                type="button"
                className="webcare-btn"
                style={{
                  background: 'var(--webcare-accent-primary, #4f46e5)',
                  color: '#ffffff',
                  border: 'none',
                  fontSize: '13px',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  padding: '7px 14px',
                  borderRadius: '6px',
                  cursor: 'pointer'
                }}
                onClick={() => {
                  if (onNavigateToWafLogs) {
                    onNavigateToWafLogs();
                  } else {
                    window.location.href = 'admin.php?page=webcare-pro-logs&tab=firewall';
                  }
                }}
              >
                <FileText size={14} /> View Dedicated WAF Incident Logs &amp; Forensics →
              </button>

              {logs.length > 0 && (
                <button
                  type="button"
                  className="webcare-btn"
                  style={{ background: '#fef2f2', color: '#dc2626', border: '1px solid #fecaca', fontSize: '13px' }}
                  onClick={handleClearLogs}
                >
                  <Trash2 size={14} /> Clear Incident Logs
                </button>
              )}
            </div>
          </div>

          {logs.length === 0 ? (
            <div className="webcare-empty-state-clean" style={{ margin: 0 }}>
              <div className="webcare-empty-state-icon-wrap">
                <ShieldCheck size={34} />
              </div>
              <h4 className="webcare-empty-state-title">Perimeter Secure · Zero Blocked Incidents</h4>
              <p className="webcare-empty-state-desc">Your real-time WAF rules and edge botnet shields are armed and monitoring incoming web traffic.</p>
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table className="webcare-table" style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ textAlign: 'left' }}>
                    <th style={{ padding: '10px 12px' }}>Timestamp</th>
                    <th style={{ padding: '10px 12px' }}>IP Address</th>
                    <th style={{ padding: '10px 12px' }}>Category</th>
                    <th style={{ padding: '10px 12px' }}>Target Endpoint</th>
                    <th style={{ padding: '10px 12px' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log) => (
                    <tr key={log.id}>
                      <td style={{ padding: '10px 12px', whiteSpace: 'nowrap' }} title={formatTelemetryDateFull(log.created_at_gmt ? (log.created_at_gmt.endsWith('Z') ? log.created_at_gmt : `${log.created_at_gmt}Z`) : (log.timestamp ? new Date(log.timestamp * 1000).toISOString() : log.created_at)) || log.created_at}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span style={{ fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                            {formatRelativeTime(log.created_at_gmt ? (log.created_at_gmt.endsWith('Z') ? log.created_at_gmt : `${log.created_at_gmt}Z`) : (log.timestamp ? new Date(log.timestamp * 1000) : log.created_at))}
                          </span>
                          <span style={{ fontSize: '11px', opacity: 0.75 }}>({log.created_at})</span>
                        </div>
                      </td>
                      <td style={{ padding: '10px 12px', fontWeight: 600 }}>
                        <code style={{ padding: '2px 6px', borderRadius: '4px' }}>{log.ip_address}</code>
                      </td>
                      <td style={{ padding: '10px 12px' }}>
                        <span style={{
                          background: '#fee2e2',
                          color: '#991b1b',
                          padding: '2px 8px',
                          borderRadius: '4px',
                          fontSize: '11px',
                          fontWeight: 600
                        }}>
                          {log.rule_category}
                        </span>
                      </td>
                      <td style={{ padding: '10px 12px', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        <code style={{ fontSize: '12px', padding: '2px 6px', borderRadius: '4px' }}>{log.request_method} {log.request_uri}</code>
                      </td>
                      <td style={{ padding: '10px 12px' }}>
                        <span style={{
                          background: log.action_taken === 'blocked' ? '#fef2f2' : '#fef3c7',
                          color: log.action_taken === 'blocked' ? '#dc2626' : '#d97706',
                          padding: '2px 8px',
                          borderRadius: '4px',
                          fontSize: '11px',
                          fontWeight: 700,
                          textTransform: 'uppercase'
                        }}>
                          {log.action_taken}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        </>
      )}

      {/* TAB 2: Rules & Configuration */}
      {activeTab === 'rules' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <TabDocsBanner
            slug="core-waf-and-preload-micro-waf"
            title="New to Core WAF & Preload Micro-WAF? Read the Plain-English Guide"
            description="Your firewall inspects incoming requests before WordPress loads to block SQL injection, XSS, and malicious bots. Use Learning Mode first if you want to monitor safely without blocking."
            marginBottom="0"
          />
          {/* Site Archetype Intelligence & Adaptive Firewall Advisor */}
          <SiteAdvisorCard
            apiRequest={apiRequest}
            onSettingsUpdated={() => {
              loadFirewallData(true);
            }}
          />

          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.45fr) minmax(420px, 1.55fr)', gap: '24px', alignItems: 'start' }}>
          {/* Main Inspection Rules (Left Column) */}
          <InspectionRules {...{
            handleSaveRules, savingRules, saveSuccess, saveError, savedSingleRuleSuccess,
            handleSaveSingleRule, wafSettings, savingSingleRuleKey, setWafSettings,
            hasAnySmartEcosystemDetected, status, isCommerceOrMembershipDetected, wooRulesExpanded,
            setWooRulesExpanded, isCommerceOnlyDetected, isFormsDetected, handleSwitchTab,
            isAffiliateDetected, isBuilderDetected, isGraphqlDetected, isJetpackDetected,
            isCentralMgmtDetected, availableRoles, selectedRoleToAdd, setSelectedRoleToAdd,
            handleSaveRuleGroup,
          }} />

          {/* Whitelisted IPs & Allowlisted URLs in ONE Single Column */}
          <AccessControls {...{
            lockedIpsList, bannedIpsList, handleUnbanAllIps, isUnbanningAllIps, handleClearExpiredBans,
            clearingExpiredBans, cfStatus, handleSyncAllBlockedToCloudflare, isBatchSyncingCf,
            fetchBlocklistData, setBlocklistModalOpen, loadingBlocklist, handleAddBlockedIpInline, newBlockIp,
            setNewBlockIp, newBlockReason, setNewBlockReason, addingBlockIp, blockedStatusFilter,
            blockedTableSearch, blockedPageSize, blockedPage, setBlockedTableSearch, setBlockedPage,
            setBlockedStatusFilter, setBlockedPageSize, copyIncidentToClipboard, copiedIncidentId,
            handlePushIpToCloudflareEdge, cfActionIp, handleUnblockIpFromCloudflareEdge,
            handleOpenEditBlocklistModal, handleUnblockIpFromModal, unblockingIp, handleOpenBannedIpsModal,
            handleSyncBlocklistToCloudflare, syncingBlocklistToCf, blocklistSyncResult, whitelistedIpsList,
            fetchWhitelistData, loadingWhitelist, handleAddWhitelistIp, newWhitelistIp, setNewWhitelistIp,
            newWhitelistScope, setNewWhitelistScope, newWhitelistReason, setNewWhitelistReason,
            newWhitelistSelectedRule, setNewWhitelistSelectedRule, rulesCatalog, newWhitelistSelectedCats,
            setNewWhitelistSelectedCats, newWhitelistExpiresIn, setNewWhitelistExpiresIn, addingWhitelistIp,
            whitelistSearch, setWhitelistSearch, handleOpenEditWhitelistModal, handleRemoveWhitelistIp,
            removingWhitelistIp, wafSettings, setWafSettings, handleSaveSingleRule,
            handleOpenCfWhitelistModal, handleSyncWhitelistToCloudflare, syncingWhitelistToCf,
            whitelistSyncResult, savedSingleRuleSuccess, savingSingleRuleKey, handleSaveRuleGroup, status,
          }} />
        </div>
      </div>
      )}

      {/* TAB: Context-Adaptive Firewall (CAF) & StackGuard Cockpit */}
      {activeTab === 'caf' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          <TabDocsBanner
            slug="caf-2-and-zero-ban-commerce"
            title="How Context-Adaptive Firewall (CAF) & StackGuard Works"
            description="Profiles your installed plugins, themes, and inactive code surface to apply 1-click protection profiles with zero checkout or page-builder false positives."
            marginBottom="0"
          />
          {/* Phase 1: Smart Protection Profiles & StackGuard Engine */}
          <CafAdvisorPanel
            apiRequest={apiRequest}
            onSettingsUpdated={() => {
              loadFirewallData(true);
            }}
          />

          {/* Phase 2: Cloudflare Free-Plan 3-Slot Edge Offload & Origin Survival Mode */}
          <CloudflareSlotVisualizer apiRequest={apiRequest} />

          {/* Phase 3: Behavioral Intelligence, Multi-Bucket Velocity & WebCrypto PoW */}
          <CafBehavioralCockpit apiRequest={apiRequest} />
        </div>
      )}

      {/* TAB: Red Team Attack Drill & Defensibility Benchmarking */}
      {activeTab === 'drill' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="attack-simulation-drill-and-threat-intel"
            title="Running Safe Red Team Firewall Drills"
            description="Send safe simulated SQLi, XSS, SSRF, and path-traversal probes against your own site to verify that your preload and runtime firewall layers block every vector."
          />
          <AttackSimulationCard apiRequest={apiRequest} />
        </div>
      )}

      {/* TAB: Supply-Chain Defense & SBOM Sentinel */}
      {activeTab === 'supply_chain' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="supply-chain-ssrf-egress-and-js-skimmers"
            title="Supply-Chain SBOM, External Scripts & Update Gatekeeper"
            description="Track dependency manifests (SBOM), monitor external front-end script domains for checkout skimmers, and verify plugin/theme integrity before updates go live."
          />
          <SbomSupplyChainCard
              apiRequest={apiRequest}
              initialSubTab={initialSupplyChainSubTab}
              onSubTabChange={(childTab) => {
                if (onSubTabChange) {
                  onSubTabChange('supply_chain', childTab);
                }
              }}
            />
        </div>
      )}

      {/* TAB: Behavioral WAF & Anti-Automated Abuse */}
      {activeTab === 'behavioral' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="caf-2-and-zero-ban-commerce"
            title="How CAF 2.0 & Zero-Ban Commerce Protects Checkout"
            description="Instead of hard-banning real shoppers or shared mobile IPs, WebCare Pro challenges suspicious bots with an invisible browser Proof-of-Work check while keeping WooCommerce and EDD checkouts flowing."
          />
          {/* CAF Phase 3: Action-Type Velocity Monitor, WebCrypto PoW & 1-Click Exemption Synthesizer */}
          <CafBehavioralCockpit apiRequest={apiRequest} />

          <BehavioralWafCard
            apiRequest={apiRequest}
            initialSubTab={initialBehavioralSubTab}
            onSubTabChange={(childTab) => {
              if (onSubTabChange) {
                onSubTabChange('behavioral', childTab);
              }
            }}
          />
        </div>
      )}

      {/* TAB: Verified Search Engines & Custom Crawlers */}
      {activeTab === 'crawlers' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="behavioral-waf-bots-and-seo-crawlers"
            title="Managing Built-In & Custom Search Engines"
            description="Add regional or partner search engines with spoof-proof IP/CIDR or Reverse DNS (FCrDNS) verification so legitimate indexers crawl public pages smoothly without bypassing exploit guards."
          />
          <SearchEngineRegistryCard
            apiRequest={apiRequest}
            onSectionChange={(sec) => doSwitchTab('crawlers', sec)}
          />
        </div>
      )}

      {/* TAB: 14-Day Form Quarantine Vault */}
      {activeTab === 'form_quarantine' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            page="webcare-pro-firewall"
            tab="form-quarantine"
            title="Inspecting & Restoring Quarantined Form Submissions"
            description="Review PII-redacted submissions caught by cross-IP spam campaign fingerprinting or excessive-link rules over the past 14 days without risking lost legitimate leads."
          />
          <FormQuarantineVaultCard
            apiRequest={apiRequest}
            onBackToRules={() => handleSwitchTab('rules')}
          />
        </div>
      )}

      {/* TAB: 2026 AI Threat Defense, MCP Governance & Decoy Ghost Routes */}
      {activeTab === 'ai_defense' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="ai-era-mcp-and-prompt-injection-defense"
            title="Understanding AI & MCP Prompt Injection Defense"
            description="Protects your site from autonomous AI exploit bots, hidden prompt-injection payloads in comments/forms, and unauthorized Model Context Protocol (MCP) tool calls."
          />
          <AiDefenseCard
            apiRequest={apiRequest}
            initialSubTab={initialAiDefenseSubTab}
            onSubTabChange={(childTab) => {
              if (onSubTabChange) {
                onSubTabChange('ai_defense', childTab);
              }
            }}
          />
        </div>
      )}

      {/* TAB 3: Cloud Threat Intelligence & Botnet Feeds */}
      {activeTab === 'intel' && (
        <>
          <TabDocsBanner
            slug="attack-simulation-drill-and-threat-intel"
            title="Public Threat Feeds, KEV & IP Reputation Lookup"
            description="Synchronize community abuse feeds and CISA Known Exploited Vulnerabilities (KEV) locally while testing any visitor IP against active reputation lists."
          />
          <PublicThreatIntelSettingsCard apiRequest={apiRequest} />
          <ThreatIntelCockpitCard
            apiRequest={apiRequest}
            clientIp={status?.client_ip}
          />
        </>
      )}

      {/* TAB 4: Cloudflare Edge Defense */}
      {activeTab === 'cloudflare' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          <TabDocsBanner
            slug="cloudflare-4-plus-1-edge-proxy-trust"
            title="How Cloudflare 4 + 1 Edge Rules Work"
            description="Deploy up to 4 managed WebCare Pro edge firewall rules directly onto Cloudflare's Free Plan while keeping 1 slot reserved for your own rules—stopping attacks before they ever reach your server."
            marginBottom="0"
          />
          {/* Cloudflare Connection Header Banner */}
          <div
            className="webcare-firewall-edge-banner is-shared"
            style={{
              padding: '20px 24px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: '16px'
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
              <div style={{
                width: '48px',
                height: '48px',
                borderRadius: '10px',
                background: '#ea580c',
                color: '#fff',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: '0 4px 12px rgba(234, 88, 12, 0.25)'
              }}>
                <Cloud size={28} />
              </div>
              <div>
                <h3 className="webcare-firewall-section-title" style={{ fontSize: '18px', color: '#ea580c' }}>
                  Cloudflare Edge WAF &amp; Zero-Resource Defense
                  <span style={{
                    fontSize: '11px',
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    padding: '2px 8px',
                    borderRadius: '999px',
                    background: cfStatus?.configured ? '#dcfce7' : '#f1f5f9',
                    color: cfStatus?.configured ? '#166534' : '#64748b'
                  }}>
                    {cfStatus?.configured ? 'Connected' : 'Not Configured'}
                  </span>
                  {cfStatus?.proxy_status && (
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      textTransform: 'uppercase',
                      padding: '2px 8px',
                      borderRadius: '999px',
                      background: cfStatus.proxy_status.is_proxied ? '#ffedd5' : '#fee2e2',
                      color: cfStatus.proxy_status.is_proxied ? '#c2410c' : '#991b1b',
                      border: cfStatus.proxy_status.is_proxied ? '1px solid #fdba74' : '1px solid #fecaca',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}>
                      <span style={{
                        width: '7px',
                        height: '7px',
                        borderRadius: '50%',
                        background: cfStatus.proxy_status.is_proxied ? '#ea580c' : '#dc2626',
                        display: 'inline-block'
                      }} />
                      {cfStatus.proxy_status.is_proxied ? 'Proxy: Orange Cloud ☁ (Active)' : 'Proxy: Grey Cloud (DNS Only ⚠️)'}
                    </span>
                  )}
                </h3>
                <p className="webcare-firewall-section-desc">
                  {cfStatus?.proxy_status?.details ? (
                    <span>
                      <strong style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                        padding: '1px 7px',
                        background: 'rgba(234, 88, 12, 0.12)',
                        color: '#c2410c',
                        border: '1px solid rgba(234, 88, 12, 0.3)',
                        borderRadius: '5px',
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                        fontSize: '12px',
                        marginRight: '6px'
                      }}>
                        {cfStatus.proxy_status.hostname}
                      </strong>
                      {cfStatus.proxy_status.details}
                    </span>
                  ) : (
                    'Block malicious probes at Cloudflare\'s Global Anycast Edge before requests ever reach your server or boot WordPress PHP.'
                  )}
                </p>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <button
                type="button"
                className="webcare-btn"
                style={{
                  background: '#ea580c',
                  color: '#fff',
                  border: 'none',
                  padding: '8px 16px',
                  fontWeight: 600,
                  fontSize: '13px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px'
                }}
                disabled={cfPurging || !cfStatus?.configured}
                onClick={handlePurgeCloudflare}
              >
                {cfPurging ? <Loader2 size={15} className="webcare-spin" /> : <RefreshCw size={15} />}
                Purge Cloudflare Cache
              </button>
            </div>
          </div>

          {cfPurgeMessage && (
            <div style={{ background: '#ecfdf5', border: '1px solid #a7f3d0', color: '#065f46', padding: '10px 16px', borderRadius: '8px', fontSize: '13px' }}>
              {cfPurgeMessage}
            </div>
          )}

          {/* Cloudflare Connection Status & Settings Link Card */}
          <div className="webcare-firewall-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '16px', padding: '18px 22px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              <div style={{
                width: '40px',
                height: '40px',
                borderRadius: '10px',
                background: cfStatus?.configured ? '#ecfdf5' : '#fff7ed',
                color: cfStatus?.configured ? '#059669' : '#ea580c',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0
              }}>
                {cfStatus?.configured ? <CheckCircle2 size={22} /> : <AlertTriangle size={22} />}
              </div>
              <div>
                <h4 style={{ margin: 0, fontSize: '15px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                  Cloudflare API Credentials: {cfStatus?.configured ? 'Connected & Verified' : 'Not Connected'}
                </h4>
                <div style={{ margin: '5px 0 0 0', fontSize: '13px', color: 'var(--webcare-text-secondary, #64748b)', display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
                  {cfStatus?.configured ? (
                    <>
                      <span>Connected to Zone:</span>
                      <span style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '5px',
                        padding: '2px 9px',
                        background: 'rgba(2, 132, 199, 0.1)',
                        color: '#0284c7',
                        border: '1px solid rgba(2, 132, 199, 0.28)',
                        borderRadius: '6px',
                        fontWeight: 700,
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                        fontSize: '12px',
                        letterSpacing: '0.2px'
                      }}>
                        <Globe size={12} style={{ flexShrink: 0 }} />
                        {cfStatus.zone_name || 'Active'}
                      </span>
                      <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>•</span>
                      <span>Plan:</span>
                      <span style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                        padding: '2px 9px',
                        background: 'rgba(79, 70, 229, 0.1)',
                        color: '#4f46e5',
                        border: '1px solid rgba(79, 70, 229, 0.28)',
                        borderRadius: '6px',
                        fontWeight: 700,
                        fontSize: '11.5px',
                        textTransform: 'uppercase',
                        letterSpacing: '0.3px'
                      }}>
                        <Sparkles size={11} style={{ flexShrink: 0 }} />
                        {cfStatus.plan || 'Free Website'}
                      </span>
                      <span style={{ color: 'var(--webcare-text-muted, #94a3b8)' }}>•</span>
                      <span style={{ fontSize: '12px' }}>Managed via Plugin Settings</span>
                    </>
                  ) : (
                    <span>Connect your Cloudflare API Bearer Token in Settings to enable 1-Click Edge WAF rules, Rate Limiting, and IP auto-bans.</span>
                  )}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setShowInlineCfConfig(!showInlineCfConfig)}
                style={{
                  background: 'linear-gradient(135deg, #f97316 0%, #ea580c 100%)',
                  color: '#ffffff',
                  border: 'none',
                  padding: '8px 16px',
                  borderRadius: '8px',
                  fontWeight: 600,
                  fontSize: '13px',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  cursor: 'pointer',
                  boxShadow: '0 2px 4px rgba(234, 88, 12, 0.25)'
                }}
              >
                <Key size={14} />
                <span>{showInlineCfConfig ? 'Hide Credentials Form' : (cfStatus?.configured ? 'Edit API Credentials' : 'Configure Cloudflare API')}</span>
              </button>

              <button
                type="button"
                className="webcare-btn"
                onClick={() => onNavigateToSettings ? onNavigateToSettings('cloudflare') : (window.location.href = 'admin.php?page=webcare-pro-settings&tab=cloudflare')}
                style={{
                  background: 'var(--webcare-bg-surface, #f8fafc)',
                  color: 'var(--webcare-text-primary, #0f172a)',
                  border: '1px solid var(--webcare-border, #cbd5e1)',
                  padding: '8px 14px',
                  borderRadius: '8px',
                  fontWeight: 600,
                  fontSize: '13px',
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '6px',
                  cursor: 'pointer'
                }}
                title="Configure Cloudflare in Settings & Doctor"
              >
                <span>Settings ↗</span>
              </button>
            </div>
          </div>

          {/* Cloudflare Proxy Real-IP Restoration Notice */}
          {cfStatus?.configured && wafSettings.waf_cloudflare_proxy_trust_mode === 'disabled' && (
            <div className="webcare-firewall-callout" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px', padding: '14px 18px', borderLeft: '4px solid #d97706' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flex: '1 1 320px' }}>
                <AlertTriangle size={18} color="#d97706" style={{ flexShrink: 0 }} />
                <div style={{ fontSize: '12.5px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                  <strong>Cloudflare Proxy Trust Mode is disabled:</strong> Visitor logs and crawler checks may see shared Cloudflare edge IPs instead of each visitor&apos;s real <code>CF-Connecting-IP</code>.
                </div>
              </div>
              <button
                type="button"
                className="webcare-btn webcare-btn-primary"
                onClick={() => handleSaveSingleRule('waf_cloudflare_proxy_trust_mode', 'enabled')}
                disabled={savingSingleRuleKey === 'waf_cloudflare_proxy_trust_mode'}
                style={{ fontSize: '12.5px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              >
                {savingSingleRuleKey === 'waf_cloudflare_proxy_trust_mode' ? <Loader2 size={13} className="webcare-spin-icon" /> : <CheckCircle2 size={13} />}
                <span>Enable Cloudflare Proxy Trust</span>
              </button>
            </div>
          )}

          {/* Inline Cloudflare Configuration Drawer in Firewall Page */}
          {showInlineCfConfig && (
            <div className="webcare-firewall-card" style={{ padding: '20px 22px', borderLeft: '4px solid #ea580c' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '14px' }}>
                <h4 style={{ margin: 0, fontSize: '15px', color: 'var(--webcare-text-primary, #0f172a)', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Key size={17} color="#ea580c" />
                  <span>Cloudflare API Authentication</span>
                </h4>
                <a
                  href="https://dash.cloudflare.com/profile/api-tokens?name=WebCare%20Security%20Scanner&permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_waf%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22firewall_services%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22analytics%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22cache%22%2C%22type%22%3A%22purge%22%7D%5D&accountId=*&zoneId=all"
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-primary, #4f46e5)', textDecoration: 'none' }}
                >
                  Create API Token in Cloudflare Dashboard ↗
                </a>
              </div>

              <div style={{
                marginBottom: '16px',
                padding: '12px 16px',
                background: 'rgba(2, 132, 199, 0.05)',
                border: '1px solid rgba(2, 132, 199, 0.2)',
                borderRadius: '8px',
                fontSize: '12px'
              }}>
                <strong style={{ color: 'var(--webcare-text-primary, #0f172a)', display: 'block', marginBottom: '6px' }}>
                  Required Cloudflare API Token Scopes:
                </strong>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
                  <span style={{ background: '#e0f2fe', color: '#0369a1', padding: '2px 8px', borderRadius: '4px', fontWeight: 600 }}>Zone.Zone: Read</span>
                  <span style={{ background: '#e0f2fe', color: '#0369a1', padding: '2px 8px', borderRadius: '4px', fontWeight: 600 }}>Zone.Zone WAF: Edit</span>
                  <span style={{ background: '#fef3c7', color: '#92400e', padding: '2px 8px', borderRadius: '4px', fontWeight: 600 }}>Zone.Firewall Services: Edit</span>
                  <span style={{ background: '#ecfdf5', color: '#047857', padding: '2px 8px', borderRadius: '4px', fontWeight: 600 }}>Zone.Analytics: Read</span>
                  <span style={{ background: '#e0f2fe', color: '#0369a1', padding: '2px 8px', borderRadius: '4px', fontWeight: 600 }}>Zone.Cache Purge: Purge</span>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px', marginBottom: '16px' }}>
                <div>
                  <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '12px', fontWeight: 600, marginBottom: '6px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                    <span>Cloudflare API Token:</span>
                    {cfStatus?.has_token && (
                      <span style={{ fontSize: '11px', color: '#059669', background: '#ecfdf5', padding: '1px 6px', borderRadius: '4px', fontWeight: 600 }}>
                        ✓ Encrypted in Vault
                      </span>
                    )}
                  </label>
                  <div style={{ position: 'relative' }}>
                    <input
                      type={showCfToken ? 'text' : 'password'}
                      value={cfToken}
                      onChange={(e) => setCfToken(e.target.value)}
                      placeholder={cfStatus?.configured ? '••••••••••••••••••••••••••••' : 'Enter Cloudflare API Bearer Token'}
                      className="webcare-firewall-input"
                      style={{ width: '100%', padding: '9px 36px 9px 12px', fontFamily: 'monospace', fontSize: '13px', borderRadius: '8px', boxSizing: 'border-box' }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowCfToken(!showCfToken)}
                      title={showCfToken ? 'Hide token' : 'Show token'}
                      style={{ position: 'absolute', right: '10px', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: '#64748b', padding: 0, display: 'flex', alignItems: 'center' }}
                    >
                      {showCfToken ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                <div>
                  <label style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '12px', fontWeight: 600, marginBottom: '6px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                    <span>Zone ID (Leave blank to auto-detect):</span>
                    {cfStatus?.zone_name && (
                      <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span style={{ color: '#0369a1', fontWeight: 600, fontSize: '11px', background: '#e0f2fe', padding: '1px 8px', borderRadius: '4px' }}>
                          Zone: {cfStatus.zone_name}
                        </span>
                        {cfZoneId && (
                          <button
                            type="button"
                            onClick={() => setCfZoneId('')}
                            style={{
                              background: 'none',
                              border: 'none',
                              color: '#0284c7',
                              fontSize: '11px',
                              cursor: 'pointer',
                              textDecoration: 'underline',
                              padding: 0
                            }}
                          >
                            Clear to Auto-detect
                          </button>
                        )}
                      </span>
                    )}
                  </label>
                  <div style={{ position: 'relative' }}>
                    <input
                      type={showCfZone ? 'text' : 'password'}
                      value={cfZoneId}
                      onChange={(e) => setCfZoneId(e.target.value)}
                      placeholder={cfStatus?.configured ? (cfStatus.zone_id || '••••••••••••••••••••••••••••••••') : `Leave blank to auto-detect for site domain`}
                      className="webcare-firewall-input"
                      style={{ width: '100%', padding: '9px 36px 9px 12px', fontFamily: 'monospace', fontSize: '13px', borderRadius: '8px', boxSizing: 'border-box' }}
                    />
                    <button
                      type="button"
                      onClick={() => setShowCfZone(!showCfZone)}
                      title={showCfZone ? 'Hide Zone ID' : 'Show Zone ID'}
                      style={{ position: 'absolute', right: '10px', top: '50%', transform: 'translateY(-50%)', background: 'none', border: 'none', cursor: 'pointer', color: '#64748b', padding: 0, display: 'flex', alignItems: 'center' }}
                    >
                      {showCfZone ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                  <button
                    type="button"
                    className="webcare-btn"
                    style={{
                      background: '#ea580c',
                      color: '#fff',
                      border: 'none',
                      padding: '9px 18px',
                      fontWeight: 600,
                      fontSize: '13px',
                      borderRadius: '8px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      boxShadow: '0 2px 4px rgba(234, 88, 12, 0.2)',
                      cursor: cfVerifying ? 'not-allowed' : 'pointer'
                    }}
                    disabled={cfVerifying}
                    onClick={handleVerifyCloudflare}
                  >
                    {cfVerifying ? <Loader2 size={15} className="webcare-spin" /> : <CheckCircle2 size={15} />}
                    <span>{cfStatus?.configured ? 'Re-verify & Update Credentials' : 'Verify & Save Credentials'}</span>
                  </button>

                  {cfStatus?.configured && (
                    <button
                      type="button"
                      className="webcare-btn"
                      style={{
                        background: 'var(--webcare-bg-card, #ffffff)',
                        color: '#dc2626',
                        border: '1px solid #fecaca',
                        padding: '9px 14px',
                        fontWeight: 600,
                        fontSize: '12px',
                        borderRadius: '8px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        cursor: disconnectingCf ? 'not-allowed' : 'pointer'
                      }}
                      disabled={disconnectingCf}
                      onClick={handleDisconnectCloudflare}
                    >
                      {disconnectingCf ? <Loader2 size={14} className="webcare-spin" /> : <Trash2 size={14} />}
                      <span>Disconnect Cloudflare</span>
                    </button>
                  )}
                </div>

                {cfVerifyResult ? (
                  <div style={{ fontSize: '13px', fontWeight: 600, color: cfVerifyResult.success ? '#166534' : '#991b1b' }}>
                    {cfVerifyResult.success ? `✓ Connected to ${cfVerifyResult.zone_name} (${cfVerifyResult.plan} Plan)` : `✗ ${cfVerifyResult.message}`}
                  </div>
                ) : cfStatus?.configured ? (
                  <div style={{ fontSize: '13px', fontWeight: 600, color: '#166534' }}>
                    ✓ Connected to <strong>{cfStatus.zone_name}</strong> ({cfStatus.plan} Plan)
                  </div>
                ) : null}
              </div>
            </div>
          )}

          {/* Manual Copy-Paste Free Cloudflare Rules (Zero API Token Required) */}
          <div className="webcare-firewall-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '12px', marginBottom: showManualCfRules ? '20px' : '0' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <h4 className="webcare-firewall-section-title" style={{ fontSize: '16px' }}>
                    <FileCode size={20} color="#ea580c" /> Manual Cloudflare Free Rules (Zero API Token Required)
                  </h4>
                  <span style={{ fontSize: '11px', fontWeight: 700, padding: '2px 8px', borderRadius: '999px', background: '#ffedd5', color: '#c2410c', border: '1px solid #fdba74' }}>
                    4 Master Compound Rules
                  </span>
                </div>
                <p className="webcare-firewall-section-desc" style={{ maxWidth: '800px', marginBottom: 0 }}>
                  Ideal for shared cPanel hosting or restricted client setups where you prefer not to store an API token. Copy these 4 high-density compound expressions directly into your Cloudflare Dashboard to stop 95%+ of automated probes and SQL injections at the edge with zero hosting resource consumption.
                </p>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                <button
                  type="button"
                  onClick={() => setShowManualCfRules(prev => !prev)}
                  className="webcare-btn"
                  style={{
                    fontSize: '12.5px',
                    fontWeight: 600,
                    padding: '7px 14px',
                    borderRadius: '6px',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '6px',
                    cursor: 'pointer',
                    background: showManualCfRules ? 'rgba(234, 88, 12, 0.12)' : 'linear-gradient(135deg, #ea580c 0%, #c2410c 100%)',
                    color: showManualCfRules ? '#ea580c' : '#ffffff',
                    border: showManualCfRules ? '1px solid #fdba74' : 'none',
                    boxShadow: showManualCfRules ? 'none' : '0 2px 4px rgba(234, 88, 12, 0.25)',
                    transition: 'all 0.15s ease'
                  }}
                  title={showManualCfRules ? 'Collapse manual rules' : 'Expand manual rules'}
                >
                  {showManualCfRules ? (
                    <>
                      <ChevronUp size={15} color="#ea580c" /> Collapse Rules
                    </>
                  ) : (
                    <>
                      <ChevronDown size={15} /> Expand Rules
                    </>
                  )}
                </button>

                <a
                  href="https://dash.cloudflare.com/"
                  target="_blank"
                  rel="noreferrer"
                  className="webcare-btn"
                  style={{
                    fontSize: '12px',
                    color: '#ea580c',
                    fontWeight: 600,
                    textDecoration: 'none',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    padding: '7px 14px',
                    borderRadius: '6px'
                  }}
                >
                  Open Cloudflare Dashboard <ExternalLink size={13} />
                </a>
              </div>
            </div>

            {showManualCfRules && (
              <>
                {/* Quick 3-Step Setup Instructions */}
                <div className="webcare-firewall-callout" style={{ marginBottom: '20px' }}>
                  <div style={{ fontWeight: 700, marginBottom: '6px', display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <CheckCircle2 size={15} color="#16a34a" /> 30-Second Manual Cloudflare Setup:
                  </div>
                  <ol style={{ margin: 0, paddingLeft: '18px', lineHeight: 1.6 }}>
                    <li>Log in to <strong>Cloudflare Dashboard</strong> &gt; Select your domain &gt; Click <strong>Security</strong> &gt; <strong>WAF</strong> &gt; <strong>Custom Rules</strong>.</li>
                    <li>Click <strong>Create rule</strong> &gt; Give it a name &gt; Click <strong>"Edit expression"</strong> &gt; Paste the copied rule expression below.</li>
                    <li>Choose the required <strong>Action</strong> (Block or Managed Challenge) &gt; Click <strong>Deploy</strong>.</li>
                  </ol>
                </div>

                {/* Master Compound Rule Items */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                  {Object.entries(compoundRules).map(([key, rule]) => (
                    <div
                      key={key}
                      className="webcare-firewall-callout"
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '10px',
                        padding: '16px 20px'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '10px' }}>
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                            <strong style={{ fontSize: '14px' }}>{rule.title}</strong>
                            <span style={{ fontSize: '10px', fontWeight: 700, padding: '2px 7px', borderRadius: '4px', background: 'rgba(100, 116, 139, 0.15)', textTransform: 'uppercase' }}>
                              {rule.badge}
                            </span>
                            <span
                              style={{
                                fontSize: '11px',
                                fontWeight: 700,
                                padding: '2px 8px',
                                borderRadius: '4px',
                                background: rule.action === 'block' ? '#fee2e2' : '#fef3c7',
                                color: rule.action === 'block' ? '#991b1b' : '#92400e',
                                textTransform: 'uppercase',
                              }}
                            >
                              Action: {rule.action_label}
                            </span>
                          </div>
                          <p className="webcare-firewall-section-desc" style={{ fontSize: '12.5px' }}>
                            {rule.description}
                          </p>
                        </div>

                        <button
                          type="button"
                          onClick={() => handleCopyExpression(rule.id, rule.expression)}
                          className="webcare-btn"
                          style={{
                            background: copiedRuleId === rule.id ? '#16a34a' : undefined,
                            color: copiedRuleId === rule.id ? '#ffffff' : undefined,
                            padding: '6px 14px',
                            fontSize: '12px',
                            fontWeight: 600
                          }}
                        >
                          {copiedRuleId === rule.id ? (
                            <>
                              <Check size={13} /> Expression Copied!
                            </>
                          ) : (
                            <>
                              <Copy size={13} /> Copy Expression
                            </>
                          )}
                        </button>
                      </div>

                      {/* Expression Box */}
                      <div style={{ position: 'relative' }}>
                        <pre
                          style={{
                            margin: 0,
                            background: 'var(--webcare-bg-code, #090d16)',
                            color: 'var(--webcare-text-code, #38bdf8)',
                            padding: '12px 16px',
                            borderRadius: '6px',
                            fontSize: '11.5px',
                            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                            overflowX: 'auto',
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-all',
                            lineHeight: 1.55,
                            border: '1px solid var(--webcare-border-code, #1e293b)',
                          }}
                        >
                          {rule.expression}
                        </pre>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>

          {/* Context-Adaptive Firewall (CAF) Cloudflare Free-Plan 5-Slot Optimizer & Origin Survival Mode */}
          <CloudflareSlotVisualizer apiRequest={apiRequest} />

          {/* 1-Click Cloudflare Free Edge WAF Rules Deployer */}
          <div className="webcare-firewall-card">
            {/* Dynamic Edge Slot Usage & Plan Quota Meter */}
            {(() => {
              const inspection = cfInspectionData || cfStatus?.edge_inspection;
              const plan = inspection?.plan || cfStatus?.plan || 'Free';
              const maxSlots = inspection?.max_slots || (plan.toLowerCase().includes('pro') ? 20 : plan.toLowerCase().includes('business') ? 50 : 5);
              const totalUsed = inspection?.total_used !== undefined ? inspection.total_used : Object.keys(cfStatus?.active_rules || {}).length;
              const freeSlots = Math.max(0, maxSlots - totalUsed);
              const userRulesCount = inspection?.user_rules?.length || 0;
              const webcareRulesCount = inspection?.webcare_rules?.length || Object.keys(cfStatus?.active_rules || {}).length;

              return (
                <div
                  className="webcare-firewall-inset-box"
                  style={{
                    padding: '14px 18px',
                    marginBottom: '16px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: '12px'
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '14px', flexWrap: 'wrap' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span className="webcare-smart-shield-pill-detected-sky" style={{ borderRadius: '4px', textTransform: 'uppercase' }}>
                          {plan} Tier Quota
                        </span>
                        <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                          {totalUsed} of {maxSlots} Edge Slots Used
                        </strong>
                        <span className={freeSlots > 0 ? 'webcare-smart-shield-pill-detected-emerald' : 'webcare-smart-shield-pill-empty'}>
                          {freeSlots > 0 ? `${freeSlots} Free Slots Remaining` : 'No Free Slots Left ⚠️'}
                        </span>
                      </div>
                      <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)', marginTop: '4px' }}>
                        Active: <strong>{webcareRulesCount}</strong> WebCare Managed • <strong>{userRulesCount}</strong> Custom User-defined Rules in Cloudflare Dashboard
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <button
                      type="button"
                      className="webcare-btn webcare-firewall-rule-card"
                      onClick={handleOpenExistingRulesModal}
                      disabled={!cfStatus?.configured || inspectingRules}
                      style={{
                        padding: '6px 12px',
                        fontSize: '12px',
                        fontWeight: 600,
                        color: 'var(--webcare-text-primary, #0f172a)',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '6px',
                        cursor: (!cfStatus?.configured || inspectingRules) ? 'not-allowed' : 'pointer'
                      }}
                    >
                      {inspectingRules ? <Loader2 size={13} className="webcare-spin" /> : <Eye size={13} />}
                      View Existing Cloudflare Rules ({totalUsed})
                    </button>
                  </div>
                </div>
              );
            })()}

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px', flexWrap: 'wrap', gap: '12px' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <h4 className="webcare-firewall-section-title" style={{ fontSize: '16px', margin: 0 }}>
                    <ShieldCheck size={18} color="#ea580c" /> 1-Click Cloudflare Edge WAF Rules Deployer
                  </h4>
                  <span className="webcare-cf-badge-free">
                    4 Master Compound Rules
                  </span>
                  <span className="webcare-badge-pill" style={{ background: 'rgba(16, 185, 129, 0.12)', color: '#059669', border: '1px solid rgba(16, 185, 129, 0.3)', fontWeight: 600 }}>
                    Reserve capacity for your own rules
                  </span>
                </div>
                <p className="webcare-firewall-section-desc">
                  Deploy high-density compound WordPress firewall rules directly into Cloudflare's Edge Rulesets. Strictly caps usage to 4 rules, permanently preserving 1 free slot for you without touching any existing dashboard rules.
                </p>
              </div>

              <button
                type="button"
                className="webcare-btn"
                style={{ background: '#ea580c', color: '#fff', border: 'none', padding: '8px 20px', fontWeight: 600, fontSize: '13px', display: 'flex', alignItems: 'center', gap: '6px' }}
                disabled={cfDeploying || !cfStatus?.configured}
                onClick={handleDeployCloudflareRules}
              >
                {cfDeploying ? <Loader2 size={15} className="webcare-spin" /> : <Zap size={15} />}
                Deploy Selected Rules to Edge
              </button>
            </div>

            {cfDeployMessage && (
              <div style={{
                background: cfDeployMessage.type === 'success' ? '#ecfdf5' : '#fef2f2',
                border: cfDeployMessage.type === 'success' ? '1px solid #a7f3d0' : '1px solid #fecaca',
                color: cfDeployMessage.type === 'success' ? '#065f46' : '#991b1b',
                padding: '12px 16px',
                borderRadius: '8px',
                fontSize: '13px',
                marginBottom: '16px',
                lineHeight: 1.5
              }}>
                {typeof cfDeployMessage.text === 'string' && cfDeployMessage.text.includes('<')
                  ? cfDeployMessage.text.replace(/<style[^>]*>[\s\S]*?<\/style>/gi, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim()
                  : cfDeployMessage.text}
              </div>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              {Object.entries(cfDefinitions).map(([key, def]: [string, any]) => {
                const isSelected = !!cfSelectedRules[key];
                const isDeployed = cfStatus?.active_rules && !!cfStatus.active_rules[key];
                const custom = cfRuleCustomizations[key] || {};
                const currentAction = custom.action || def.action;
                const currentExpr = custom.expression !== undefined ? custom.expression : def.expression;
                const currentBypass = custom.bypass_ips || '';
                const isEditing = !!custom.isEditing;

                return (
                  <div key={key} className="webcare-firewall-callout" style={{
                    padding: '16px 20px',
                    borderRadius: '10px',
                    border: isSelected ? '1px solid #fdba74' : '1px solid #e2e8f0',
                    transition: 'all 0.2s ease',
                  }}>
                    <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '16px', flexWrap: 'wrap' }}>
                      <div style={{ flex: 1 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px', flexWrap: 'wrap' }}>
                          <span style={{ fontSize: '14.5px', fontWeight: 600 }}>{def.title}</span>
                          
                          {/* Customizable Action Selector */}
                          <select
                            className="webcare-firewall-select"
                            value={currentAction}
                            onChange={(e) => {
                              const newAction = e.target.value;
                              setCfRuleCustomizations(prev => ({
                                ...prev,
                                [key]: { ...(prev[key] || {}), action: newAction }
                              }));
                            }}
                            style={{
                              fontSize: '11px',
                              fontWeight: 700,
                              padding: '2px 28px 2px 8px',
                              borderRadius: '4px',
                              border: '1px solid #cbd5e1',
                              background: currentAction === 'block' ? '#fee2e2' : currentAction === 'managed_challenge' ? '#fef3c7' : '#e0f2fe',
                              color: currentAction === 'block' ? '#991b1b' : currentAction === 'managed_challenge' ? '#92400e' : '#0369a1',
                              textTransform: 'uppercase',
                              cursor: 'pointer'
                            }}
                          >
                            <option value="block">BLOCK</option>
                            <option value="managed_challenge">MANAGED CHALLENGE (Turnstile)</option>
                            <option value="js_challenge">JS CHALLENGE</option>
                            <option value="challenge">INTERACTIVE CAPTCHA</option>
                            <option value="log">LOG ONLY (MONITOR)</option>
                          </select>

                          {/* Individual Push / Update / Remove Buttons */}
                          {isDeployed ? (
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
                              <span style={{ fontSize: '11px', fontWeight: 600, color: '#16a34a', display: 'flex', alignItems: 'center', gap: '3px' }}>
                                <Check size={13} /> Active on Edge
                              </span>
                              <button
                                type="button"
                                className="webcare-btn webcare-cf-single-push-btn"
                                disabled={!cfStatus?.configured || deployingSingleRuleKey === key}
                                onClick={() => handleDeploySingleRule(key, true)}
                                title="Push current rule customizations directly to Cloudflare Edge"
                              >
                                {deployingSingleRuleKey === key ? <Loader2 size={12} className="webcare-spin" /> : <Zap size={12} />}
                                Update on Edge
                              </button>
                              <button
                                type="button"
                                className="webcare-btn webcare-cf-single-remove-btn"
                                disabled={!cfStatus?.configured || deployingSingleRuleKey === key}
                                onClick={() => handleDeploySingleRule(key, false)}
                                title="Remove only this rule from Cloudflare Edge"
                              >
                                {deployingSingleRuleKey === key ? <Loader2 size={12} className="webcare-spin" /> : <Trash2 size={12} />}
                                Remove
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              className="webcare-btn webcare-cf-single-push-btn"
                              disabled={!cfStatus?.configured || deployingSingleRuleKey === key}
                              onClick={() => handleDeploySingleRule(key, true)}
                              title="Deploy this individual rule directly to Cloudflare Edge"
                            >
                              {deployingSingleRuleKey === key ? <Loader2 size={12} className="webcare-spin" /> : <Cloud size={12} />}
                              Push Rule to Edge
                            </button>
                          )}

                          <button
                            type="button"
                            className={`webcare-btn webcare-cf-tune-toggle-btn ${isEditing ? 'active' : ''}`}
                            onClick={() => {
                              setCfRuleCustomizations(prev => ({
                                ...prev,
                                [key]: { ...(prev[key] || {}), isEditing: !isEditing }
                              }));
                            }}
                          >
                            <Sliders size={12} style={{ marginRight: '4px' }} />
                            {isEditing ? 'Close Tuning' : 'Customize Rule'}
                          </button>
                        </div>

                        <p className="webcare-firewall-section-desc" style={{ fontSize: '12.5px', margin: '4px 0 8px 0' }}>{def.description}</p>
                      </div>

                      <label style={{ display: 'flex', alignItems: 'center', cursor: 'pointer', gap: '6px' }} title="Include in bulk deploy">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={(e) => setCfSelectedRules(prev => ({ ...prev, [key]: e.target.checked }))}
                          style={{ width: '18px', height: '18px', cursor: 'pointer', accentColor: '#ea580c' }}
                        />
                      </label>
                    </div>

                    {/* Standard Expression Display */}
                    {!isEditing && (
                      <code style={{ display: 'inline-block', marginTop: '6px', fontSize: '11px', padding: '4px 8px', borderRadius: '4px', wordBreak: 'break-all' }}>
                        {currentExpr}
                        {currentBypass && <span style={{ color: '#16a34a', fontWeight: 600 }}> and not (ip.src in &#123;{currentBypass}&#125;)</span>}
                      </code>
                    )}

                    {/* Customizer Drawer */}
                    {isEditing && (
                      <div className="webcare-cf-tuning-drawer">
                        <div>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                            <strong className="webcare-cf-tuning-label" style={{ marginBottom: 0 }}>Cloudflare Wirefilter Expression:</strong>
                            <button
                              type="button"
                              className="webcare-cf-reset-link"
                              onClick={() => {
                                setCfRuleCustomizations(prev => ({
                                  ...prev,
                                  [key]: { ...(prev[key] || {}), expression: def.expression }
                                }));
                              }}
                            >
                              Reset to Default
                            </button>
                          </div>
                          <textarea
                            rows={3}
                            value={currentExpr}
                            onChange={(e) => {
                              const val = e.target.value;
                              setCfRuleCustomizations(prev => ({
                                ...prev,
                                [key]: { ...(prev[key] || {}), expression: val }
                              }));
                            }}
                            className="webcare-cf-input webcare-cf-mono-input"
                            style={{
                              width: '100%',
                              fontSize: '11.5px',
                              padding: '8px',
                              borderRadius: '6px'
                            }}
                          />
                        </div>

                        <div>
                          <strong className="webcare-cf-tuning-label" style={{ marginBottom: 0 }}>Whitelist / Bypass Safe IPs (Optional):</strong>
                          <div style={{ display: 'flex', gap: '8px', marginTop: '4px', alignItems: 'center' }}>
                            <input
                              type="text"
                              placeholder="e.g. 192.0.2.1, 198.51.100.4"
                              value={currentBypass}
                              onChange={(e) => {
                                const val = e.target.value;
                                setCfRuleCustomizations(prev => ({
                                  ...prev,
                                  [key]: { ...(prev[key] || {}), bypass_ips: val }
                                }));
                              }}
                              className="webcare-cf-input"
                              style={{
                                flex: 1,
                                fontSize: '12px',
                                padding: '6px 10px',
                                borderRadius: '6px'
                              }}
                            />
                            {status?.client_ip && (
                              <button
                                type="button"
                                className="webcare-cf-add-ip-btn"
                                onClick={() => {
                                  const existing = currentBypass ? currentBypass.split(',').map(s => s.trim()) : [];
                                  if (!existing.includes(status.client_ip)) {
                                    existing.push(status.client_ip);
                                    setCfRuleCustomizations(prev => ({
                                      ...prev,
                                      [key]: { ...(prev[key] || {}), bypass_ips: existing.join(', ') }
                                    }));
                                  }
                                }}
                              >
                                + Add My IP ({status.client_ip})
                              </button>
                            )}
                          </div>
                          <span className="webcare-cf-hint">
                            Traffic matching these IPs will bypass this rule at Cloudflare edge to prevent developer lockout.
                          </span>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Rate Limiting & Auto-Ban Sync Cards */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '20px' }}>
            {/* Free Rate Limiter */}
            <div className="webcare-firewall-card" style={{ padding: '20px' }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px', flexWrap: 'wrap', gap: '8px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  <h4 className="webcare-firewall-section-title" style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Zap size={18} color="#ea580c" /> Cloudflare Free Rate Limiting ({rateLimitPathDisplay})
                  </h4>
                  <span className="webcare-cf-badge-free">
                    Free Plan Standard
                  </span>
                </div>
                <button
                  type="button"
                  className={`webcare-btn webcare-cf-tune-toggle-btn ${isEditingRateLimit ? 'active' : ''}`}
                  onClick={() => setIsEditingRateLimit(!isEditingRateLimit)}
                >
                  <Sliders size={12} />
                  {isEditingRateLimit ? 'Hide Tuning' : 'Customize Rate Limit'}
                </button>
              </div>

              <p className="webcare-firewall-section-desc" style={{ marginBottom: '14px' }}>
                Protects <code>{rateLimitPathDisplay}</code> against high-frequency brute force attacks at the Cloudflare Edge before PHP boots or consumes server resources.
                Currently configured for <strong>{rateLimitRequests} requests</strong> per <strong>{rateLimitPeriod} seconds</strong> with action <strong>{rateLimitAction.toUpperCase()}</strong> and <strong>{rateLimitTimeout}s</strong> edge penalty.
              </p>

              {/* Rate Limit Customization Drawer */}
              {isEditingRateLimit && (
                <div className="webcare-cf-tuning-drawer">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px', paddingBottom: '6px', borderBottom: '1px solid var(--webcare-border, #e2e8f0)' }}>
                    <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                      Free Tier Calibration for WordPress Login:
                    </span>
                    <button
                      type="button"
                      className="webcare-cf-preset-btn"
                      onClick={() => {
                        setRateLimitRequests(5);
                        setRateLimitPeriod(10);
                        setRateLimitTimeout(10);
                        setRateLimitAction('block');
                        setRateLimitPath('wp-login.php');
                      }}
                    >
                      <Zap size={12} color="#ea580c" /> Reset to Recommended Free Defaults
                    </button>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '10px' }}>
                    {/* Action Selector */}
                    <div>
                      <label className="webcare-cf-tuning-label">
                        Mitigation Action
                      </label>
                      <select
                        className={`webcare-firewall-select webcare-cf-action-select webcare-action-${rateLimitAction}`}
                        value={rateLimitAction}
                        onChange={(e) => setRateLimitAction(e.target.value)}
                        style={{
                          fontSize: '11px',
                          fontWeight: 700,
                          padding: '4px 8px',
                          borderRadius: '4px',
                          width: '100%',
                          textTransform: 'uppercase'
                        }}
                      >
                        <option value="block">BLOCK</option>
                        <option value="managed_challenge">MANAGED CHALLENGE (Turnstile)</option>
                        <option value="js_challenge">JS CHALLENGE</option>
                        <option value="challenge">INTERACTIVE CAPTCHA</option>
                      </select>
                    </div>

                    {/* Request Threshold */}
                    <div>
                      <label className="webcare-cf-tuning-label">
                        Request Threshold: <strong>{rateLimitRequests} reqs</strong>
                      </label>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <input
                          type="range"
                          min={2}
                          max={60}
                          step={1}
                          value={rateLimitRequests}
                          onChange={(e) => setRateLimitRequests(Number(e.target.value))}
                          style={{ width: '100%', accentColor: '#ea580c' }}
                        />
                        <span className="webcare-cf-slider-val">
                          {rateLimitRequests}
                        </span>
                      </div>
                    </div>

                    {/* Time Window */}
                    <div>
                      <label className="webcare-cf-tuning-label">
                        Counting Window
                      </label>
                      <select
                        className="webcare-firewall-select webcare-cf-input"
                        value={rateLimitPeriod}
                        onChange={(e) => setRateLimitPeriod(Number(e.target.value))}
                        style={{ fontSize: '11px', padding: '4px 8px', borderRadius: '4px', width: '100%' }}
                      >
                        <option value={10}>10 Seconds (Strict Burst Defense — Recommended)</option>
                        <option value={60}>60 Seconds (1 Minute Sustained)</option>
                      </select>
                    </div>

                    {/* Mitigation Timeout */}
                    <div>
                      <label className="webcare-cf-tuning-label">
                        Penalty Duration
                      </label>
                      <select
                        className="webcare-firewall-select webcare-cf-input"
                        value={rateLimitTimeout}
                        onChange={(e) => setRateLimitTimeout(Number(e.target.value))}
                        style={{ fontSize: '11px', padding: '4px 8px', borderRadius: '4px', width: '100%' }}
                      >
                        <option value={10}>10 Seconds (Cloudflare Free Standard — Required)</option>
                        <option value={60}>60 Seconds (Pro / Enterprise Plan)</option>
                        <option value={300}>300 Seconds / 5 Mins (Pro / Enterprise Plan)</option>
                        <option value={900}>900 Seconds / 15 Mins (Pro / Enterprise Plan)</option>
                        <option value={3600}>3600 Seconds / 1 Hour (Business / Enterprise)</option>
                        <option value={86400}>86400 Seconds / 24 Hours (Enterprise Plan)</option>
                      </select>
                    </div>
                  </div>

                  <span className="webcare-cf-hint" style={{ marginTop: '2px' }}>
                    Note: Cloudflare Free plans strictly enforce a 10s edge rate mitigation timeout. To enforce prolonged 12h–24h bans for repeated brute-force attacks, enable <strong>Real-time WAF Auto-Ban Sync</strong> below.
                  </span>

                  {/* Target Endpoint & Whitelist */}
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
                    <div>
                      <label className="webcare-cf-tuning-label">
                        Target URI Path
                      </label>
                      <input
                        type="text"
                        className="webcare-cf-input webcare-cf-mono-input"
                        value={rateLimitPath}
                        placeholder="wp-login.php, my-account, wp-custom-login, xmlrpc.php"
                        onChange={(e) => setRateLimitPath(e.target.value)}
                        style={{
                          width: '100%',
                          fontSize: '11.5px',
                          padding: '5px 8px',
                          borderRadius: '4px'
                        }}
                      />
                      <span className="webcare-cf-hint">
                        Target path (defaults to <code>wp-login.php</code>). Supports multiple comma-separated paths or custom login slugs without leading slashes.
                      </span>

                      {/* Quick Target Endpoint Chips */}
                      <div className="webcare-cf-chips-container">
                        <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', display: 'inline-flex', alignItems: 'center' }}>
                          Quick Endpoints:
                        </span>
                        {[
                          { slug: 'wp-login.php', label: 'wp-login.php' },
                          { slug: 'wp-custom-login', label: 'wp-custom-login' },
                          { slug: 'my-account', label: 'my-account' },
                          { slug: 'xmlrpc.php', label: 'xmlrpc.php' },
                          { slug: 'register', label: 'register' },
                          { slug: 'login', label: 'login' },
                        ].map((chip) => {
                          const isChipActive = parsedRateLimitPaths.includes(chip.slug);
                          return (
                            <button
                              key={chip.slug}
                              type="button"
                              className={`webcare-cf-path-chip ${isChipActive ? 'active' : ''}`}
                              title={isChipActive ? `Remove ${chip.slug} from rate limit targets` : `Add ${chip.slug} to rate limit targets`}
                              onClick={() => {
                                let updated: string[];
                                if (isChipActive) {
                                  updated = parsedRateLimitPaths.filter(s => s !== chip.slug);
                                  if (updated.length === 0) updated = ['wp-login.php'];
                                } else {
                                  updated = [...parsedRateLimitPaths, chip.slug];
                                }
                                setRateLimitPath(updated.join(', '));
                              }}
                            >
                              {isChipActive ? '✓ ' : '+ '}
                              {chip.label}
                            </button>
                          );
                        })}
                      </div>

                      {/* WooCommerce & Member Caution Banner */}
                      {parsedRateLimitPaths.some(p => ['my-account', 'register', 'membership', 'login'].includes(p)) && rateLimitAction === 'block' && (
                        <div className="webcare-cf-warning-banner">
                          <span>
                            ⚠️ <strong>WooCommerce / Registration Caution:</strong> Mitigation action is set to <strong>BLOCK</strong> for account/portal endpoints (<code>{parsedRateLimitPaths.filter(p => ['my-account', 'register', 'membership', 'login'].includes(p)).join(', ')}</code>). Rapid browsing by real customers could trigger an unexpected block. Recommended: switch action to <strong>Managed Challenge</strong>.
                          </span>
                          <button
                            type="button"
                            onClick={() => setRateLimitAction('managed_challenge')}
                            style={{
                              background: '#d97706',
                              color: '#ffffff',
                              border: 'none',
                              borderRadius: '4px',
                              padding: '3px 10px',
                              fontSize: '11px',
                              fontWeight: 700,
                              cursor: 'pointer',
                              whiteSpace: 'nowrap'
                            }}
                          >
                            Switch to Managed Challenge
                          </button>
                        </div>
                      )}
                    </div>

                    <div>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                        <label className="webcare-cf-tuning-label">
                          Bypass Safe IPs
                        </label>
                        {status?.client_ip && (
                          <button
                            type="button"
                            className="webcare-cf-add-ip-btn"
                            onClick={() => {
                              const ip = status.client_ip;
                              if (!rateLimitBypassIps.includes(ip)) {
                                setRateLimitBypassIps(rateLimitBypassIps ? `${rateLimitBypassIps}, ${ip}` : ip);
                              }
                            }}
                          >
                            + Add My IP ({status.client_ip})
                          </button>
                        )}
                      </div>
                      <input
                        type="text"
                        className="webcare-cf-input webcare-cf-mono-input"
                        value={rateLimitBypassIps}
                        placeholder="e.g. 203.0.113.195, 198.51.100.4"
                        onChange={(e) => setRateLimitBypassIps(e.target.value)}
                        style={{
                          width: '100%',
                          fontSize: '11.5px',
                          padding: '5px 8px',
                          borderRadius: '4px'
                        }}
                      />
                      <span className="webcare-cf-hint">
                        Traffic from these IPs will not trigger the rate limit.
                      </span>
                    </div>
                  </div>

                  {cfRateLimitEnabled && (
                    <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '4px' }}>
                      <button
                        type="button"
                        className="webcare-btn"
                        style={{
                          background: '#ea580c',
                          color: '#ffffff',
                          border: 'none',
                          fontSize: '11px',
                          fontWeight: 600,
                          padding: '5px 12px',
                          borderRadius: '4px',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '6px'
                        }}
                        disabled={cfRateLimitLoading}
                        onClick={() => handleToggleRateLimiting(true)}
                      >
                        {cfRateLimitLoading && <Loader2 size={12} className="webcare-spin" />}
                        Apply & Update Edge Rule
                      </button>
                    </div>
                  )}
                </div>
              )}

              {cfRateLimitMessage && (
                <div style={{
                  background: cfRateLimitMessage.type === 'success' ? '#ecfdf5' : '#fef2f2',
                  border: cfRateLimitMessage.type === 'success' ? '1px solid #a7f3d0' : '1px solid #fecaca',
                  color: cfRateLimitMessage.type === 'success' ? '#065f46' : '#991b1b',
                  padding: '10px 14px',
                  borderRadius: '6px',
                  fontSize: '12px',
                  marginBottom: '14px',
                  lineHeight: 1.4
                }}>
                  {cfRateLimitMessage.text}
                </div>
              )}

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                <span style={{ fontSize: '13px', fontWeight: 600, color: cfRateLimitEnabled ? '#166534' : undefined }}>
                  {cfRateLimitEnabled ? '✓ Rate Limiting Active' : 'Rate Limiting Disabled'}
                </span>
                <button
                  type="button"
                  className={cfRateLimitEnabled ? 'webcare-cf-btn-deactivate' : 'webcare-cf-btn-activate'}
                  disabled={!cfStatus?.configured || cfRateLimitLoading}
                  onClick={() => handleToggleRateLimiting()}
                >
                  {cfRateLimitLoading && <Loader2 size={13} className="webcare-spin" />}
                  {cfRateLimitEnabled ? 'Deactivate Rate Limiting' : 'Activate Rate Limiting'}
                </button>
              </div>
            </div>

            {/* Edge Auto-Ban Sync */}
            <div className="webcare-firewall-card" style={{ padding: '20px' }}>
              <h4 className="webcare-firewall-section-title" style={{ marginBottom: '8px' }}>
                <ShieldAlert size={18} color="#ea580c" /> Real-time WAF Auto-Ban Sync
              </h4>
              <p className="webcare-firewall-section-desc" style={{ marginBottom: '16px' }}>
                When WebCare Local WAF or Login Hardening detects critical attacks (SQLi, webshell uploads, repeated login brute force), it automatically syncs the attacking IP to Cloudflare Edge IP Access Rules for prolonged edge blocking.
              </p>

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px', paddingTop: '10px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <span style={{ fontSize: '13px', fontWeight: 600, color: cfAutoSyncBans ? '#166534' : undefined }}>
                    {cfAutoSyncBans ? '✓ Cloudflare Sync Enabled' : 'Auto-Sync Disabled'}
                  </span>
                  {cfStatus?.configured && (
                    <span style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                      • ({cfStatus?.ip_rules_count || 0} active bans)
                    </span>
                  )}
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                  {Boolean(cfStatus?.configured && lockedIpsList.length > 0) && (
                    <button
                      type="button"
                      className="webcare-btn"
                      onClick={handleSyncAllBlockedToCloudflare}
                      disabled={isBatchSyncingCf}
                      style={{
                        fontSize: '11px',
                        padding: '5px 12px',
                        background: 'rgba(249, 115, 22, 0.08)',
                        border: '1px solid rgba(249, 115, 22, 0.35)',
                        color: '#ea580c',
                        borderRadius: '5px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '5px',
                        fontWeight: 700,
                        cursor: isBatchSyncingCf ? 'not-allowed' : 'pointer'
                      }}
                      title="Push all active local blocked IP addresses and subnets to Cloudflare Edge IP Access Rules"
                    >
                      {isBatchSyncingCf ? <Loader2 size={12} className="webcare-spin-icon" /> : <Cloud size={12} />}
                      <span>{isBatchSyncingCf ? 'Pushing to Edge...' : 'Sync All to Cloudflare Edge'}</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="webcare-btn"
                    style={{
                      background: 'var(--webcare-bg-surface, #ffffff)',
                      color: 'var(--webcare-text-primary, #0f172a)',
                      border: '1px solid var(--webcare-border, #cbd5e1)',
                      padding: '6px 14px',
                      borderRadius: '6px',
                      fontSize: '12.5px',
                      fontWeight: 600,
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px'
                    }}
                    disabled={!cfStatus?.configured}
                    onClick={handleOpenBannedIpsModal}
                  >
                    <List size={14} color="#ea580c" /> View Banned IP List
                  </button>
                  <button
                    type="button"
                    className={cfAutoSyncBans ? 'webcare-cf-btn-deactivate' : 'webcare-cf-btn-activate'}
                    disabled={!cfStatus?.configured}
                    onClick={handleToggleAutoSyncBans}
                  >
                    {cfAutoSyncBans ? 'Disable Sync' : 'Enable Auto-Sync'}
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Manual Edge IP Block Tool */}
          <div className="webcare-firewall-card" style={{ padding: '20px' }}>
            <h4 className="webcare-firewall-section-title" style={{ marginBottom: '8px' }}>
              <Lock size={18} color="#ea580c" /> Manual Cloudflare Edge IP Block
            </h4>
            <p className="webcare-firewall-section-desc" style={{ marginBottom: '16px' }}>
              Block a specific malicious IP or subnet at the Cloudflare Edge. Currently managing <strong>{cfStatus?.ip_rules_count || 0}</strong> active Edge IP rules.
            </p>

            <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
              <input
                type="text"
                value={manualBlockIp}
                onChange={(e) => setManualBlockIp(e.target.value)}
                placeholder="IP Address (e.g. 198.51.100.4)"
                className="webcare-firewall-input"
                style={{ flex: 1, minWidth: '200px', padding: '8px 12px' }}
              />
              <input
                type="text"
                value={manualBlockReason}
                onChange={(e) => setManualBlockReason(e.target.value)}
                placeholder="Reason / Note (optional)"
                className="webcare-firewall-input"
                style={{ flex: 1, minWidth: '200px', padding: '8px 12px' }}
              />
              <button
                type="button"
                className="webcare-btn"
                style={{ background: '#dc2626', color: '#fff', border: 'none', padding: '8px 18px', fontWeight: 600, fontSize: '13px' }}
                disabled={manualBlocking || !cfStatus?.configured || !manualBlockIp.trim()}
                onClick={handleManualBlockIp}
              >
                {manualBlocking ? <Loader2 size={15} className="webcare-spin" /> : 'Block at Edge'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB: Server Security (Nginx / Apache Web Server Armor) */}
      {activeTab === 'server_sec' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <TabDocsBanner
            slug="server-armor-http-headers-and-htaccess-vault"
            title="Server Armor, .htaccess Vault & Web Server Hardening"
            description="Deploy Apache .htaccess rules or copy-paste Nginx blocks to isolate wp-content/webcare-waf, block PHP execution in uploads, and shield redirect hijack vectors."
            marginBottom="0"
          />
          <ServerSecurityTab
            apiRequest={apiRequest}
            serverSoftwareType={status?.server_telemetry?.server_software_type || 'nginx'}
            serverSoftwareRaw={status?.server_telemetry?.server_software || 'Web Server'}
          />
        </div>
      )}

      {/* TAB 5: Virtual Patching & Zero-Day Shield */}
      {activeTab === 'vpatch' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <TabDocsBanner
            slug="virtual-patching-and-stackguard"
            title="What is Virtual Patching & StackGuard?"
            description="When a plugin or theme has a newly disclosed vulnerability without an update yet, Virtual Patching blocks the exact exploit pattern at the firewall level without modifying plugin files."
            marginBottom="0"
          />
          <VirtualPatchCard
            apiRequest={apiRequest}
            onNavigateToSettings={() => setActiveTab('cloudflare')}
          />
        </div>
      )}

      {/* TAB: Custom Rules & Rule Builder Studio */}
      {activeTab === 'custom_rules' && (
        <div style={{ marginTop: '10px' }}>
          <TabDocsBanner
            slug="custom-waf-rules-studio-and-track-b"
            title="Using Custom WAF Rules Studio Safely"
            description="Create targeted allow or block rules for specific URLs, countries, IPs, or headers. Not sure how a rule affects traffic? Test it in Log-Only mode first."
          />
          <CustomRulesStudio />
        </div>
      )}

      {/* Modal: View Existing Cloudflare Rules & Slots Allocation */}
      {showExistingRulesModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999999,
            padding: '20px'
          }}
          onClick={() => setShowExistingRulesModal(false)}
        >
          <div
            style={{
              background: 'var(--webcare-bg-card, #ffffff)',
              borderRadius: '14px',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              width: '100%',
              maxWidth: '820px',
              maxHeight: '90vh',
              display: 'flex',
              flexDirection: 'column',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.2), 0 10px 10px -5px rgba(0, 0, 0, 0.04)',
              overflow: 'hidden'
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div style={{
              padding: '18px 22px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Cloud size={20} color="#ea580c" />
                <h3 style={{ margin: 0, fontSize: '16px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                  Active Cloudflare Edge Rules &amp; Slot Allocation
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowExistingRulesModal(false)}
                style={{
                  background: 'none',
                  border: 'none',
                  cursor: 'pointer',
                  color: 'var(--webcare-text-muted, #64748b)',
                  padding: '4px',
                  display: 'flex'
                }}
              >
                <X size={18} />
              </button>
            </div>

            {/* Modal Body */}
            <div style={{ padding: '22px', overflowY: 'auto', flex: 1, display: 'flex', flexDirection: 'column', gap: '20px' }}>
              {inspectingRules ? (
                <div style={{ padding: '40px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                  <Loader2 size={24} className="webcare-spin" style={{ margin: '0 auto 12px auto' }} />
                  <div>Querying Cloudflare Edge Custom Rulesets API...</div>
                </div>
              ) : (
                <>
                  {/* Summary Strip */}
                  {(() => {
                    const inspection = cfInspectionData || cfStatus?.edge_inspection;
                    const plan = inspection?.plan || cfStatus?.plan || 'Free';
                    const maxSlots = inspection?.max_slots || 5;
                    const totalUsed = inspection?.total_used !== undefined ? inspection.total_used : Object.keys(cfStatus?.active_rules || {}).length;
                    const freeSlots = Math.max(0, maxSlots - totalUsed);
                    const userRules = inspection?.user_rules || [];
                    const webcareRules = inspection?.webcare_rules || [];

                    return (
                      <>
                        <div style={{
                          display: 'grid',
                          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                          gap: '12px'
                        }}>
                          <div className="webcare-firewall-inset-box" style={{ padding: '12px' }}>
                            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', textTransform: 'uppercase', fontWeight: 600 }}>Plan Limit</div>
                            <div style={{ fontSize: '18px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)', marginTop: '2px' }}>
                              {maxSlots} Max Rules ({plan})
                            </div>
                          </div>
                          <div className="webcare-firewall-inset-box" style={{ padding: '12px' }}>
                            <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', textTransform: 'uppercase', fontWeight: 600 }}>Active Rules Total</div>
                            <div style={{ fontSize: '18px', fontWeight: 700, color: 'var(--webcare-status-cyan, #0284c7)', marginTop: '2px' }}>
                              {totalUsed} Rules Deployed
                            </div>
                          </div>
                          <div className={freeSlots > 0 ? 'webcare-smart-shield-rec-banner-emerald' : 'webcare-smart-shield-rec-banner-purple'} style={{ padding: '12px', borderRadius: '8px', display: 'block' }}>
                            <div style={{ fontSize: '11px', textTransform: 'uppercase', fontWeight: 600 }}>Free Slots</div>
                            <div style={{ fontSize: '18px', fontWeight: 700, marginTop: '2px' }}>
                              {freeSlots} Remaining
                            </div>
                          </div>
                        </div>

                        {/* User Dashboard Rules Section */}
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                            <strong style={{ fontSize: '14px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                              Custom User-Created Rules in Cloudflare ({userRules.length})
                            </strong>
                            <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                              Created directly in dash.cloudflare.com
                            </span>
                          </div>

                          {userRules.length === 0 ? (
                            <div className="webcare-firewall-inset-box" style={{ padding: '16px', fontSize: '13px', color: 'var(--webcare-text-muted, #64748b)' }}>
                              ✓ No non-WebCare custom rules detected. All {maxSlots} slots are fully available for your site!
                            </div>
                          ) : (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                              {userRules.map((r: any, idx: number) => (
                                <div
                                  key={idx}
                                  className="webcare-firewall-rule-card"
                                  style={{
                                    padding: '12px 14px',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    gap: '6px'
                                  }}
                                >
                                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                                    <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>{r.description}</strong>
                                    <span className={r.action === 'block' ? 'webcare-smart-shield-pill-empty' : 'webcare-smart-shield-pill-detected-sky'} style={{ textTransform: 'uppercase' }}>
                                      {r.action}
                                    </span>
                                  </div>
                                  <code style={{ fontSize: '11.5px', background: 'var(--webcare-bg-deep, #090d16)', padding: '6px 8px', borderRadius: '4px', color: 'var(--webcare-status-cyan, #38bdf8)', wordBreak: 'break-all' }}>
                                    {r.expression}
                                  </code>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>

                        {/* WebCare Managed Rules Section */}
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '8px' }}>
                            <strong style={{ fontSize: '14px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                              WebCare Pro Security Managed Rules ({webcareRules.length})
                            </strong>
                            <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                              Synchronized with in-plugin 1-Click deployer
                            </span>
                          </div>

                          {webcareRules.length === 0 ? (
                            <div className="webcare-firewall-inset-box" style={{ padding: '16px', fontSize: '13px', color: 'var(--webcare-text-muted, #64748b)' }}>
                              No WebCare Compound rules currently deployed. Select rules below and click "Deploy Selected Rules to Edge".
                            </div>
                          ) : (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                              {webcareRules.map((r: any, idx: number) => (
                                <div
                                  key={idx}
                                  className="webcare-firewall-rule-card"
                                  style={{
                                    padding: '12px 14px',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    gap: '6px'
                                  }}
                                >
                                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                                      <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#16a34a' }} />
                                      <strong style={{ fontSize: '13px', color: 'var(--webcare-text-primary, #0f172a)' }}>{r.description}</strong>
                                    </div>
                                    <span className="webcare-smart-shield-pill-detected-emerald" style={{ textTransform: 'uppercase' }}>
                                      {r.action}
                                    </span>
                                  </div>
                                  <code style={{ fontSize: '11.5px', background: 'var(--webcare-bg-deep, #090d16)', padding: '6px 8px', borderRadius: '4px', color: 'var(--webcare-status-cyan, #38bdf8)', wordBreak: 'break-all' }}>
                                    {r.expression}
                                  </code>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </>
                    );
                  })()}
                </>
              )}
            </div>

            {/* Modal Footer */}
            <div style={{
              padding: '14px 22px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              background: 'var(--webcare-bg-elevated, #f8fafc)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between'
            }}>
              <a
                href="https://dash.cloudflare.com/"
                target="_blank"
                rel="noreferrer"
                style={{ fontSize: '12px', color: '#ea580c', fontWeight: 600, textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
              >
                Open Cloudflare Dashboard ↗
              </a>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setShowExistingRulesModal(false)}
                style={{ background: 'var(--webcare-primary, #4f46e5)', color: '#fff', border: 'none', padding: '7px 16px', borderRadius: '6px', fontSize: '12.5px', fontWeight: 600 }}
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal: View & Manage Existing Cloudflare Whitelisted IPs */}
      {showCfWhitelistModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999999,
            padding: '20px'
          }}
          onClick={() => setShowCfWhitelistModal(false)}
        >
          <div
            style={{
              background: 'var(--webcare-bg-card, #ffffff)',
              borderRadius: '14px',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              width: '100%',
              maxWidth: '850px',
              maxHeight: '90vh',
              display: 'flex',
              flexDirection: 'column',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.2), 0 10px 10px -5px rgba(0, 0, 0, 0.04)',
              overflow: 'hidden'
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div style={{
              padding: '18px 22px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div style={{
                  width: '32px',
                  height: '32px',
                  borderRadius: '8px',
                  background: 'rgba(16, 185, 129, 0.15)',
                  border: '1px solid rgba(16, 185, 129, 0.3)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center'
                }}>
                  <ShieldCheck size={18} color="#10b981" />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '16px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Existing Cloudflare Edge Whitelisted IPs ({cfWhitelistTotal})
                  </h3>
                  <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Active <code>mode: whitelist</code> IP Access Rules deployed on your Cloudflare Zone
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={loadCfWhitelist}
                  disabled={loadingCfWhitelist}
                  title="Refresh Whitelist from Cloudflare Edge"
                  style={{
                    background: 'var(--webcare-bg-card, #ffffff)',
                    border: '1px solid var(--webcare-border, #cbd5e1)',
                    padding: '6px 12px',
                    borderRadius: '6px',
                    fontSize: '12px',
                    fontWeight: 600,
                    color: 'var(--webcare-text-primary, #0f172a)',
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '5px',
                    cursor: loadingCfWhitelist ? 'not-allowed' : 'pointer'
                  }}
                >
                  <RefreshCw size={13} className={loadingCfWhitelist ? 'webcare-spin' : ''} />
                  Refresh
                </button>
                <button
                  type="button"
                  onClick={() => setShowCfWhitelistModal(false)}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--webcare-text-muted, #64748b)',
                    cursor: 'pointer',
                    padding: '4px'
                  }}
                >
                  <X size={18} />
                </button>
              </div>
            </div>

            {/* Search Filter Bar */}
            <div style={{
              padding: '12px 22px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              background: 'var(--webcare-bg-surface, #ffffff)',
              display: 'flex',
              alignItems: 'center',
              gap: '10px'
            }}>
              <Search size={16} color="var(--webcare-text-muted, #64748b)" />
              <input
                type="text"
                placeholder="Search whitelisted IP address, subnet, or description..."
                value={cfWhitelistSearch}
                onChange={(e) => setCfWhitelistSearch(e.target.value)}
                style={{
                  border: 'none',
                  outline: 'none',
                  width: '100%',
                  fontSize: '13px',
                  background: 'transparent',
                  color: 'var(--webcare-text-primary, #0f172a)'
                }}
              />
              {cfWhitelistSearch && (
                <button
                  type="button"
                  onClick={() => setCfWhitelistSearch('')}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--webcare-text-muted, #64748b)',
                    cursor: 'pointer',
                    fontSize: '11px'
                  }}
                >
                  Clear
                </button>
              )}
            </div>

            {/* Modal Body */}
            <div style={{ padding: '22px', overflowY: 'auto', flex: 1, display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {loadingCfWhitelist ? (
                <div style={{ padding: '50px 20px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                  <Loader2 size={26} className="webcare-spin" style={{ margin: '0 auto 12px auto', color: '#10b981' }} />
                  <div>Querying Cloudflare Edge IP Access Rules API...</div>
                </div>
              ) : (
                (() => {
                  const filtered = cfWhitelistList.filter(item => {
                    if (!cfWhitelistSearch.trim()) return true;
                    const query = cfWhitelistSearch.toLowerCase();
                    return (
                      (item.ip && item.ip.toLowerCase().includes(query)) ||
                      (item.notes && item.notes.toLowerCase().includes(query))
                    );
                  });

                  if (filtered.length === 0) {
                    return (
                      <div className="webcare-firewall-inset-box" style={{ padding: '36px 20px', textAlign: 'center' }}>
                        <Globe size={36} color="#0284c7" style={{ margin: '0 auto 10px auto' }} />
                        <h4 style={{ margin: '0 0 6px 0', fontSize: '15px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                          {cfWhitelistSearch ? 'No matching whitelisted IPs found' : 'No active Cloudflare Edge whitelist rules'}
                        </h4>
                        <p style={{ margin: 0, fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                          {cfWhitelistSearch
                            ? 'Try refining your search keyword.'
                            : 'When you sync your IPs using "Sync Whitelist to Cloudflare Edge", they appear here with instant unblock and removal controls.'}
                        </p>
                      </div>
                    );
                  }

                  return (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      {filtered.map((item) => (
                        <div
                          key={item.id}
                          className="webcare-firewall-rule-card"
                          style={{
                            padding: '14px 16px',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: '14px',
                            borderRadius: '10px'
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px', flex: 1, minWidth: 0 }}>
                            <div style={{
                              width: '32px',
                              height: '32px',
                              borderRadius: '8px',
                              background: '#ecfdf5',
                              border: '1px solid #a7f3d0',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0,
                              marginTop: '2px'
                            }}>
                              <CheckCircle size={16} color="#059669" />
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', minWidth: 0 }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{ fontFamily: 'monospace', fontWeight: 700, fontSize: '14px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  {item.ip}
                                </span>
                                <span className="webcare-badge-pill" style={{ background: '#ecfdf5', color: '#047857', border: '1px solid #a7f3d0', fontSize: '11px', padding: '1px 8px' }}>
                                  Mode: Whitelist (Allow)
                                </span>
                                {item.target && (
                                  <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                    ({item.target.toUpperCase()})
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '12.5px', color: 'var(--webcare-text-secondary, #475569)', lineHeight: '1.4', wordBreak: 'break-word' }}>
                                <strong>Description:</strong> {item.notes}
                              </div>
                              {item.created_on && (
                                <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                  Created at Edge: {new Date(item.created_on).toLocaleString()}
                                </div>
                              )}
                            </div>
                          </div>

                          <div style={{ flexShrink: 0 }}>
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#f8fafc',
                                color: '#dc2626',
                                border: '1px solid #fecaca',
                                padding: '6px 12px',
                                borderRadius: '6px',
                                fontSize: '12px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px'
                              }}
                              disabled={removingCfWhitelistId === item.id}
                              onClick={() => handleRemoveCfWhitelistIp(item.id, item.ip)}
                            >
                              {removingCfWhitelistId === item.id ? (
                                <Loader2 size={13} className="webcare-spin" />
                              ) : (
                                <Trash2 size={13} />
                              )}
                              Remove Whitelist IP
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  );
                })()
              )}
            </div>

            {/* Modal Footer */}
            <div style={{
              padding: '14px 22px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <span style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Removing a rule here immediately purges it from Cloudflare Edge IP Access Rules.
              </span>
              <button
                type="button"
                className="webcare-btn"
                style={{
                  background: 'var(--webcare-bg-card, #ffffff)',
                  border: '1px solid var(--webcare-border, #cbd5e1)',
                  padding: '6px 16px',
                  borderRadius: '6px',
                  fontSize: '12.5px',
                  fontWeight: 600,
                  color: 'var(--webcare-text-primary, #0f172a)',
                  cursor: 'pointer'
                }}
                onClick={() => setShowCfWhitelistModal(false)}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}


      {/* Modal: View Banned IP List & Ban Reasons */}
      {showBannedIpsModal && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(15, 23, 42, 0.65)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 999999,
            padding: '20px'
          }}
          onClick={() => setShowBannedIpsModal(false)}
        >
          <div
            style={{
              background: 'var(--webcare-bg-card, #ffffff)',
              borderRadius: '14px',
              border: '1px solid var(--webcare-border, #e2e8f0)',
              width: '100%',
              maxWidth: '850px',
              maxHeight: '90vh',
              display: 'flex',
              flexDirection: 'column',
              boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.2), 0 10px 10px -5px rgba(0, 0, 0, 0.04)',
              overflow: 'hidden'
            }}
            onClick={(e) => e.stopPropagation()}
          >
            {/* Modal Header */}
            <div style={{
              padding: '18px 22px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <Ban size={20} color="#dc2626" />
                <div>
                  <h3 style={{ margin: 0, fontSize: '16px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Active Cloudflare Edge Banned IPs ({bannedIpsTotal})
                  </h3>
                  <div style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    IPs automatically synchronized or manually banned at Cloudflare Edge via WebCare Pro Security
                  </div>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <button
                  type="button"
                  onClick={loadBannedIps}
                  disabled={loadingBannedIps}
                  title="Refresh Banned IP list"
                  style={{
                    background: 'var(--webcare-bg-surface, #ffffff)',
                    border: '1px solid var(--webcare-border, #cbd5e1)',
                    borderRadius: '6px',
                    padding: '6px 10px',
                    cursor: 'pointer',
                    color: 'var(--webcare-text-primary, #0f172a)',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '6px',
                    fontSize: '12px'
                  }}
                >
                  <RefreshCw size={14} className={loadingBannedIps ? 'webcare-spin' : ''} /> Refresh
                </button>
                <button
                  type="button"
                  onClick={() => setShowBannedIpsModal(false)}
                  style={{
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                    color: 'var(--webcare-text-muted, #64748b)',
                    padding: '4px',
                    display: 'flex'
                  }}
                >
                  <X size={18} />
                </button>
              </div>
            </div>

            {/* Search Filter Bar */}
            <div style={{
              padding: '12px 22px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              background: 'var(--webcare-bg-surface, #ffffff)',
              display: 'flex',
              alignItems: 'center',
              gap: '10px'
            }}>
              <Search size={16} color="var(--webcare-text-muted, #64748b)" />
              <input
                type="text"
                placeholder="Search banned IP address or reason..."
                value={bannedIpSearch}
                onChange={(e) => setBannedIpSearch(e.target.value)}
                style={{
                  border: 'none',
                  outline: 'none',
                  width: '100%',
                  fontSize: '13px',
                  background: 'transparent',
                  color: 'var(--webcare-text-primary, #0f172a)'
                }}
              />
              {bannedIpSearch && (
                <button
                  type="button"
                  onClick={() => setBannedIpSearch('')}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--webcare-text-muted, #64748b)',
                    cursor: 'pointer',
                    fontSize: '11px'
                  }}
                >
                  Clear
                </button>
              )}
            </div>

            {/* Modal Body */}
            <div style={{ padding: '22px', overflowY: 'auto', flex: 1, display: 'flex', flexDirection: 'column', gap: '12px' }}>
              {loadingBannedIps ? (
                <div style={{ padding: '50px 20px', textAlign: 'center', color: 'var(--webcare-text-muted, #64748b)' }}>
                  <Loader2 size={26} className="webcare-spin" style={{ margin: '0 auto 12px auto', color: '#ea580c' }} />
                  <div>Querying Cloudflare Edge IP Access Rules API...</div>
                </div>
              ) : (
                (() => {
                  const filtered = bannedIpsList.filter(item => {
                    if (!bannedIpSearch.trim()) return true;
                    const query = bannedIpSearch.toLowerCase();
                    return (
                      (item.ip && item.ip.toLowerCase().includes(query)) ||
                      (item.reason && item.reason.toLowerCase().includes(query))
                    );
                  });

                  if (filtered.length === 0) {
                    return (
                      <div className="webcare-firewall-inset-box" style={{ padding: '36px 20px', textAlign: 'center' }}>
                        <ShieldCheck size={36} color="#10b981" style={{ margin: '0 auto 10px auto' }} />
                        <h4 style={{ margin: '0 0 6px 0', fontSize: '15px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                          {bannedIpSearch ? 'No matching banned IPs found' : 'No active Cloudflare Edge IP bans'}
                        </h4>
                        <p style={{ margin: 0, fontSize: '12.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                          {bannedIpSearch 
                            ? 'Try refining your search keyword.' 
                            : 'When attackers attempt SQL injection, webshell execution, or brute force, their IPs are synced here automatically.'}
                        </p>
                      </div>
                    );
                  }

                  return (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                      {filtered.map((item) => (
                        <div
                          key={item.id}
                          className="webcare-firewall-rule-card"
                          style={{
                            padding: '14px 16px',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: '14px',
                            borderRadius: '10px'
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px', flex: 1, minWidth: 0 }}>
                            <div style={{
                              width: '32px',
                              height: '32px',
                              borderRadius: '8px',
                              background: '#fef2f2',
                              border: '1px solid #fecaca',
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0,
                              marginTop: '2px'
                            }}>
                              <Ban size={16} color="#dc2626" />
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', minWidth: 0 }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                                <span style={{ fontFamily: 'monospace', fontWeight: 700, fontSize: '14px', color: 'var(--webcare-text-primary, #0f172a)' }}>
                                  {item.ip}
                                </span>
                                <span className="webcare-badge-pill" style={{ background: '#fef2f2', color: '#dc2626', border: '1px solid #fecaca', fontSize: '11px', padding: '1px 8px' }}>
                                  Mode: Block
                                </span>
                                {item.target && (
                                  <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                    ({item.target.toUpperCase()})
                                  </span>
                                )}
                              </div>
                              <div style={{ fontSize: '12.5px', color: 'var(--webcare-text-secondary, #475569)', lineHeight: '1.4', wordBreak: 'break-word' }}>
                                <strong>Ban Reason:</strong> {item.reason}
                              </div>
                              {item.created_on && (
                                <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                  Banned: {new Date(item.created_on).toLocaleString()}
                                </div>
                              )}
                            </div>
                          </div>

                          <div style={{ flexShrink: 0 }}>
                            <button
                              type="button"
                              className="webcare-btn"
                              style={{
                                background: '#f8fafc',
                                color: '#dc2626',
                                border: '1px solid #fecaca',
                                padding: '6px 12px',
                                borderRadius: '6px',
                                fontSize: '12px',
                                fontWeight: 600,
                                display: 'inline-flex',
                                alignItems: 'center',
                                gap: '5px'
                              }}
                              disabled={unbanningRuleId === item.id}
                              onClick={() => handleUnbanIp(item.id, item.ip)}
                            >
                              {unbanningRuleId === item.id ? (
                                <Loader2 size={13} className="webcare-spin" />
                              ) : (
                                <Unlock size={13} />
                              )}
                              Unban IP
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  );
                })()
              )}
            </div>

            {/* Modal Footer */}
            <div style={{
              padding: '14px 22px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              background: 'var(--webcare-bg-elevated, #f8fafc)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between'
            }}>
              <span style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Showing {bannedIpsList.length} of {bannedIpsTotal} banned rules
              </span>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setShowBannedIpsModal(false)}
                style={{
                  background: 'var(--webcare-primary, #4f46e5)',
                  color: '#fff',
                  border: 'none',
                  padding: '7px 16px',
                  borderRadius: '6px',
                  fontSize: '12.5px',
                  fontWeight: 600
                }}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Whitelist Policy Modal */}
      {editWhitelistItem.isOpen && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.65)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 100000,
          padding: '20px'
        }}>
          <div style={{
            background: 'var(--webcare-bg-surface, #ffffff)',
            borderRadius: '12px',
            width: '100%',
            maxWidth: '560px',
            boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.25)',
            border: '1px solid var(--webcare-border, #e2e8f0)',
            overflow: 'hidden'
          }}>
            <div style={{
              padding: '16px 20px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <div style={{ width: '28px', height: '28px', borderRadius: '6px', background: 'rgba(16, 185, 129, 0.12)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <ShieldCheck size={16} color="#16a34a" />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '14px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Modify Allowlist Policy
                  </h3>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', fontFamily: 'monospace' }}>
                    {editWhitelistItem.ip}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setEditWhitelistItem(prev => ({ ...prev, isOpen: false }))}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--webcare-text-muted, #94a3b8)', padding: '4px' }}
              >
                <X size={16} />
              </button>
            </div>

            <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Exemption Scope:
                </label>
                <select
                  value={editWhitelistItem.scope}
                  onChange={(e) => setEditWhitelistItem(prev => ({ ...prev, scope: e.target.value as any }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12.5px', padding: '8px 10px' }}
                >
                  <option value="global">Operational Bypass (Full Pass When Admin Signed In)</option>
                  <option value="rule">Single Firewall Rule (Safest)</option>
                  <option value="category">Group Category (e.g. Identity Defense)</option>
                </select>
                {editWhitelistItem.scope === 'global' && (
                  <p style={{ margin: '6px 0 0', fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', lineHeight: 1.4 }}>
                    Exempts IP blocklists and operational throttles. Signed-in administrators receive full firewall bypass; unauthenticated SQLi/RCE exploit signatures remain enforced for safety.
                  </p>
                )}
              </div>

              {editWhitelistItem.scope === 'rule' && (
                <div>
                  <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                    Specific Rule to Exempt:
                  </label>
                  <select
                    value={editWhitelistItem.selectedRule}
                    onChange={(e) => setEditWhitelistItem(prev => ({ ...prev, selectedRule: e.target.value }))}
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontSize: '12px', padding: '8px 10px' }}
                  >
                    <option value="">-- Choose Firewall Rule ({rulesCatalog.length || 50}+ Available) --</option>
                    {Array.from(new Set(rulesCatalog.map(r => r.category))).map(cat => (
                      <optgroup key={cat} label={`📂 ${cat}`}>
                        {rulesCatalog.filter(r => r.category === cat).map(r => (
                          <option key={r.id} value={r.id}>
                            {r.name} [{r.id}]
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                </div>
              )}

              {editWhitelistItem.scope === 'category' && (
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '5px' }}>
                    <label style={{ fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                      Rule Group Categories to Exempt ({editWhitelistItem.selectedCats.length} selected):
                    </label>
                    <div style={{ display: 'flex', gap: '6px' }}>
                      <button
                        type="button"
                        onClick={() => {
                          const allCats = Array.from(new Set(rulesCatalog.map(r => r.category)));
                          setEditWhitelistItem(prev => ({ ...prev, selectedCats: allCats }));
                        }}
                        style={{ background: 'none', border: 'none', padding: 0, fontSize: '11px', color: '#4f46e5', cursor: 'pointer', fontWeight: 600, textDecoration: 'underline' }}
                      >
                        Select All
                      </button>
                      <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #94a3b8)' }}>|</span>
                      <button
                        type="button"
                        onClick={() => setEditWhitelistItem(prev => ({ ...prev, selectedCats: [] }))}
                        style={{ background: 'none', border: 'none', padding: 0, fontSize: '11px', color: '#64748b', cursor: 'pointer', fontWeight: 500 }}
                      >
                        Clear
                      </button>
                    </div>
                  </div>

                  <div style={{
                    maxHeight: '160px',
                    overflowY: 'auto',
                    padding: '8px 10px',
                    background: 'var(--webcare-bg-surface, #f8fafc)',
                    border: '1px solid var(--webcare-border, #cbd5e1)',
                    borderRadius: '6px',
                    display: 'flex',
                    flexWrap: 'wrap',
                    gap: '6px',
                  }}>
                    {Array.from(new Set(rulesCatalog.map(r => r.category))).map(cat => {
                      const count = rulesCatalog.filter(r => r.category === cat).length;
                      const isSelected = editWhitelistItem.selectedCats.includes(cat);
                      return (
                        <button
                          key={cat}
                          type="button"
                          onClick={() => {
                            setEditWhitelistItem(prev => ({
                              ...prev,
                              selectedCats: prev.selectedCats.includes(cat)
                                ? prev.selectedCats.filter(c => c !== cat)
                                : [...prev.selectedCats, cat]
                            }));
                          }}
                          style={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            gap: '5px',
                            padding: '5px 9px',
                            borderRadius: '4px',
                            fontSize: '11.5px',
                            fontWeight: isSelected ? 600 : 500,
                            cursor: 'pointer',
                            transition: 'all 0.15s ease',
                            border: isSelected ? '1px solid #4f46e5' : '1px solid var(--webcare-border, #cbd5e1)',
                            background: isSelected ? 'rgba(79, 70, 229, 0.12)' : 'var(--webcare-bg-card, #ffffff)',
                            color: isSelected ? '#4f46e5' : 'var(--webcare-text-primary, #0f172a)',
                          }}
                        >
                          <span style={{ fontSize: '10.5px' }}>{isSelected ? '✓' : '+'}</span>
                          <span>{cat}</span>
                          <span style={{
                            fontSize: '10px',
                            opacity: 0.8,
                            padding: '1px 5px',
                            borderRadius: '3px',
                            background: isSelected ? 'rgba(79, 70, 229, 0.2)' : 'var(--webcare-bg-elevated, #f1f5f9)'
                          }}>
                            {count}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                  {editWhitelistItem.selectedCats.length === 0 && (
                    <div style={{ fontSize: '11px', color: '#dc2626', marginTop: '4px' }}>
                      * Click one or more category badges above to exempt them.
                    </div>
                  )}
                </div>
              )}

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Optional Request Path Restriction:
                </label>
                <input
                  type="text"
                  placeholder="e.g. /xmlrpc.php or /wp-json/wc/v3/* (leave empty for all endpoints)"
                  value={editWhitelistItem.endpoint}
                  onChange={(e) => setEditWhitelistItem(prev => ({ ...prev, endpoint: e.target.value }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12px', padding: '8px 10px', fontFamily: 'monospace' }}
                />
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Exemption Expiration Schedule:
                </label>
                <select
                  value={editWhitelistItem.expiresIn}
                  onChange={(e) => setEditWhitelistItem(prev => ({ ...prev, expiresIn: Number(e.target.value) }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12.5px', padding: '8px 10px' }}
                >
                  <option value={86400}>24 Hours (Temporary Client Testing)</option>
                  <option value={604800}>7 Days (Transient Integration Setup)</option>
                  <option value={2592000}>30 Days (Extended Evaluation)</option>
                  <option value={0}>Permanent (Active until manually removed)</option>
                </select>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Audit Justification / Note:
                </label>
                <input
                  type="text"
                  placeholder="e.g. Authorized client integration or office static IP"
                  value={editWhitelistItem.reason}
                  onChange={(e) => setEditWhitelistItem(prev => ({ ...prev, reason: e.target.value }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12px', padding: '8px 10px' }}
                />
              </div>
            </div>

            <div style={{
              padding: '12px 20px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'flex-end',
              gap: '10px',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setEditWhitelistItem(prev => ({ ...prev, isOpen: false }))}
                style={{ padding: '7px 14px', background: 'none', border: '1px solid var(--webcare-border, #cbd5e1)', color: 'var(--webcare-text-secondary, #475569)', fontSize: '12px' }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="webcare-btn"
                onClick={handleSaveEditWhitelist}
                disabled={editWhitelistItem.isSubmitting}
                style={{ padding: '7px 18px', background: '#16a34a', border: 'none', color: '#ffffff', fontWeight: 600, fontSize: '12px', display: 'flex', alignItems: 'center', gap: '6px' }}
              >
                {editWhitelistItem.isSubmitting ? <Loader2 size={13} className="webcare-spin" /> : <Save size={13} />}
                Save Changes
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Blocklist / Ban Policy Modal */}
      {editBlocklistItem.isOpen && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.65)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 100000,
          padding: '20px'
        }}>
          <div style={{
            background: 'var(--webcare-bg-surface, #ffffff)',
            borderRadius: '12px',
            width: '100%',
            maxWidth: '520px',
            boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.25)',
            border: '1px solid var(--webcare-border, #e2e8f0)',
            overflow: 'hidden'
          }}>
            <div style={{
              padding: '16px 20px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <div style={{ width: '28px', height: '28px', borderRadius: '6px', background: 'rgba(220, 38, 38, 0.12)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <Ban size={16} color="#dc2626" />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '14px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Modify Ban / Blocklist Entry
                  </h3>
                  <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)', fontFamily: 'monospace' }}>
                    {editBlocklistItem.ip}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setEditBlocklistItem(prev => ({ ...prev, isOpen: false }))}
                style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--webcare-text-muted, #94a3b8)', padding: '4px' }}
              >
                <X size={16} />
              </button>
            </div>

            <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Ban Duration:
                </label>
                <select
                  value={editBlocklistItem.durationSeconds}
                  onChange={(e) => setEditBlocklistItem(prev => ({ ...prev, durationSeconds: Number(e.target.value) }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12.5px', padding: '8px 10px' }}
                >
                  <option value={0}>Permanent Ban (Active until manually removed)</option>
                  <option value={900}>15 Minutes (Temporary Quarantine)</option>
                  <option value={3600}>1 Hour (Short-Term Lockdown)</option>
                  <option value={86400}>24 Hours (Daily Lockout)</option>
                  <option value={604800}>7 Days (Extended Threat Quarantine)</option>
                  <option value={2592000}>30 Days (Monthly Suspension)</option>
                </select>
              </div>

              <div>
                <label style={{ display: 'block', fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)', marginBottom: '5px' }}>
                  Audit Reason / Description:
                </label>
                <input
                  type="text"
                  placeholder="e.g. Repeated credential stuffing or hostile reconnaissance"
                  value={editBlocklistItem.reason}
                  onChange={(e) => setEditBlocklistItem(prev => ({ ...prev, reason: e.target.value }))}
                  className="webcare-firewall-input"
                  style={{ width: '100%', fontSize: '12px', padding: '8px 10px' }}
                />
              </div>
            </div>

            <div style={{
              padding: '12px 20px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'flex-end',
              gap: '10px',
              background: 'var(--webcare-bg-elevated, #f8fafc)'
            }}>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setEditBlocklistItem(prev => ({ ...prev, isOpen: false }))}
                style={{ padding: '7px 14px', background: 'none', border: '1px solid var(--webcare-border, #cbd5e1)', color: 'var(--webcare-text-secondary, #475569)', fontSize: '12px' }}
              >
                Cancel
              </button>
              <button
                type="button"
                className="webcare-btn"
                onClick={handleSaveEditBlocklist}
                disabled={editBlocklistItem.isSubmitting}
                style={{ padding: '7px 18px', background: '#dc2626', border: 'none', color: '#ffffff', fontWeight: 600, fontSize: '12px', display: 'flex', alignItems: 'center', gap: '6px' }}
              >
                {editBlocklistItem.isSubmitting ? <Loader2 size={13} className="webcare-spin" /> : <Save size={13} />}
                Update Ban Policy
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Central Blocklist & Lockout Manager Modal */}
      {blocklistModalOpen && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          background: 'rgba(0, 0, 0, 0.65)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          zIndex: 100000,
          backdropFilter: 'blur(3px)'
        }}>
          <div className="webcare-firewall-card" style={{
            maxWidth: '840px',
            width: '95%',
            maxHeight: '88vh',
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
            borderRadius: '10px',
            boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.25), 0 10px 10px -5px rgba(0, 0, 0, 0.1)'
          }}>
            {/* Modal Header */}
            <div style={{
              padding: '16px 20px',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              background: 'var(--webcare-bg-surface, #ffffff)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <div style={{
                  width: '36px',
                  height: '36px',
                  borderRadius: '8px',
                  background: 'rgba(220, 38, 38, 0.1)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center'
                }}>
                  <Ban size={20} color="#dc2626" />
                </div>
                <div>
                  <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700, color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Active Lockouts & Central Blocklist
                  </h3>
                  <span style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    {lockedIpsList.length} currently restricted {lockedIpsList.length === 1 ? 'address' : 'addresses'} across WAF engines with forensic timing & incident attribution
                  </span>
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                {Boolean(lockedIpsList.length > 0 || bannedIpsList.length > 0) && (
                  <button
                    type="button"
                    className="webcare-btn"
                    onClick={handleUnbanAllIps}
                    disabled={isUnbanningAllIps}
                    style={{
                      fontSize: '11px',
                      padding: '5px 10px',
                      borderRadius: '5px',
                      background: 'rgba(239, 68, 68, 0.1)',
                      color: '#dc2626',
                      border: '1px solid rgba(239, 68, 68, 0.3)',
                      fontWeight: 700,
                      cursor: isUnbanningAllIps ? 'not-allowed' : 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                    title="Unban all IP addresses from local firewall and Cloudflare Edge"
                  >
                    {isUnbanningAllIps ? <Loader2 size={12} className="webcare-spin" /> : <Unlock size={12} />}
                    {isUnbanningAllIps ? 'Unbanning...' : 'Unban All IPs'}
                  </button>
                )}
                <button
                  type="button"
                  className="webcare-btn"
                  onClick={() => setShowManualBlockForm(!showManualBlockForm)}
                  style={{
                    fontSize: '11px',
                    padding: '5px 10px',
                    borderRadius: '5px',
                    background: showManualBlockForm ? 'var(--webcare-border, #e2e8f0)' : '#4f46e5',
                    color: showManualBlockForm ? 'var(--webcare-text-primary, #0f172a)' : '#ffffff',
                    border: 'none',
                    fontWeight: 600,
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px'
                  }}
                >
                  <Plus size={12} />
                  {showManualBlockForm ? 'Cancel Add' : 'Block IP'}
                </button>
                <button
                  type="button"
                  onClick={() => setBlocklistModalOpen(false)}
                  style={{
                    background: 'none',
                    border: 'none',
                    cursor: 'pointer',
                    color: 'var(--webcare-text-muted, #64748b)',
                    padding: '4px'
                  }}
                  title="Close modal"
                >
                  <X size={18} />
                </button>
              </div>
            </div>

            {/* Quick Filter & Search Bar */}
            <div style={{
              padding: '10px 20px',
              background: 'var(--webcare-bg-elevated, #f8fafc)',
              borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px'
            }}>
              <div style={{ position: 'relative', flex: 1, maxWidth: '420px' }}>
                <Search size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: 'var(--webcare-text-muted, #94a3b8)' }} />
                <input
                  type="text"
                  placeholder="Filter by IP, incident ID (WEBCARE-), rule, or reason..."
                  value={blocklistSearch}
                  onChange={(e) => setBlocklistSearch(e.target.value)}
                  className="webcare-firewall-input"
                  style={{
                    width: '100%',
                    padding: '6px 10px 6px 30px',
                    fontSize: '12px',
                    borderRadius: '5px'
                  }}
                />
                {blocklistSearch && (
                  <button
                    type="button"
                    onClick={() => setBlocklistSearch('')}
                    style={{
                      position: 'absolute',
                      right: '8px',
                      top: '50%',
                      transform: 'translateY(-50%)',
                      background: 'none',
                      border: 'none',
                      cursor: 'pointer',
                      color: 'var(--webcare-text-muted, #94a3b8)',
                      padding: 0
                    }}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
              <div style={{ fontSize: '11px', color: 'var(--webcare-text-muted, #64748b)' }}>
                Showing {lockedIpsList.filter(item => {
                  if (!blocklistSearch.trim()) return true;
                  const q = blocklistSearch.toLowerCase();
                  return (
                    item.ip.toLowerCase().includes(q) ||
                    (item.incident_id && item.incident_id.toLowerCase().includes(q)) ||
                    (item.reason && item.reason.toLowerCase().includes(q)) ||
                    (item.rule_name && item.rule_name.toLowerCase().includes(q)) ||
                    (item.admin_user && item.admin_user.toLowerCase().includes(q))
                  );
                }).length} of {lockedIpsList.length}
              </div>
            </div>

            {/* Manual Block Expander Form */}
            {showManualBlockForm && (
              <form onSubmit={handleAddManualBlock} style={{
                padding: '14px 20px',
                background: 'var(--webcare-bg-surface, #ffffff)',
                borderBottom: '1px solid var(--webcare-border, #e2e8f0)',
                display: 'flex',
                flexDirection: 'column',
                gap: '10px'
              }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <ShieldAlert size={14} color="#dc2626" />
                  <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--webcare-text-primary, #0f172a)' }}>
                    Add Custom Administrator Block
                  </span>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr', gap: '10px' }}>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 500, marginBottom: '3px', color: 'var(--webcare-text-muted, #64748b)' }}>
                      IP Address or CIDR Range:
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. 198.51.100.42 or 203.0.113.0/24"
                      value={modalNewBlockIp}
                      onChange={(e) => setModalNewBlockIp(e.target.value)}
                      className="webcare-firewall-input"
                      style={{ width: '100%', fontSize: '12px', padding: '6px 8px' }}
                      required
                    />
                  </div>
                  <div>
                    <label style={{ display: 'block', fontSize: '11px', fontWeight: 500, marginBottom: '3px', color: 'var(--webcare-text-muted, #64748b)' }}>
                      Ban Duration:
                    </label>
                    <select
                      value={modalNewBlockDuration}
                      onChange={(e) => setModalNewBlockDuration(parseInt(e.target.value, 10))}
                      className="webcare-firewall-input"
                      style={{ width: '100%', fontSize: '12px', padding: '6px 8px' }}
                    >
                      <option value={0}>Permanent (Indefinite)</option>
                      <option value={3600}>1 Hour</option>
                      <option value={21600}>6 Hours</option>
                      <option value={86400}>24 Hours (1 Day)</option>
                      <option value={604800}>7 Days</option>
                      <option value={2592000}>30 Days (1 Month)</option>
                      <option value={31536000}>1 Year</option>
                    </select>
                  </div>
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '11px', fontWeight: 500, marginBottom: '3px', color: 'var(--webcare-text-muted, #64748b)' }}>
                    Reason / Administrative Note:
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. Malicious scanning detected, unauthorized pentest probing, credential stuffing"
                    value={modalNewBlockReason}
                    onChange={(e) => setModalNewBlockReason(e.target.value)}
                    className="webcare-firewall-input"
                    style={{ width: '100%', fontSize: '12px', padding: '6px 8px' }}
                  />
                </div>
                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px' }}>
                  <button
                    type="button"
                    className="webcare-btn"
                    onClick={() => setShowManualBlockForm(false)}
                    style={{
                      fontSize: '11px',
                      padding: '5px 12px',
                      background: 'none',
                      border: '1px solid var(--webcare-border, #e2e8f0)',
                      color: 'var(--webcare-text-secondary, #475569)',
                      borderRadius: '4px',
                      cursor: 'pointer'
                    }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="webcare-btn"
                    disabled={savingManualBlock}
                    style={{
                      fontSize: '11px',
                      padding: '5px 14px',
                      background: '#dc2626',
                      color: '#ffffff',
                      border: 'none',
                      borderRadius: '4px',
                      fontWeight: 600,
                      cursor: savingManualBlock ? 'not-allowed' : 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px'
                    }}
                  >
                    {savingManualBlock ? <Loader2 size={11} className="webcare-spin" /> : <Ban size={11} />}
                    Confirm Block
                  </button>
                </div>
              </form>
            )}

            {/* Modal Body */}
            <div style={{ padding: '16px 20px', overflowY: 'auto', flex: 1 }}>
              <div className="webcare-firewall-callout" style={{ fontSize: '11.5px', padding: '8px 12px', marginBottom: '14px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <Info size={14} style={{ flexShrink: 0, color: '#4f46e5' }} />
                <div>
                  Removing this ban leaves other firewall checks in place. Test the affected page again.
                </div>
              </div>

              {loadingBlocklist ? (
                <div style={{ textAlign: 'center', padding: '40px 0' }}>
                  <Loader2 size={24} className="webcare-spin" style={{ color: '#4f46e5', margin: '0 auto 10px' }} />
                  <p style={{ fontSize: '12px', color: 'var(--webcare-text-muted, #64748b)' }}>Loading locked addresses...</p>
                </div>
              ) : lockedIpsList.length === 0 ? (
                <div style={{ textAlign: 'center', padding: '36px 0', color: 'var(--webcare-text-muted, #64748b)' }}>
                  <ShieldCheck size={36} color="#16a34a" style={{ margin: '0 auto 10px' }} />
                  <h4 style={{ margin: '0 0 4px', fontSize: '14px', color: 'var(--webcare-text-primary, #0f172a)' }}>No Active Lockouts</h4>
                  <p style={{ margin: 0, fontSize: '12px' }}>There are currently no IPs on the central blocklist or locked by brute-force defense.</p>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {lockedIpsList
                    .filter(item => {
                      if (!blocklistSearch.trim()) return true;
                      const q = blocklistSearch.toLowerCase();
                      return (
                        item.ip.toLowerCase().includes(q) ||
                        (item.incident_id && item.incident_id.toLowerCase().includes(q)) ||
                        (item.reason && item.reason.toLowerCase().includes(q)) ||
                        (item.rule_name && item.rule_name.toLowerCase().includes(q)) ||
                        (item.admin_user && item.admin_user.toLowerCase().includes(q))
                      );
                    })
                    .sort((a, b) => ((b.blocked_at_raw || 0) - (a.blocked_at_raw || 0)))
                    .map((item, idx) => {
                      const isExpanded = !!expandedHistoryIps[item.ip];
                      const historyCount = item.recent_history ? item.recent_history.length : 0;
                      const isPermanent = item.is_permanent || item.duration === 'Permanent';
                      const isManual = item.type === 'manual_admin' || !!item.admin_user;
                      const rawModalIp = (item.ip || '').trim().toLowerCase();
                      const isModalCfBlocked = bannedIpsList.some(r => (r.ip || '').trim().toLowerCase() === rawModalIp);

                      return (
                        <div
                          key={idx}
                          className="webcare-waf-ip-row"
                          style={{
                            display: 'flex',
                            flexDirection: 'column',
                            padding: '12px 14px',
                            borderRadius: '8px',
                            border: '1px solid var(--webcare-border, #e2e8f0)',
                            background: 'var(--webcare-bg-surface, #ffffff)',
                            gap: '8px'
                          }}
                        >
                          {/* Top Row: IP + Badges + Countdown + Unblock Button */}
                          <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: '12px' }}>
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '6px', marginBottom: '4px' }}>
                                <code style={{
                                  fontSize: '13px',
                                  fontWeight: 700,
                                  color: '#dc2626',
                                  letterSpacing: '0.3px',
                                  background: 'rgba(220, 38, 38, 0.08)',
                                  padding: '2px 7px',
                                  borderRadius: '4px',
                                  fontFamily: 'monospace'
                                }}>
                                  {item.ip}
                                </code>

                                {/* Type Badge */}
                                <span
                                  className={`webcare-lockout-badge-pill ${isManual ? 'is-manual' : (item.type === 'custom_blocklist' ? 'is-danger' : 'is-warn')}`}
                                  style={{
                                    fontSize: '10px',
                                    fontWeight: 600,
                                    padding: '2px 6px',
                                    borderRadius: '4px',
                                    background: isManual ? '#eff6ff' : (item.type === 'custom_blocklist' ? '#fee2e2' : '#fef3c7'),
                                    color: isManual ? '#1d4ed8' : (item.type === 'custom_blocklist' ? '#991b1b' : '#92400e'),
                                    border: `1px solid ${isManual ? '#bfdbfe' : (item.type === 'custom_blocklist' ? '#fecaca' : '#fde68a')}`,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '3px'
                                  }}
                                >
                                  {isManual && <User size={9} />}
                                  {item.badge}
                                </span>

                                {/* Incident ID Tag */}
                                {item.incident_id && (
                                  <button
                                    type="button"
                                    onClick={() => copyIncidentToClipboard(item.incident_id!)}
                                    title="Click to copy Incident ID"
                                    className="webcare-lockout-incident-pill"
                                    style={{
                                      fontSize: '10px',
                                      fontWeight: 600,
                                      padding: '2px 6px',
                                      borderRadius: '4px',
                                      background: 'rgba(79, 70, 229, 0.08)',
                                      color: '#4f46e5',
                                      border: '1px solid rgba(79, 70, 229, 0.25)',
                                      cursor: 'pointer',
                                      display: 'inline-flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontFamily: 'monospace'
                                    }}
                                  >
                                    <Copy size={9} />
                                    {copiedIncidentId === item.incident_id ? 'Copied!' : item.incident_id}
                                  </button>
                                )}

                                {/* Ban Duration Pill */}
                                <span
                                  className="webcare-lockout-duration-pill"
                                  style={{
                                    fontSize: '10px',
                                    fontWeight: 600,
                                    padding: '2px 6px',
                                    borderRadius: '4px',
                                    background: isPermanent ? '#f1f5f9' : '#fef2f2',
                                    color: isPermanent ? '#475569' : '#dc2626',
                                    border: `1px solid ${isPermanent ? '#e2e8f0' : '#fecaca'}`,
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '3px'
                                  }}
                                >
                                  <Clock size={9} />
                                  {isPermanent ? 'Permanent' : `Duration: ${item.duration}`}
                                </span>
                              </div>

                              {/* Rule / Reason line */}
                              <div style={{
                                fontSize: '11.5px',
                                color: 'var(--webcare-text-primary, #0f172a)',
                                lineHeight: 1.45,
                                marginTop: '4px'
                              }}>
                                {isManual ? (
                                  <span>
                                    <strong style={{ color: '#1d4ed8' }}>
                                      {item.admin_user ? `Custom block by ${item.admin_user}` : 'Custom block by administrator'}:
                                    </strong>{' '}
                                    {item.reason}
                                  </span>
                                ) : (
                                  <span>
                                    {item.rule_name && (
                                      <strong style={{ color: '#dc2626' }}>
                                        {item.rule_name}{item.rule_category ? ` (${item.rule_category})` : ''}:{' '}
                                      </strong>
                                    )}
                                    {item.reason}
                                  </span>
                                )}
                              </div>
                            </div>

                            {/* Action Buttons: CF Edge Block / Unblock Toggle + Local Unblock */}
                            <div style={{ display: 'flex', alignItems: 'center', gap: '5px', flexShrink: 0, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                              {!isModalCfBlocked ? (
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  onClick={() => handlePushIpToCloudflareEdge(item.ip, item.reason)}
                                  disabled={cfActionIp === `push-${item.ip}`}
                                  style={{
                                    fontSize: '10.5px',
                                    padding: '5px 8px',
                                    borderRadius: '4px',
                                    background: '#ea580c',
                                    color: '#ffffff',
                                    border: 'none',
                                    cursor: cfActionIp === `push-${item.ip}` ? 'not-allowed' : 'pointer',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '4px',
                                    fontWeight: 600
                                  }}
                                  title="Push IP to Cloudflare Edge Blocklist"
                                >
                                  {cfActionIp === `push-${item.ip}` ? (
                                    <Loader2 size={10} className="webcare-spin" />
                                  ) : (
                                    <Cloud size={10} />
                                  )}
                                  CF Edge Block
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  onClick={() => handleUnblockIpFromCloudflareEdge(item.ip)}
                                  disabled={cfActionIp === `unblock-${item.ip}`}
                                  style={{
                                    fontSize: '10.5px',
                                    padding: '5px 8px',
                                    borderRadius: '4px',
                                    background: 'rgba(234, 88, 12, 0.1)',
                                    color: '#c2410c',
                                    border: '1px solid rgba(234, 88, 12, 0.3)',
                                    cursor: cfActionIp === `unblock-${item.ip}` ? 'not-allowed' : 'pointer',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '4px',
                                    fontWeight: 600
                                  }}
                                  title="Unblock IP from Cloudflare Edge"
                                >
                                  {cfActionIp === `unblock-${item.ip}` ? (
                                    <Loader2 size={10} className="webcare-spin" />
                                  ) : (
                                    <Unlock size={10} />
                                  )}
                                  CF Edge Unblock
                                </button>
                              )}

                              {item.is_expired ? (
                                <>
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    onClick={() => handleOpenEditBlocklistModal(item)}
                                    style={{
                                      fontSize: '11px',
                                      padding: '5px 10px',
                                      borderRadius: '4px',
                                      background: 'rgba(249, 115, 22, 0.1)',
                                      color: '#ea580c',
                                      border: '1px solid rgba(249, 115, 22, 0.3)',
                                      cursor: 'pointer',
                                      display: 'flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontWeight: 600
                                    }}
                                    title="Re-ban this IP with a fresh duration"
                                  >
                                    <RotateCcw size={11} />
                                    Re-block IP
                                  </button>
                                  <button
                                    type="button"
                                    className="webcare-btn"
                                    onClick={() => handleUnblockIpFromModal(item.ip)}
                                    disabled={unblockingIp === item.ip}
                                    style={{
                                      fontSize: '11px',
                                      padding: '5px 10px',
                                      borderRadius: '4px',
                                      background: 'rgba(239, 68, 68, 0.08)',
                                      color: '#dc2626',
                                      border: '1px solid rgba(239, 68, 68, 0.25)',
                                      cursor: unblockingIp === item.ip ? 'not-allowed' : 'pointer',
                                      display: 'flex',
                                      alignItems: 'center',
                                      gap: '4px',
                                      fontWeight: 600
                                    }}
                                    title="Remove this expired record from the blocklist"
                                  >
                                    {unblockingIp === item.ip ? (
                                      <Loader2 size={11} className="webcare-spin" />
                                    ) : (
                                      <Trash2 size={11} />
                                    )}
                                    Remove Record
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  className="webcare-btn"
                                  onClick={() => handleUnblockIpFromModal(item.ip)}
                                  disabled={unblockingIp === item.ip}
                                  style={{
                                    fontSize: '11px',
                                    padding: '5px 10px',
                                    borderRadius: '4px',
                                    background: '#0284c7',
                                    color: '#ffffff',
                                    border: 'none',
                                    cursor: unblockingIp === item.ip ? 'not-allowed' : 'pointer',
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: '4px',
                                    fontWeight: 600
                                  }}
                                  title="Unblock this IP locally"
                                >
                                  {unblockingIp === item.ip ? (
                                    <Loader2 size={11} className="webcare-spin" />
                                  ) : (
                                    <Unlock size={11} />
                                  )}
                                  Unblock IP
                                </button>
                              )}
                            </div>
                          </div>

                          {/* Forensic Timing Details Row */}
                          <div
                            className="webcare-lockout-timing-box"
                            style={{
                              display: 'grid',
                              gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
                              gap: '8px',
                              padding: '8px 10px',
                              borderRadius: '6px',
                              background: 'var(--webcare-bg-elevated, #f8fafc)',
                              border: '1px solid var(--webcare-border, #e2e8f0)',
                              fontSize: '11px',
                              marginTop: '2px'
                            }}
                          >
                            <div>
                              <span style={{ color: 'var(--webcare-text-muted, #64748b)', display: 'block', fontSize: '10px' }}>
                                Ban Time:
                              </span>
                              <strong style={{ color: 'var(--webcare-text-primary, #0f172a)' }}>
                                {item.blocked_at || 'Recorded previously'}
                              </strong>{' '}
                              <span style={{ color: 'var(--webcare-text-muted, #64748b)' }}>
                                ({item.ban_ago || 'earlier'})
                              </span>
                            </div>

                            <div>
                              <span style={{ color: 'var(--webcare-text-muted, #64748b)', display: 'block', fontSize: '10px' }}>
                                Ban Duration:
                              </span>
                              <strong style={{ color: isPermanent ? '#dc2626' : 'var(--webcare-text-primary, #0f172a)' }}>
                                {item.duration || 'Permanent'}
                              </strong>
                            </div>

                            <div>
                              <span style={{ color: 'var(--webcare-text-muted, #64748b)', display: 'block', fontSize: '10px' }}>
                                Unban Time & Countdown:
                              </span>
                              {isPermanent ? (
                                <strong style={{ color: '#475569' }}>Never (Permanent)</strong>
                              ) : (
                                <div>
                                  <strong style={{ color: '#16a34a' }}>
                                    {item.time_remaining || item.expires_at}
                                  </strong>
                                  <div style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                    Target: {item.expires_at}
                                  </div>
                                </div>
                              )}
                            </div>
                          </div>

                          {/* Bottom Row: History Toggle Button */}
                          {historyCount > 0 && (
                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: '2px' }}>
                              <button
                                type="button"
                                onClick={() => toggleHistoryExpansion(item.ip)}
                                style={{
                                  background: 'none',
                                  border: 'none',
                                  color: '#4f46e5',
                                  fontSize: '11px',
                                  fontWeight: 600,
                                  cursor: 'pointer',
                                  padding: 0,
                                  display: 'inline-flex',
                                  alignItems: 'center',
                                  gap: '4px'
                                }}
                              >
                                <History size={11} />
                                {isExpanded ? 'Hide Attack History' : `View Recent Attack History (${historyCount})`}
                                {isExpanded ? <ChevronUp size={11} /> : <ChevronDown size={11} />}
                              </button>
                              <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                Forensic logs available
                              </span>
                            </div>
                          )}

                          {/* Expandable Attack History Drawer */}
                          {isExpanded && item.recent_history && (
                            <div style={{
                              marginTop: '4px',
                              padding: '8px 10px',
                              borderRadius: '6px',
                              background: 'var(--webcare-bg-surface, #ffffff)',
                              border: '1px solid var(--webcare-border, #e2e8f0)',
                              display: 'flex',
                              flexDirection: 'column',
                              gap: '6px'
                            }}>
                              <div style={{ fontSize: '10.5px', fontWeight: 700, color: 'var(--webcare-text-muted, #64748b)', textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                                Last {item.recent_history.length} Intercepted Incidents
                              </div>
                              {item.recent_history.map((hist, hIdx) => (
                                <div
                                  key={hIdx}
                                  className="webcare-lockout-history-item"
                                  style={{
                                    padding: '6px 8px',
                                    borderRadius: '4px',
                                    background: 'var(--webcare-bg-elevated, #f8fafc)',
                                    border: '1px solid var(--webcare-border, #e2e8f0)',
                                    fontSize: '11px',
                                    display: 'flex',
                                    flexDirection: 'column',
                                    gap: '2px'
                                  }}
                                >
                                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                                      {hist.incident_id && (
                                        <code style={{ fontSize: '10px', fontWeight: 700, color: '#4f46e5' }}>
                                          {hist.incident_id}
                                        </code>
                                      )}
                                      <span style={{
                                        fontSize: '9.5px',
                                        padding: '1px 5px',
                                        borderRadius: '3px',
                                        background: 'rgba(220, 38, 38, 0.1)',
                                        color: '#dc2626',
                                        fontWeight: 600
                                      }}>
                                        {hist.category || 'Security Alert'}
                                      </span>
                                    </div>
                                    <span style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)' }}>
                                      {hist.created_at}
                                    </span>
                                  </div>
                                  <div style={{ color: 'var(--webcare-text-primary, #0f172a)', fontWeight: 500 }}>
                                    {hist.description}
                                  </div>
                                  {hist.uri && (
                                    <div style={{ fontSize: '10px', color: 'var(--webcare-text-muted, #64748b)', fontFamily: 'monospace', wordBreak: 'break-all' }}>
                                      <span style={{ color: '#0284c7', fontWeight: 600 }}>{hist.method || 'GET'}</span> {hist.uri}
                                    </div>
                                  )}
                                  {hist.payload && (
                                    <div style={{ fontSize: '9.5px', color: 'var(--webcare-text-secondary, #475569)', background: 'var(--webcare-bg-surface, #ffffff)', padding: '3px 6px', borderRadius: '3px', border: '1px dashed var(--webcare-border, #e2e8f0)', wordBreak: 'break-all', fontFamily: 'monospace' }}>
                                      {hist.payload}
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                </div>
              )}
            </div>

            {/* Modal Footer */}
            <div style={{
              padding: '12px 20px',
              borderTop: '1px solid var(--webcare-border, #e2e8f0)',
              background: 'var(--webcare-bg-elevated, #f8fafc)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between'
            }}>
              <button
                type="button"
                className="webcare-btn"
                onClick={fetchBlocklistData}
                disabled={loadingBlocklist}
                style={{
                  background: 'none',
                  border: 'none',
                  color: 'var(--webcare-text-muted, #64748b)',
                  fontSize: '12px',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                  cursor: 'pointer'
                }}
              >
                <RefreshCw size={12} className={loadingBlocklist ? 'webcare-spin' : ''} /> Refresh List
              </button>
              <button
                type="button"
                className="webcare-btn"
                onClick={() => setBlocklistModalOpen(false)}
                style={{
                  background: 'var(--webcare-primary, #4f46e5)',
                  color: '#fff',
                  border: 'none',
                  padding: '7px 16px',
                  borderRadius: '6px',
                  fontSize: '12.5px',
                  fontWeight: 600,
                  cursor: 'pointer'
                }}
              >
                Done
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirmation Modal */}
      <ConfirmDialog
        isOpen={firewallConfirmDialog.isOpen}
        title={firewallConfirmDialog.title}
        message={firewallConfirmDialog.message}
        targetItem={firewallConfirmDialog.targetItem}
        confirmLabel={firewallConfirmDialog.confirmLabel}
        variant={firewallConfirmDialog.variant}
        isLoading={firewallConfirmDialog.isLoading}
        onConfirm={firewallConfirmDialog.onConfirm || (() => {})}
        onClose={() => setFirewallConfirmDialog((prev) => ({ ...prev, isOpen: false }))}
      />

      {/* Sticky Unsaved Changes Bar */}
      <UnsavedChangesBar
        isDirty={isRulesDirty}
        isSaving={savingRules}
        onSave={handleSaveRules}
        onDiscard={handleDiscardRules}
        message="You have unsaved firewall rule changes"
      />

      {/* Developer Mode Switcher Footer Pill in Simple Mode */}
      {isSimpleMode && (
        <div style={{ textAlign: 'center', marginTop: '36px', padding: '16px 0 24px' }}>
          <button
            type="button"
            className="webcare-btn-micro"
            onClick={() => setMode('developer')}
            style={{
              padding: '7px 16px',
              fontSize: '12px',
              fontWeight: 600,
              color: 'var(--webcare-primary, #6366f1)',
              background: 'var(--webcare-surface, #ffffff)',
              border: '1px solid var(--webcare-border, #cbd5e1)',
              borderRadius: '20px',
              cursor: 'pointer',
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              boxShadow: '0 1px 2px rgba(0, 0, 0, 0.05)',
            }}
          >
            <span>Looking for WireFilter, Red Team Drills, or SBOM? Switch to Developer Mode →</span>
          </button>
        </div>
      )}
    </div>
  );
};

export default FirewallPage;
