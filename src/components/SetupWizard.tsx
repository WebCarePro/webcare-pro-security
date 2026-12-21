import { useState, useEffect, useRef } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { wizardSteps, wizardRoute, confirmedSave, type WizardMode, type WizardTab } from '../utils/wizardRoute';
import { buildAdminUrl, navigateToRoute } from '../utils/routeRegistry';
import { startScan } from '../utils/startScan';
import {
  ArrowLeft,
  ArrowRight,
  Sparkles,
  Loader2,
  CheckCircle2,
  Download,
  ShieldCheck,
  Globe
} from 'lucide-react';
import { apiRequest } from '../utils/api';
import { applyWebCareTheme, getWebCareTheme } from '../utils/theme';
import { WizardTopBar } from './wizard/WizardTopBar';
import { WizardNavigationRail } from './wizard/WizardNavigationRail';
import type { SmartRulesPayload } from './shared/DetectedSmartRulesPanel';
import { lazyPanel } from './ui/lazyPanel';

const PrivacyControlCard = lazyPanel(async () => (await import('./PrivacyControlCard')).PrivacyControlCard);
const BlueprintModal = lazyPanel(async () => (await import('./wizard/BlueprintModal')).BlueprintModal);
const DetectedSmartRulesPanel = lazyPanel(async () => (await import('./shared/DetectedSmartRulesPanel')).DetectedSmartRulesPanel);

const Step01StackArchetype = lazyPanel(async () => (await import('./wizard/steps/Step01StackArchetype')).Step01StackArchetype);
const Step02RuntimeTelemetry = lazyPanel(async () => (await import('./wizard/steps/Step02RuntimeTelemetry')).Step02RuntimeTelemetry);
const Step03BehavioralModularWaf = lazyPanel(async () => (await import('./wizard/steps/Step03BehavioralModularWaf')).Step03BehavioralModularWaf);
const Step03ZeroLockoutWhitelist = lazyPanel(async () => (await import('./wizard/steps/Step03ZeroLockoutWhitelist')).Step03ZeroLockoutWhitelist);
const Step04CorePreloadWaf = lazyPanel(async () => (await import('./wizard/steps/Step04CorePreloadWaf')).Step04CorePreloadWaf);
const Step05CafWooShield = lazyPanel(async () => (await import('./wizard/steps/Step05CafWooShield')).Step05CafWooShield);
const Step06EgressSmtpShield = lazyPanel(async () => (await import('./wizard/steps/Step06EgressSmtpShield')).Step06EgressSmtpShield);
const Step07BypassSeoBots = lazyPanel(async () => (await import('./wizard/steps/Step07BypassSeoBots')).Step07BypassSeoBots);
const Step08CloudflareEdge = lazyPanel(async () => (await import('./wizard/steps/Step08CloudflareEdge')).Step08CloudflareEdge);
const Step09Login2faPasskeys = lazyPanel(async () => (await import('./wizard/steps/Step09Login2faPasskeys')).Step09Login2faPasskeys);
const Step10ServerArmorHeaders = lazyPanel(async () => (await import('./wizard/steps/Step10ServerArmorHeaders')).Step10ServerArmorHeaders);
const Step12MalwareResourceEnvelope = lazyPanel(async () => (await import('./wizard/steps/Step12MalwareResourceEnvelope')).Step12MalwareResourceEnvelope);
const Step13AiCopilotAlerts = lazyPanel(async () => (await import('./wizard/steps/Step13AiCopilotAlerts')).Step13AiCopilotAlerts);
const Step14LedgerLaunch = lazyPanel(async () => (await import('./wizard/steps/Step14LedgerLaunch')).Step14LedgerLaunch);

interface WizardStatus {
  affiliate_telemetry?: { is_active: boolean };
  commerce_telemetry?: { has_detected_plugins: boolean };
  client_ip: string;
  is_whitelisted: boolean;
  ip_whitelist?: Array<{ ip: string; label: string; created_at?: string }>;
  is_cloudflare_active: boolean;
  cf_ray?: string;
  whitelist_snapshot: string;
  site_name: string;
  site_domain?: string;
  root_domain?: string;
  detected_archetype: 'ecommerce' | 'business' | 'blog' | 'membership';
  wizard_completed: boolean;
  waf_settings?: any;
  server_info?: any;
  active_plugin_slugs?: string[];
  settings?: any;
  cloudflare_status?: { has_saved_token: boolean; zone_id: string; is_active: boolean };
  preload_waf?: { is_active: boolean; is_installed?: boolean; is_compiled: boolean; auto_prepend_ini: string; compiled_file?: string; target_info?: any };
  egress_status?: any;
  stack_snapshot?: any;
  capability_profile?: any;
  smart_rules?: SmartRulesPayload | null;
}

export const SetupWizard = () => {
  const [step, setStep] = useState<number>(1);
  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);
  const [status, setStatus] = useState<WizardStatus | null>(null);

  const initial = wizardRoute(window.location.search);
  const [wizardMode, setWizardMode] = useState<WizardMode>(initial.mode);
  const [wizardTab, setWizardTab] = useState<WizardTab>(initial.tab);
  const [isBlueprintModalOpen, setIsBlueprintModalOpen] = useState(false);
  const [configuredSteps, setConfiguredSteps] = useState(new Set<number>());
  const [visited, setVisited] = useState(new Set<number>());
  const [edited, setEdited] = useState(new Set<number>());
  const [failed, setFailed] = useState<number | null>(null);
  const [saveMessage, setSaveMessage] = useState('');
  const [savedFinal, setSavedFinal] = useState(false);
  const [cfCheck, setCfCheck] = useState<{ status: 'verified' | 'blocked' | 'failed' | 'unknown'; time?: string }>({status:'unknown'});
  const [scope, setScope] = useState<'plugins_themes' | 'full'>('plugins_themes');
  const revision = useRef(0);
  const pendingSave = useRef(false);
  const [connectionBusy, setConnectionBusy] = useState(false);
  const rememberConnection = (zone: string) => {
    setCfToken('');
    setCfZone(zone);
    setStatus(prev => prev ? { ...prev, cloudflare_status: {
      has_saved_token: true, zone_id: zone || prev.cloudflare_status?.zone_id || '', is_active: !!prev.cloudflare_status?.is_active,
    } } : prev);
  };
  const stage = useRef<HTMLElement>(null);
  const receipt = useRef<{ mode: WizardMode; steps: number[] }>({mode: 'calm', steps: []});
  const latestUrl = useRef(0);

  function applyRoute(mode: WizardMode, next: number, tab: WizardTab) {
    if (mode !== wizardMode) {
      setConfiguredSteps(new Set(receipt.current.mode === mode ? receipt.current.steps : []));
      setVisited(new Set([next]));
      setEdited(new Set());
      setFailed(null);
      setSaveMessage('');
      setSavedFinal(false);
    } else {
      setVisited(previous => new Set([...previous, next]));
    }
    setWizardMode(mode);
    setStep(next);
    setWizardTab(tab);
    latestUrl.current++;
  }

  function move(next: number, mode = wizardMode, tab = wizardTab, replace = false) {
    if (pendingSave.current || connectionBusy || next < 1 || next > wizardSteps[mode].length) return;
    applyRoute(mode, next, tab);
    navigateToRoute('webcare-pro-setup', tab, '', {mode, step: next}, {replace});
    if (!replace) {
      const requested = latestUrl.current;
      const trigger = document.activeElement;
      requestAnimationFrame(() => {
        // A later step or keyboard action takes priority over the pending focus transfer.
        if (requested !== latestUrl.current) return;
        if (document.activeElement === trigger || document.activeElement === document.body) {
          stage.current?.focus();
        }
      });
    }
  }

  function markEdited() {
    setEdited(previous => new Set([...previous, step]));
    setSavedFinal(false);
    setSaveMessage('');
  }

  const selectWizardTab = (tab: WizardTab) => move(step, wizardMode, tab);
  useEffect(() => {
    const restore = () => {
      const route = wizardRoute(window.location.search);
      applyRoute(route.mode, route.step, route.tab);
    };
    window.addEventListener('popstate', restore);
    return () => window.removeEventListener('popstate', restore);
  }, [wizardMode]);
  // Privacy & Outbound Gate state hydrated from server audit state
  const [privacySettings, setPrivacySettings] = useState<Record<string, boolean>>({});
  const [privacyRevision, setPrivacyRevision] = useState<number | null>(null);
  const [savingPrivacy, setSavingPrivacy] = useState<boolean>(false);
  const [privacyNotice, setPrivacyNotice] = useState<string | null>(null);
  const [savedLocal, setSavedLocal] = useState<boolean | undefined>();

  const discardPrivacy = () => {
    setPrivacyRevision(null);
    setPrivacySettings({});
    setPrivacyNotice(null);
  };

  const handleUpdatePrivacySetting = (key: string, value: boolean, sourceRevision: number) => {
    setPrivacyNotice(null);
    setPrivacyRevision(previous => previous ?? sourceRevision);
    setPrivacySettings(prev => ({ ...prev, [key]: value }));
  };

  const handleSavePrivacy = async () => {
    if (privacyRevision === null || savingPrivacy) return;
    setSavingPrivacy(true);
    setPrivacyNotice(null);
    try {
      const result = await apiRequest<{ revision: number; settings: Record<string, boolean> }>({
        path: '/webcare-pro-security/v1/settings',
        method: 'POST',
        data: { ...privacySettings, expected_revision: privacyRevision },
      });
      if (result?.success !== true || result.revision !== privacyRevision + 1
          || typeof result.settings?.privacy_strict_local_mode !== 'boolean'
          || Object.entries(privacySettings).some(([key, value]) => result.settings[key] !== value)) {
        throw Error('Save not confirmed');
      }
      discardPrivacy();
      setSavedLocal(result.settings.privacy_strict_local_mode);
      setPrivacyNotice(__('Privacy choices saved.', 'webcare-pro-security'));
    } catch {
      setPrivacyNotice(__('Privacy changes were not confirmed. Your edits are still here. Refresh the report before retrying.', 'webcare-pro-security'));
    } finally {
      setSavingPrivacy(false);
    }
  };

  // Theme Mode
  const [themeMode, setThemeMode] = useState<'dark' | 'light'>(() => getWebCareTheme());

  const toggleThemeMode = () => {
    const next = themeMode === 'dark' ? 'light' : 'dark';
    setThemeMode(next);
    applyWebCareTheme(next);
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

  // Step 1: Foundation & Archetype
  const [archetype, setArchetype] = useState<string>('business');

  // Step 2 & 3: Telemetry & Whitelist
  const [trustedProxyIps, setTrustedProxyIps] = useState<string[]>([]);
  const [whitelistIp, setWhitelistIp] = useState(false);
  const [ipWhitelistEntries, setIpWhitelistEntries] = useState<Array<{ ip: string; label: string; created_at?: string }>>([]);

  // Step 4 & 5: Perimeter WAF, CAF 2.0 & Woo Armor
  const [firewallToggles, setFirewallToggles] = useState({
    block_malicious_uploads: true,
    brute_force_protection: true,
    virtual_patching: true,
    bad_bot_shield: true,
  });

  const [wafAdvanced, setWafAdvanced] = useState<any>({
    waf_enabled: true,
    waf_learning_mode: false,
    waf_rasp_enabled: true,
    waf_allow_seo_bots: true,
    waf_caf_block_inactive_plugins: true,
    waf_caf_lock_dormant_rest: true,
    waf_caf_strict_guest_admin_ajax: true,
    waf_ecommerce_safe_mode: false,
    waf_forms_safe_mode: true,
    form_spam_protection_enabled: false,
    waf_allow_page_builders: false,
    waf_allow_jetpack_xmlrpc: false,
    waf_allow_central_management: false,
    waf_nextgen_checkout_skimmer_enabled: true,
    waf_nextgen_modern_api_enabled: true,
    waf_nextgen_graphql_block_introspection: true,
    waf_woo_carding_protection: true,
    waf_woo_coupon_protection: true,
    waf_woo_registration_protection: true,
    waf_woo_reg_block_disposable_emails: true,
    waf_woo_cart_flood_protection: true,
    waf_woo_scraping_protection: true,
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
    waf_max_404_per_minute: 20,
    waf_lockout_duration_mins: 30,
    waf_woo_checkout_max_attempts: 3,
    waf_woo_carding_lockout_duration: 30,
    waf_woo_coupon_max_failures: 8,
    waf_woo_coupon_lockout_duration: 15,
    waf_woo_max_cart_items: 50,
    waf_woo_add_to_cart_rate_limit: 15,
    waf_woo_reg_max_per_ip: 3,
    waf_woo_reg_window_hours: 1,
    waf_woo_scraping_max_requests: 60,
    waf_woo_scraping_lockout_duration: 15,
    waf_404_exempt_patterns: '',
    waf_blocked_countries: '',
    waf_geo_block_mode: 'admin_only',
  });

  // Context-Adaptive Firewall (CAF) Profile State
  const [cafProfile, setCafProfile] = useState<string>('balanced');

  // Step 6: Outbound Egress
  const [egressMode, setEgressMode] = useState<'off' | 'monitor' | 'enforce'>('monitor');
  const [egressAllowedDomains, setEgressAllowedDomains] = useState<string[]>([]);
  const [egressBlockUnverifiedSsl, setEgressBlockUnverifiedSsl] = useState<boolean>(true);

  // Step 7: Webhook Bypasses & SEO Bots
  const [targetedRules, setTargetedRules] = useState<any[]>([]);

  // Step 8: Cloudflare Edge
  const [cfToken, setCfToken] = useState<string>('');
  const [cfZone, setCfZone] = useState<string>('');

  // Step 9: Zero-Trust Identity, 2FA & Passkeys
  const [identitySettings, setIdentitySettings] = useState<any>({
    login_max_retries: 5,
    login_lockout_duration: 60,
    login_honeypot_usernames: ['admin', 'administrator', 'root', 'test', 'wpadmin'],
    two_factor_enabled: false,
    two_factor_policy: 'grace_period',
    two_factor_grace_days: 7,
    two_factor_roles: ['administrator'],
    passkeys_enabled: true,
    strong_passwords_enabled: true,
    hibp_check_enabled: true,
    disable_xmlrpc: true,
    disable_user_enumeration: true,
    hide_wp_version: true,
  });

  // Step 10: Server Armor & HTTP Headers
  const [serverSettings, setServerSettings] = useState<any>({
    htaccess_hardening_enabled: true,
    disable_file_editing: true,
    security_headers_enabled: true,
    hsts_enabled: false,
    x_frame_options: 'SAMEORIGIN',
    referrer_policy: 'strict-origin-when-cross-origin',
  });

  // Step 11: 24-Engine Malware & Security Scanner
  const [customScanOptions, setCustomScanOptionsState] = useState<{ [key: string]: boolean }>({
    check_domain_blocklist: true,
    check_spamvertised: true,
    check_spam_ip: true,
    scan_ip_detection: true,
    scan_public_config: true,
    scan_public_quarantine: true,
    scan_core_integrity: true,
    scan_theme_integrity: true,
    scan_plugin_integrity: true,
    scan_cve_vulnerabilities: true,
    scan_unbundled_files: true,
    scan_known_malware: true,
    scan_backdoors_heuristics: true,
    scan_malicious_urls: true,
    scan_posts_content: true,
    scan_comments_content: true,
    scan_options_content: true,
    scan_vulnerable_software: true,
    scan_rogue_admins: true,
    scan_password_strength: false,
    monitor_disk_space: true,
    monitor_firewall_status: true,
    scan_outside_root: false,
    scan_images_executable: true,
  });
  const setCustomScanOptions = (
    updater: { [key: string]: boolean } | ((prev: { [key: string]: boolean }) => { [key: string]: boolean })
  ) => {
    setCustomScanOptionsState((prev) =>
      typeof updater === 'function' ? { ...prev, ...updater(prev) } : { ...prev, ...updater }
    );
  };

  const [scannerSettings, setScannerSettings] = useState<any>({
    auto_quarantine_high_confidence: true,
    excluded_paths: [],
    excluded_extensions: ['mp4', 'mov', 'avi', 'mkv', 'iso', 'tar', 'gz'],
    max_file_size_mb: 10,
  });

  // Step 12: Hardware Safety Envelope
  const [scanBatchSize, setScanBatchSize] = useState<number>(50);
  const [memoryEnvelope, setMemoryEnvelope] = useState<string>('balanced');
  const [adaptiveThrottling, setAdaptiveThrottling] = useState<boolean>(true);
  const [batchDelayMs, setBatchDelayMs] = useState<number>(0);

  const [scanSchedule, setScanSchedule] = useState('manual');
  const [savingWhitelist, setSavingWhitelist] = useState<boolean>(false);
  const [whitelistSaveNotice, setWhitelistSaveNotice] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Step 14: Data Governance & Audit Ledger
  const [governanceSettings, setGovernanceSettings] = useState<any>({
    logRetentionDays: 30,
    tamperWebhookUrl: '',
    deleteDataOnUninstall: false,
    dropTablesOnUninstall: true,
    deleteOptionsOnUninstall: true,
  });

  const [savingStep, setSavingStep] = useState<boolean>(false);

  // Centralized State Hydration Engine (Used by both initial load and live re-checks)
  const hydrateFromStatus = (res: any, updateStepAndMode: boolean = false) => {
    if (!res) return;
    setStatus(res);
    if (typeof res.privacy_strict_local_mode === 'boolean') setSavedLocal(res.privacy_strict_local_mode);
    if (res.detected_archetype) setArchetype(res.detected_archetype);
    setWhitelistIp(res.is_whitelisted === true);
    if (res.scan_schedule) setScanSchedule(res.scan_schedule);

    if (updateStepAndMode) {
      const route = wizardRoute(window.location.search, res);
      const steps = Array.isArray(res.wizard_saved_steps) ? res.wizard_saved_steps : [];
      receipt.current = { mode: res.wizard_mode || 'calm', steps };
      revision.current = Number(res.wizard_revision) || 0;
      setConfiguredSteps(new Set<number>(route.mode === res.wizard_mode ? steps : []));
      move(route.step, route.mode, route.tab, true);
    }

    // State Re-Hydration: IP Whitelist
    if (Array.isArray(res.ip_whitelist)) {
      setIpWhitelistEntries(res.ip_whitelist);
    }

    // State Re-Hydration: Cloudflare
    if (res.cloudflare_status) {
      if (res.cloudflare_status.has_saved_token) {
        setCfToken('••••••••');
      }
      if (res.cloudflare_status.zone_id) {
        setCfZone(res.cloudflare_status.zone_id);
      }
    }

    // State Re-Hydration: CAF Protection Profile
    if (res.caf_status?.active_profile) {
      setCafProfile(res.caf_status.active_profile);
    } else if (res.caf_status?.recommended_profile) {
      setCafProfile(res.caf_status.recommended_profile);
    } else if (res.server_info?.php?.memory_limit === '128M' || res.server_info?.is_shared_hosting) {
      setCafProfile('cpanel_shared_saver');
    }

    // State Re-Hydration: WAF Toggles & Advanced
    if (res.waf_settings && typeof res.waf_settings === 'object') {
      const isShopStack = Boolean(
        res.stack_snapshot?.detected_ecosystems?.includes('woocommerce') ||
        res.stack_snapshot?.detected_ecosystems?.includes('commerce') ||
        res.smart_rules?.ecosystems?.commerce?.detected ||
        res.smart_rules?.ecosystems?.lms_membership?.detected ||
        res.commerce_telemetry?.has_detected_plugins ||
        res.detected_archetype === 'ecommerce' ||
        res.detected_archetype === 'membership'
      );

      const isAffiliateStack = Boolean(
        res.affiliate_telemetry?.is_active ||
        res.stack_snapshot?.detected_ecosystems?.includes('affiliate') ||
        res.smart_rules?.ecosystems?.affiliate?.detected
      );

      const isFormsStack = Boolean(
        res.capability_profile?.capabilities?.forms?.detected ||
        res.stack_snapshot?.detected_ecosystems?.includes('forms') ||
        res.smart_rules?.ecosystems?.forms?.detected
      );

      const detectedSmartDefaults: Record<string, boolean> = {};
      if (Array.isArray(res.smart_rules?.detected_rules)) {
        for (const rule of res.smart_rules.detected_rules) {
          if (!rule?.setting_key) continue;
          const shouldAutoSelect = Boolean(rule.auto_enabled && !rule.strict_opt_in && !rule.opted_out);
          detectedSmartDefaults[rule.setting_key] = Boolean(rule.enabled || shouldAutoSelect);
        }
      }
      const hasSmartDefault = (key: string): boolean => Object.prototype.hasOwnProperty.call(detectedSmartDefaults, key);

      setFirewallToggles((prev) => ({
        ...prev,
        block_malicious_uploads: res.waf_settings.waf_block_uploads_exec !== undefined ? !!res.waf_settings.waf_block_uploads_exec : prev.block_malicious_uploads,
        brute_force_protection: res.waf_settings.waf_enable_brute_force_shield !== undefined ? !!res.waf_settings.waf_enable_brute_force_shield : prev.brute_force_protection,
        virtual_patching: res.waf_settings.waf_enable_virtual_patching !== undefined ? !!res.waf_settings.waf_enable_virtual_patching : prev.virtual_patching,
        bad_bot_shield: res.waf_settings.waf_block_bad_bots !== undefined ? !!res.waf_settings.waf_block_bad_bots : prev.bad_bot_shield,
      }));

      setWafAdvanced((prev: any) => ({
        ...prev,
        ...res.waf_settings,
        waf_enabled: res.waf_settings.waf_enabled !== false && res.waf_settings.waf_mode !== 'disabled',
        waf_learning_mode: res.waf_settings.waf_mode === 'learning',
        ...detectedSmartDefaults,
        waf_ecommerce_safe_mode: hasSmartDefault('waf_ecommerce_safe_mode')
          ? detectedSmartDefaults.waf_ecommerce_safe_mode
          : (res.waf_settings.waf_ecommerce_safe_mode !== undefined ? !!res.waf_settings.waf_ecommerce_safe_mode : isShopStack),
        waf_forms_safe_mode: hasSmartDefault('waf_forms_safe_mode')
          ? detectedSmartDefaults.waf_forms_safe_mode
          : (res.waf_settings.waf_forms_safe_mode !== undefined ? !!res.waf_settings.waf_forms_safe_mode : isFormsStack),
        waf_allow_page_builders: hasSmartDefault('waf_allow_page_builders')
          ? detectedSmartDefaults.waf_allow_page_builders
          : (res.waf_settings.waf_allow_page_builders !== undefined
              ? !!res.waf_settings.waf_allow_page_builders
              : Boolean(res.smart_rules?.ecosystems?.builder?.detected)),
        waf_allow_jetpack_xmlrpc: hasSmartDefault('waf_allow_jetpack_xmlrpc')
          ? detectedSmartDefaults.waf_allow_jetpack_xmlrpc
          : (res.waf_settings.waf_allow_jetpack_xmlrpc !== undefined
              ? !!res.waf_settings.waf_allow_jetpack_xmlrpc
              : Boolean(res.smart_rules?.jetpack_verified)),
        waf_allow_central_management: hasSmartDefault('waf_allow_central_management')
          ? detectedSmartDefaults.waf_allow_central_management
          : !!res.waf_settings.waf_allow_central_management,
        waf_nextgen_checkout_skimmer_enabled: hasSmartDefault('waf_nextgen_checkout_skimmer_enabled')
          ? detectedSmartDefaults.waf_nextgen_checkout_skimmer_enabled
          : res.waf_settings.waf_nextgen_checkout_skimmer_enabled !== false,
        waf_nextgen_modern_api_enabled: hasSmartDefault('waf_nextgen_modern_api_enabled')
          ? detectedSmartDefaults.waf_nextgen_modern_api_enabled
          : res.waf_settings.waf_nextgen_modern_api_enabled !== false,
        waf_affiliate_shield_enabled: hasSmartDefault('waf_affiliate_shield_enabled')
          ? detectedSmartDefaults.waf_affiliate_shield_enabled
          : (isAffiliateStack
              ? (res.waf_settings.waf_affiliate_shield_enabled !== undefined ? !!res.waf_settings.waf_affiliate_shield_enabled : true)
              : false),
        form_spam_protection_enabled: hasSmartDefault('form_spam_protection_enabled')
          ? detectedSmartDefaults.form_spam_protection_enabled
          : (isFormsStack
              ? (res.waf_settings.form_spam_protection_enabled !== undefined
                  ? !!res.waf_settings.form_spam_protection_enabled
                  : (res.settings?.form_spam_protection_enabled !== undefined ? !!res.settings.form_spam_protection_enabled : true))
              : false),
        waf_woo_checkout_max_attempts: res.waf_settings.waf_woo_checkout_max_attempts ?? res.settings?.waf_woo_checkout_max_attempts ?? prev.waf_woo_checkout_max_attempts ?? 3,
        waf_woo_carding_lockout_duration: res.waf_settings.waf_woo_carding_lockout_duration ?? res.settings?.waf_woo_carding_lockout_duration ?? prev.waf_woo_carding_lockout_duration ?? 30,
        waf_woo_coupon_max_failures: res.waf_settings.waf_woo_coupon_max_failures ?? res.settings?.waf_woo_coupon_max_failures ?? prev.waf_woo_coupon_max_failures ?? 8,
        waf_woo_coupon_lockout_duration: res.waf_settings.waf_woo_coupon_lockout_duration ?? res.settings?.waf_woo_coupon_lockout_duration ?? prev.waf_woo_coupon_lockout_duration ?? 15,
        waf_woo_reg_max_per_ip: res.waf_settings.waf_woo_reg_max_per_ip ?? res.settings?.waf_woo_reg_max_per_ip ?? prev.waf_woo_reg_max_per_ip ?? 3,
        waf_woo_reg_window_hours: res.waf_settings.waf_woo_reg_window_hours ?? res.settings?.waf_woo_reg_window_hours ?? prev.waf_woo_reg_window_hours ?? 1,
        waf_woo_max_cart_items: res.waf_settings.waf_woo_max_cart_items ?? res.settings?.waf_woo_max_cart_items ?? prev.waf_woo_max_cart_items ?? 50,
        waf_woo_add_to_cart_rate_limit: res.waf_settings.waf_woo_add_to_cart_rate_limit ?? res.settings?.waf_woo_add_to_cart_rate_limit ?? prev.waf_woo_add_to_cart_rate_limit ?? 15,
        waf_woo_scraping_max_requests: res.waf_settings.waf_woo_scraping_max_requests ?? res.settings?.waf_woo_scraping_max_requests ?? prev.waf_woo_scraping_max_requests ?? 60,
        waf_woo_scraping_lockout_duration: res.waf_settings.waf_woo_scraping_lockout_duration ?? res.settings?.waf_woo_scraping_lockout_duration ?? prev.waf_woo_scraping_lockout_duration ?? 15,
        waf_affiliate_max_clicks_min: res.waf_settings.waf_affiliate_max_clicks_min ?? prev.waf_affiliate_max_clicks_min ?? 10,
        waf_affiliate_anti_injection: res.waf_settings.waf_affiliate_anti_injection !== undefined ? !!res.waf_settings.waf_affiliate_anti_injection : true,
        waf_affiliate_reg_spam_protection: res.waf_settings.waf_affiliate_reg_spam_protection !== undefined ? !!res.waf_settings.waf_affiliate_reg_spam_protection : true,
        waf_affiliate_direct_link_armor: res.waf_settings.waf_affiliate_direct_link_armor !== undefined ? !!res.waf_settings.waf_affiliate_direct_link_armor : true,
        waf_affiliate_cookie_stuffing_armor: res.waf_settings.waf_affiliate_cookie_stuffing_armor !== undefined ? !!res.waf_settings.waf_affiliate_cookie_stuffing_armor : true,
        waf_affiliate_enum_protection: res.waf_settings.waf_affiliate_enum_protection !== undefined ? !!res.waf_settings.waf_affiliate_enum_protection : true,
        waf_affiliate_enum_max_ids_min: res.waf_settings.waf_affiliate_enum_max_ids_min ?? prev.waf_affiliate_enum_max_ids_min ?? 8,
        waf_affiliate_self_referral_guard: res.waf_settings.waf_affiliate_self_referral_guard !== undefined ? !!res.waf_settings.waf_affiliate_self_referral_guard : true,
        waf_affiliate_payout_abuse_guard: res.waf_settings.waf_affiliate_payout_abuse_guard !== undefined ? !!res.waf_settings.waf_affiliate_payout_abuse_guard : true,
      }));
    }

    // State Re-Hydration: Egress
    if (res.egress_status?.settings) {
      const es = res.egress_status.settings;
      if (es.mode) setEgressMode(es.mode);
      if (Array.isArray(es.allowed_hosts)) setEgressAllowedDomains(es.allowed_hosts);
    }

    // State Re-Hydration: SettingsManager Safe Payload
    if (res.settings) {
      const s = res.settings;
      if (s.schedule_enabled !== undefined) {
        setScanSchedule(s.schedule_enabled ? (s.schedule_frequency || 'daily') : 'manual');
      }
      if (s.custom_scan_options && Object.keys(s.custom_scan_options).length > 0) {
        setCustomScanOptions((prev) => ({ ...prev, ...s.custom_scan_options }));
      }
      if (s.scan_batch_size) setScanBatchSize(s.scan_batch_size);
      if (s.scan_memory_safety_envelope) setMemoryEnvelope(s.scan_memory_safety_envelope);
      if (s.scan_adaptive_throttling !== undefined) setAdaptiveThrottling(s.scan_adaptive_throttling);
      if (s.scan_batch_delay_ms !== undefined) setBatchDelayMs(s.scan_batch_delay_ms);
      if (typeof s.trusted_proxy_ips === 'string') {
        setTrustedProxyIps(
          s.trusted_proxy_ips
            .split('\n')
            .map((line: string) => line.trim())
            .filter(Boolean)
        );
      }
      if (typeof s.excluded_paths === 'string' || typeof s.scan_excluded_extensions === 'string') {
        setScannerSettings((prev: any) => ({
          ...prev,
          ...(typeof s.excluded_paths === 'string'
            ? {
                excluded_paths: s.excluded_paths
                  .split('\n')
                  .map((line: string) => line.trim())
                  .filter(Boolean),
              }
            : {}),
          ...(typeof s.scan_excluded_extensions === 'string'
            ? {
                excluded_extensions: s.scan_excluded_extensions
                  .split(',')
                  .map((ext: string) => ext.trim().replace(/^\./, '').toLowerCase())
                  .filter(Boolean),
              }
            : {}),
        }));
      }

      // Governance
      setGovernanceSettings({
        logRetentionDays: s.activity_log_settings?.retention_days || 30,
        tamperWebhookUrl: s.activity_log_settings?.tamper_webhook_url || '',
        deleteDataOnUninstall: !!s.delete_data_on_uninstall,
        dropTablesOnUninstall: s.uninstall_drop_tables !== undefined ? !!s.uninstall_drop_tables : true,
        deleteOptionsOnUninstall: s.uninstall_delete_options !== undefined ? !!s.uninstall_delete_options : true,
      });

      // Identity
      setIdentitySettings((prev: any) => ({
        ...prev,
        login_max_retries: s.login_max_retries || prev.login_max_retries,
        login_lockout_duration: s.login_lockout_duration || prev.login_lockout_duration,
        two_factor_enabled: s.auth_2fa_enabled !== undefined ? !!s.auth_2fa_enabled : prev.two_factor_enabled,
        two_factor_policy: s.auth_2fa_policy_mode || prev.two_factor_policy,
        two_factor_grace_days: s.auth_2fa_grace_days || prev.two_factor_grace_days,
        strong_passwords_enabled: s.waf_enforce_strong_passwords !== undefined ? !!s.waf_enforce_strong_passwords : prev.strong_passwords_enabled,
        hibp_check_enabled: s.waf_check_pwned_passwords !== undefined ? !!s.waf_check_pwned_passwords : prev.hibp_check_enabled,
        disable_file_editing: s.disable_file_editing !== undefined ? !!s.disable_file_editing : prev.disable_file_editing,
        hide_wp_version: s.hide_wp_version !== undefined ? !!s.hide_wp_version : prev.hide_wp_version,
        disable_user_enumeration: s.block_user_enumeration !== undefined ? !!s.block_user_enumeration : prev.disable_user_enumeration,
      }));

      // Server
      setServerSettings((prev: any) => ({
        ...prev,
        disable_file_editing: s.disable_file_editing !== undefined ? !!s.disable_file_editing : prev.disable_file_editing,
        security_headers_enabled: s.header_nosniff !== undefined ? !!s.header_nosniff : prev.security_headers_enabled,
        hsts_enabled: s.header_hsts !== undefined ? !!s.header_hsts : prev.hsts_enabled,
      }));

      // Targeted Rules
      if (s.waf_targeted_allowlist_rules) {
        try {
          const parsed = typeof s.waf_targeted_allowlist_rules === 'string'
            ? JSON.parse(s.waf_targeted_allowlist_rules)
            : s.waf_targeted_allowlist_rules;
          if (Array.isArray(parsed)) {
            setTargetedRules(parsed);
          }
        } catch (e) {}
      }

    }
  };

  const fetchStatus = async () => {
    try {
      const res = await apiRequest<WizardStatus>({ path: '/wizard/status' });
      if (res) {
        hydrateFromStatus(res, false);
      }
    } catch (err) {
      console.error('Failed to fetch wizard status:', err);
    }
  };

  const handlePersistWizardWhitelist = async (
    nextWhitelistIp: boolean,
    nextEntries: Array<{ ip: string; label: string; created_at?: string }>
  ): Promise<boolean> => {
    setSavingWhitelist(true);
    setWhitelistSaveNotice(null);
    try {
      const res = await apiRequest<Pick<WizardStatus, 'is_whitelisted' | 'ip_whitelist' | 'whitelist_snapshot'>>({
        path: '/wizard/save',
        method: 'POST',
        data: {
          whitelist_only: true,
          whitelist_snapshot: status?.whitelist_snapshot,
          is_intermediate_step: true,
          whitelist_ip: nextWhitelistIp,
          ip_whitelist_entries: nextEntries,
        },
      });
      if (res?.success !== true || res.is_whitelisted !== nextWhitelistIp || !res.whitelist_snapshot
        || !Array.isArray(res.ip_whitelist) || res.ip_whitelist.length !== nextEntries.length
        || !nextEntries.every(item => res.ip_whitelist?.some(saved => saved.ip === item.ip))) {
        setWhitelistSaveNotice({
          type: 'error',
          text: res?.message || 'Failed to save IP whitelist to Firewall Rules.',
        });
        return false;
      }
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              whitelist_snapshot: res.whitelist_snapshot,
              is_whitelisted: res.is_whitelisted,
              ip_whitelist: res.ip_whitelist,
            }
          : prev
      );
      if (typeof res.is_whitelisted === 'boolean') {
        setWhitelistIp(res.is_whitelisted);
      }
      if (Array.isArray(res.ip_whitelist)) {
        setIpWhitelistEntries(res.ip_whitelist);
      }
      setWhitelistSaveNotice({
        type: 'success',
        text: res.message || 'Saved to Firewall Rules IP Whitelist.',
      });
      return true;
    } catch (err: any) {
      setWhitelistSaveNotice({
        type: 'error',
        text: err?.message || 'Failed to save IP whitelist to Firewall Rules.',
      });
      return false;
    } finally {
      setSavingWhitelist(false);
    }
  };

  // Load initial status with complete state re-hydration
  useEffect(() => {
    let isMounted = true;
    (async () => {
      try {
        const res = await apiRequest<WizardStatus>({ path: '/wizard/status' });
        if (isMounted && res?.success === true) {
          hydrateFromStatus(res, true);
        }
      } catch (e) {
        console.error('Failed to load wizard status', e);
      } finally {
        if (isMounted) setLoading(false);
      }
    })();
    return () => { isMounted = false; };
  }, []);

  const totalSteps = wizardSteps[wizardMode].length;

  // Centralized Wizard Payload Builder
  const buildWizardPayload = (targetStepNum?: number) => ({
    current_step: targetStepNum !== undefined ? targetStepNum : step,
    wizard_mode: wizardMode,
    archetype,
    caf_profile: cafProfile,
    firewall_settings: {
      waf_mode: wafAdvanced.waf_enabled !== false && wafAdvanced.waf_learning_mode !== (status?.waf_settings?.waf_mode === 'learning')
        ? wafAdvanced.waf_learning_mode ? 'learning' : 'enabled'
        : undefined,
      waf_block_uploads_exec: firewallToggles.block_malicious_uploads,
      waf_enable_brute_force_shield: firewallToggles.brute_force_protection,
      waf_enable_virtual_patching: firewallToggles.virtual_patching,
      waf_block_bad_bots: firewallToggles.bad_bot_shield,
      waf_rasp_enabled: wafAdvanced.waf_rasp_enabled !== false,
      waf_allow_seo_bots: !!wafAdvanced.waf_allow_seo_bots,
      waf_caf_block_inactive_plugins: !!wafAdvanced.waf_caf_block_inactive_plugins,
      waf_caf_lock_dormant_rest: !!wafAdvanced.waf_caf_lock_dormant_rest,
      waf_caf_strict_guest_admin_ajax: !!wafAdvanced.waf_caf_strict_guest_admin_ajax,
      waf_ecommerce_safe_mode: !!wafAdvanced.waf_ecommerce_safe_mode,
      waf_forms_safe_mode: !!wafAdvanced.waf_forms_safe_mode,
      waf_allow_page_builders: !!wafAdvanced.waf_allow_page_builders,
      waf_allow_jetpack_xmlrpc: !!wafAdvanced.waf_allow_jetpack_xmlrpc,
      waf_allow_central_management: !!wafAdvanced.waf_allow_central_management,
      waf_nextgen_checkout_skimmer_enabled: !!wafAdvanced.waf_nextgen_checkout_skimmer_enabled,
      waf_nextgen_modern_api_enabled: !!wafAdvanced.waf_nextgen_modern_api_enabled,
      form_spam_protection_enabled: !!(
        wafAdvanced.form_spam_protection_enabled &&
        (status?.capability_profile?.capabilities?.forms?.detected || status?.stack_snapshot?.detected_ecosystems?.includes('forms') || status?.smart_rules?.ecosystems?.forms?.detected)
      ),
      waf_woo_carding_protection: !!wafAdvanced.waf_woo_carding_protection,
      waf_woo_coupon_protection: !!wafAdvanced.waf_woo_coupon_protection,
      waf_woo_registration_protection: !!wafAdvanced.waf_woo_registration_protection,
      waf_woo_reg_block_disposable_emails: wafAdvanced.waf_woo_reg_block_disposable_emails !== false,
      waf_woo_cart_flood_protection: !!wafAdvanced.waf_woo_cart_flood_protection,
      waf_woo_scraping_protection: !!wafAdvanced.waf_woo_scraping_protection,
      waf_affiliate_shield_enabled: !!(
        wafAdvanced.waf_affiliate_shield_enabled &&
        (status?.affiliate_telemetry?.is_active || status?.stack_snapshot?.detected_ecosystems?.includes('affiliate') || status?.smart_rules?.ecosystems?.affiliate?.detected)
      ),
      waf_affiliate_max_clicks_min: wafAdvanced.waf_affiliate_max_clicks_min || 10,
      waf_affiliate_anti_injection: wafAdvanced.waf_affiliate_anti_injection !== false,
      waf_affiliate_reg_spam_protection: wafAdvanced.waf_affiliate_reg_spam_protection !== false,
      waf_affiliate_direct_link_armor: wafAdvanced.waf_affiliate_direct_link_armor !== false,
      waf_affiliate_cookie_stuffing_armor: wafAdvanced.waf_affiliate_cookie_stuffing_armor !== false,
      waf_affiliate_enum_protection: wafAdvanced.waf_affiliate_enum_protection !== false,
      waf_affiliate_enum_max_ids_min: wafAdvanced.waf_affiliate_enum_max_ids_min || 8,
      waf_affiliate_self_referral_guard: wafAdvanced.waf_affiliate_self_referral_guard !== false,
      waf_affiliate_payout_abuse_guard: wafAdvanced.waf_affiliate_payout_abuse_guard !== false,
      waf_max_404_per_minute: wafAdvanced.waf_max_404_per_minute || 20,
      waf_lockout_duration_mins: wafAdvanced.waf_lockout_duration_mins || 30,
      waf_woo_checkout_max_attempts: wafAdvanced.waf_woo_checkout_max_attempts || 3,
      waf_woo_carding_lockout_duration: wafAdvanced.waf_woo_carding_lockout_duration || 30,
      waf_woo_coupon_max_failures: wafAdvanced.waf_woo_coupon_max_failures || 8,
      waf_woo_coupon_lockout_duration: wafAdvanced.waf_woo_coupon_lockout_duration || 15,
      waf_woo_max_cart_items: wafAdvanced.waf_woo_max_cart_items || 50,
      waf_woo_add_to_cart_rate_limit: wafAdvanced.waf_woo_add_to_cart_rate_limit || 15,
      waf_woo_reg_max_per_ip: wafAdvanced.waf_woo_reg_max_per_ip || 3,
      waf_woo_reg_window_hours: wafAdvanced.waf_woo_reg_window_hours || 1,
      waf_woo_scraping_max_requests: wafAdvanced.waf_woo_scraping_max_requests || 60,
      waf_woo_scraping_lockout_duration: wafAdvanced.waf_woo_scraping_lockout_duration || 15,
    },
    egress_settings: {
      mode: egressMode,
      allowed_hosts: egressAllowedDomains,
      block_ssrf_metadata: true,
      block_exfil_webhooks: true,
      block_suspicious_tld: true,
    },
    scan_schedule: scanSchedule,
    custom_scan_options: customScanOptions,
    scan_batch_size: scanBatchSize,
    scan_memory_safety_envelope: memoryEnvelope,
    scan_adaptive_throttling: adaptiveThrottling,
    scan_batch_delay_ms: batchDelayMs,
    delete_data_on_uninstall: governanceSettings.deleteDataOnUninstall,
    uninstall_drop_tables: governanceSettings.dropTablesOnUninstall,
    uninstall_delete_options: governanceSettings.deleteOptionsOnUninstall,
    activity_log_settings: {
      retention_days: governanceSettings.logRetentionDays,
      tamper_webhook_url: governanceSettings.tamperWebhookUrl.trim(),
    },
    waf_targeted_allowlist_rules: targetedRules,
    advanced_settings: {
      login_max_retries: identitySettings.login_max_retries,
      login_lockout_duration: identitySettings.login_lockout_duration,
      auth_2fa_enabled: identitySettings.two_factor_enabled,
      auth_2fa_enforce_admins: (identitySettings.two_factor_roles || []).includes('administrator'),
      auth_2fa_policy_mode: identitySettings.two_factor_policy,
      auth_2fa_grace_days: identitySettings.two_factor_grace_days,
      waf_enforce_strong_passwords: identitySettings.strong_passwords_enabled,
      waf_check_pwned_passwords: identitySettings.hibp_check_enabled,
      disable_file_editing: serverSettings.disable_file_editing,
      hide_wp_version: identitySettings.hide_wp_version,
      block_user_enumeration: identitySettings.disable_user_enumeration,
      header_hsts: serverSettings.hsts_enabled,
      header_nosniff: serverSettings.security_headers_enabled,
      header_x_frame_options: serverSettings.security_headers_enabled,
      header_referrer_policy: serverSettings.security_headers_enabled,
      auto_quarantine_critical: scannerSettings.auto_quarantine_high_confidence,
      ...(status ? {
        trusted_proxy_ips: (trustedProxyIps || []).join('\n'),
        excluded_paths: (scannerSettings.excluded_paths || []).join('\n'),
        excluded_extensions: (scannerSettings.excluded_extensions || []).join(', '),
      } : {}),
    }
  });

  async function advance(launch = false) {
    if (pendingSave.current || connectionBusy || savingPrivacy || savingWhitelist) return;
    const final = step === totalSteps;
    const next = Math.min(step + 1, totalSteps);
    const at = latestUrl.current;
    pendingSave.current = true;
    if (final) setSaving(true);
    else setSavingStep(true);
    setFailed(null);
    setSaveMessage('');
    let acknowledged = final && savedFinal;
    try {
      if (!acknowledged) {
        const result: any = await apiRequest({
          path: '/wizard/save', method: 'POST',
          data: { ...buildWizardPayload(next), saved_step: step, is_intermediate_step: !final, wizard_revision: revision.current },
        });
        if (!confirmedSave(result, wizardMode, step, next, revision.current)) throw Error('missing_receipt');
        revision.current = result.wizard_revision;
        receipt.current = { mode: wizardMode, steps: result.wizard_saved_steps };
        acknowledged = true;
        if (latestUrl.current !== at) return;
        setConfiguredSteps(new Set<number>(result.wizard_saved_steps));
        setEdited(previous => {
          const updated = new Set(previous);
          updated.delete(step);
          return updated;
        });
        setStatus(prev => prev ? {
          ...prev,
          whitelist_snapshot: result.whitelist_snapshot ?? prev.whitelist_snapshot,
          ip_whitelist: result.ip_whitelist ?? prev.ip_whitelist,
          is_whitelisted: result.is_whitelisted ?? prev.is_whitelisted,
          waf_settings: { ...prev.waf_settings, waf_mode: result.waf_mode ?? prev.waf_settings?.waf_mode },
        } : prev);
        if (typeof result.is_whitelisted === 'boolean') setWhitelistIp(result.is_whitelisted);
        if (Array.isArray(result.ip_whitelist)) setIpWhitelistEntries(result.ip_whitelist);
        setSavedFinal(final);
      }
      if (latestUrl.current !== at) return;
      if (!final) {
        pendingSave.current = false;
        move(next);
      } else if (!launch) {
        window.location.href = buildAdminUrl('webcare-pro-security');
      } else {
        setSaveMessage(__('Setup saved. Waiting for the scan to start…', 'webcare-pro-security'));
        const run = await startScan(apiRequest, scope);
        if (latestUrl.current === at) window.location.href = buildAdminUrl('webcare-pro-scanner', 'malware', 'issues', { scan_id: run.scan_id });
      }
    } catch (error: any) {
      if (latestUrl.current !== at) return;
      if (!acknowledged) setFailed(step);
      setSaveMessage(acknowledged
        ? __('Setup was saved. The scan start was not confirmed. Check Scanner before retrying.', 'webcare-pro-security')
        : error?.code === 'wizard_changed'
          ? __('Setup changed in another tab. Your draft is still here. Review saved settings before reloading.', 'webcare-pro-security')
          : __('The save was not confirmed. Your draft is still here. Check your settings or try again.', 'webcare-pro-security'));
      requestAnimationFrame(() => document.getElementById('webcare-setup-message')?.focus());
    } finally {
      pendingSave.current = false;
      setSavingStep(false);
      setSaving(false);
    }
  }
  // Blueprint Export / Import Handlers
  const currentBlueprintConfig = {
    archetype,
    caf_profile: cafProfile,
    firewall_settings: {
      ...firewallToggles,
      ...wafAdvanced,
    },
    egress_settings: {
      mode: egressMode,
      allowed_hosts: egressAllowedDomains,
    },
    identity_settings: identitySettings,
    server_settings: serverSettings,
    custom_scan_options: customScanOptions,
    scan_batch_size: scanBatchSize,
    scan_memory_safety_envelope: memoryEnvelope,
    scan_adaptive_throttling: adaptiveThrottling,
    scan_batch_delay_ms: batchDelayMs,
    governance_settings: governanceSettings,
    targeted_rules: targetedRules,
  };

  const handleImportBlueprint = (imported: any) => {
    if (!imported || typeof imported !== 'object') return;
    if (imported.archetype) setArchetype(imported.archetype);
    if (imported.caf_profile) setCafProfile(imported.caf_profile);
    if (imported.firewall_settings) {
      setWafAdvanced((prev: any) => ({ ...prev, ...imported.firewall_settings }));
    }
    if (imported.egress_settings?.mode) {
      setEgressMode(imported.egress_settings.mode);
    }
    if (Array.isArray(imported.egress_settings?.allowed_hosts)) {
      setEgressAllowedDomains(imported.egress_settings.allowed_hosts);
    }
    if (imported.identity_settings) {
      setIdentitySettings((prev: any) => ({ ...prev, ...imported.identity_settings }));
    }
    if (imported.server_settings) {
      setServerSettings((prev: any) => ({ ...prev, ...imported.server_settings }));
    }
    if (imported.custom_scan_options) {
      setCustomScanOptions((prev) => ({ ...prev, ...imported.custom_scan_options }));
    }
    if (imported.scan_batch_size) setScanBatchSize(imported.scan_batch_size);
    if (imported.scan_memory_safety_envelope) setMemoryEnvelope(imported.scan_memory_safety_envelope);
    if (imported.scan_adaptive_throttling !== undefined) setAdaptiveThrottling(imported.scan_adaptive_throttling);
    if (imported.scan_batch_delay_ms !== undefined) setBatchDelayMs(imported.scan_batch_delay_ms);
    if (imported.governance_settings) {
      setGovernanceSettings((prev: any) => ({ ...prev, ...imported.governance_settings }));
    }
    if (Array.isArray(imported.targeted_rules)) {
      setTargetedRules(imported.targeted_rules);
    }
  };

  const handleArchetypeSelect = (newArch: string) => {
    setArchetype(newArch);
    if (newArch === 'ecommerce') {
      setCafProfile('ecommerce_hardened');
      setWafAdvanced((prev: any) => ({ ...prev, waf_ecommerce_safe_mode: true }));
    } else if (newArch === 'membership') {
      setCafProfile('membership_lms');
      setWafAdvanced((prev: any) => ({ ...prev, waf_ecommerce_safe_mode: true }));
    } else if (newArch === 'business' || newArch === 'blog') {
      const isShop = Boolean(
        status?.stack_snapshot?.detected_ecosystems?.includes('woocommerce') ||
        status?.stack_snapshot?.detected_ecosystems?.includes('commerce') ||
        status?.commerce_telemetry?.has_detected_plugins
      );
      if (!isShop) {
        setWafAdvanced((prev: any) => ({ ...prev, waf_ecommerce_safe_mode: false }));
      }
      if (cafProfile === 'ecommerce_hardened' || cafProfile === 'membership_lms') {
        const isLowMem = status?.server_info?.php?.memory_limit === '128M' || status?.server_info?.is_shared_hosting;
        setCafProfile(isLowMem ? 'cpanel_shared_saver' : 'balanced');
      }
    }
  };

  if (loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: '60vh', gap: '16px' }}>
        <Loader2 size={36} className="webcare-spin" color="var(--webcare-primary, #4f46e5)" />
        <div style={{ fontSize: '15px', fontWeight: 600, color: 'var(--webcare-text-secondary, #475569)' }}>
          Preparing your protection quickstart environment...
        </div>
      </div>
    );
  }
  if (!status) {
    return <section className="webcare-firewall-section-group" role="alert">
      <p>{__('Saved settings could not be read. Reload setup before making changes.', 'webcare-pro-security')}</p>
      <button type="button" className="webcare-btn webcare-btn-primary" onClick={() => window.location.reload()}>{__('Reload setup', 'webcare-pro-security')}</button>
    </section>;
  }
  // Developer Mode Step Renderer
  const renderDeveloperStep = () => {
    switch (step) {
      case 1:
        return (
          <Step01StackArchetype
            archetype={archetype}
            setArchetype={handleArchetypeSelect}
            status={status}
          />
        );
      case 2:
        return (
          <Step02RuntimeTelemetry
            status={status}
            trustedProxyIps={trustedProxyIps}
            setTrustedProxyIps={setTrustedProxyIps}
            onRefreshStatus={fetchStatus}
          />
        );
      case 3:
        return (
          <Step03BehavioralModularWaf
            status={status}
            onRefreshStatus={fetchStatus}
            onContinueInBackground={() => move(4)}
          />
        );
      case 4:
        return (
          <Step03ZeroLockoutWhitelist
            status={status}
            whitelistIp={whitelistIp}
            setWhitelistIp={setWhitelistIp}
            ipWhitelistEntries={ipWhitelistEntries}
            setIpWhitelistEntries={setIpWhitelistEntries}
            onPersistWhitelist={handlePersistWizardWhitelist}
            savingWhitelist={savingWhitelist}
            whitelistSaveNotice={whitelistSaveNotice}
          />
        );
      case 5:
        return (
          <Step04CorePreloadWaf
            status={status}
            firewallToggles={firewallToggles}
            setFirewallToggles={setFirewallToggles}
            wafAdvanced={wafAdvanced}
            setWafAdvanced={setWafAdvanced}
            onRefreshStatus={fetchStatus}
          />
        );
      case 6:
        return (
          <Step05CafWooShield
            archetype={archetype}
            status={status}
            wafAdvanced={wafAdvanced}
            setWafAdvanced={setWafAdvanced}
            cafProfile={cafProfile}
            setCafProfile={setCafProfile}
          />
        );
      case 7:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <PrivacyControlCard
              apiRequest={apiRequest}
              settings={privacySettings}
              onUpdateSetting={handleUpdatePrivacySetting}
              onSave={handleSavePrivacy}
              draftRevision={privacyRevision}
              onDiscard={discardPrivacy}
              onLocalChange={setSavedLocal}
              saving={savingPrivacy}
            />
            <Step06EgressSmtpShield
              status={status}
              egressMode={egressMode}
              setEgressMode={setEgressMode}
              egressAllowedDomains={egressAllowedDomains}
              setEgressAllowedDomains={setEgressAllowedDomains}
              egressBlockUnverifiedSsl={egressBlockUnverifiedSsl}
              setEgressBlockUnverifiedSsl={setEgressBlockUnverifiedSsl}
            />
          </div>
        );
      case 8:
        return (
          <Step07BypassSeoBots
            status={status}
            targetedRules={targetedRules}
            setTargetedRules={setTargetedRules}
            wafAdvanced={wafAdvanced}
            setWafAdvanced={setWafAdvanced}
          />
        );
      case 9:
        return (
          <Step08CloudflareEdge
            status={status}
            cfToken={cfToken}
            setCfToken={value => {setCfToken(value); setCfCheck({status: 'unknown'});}}
            cfZone={cfZone}
            setCfZone={value => {setCfZone(value); setCfCheck({status: 'unknown'});}}
            onGoToPrivacyStep={() => selectWizardTab('privacy')}
              onSaved={rememberConnection} onBusy={setConnectionBusy} local={savedLocal}
              onVerification={status => setCfCheck({status, time: status === 'unknown' ? undefined : new Date().toLocaleString()})}
          />
        );
      case 10:
        return (
          <Step09Login2faPasskeys
            identitySettings={identitySettings}
            setIdentitySettings={setIdentitySettings}
          />
        );
      case 11:
        return (
          <Step10ServerArmorHeaders
            status={status}
            serverSettings={serverSettings}
            setServerSettings={setServerSettings}
            onRefreshStatus={fetchStatus}
          />
        );
      case 12:
        return (
          <Step12MalwareResourceEnvelope
            status={status}
            customScanOptions={customScanOptions}
            setCustomScanOptions={setCustomScanOptions}
            scannerSettings={scannerSettings}
            setScannerSettings={setScannerSettings}
            scanBatchSize={scanBatchSize}
            setScanBatchSize={setScanBatchSize}
            memoryEnvelope={memoryEnvelope}
            setMemoryEnvelope={setMemoryEnvelope}
            adaptiveThrottling={adaptiveThrottling}
            setAdaptiveThrottling={setAdaptiveThrottling}
            batchDelayMs={batchDelayMs}
            setBatchDelayMs={setBatchDelayMs}
            cafProfile={cafProfile}
            setCafProfile={setCafProfile}
          />
        );
      case 13:
        return (
          <Step13AiCopilotAlerts
            local={savedLocal}
            onReviewPrivacy={() => selectWizardTab('privacy')}
            scanSchedule={scanSchedule}
            setScanSchedule={setScanSchedule}
          />
        );
      case 14:
        return (
          <Step14LedgerLaunch
              archetype={archetype}
              connectionSaved={Boolean(status?.cloudflare_status?.has_saved_token)}
              connectionSelected={Boolean((cfToken.trim() && cfToken !== '••••••••') || cfZone.trim() !== (status?.cloudflare_status?.zone_id || ''))}
              verification={cfCheck}
              isPreloadActive={Boolean(status?.preload_waf?.is_active)}
              schedule={scanSchedule}
              local={savedLocal}
              scope={scope}
              onScope={setScope}
              saved={savedFinal}
            governanceSettings={governanceSettings}
            setGovernanceSettings={setGovernanceSettings}
          />
        );
      default:
        return null;
    }
  };

  // 60-Second Calm Setup Step Renderer (3 Steps)
  const renderCalmStep = () => {
    switch (step) {
      case 1:
        // Step 1: Site Archetype Selection
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <div
              style={{
                padding: '16px 20px',
                borderRadius: '12px',
                background: 'rgba(79, 70, 229, 0.04)',
                border: '1px solid rgba(79, 70, 229, 0.15)',
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
              }}
            >
              <Sparkles size={20} color="var(--webcare-primary, #4f46e5)" style={{ flexShrink: 0 }} />
              <div>
                <strong style={{ fontSize: '13px', color: 'var(--webcare-text-title, #0f172a)' }}>
                  Check this site
                </strong>
                <p style={{ margin: '2px 0 0 0', fontSize: '12px', color: 'var(--webcare-text-secondary, #475569)' }}>
                  Choose a profile to review the recommended local settings for this site.
                </p>
              </div>
            </div>
            <Step01StackArchetype
              archetype={archetype}
              setArchetype={handleArchetypeSelect}
              status={status}
            />
          </div>
        );
      case 2:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <p>{__('Review recovery access and local checks. Saving an address takes effect immediately.', 'webcare-pro-security')}</p>
            <Step03ZeroLockoutWhitelist
              status={status}
              whitelistIp={whitelistIp}
              setWhitelistIp={setWhitelistIp}
              ipWhitelistEntries={ipWhitelistEntries}
              setIpWhitelistEntries={setIpWhitelistEntries}
              onPersistWhitelist={handlePersistWizardWhitelist}
              savingWhitelist={savingWhitelist}
              whitelistSaveNotice={whitelistSaveNotice}
            />

            <Step13AiCopilotAlerts
              local={savedLocal}
              onReviewPrivacy={() => selectWizardTab('privacy')}
              scanSchedule={scanSchedule}
              setScanSchedule={setScanSchedule}
            />
            <div className="webcare-firewall-rule-card" style={{ padding: '16px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', paddingTop: '8px', borderTop: '1px solid var(--webcare-border, #e2e8f0)' }}>
                <input
                  type="checkbox"
                  id="calm_learning_mode"
                  checked={!!wafAdvanced.waf_learning_mode}
                  disabled={wafAdvanced.waf_enabled === false}
                  onChange={(e) => setWafAdvanced({ ...wafAdvanced, waf_learning_mode: e.target.checked })}
                  style={{ width: '16px', height: '16px', cursor: 'pointer' }}
                />
                <label htmlFor="calm_learning_mode" style={{ fontSize: '13px', fontWeight: 600, color: 'var(--webcare-text-title, #0f172a)', cursor: 'pointer' }}>
                  {__('Learning mode for up to 24 hours', 'webcare-pro-security')}
                </label>
              </div>
              <p style={{ margin: '0 0 0 26px', fontSize: '11.5px', color: 'var(--webcare-text-muted, #64748b)' }}>
                {wafAdvanced.waf_enabled === false ? __('The firewall is off. Enable it in Firewall first.', 'webcare-pro-security')
                  : __('Review traffic before changing the rules. Saving again does not restart an active learning period.', 'webcare-pro-security')}
              </p>
            </div>

            {/* Detected Smart Rules Parity Summary (Calm Step 2) */}
            <DetectedSmartRulesPanel
              compact
              title={__('Suggested rules for this site', 'webcare-pro-security')}
              smartRulesPayload={status?.smart_rules}
              wafSettings={wafAdvanced}
              onToggleRule={(settingKey, nextVal) =>
                setWafAdvanced((prev: any) => ({ ...prev, [settingKey]: nextVal }))
              }
            />
          </div>
        );
      case 3:
        // Step 3: Confirmation & Launch with links
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step14LedgerLaunch
              archetype={archetype}
              connectionSaved={Boolean(status?.cloudflare_status?.has_saved_token)}
              connectionSelected={Boolean((cfToken.trim() && cfToken !== '••••••••') || cfZone.trim() !== (status?.cloudflare_status?.zone_id || ''))}
              verification={cfCheck}
              isPreloadActive={Boolean(status?.preload_waf?.is_active)}
              schedule={scanSchedule}
              local={savedLocal}
              scope={scope}
              onScope={setScope}
              saved={savedFinal}
              governanceSettings={governanceSettings}
              setGovernanceSettings={setGovernanceSettings}
            />

            {/* Advanced Wizard Link */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: '14px 20px',
                borderRadius: '10px',
                background: 'var(--webcare-bg-surface, #f8fafc)',
                border: '1px solid var(--webcare-border, #e2e8f0)',
              }}
            >
              <button
                type="button"
                onClick={() => move(1, 'developer', 'studio')}
                style={{
                  background: 'none',
                  border: 'none',
                  color: 'var(--webcare-action-text)',
                  fontSize: '12.5px',
                  fontWeight: 600,
                  cursor: 'pointer',
                  textDecoration: 'underline',
                }}
              >
                {__('Open the 14-step Developer setup', 'webcare-pro-security')}
              </button>
            </div>
          </div>
        );
      default:
        return null;
    }
  };

  // Express Mode Step Renderer (6 Steps)
  const renderExpressStep = () => {
    switch (step) {
      case 1:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step01StackArchetype
              archetype={archetype}
              setArchetype={handleArchetypeSelect}
              status={status}
            />
            <Step03ZeroLockoutWhitelist
              status={status}
              whitelistIp={whitelistIp}
              setWhitelistIp={setWhitelistIp}
              ipWhitelistEntries={ipWhitelistEntries}
              setIpWhitelistEntries={setIpWhitelistEntries}
              onPersistWhitelist={handlePersistWizardWhitelist}
              savingWhitelist={savingWhitelist}
              whitelistSaveNotice={whitelistSaveNotice}
            />
          </div>
        );
      case 2:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step02RuntimeTelemetry
              status={status}
              trustedProxyIps={trustedProxyIps}
              setTrustedProxyIps={setTrustedProxyIps}
              onRefreshStatus={fetchStatus}
            />
            <Step04CorePreloadWaf
              status={status}
              firewallToggles={firewallToggles}
              setFirewallToggles={setFirewallToggles}
              wafAdvanced={wafAdvanced}
              setWafAdvanced={setWafAdvanced}
              onRefreshStatus={fetchStatus}
            />
          </div>
        );
      case 3:
        return (
          <Step03BehavioralModularWaf
            status={status}
            onRefreshStatus={fetchStatus}
            onContinueInBackground={() => move(4)}
          />
        );
      case 4:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step05CafWooShield
              archetype={archetype}
              status={status}
              wafAdvanced={wafAdvanced}
              setWafAdvanced={setWafAdvanced}
              cafProfile={cafProfile}
              setCafProfile={setCafProfile}
            />
            <PrivacyControlCard
              apiRequest={apiRequest}
              settings={privacySettings}
              onUpdateSetting={handleUpdatePrivacySetting}
              onSave={handleSavePrivacy}
              draftRevision={privacyRevision}
              onDiscard={discardPrivacy}
              onLocalChange={setSavedLocal}
              saving={savingPrivacy}
            />
            <Step06EgressSmtpShield
              status={status}
              egressMode={egressMode}
              setEgressMode={setEgressMode}
              egressAllowedDomains={egressAllowedDomains}
              setEgressAllowedDomains={setEgressAllowedDomains}
              egressBlockUnverifiedSsl={egressBlockUnverifiedSsl}
              setEgressBlockUnverifiedSsl={setEgressBlockUnverifiedSsl}
            />
            <Step08CloudflareEdge
              status={status}
              cfToken={cfToken}
              setCfToken={value => {setCfToken(value); setCfCheck({status: 'unknown'});}}
              cfZone={cfZone}
              setCfZone={value => {setCfZone(value); setCfCheck({status: 'unknown'});}}
              onGoToPrivacyStep={() => selectWizardTab('privacy')}
              onSaved={rememberConnection} onBusy={setConnectionBusy} local={savedLocal}
              onVerification={status => setCfCheck({status, time: status === 'unknown' ? undefined : new Date().toLocaleString()})}
            />
          </div>
        );
      case 5:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step09Login2faPasskeys
              identitySettings={identitySettings}
              setIdentitySettings={setIdentitySettings}
            />
            <Step10ServerArmorHeaders
              status={status}
              serverSettings={serverSettings}
              setServerSettings={setServerSettings}
              onRefreshStatus={fetchStatus}
            />
            <Step12MalwareResourceEnvelope
              status={status}
              customScanOptions={customScanOptions}
              setCustomScanOptions={setCustomScanOptions}
              scannerSettings={scannerSettings}
              setScannerSettings={setScannerSettings}
              scanBatchSize={scanBatchSize}
              setScanBatchSize={setScanBatchSize}
              memoryEnvelope={memoryEnvelope}
              setMemoryEnvelope={setMemoryEnvelope}
              adaptiveThrottling={adaptiveThrottling}
              setAdaptiveThrottling={setAdaptiveThrottling}
              batchDelayMs={batchDelayMs}
              setBatchDelayMs={setBatchDelayMs}
              cafProfile={cafProfile}
              setCafProfile={setCafProfile}
            />
          </div>
        );
      case 6:
        return (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', width: '100%', minWidth: 0, boxSizing: 'border-box' }}>
            <Step13AiCopilotAlerts
              local={savedLocal}
              onReviewPrivacy={() => selectWizardTab('privacy')}
              scanSchedule={scanSchedule}
              setScanSchedule={setScanSchedule}
            />
            <Step14LedgerLaunch
              archetype={archetype}
              connectionSaved={Boolean(status?.cloudflare_status?.has_saved_token)}
              connectionSelected={Boolean((cfToken.trim() && cfToken !== '••••••••') || cfZone.trim() !== (status?.cloudflare_status?.zone_id || ''))}
              verification={cfCheck}
              isPreloadActive={Boolean(status?.preload_waf?.is_active)}
              schedule={scanSchedule}
              local={savedLocal}
              scope={scope}
              onScope={setScope}
              saved={savedFinal}
              governanceSettings={governanceSettings}
              setGovernanceSettings={setGovernanceSettings}
            />
          </div>
        );
      default:
        return null;
    }
  };

  const isFinalStep = step === totalSteps;

  return (
    <div className={`webcare-scanner-app ${themeMode === 'dark' ? 'webcare-theme-dark' : 'webcare-theme-light'}`} style={{ minHeight: '100vh', padding: '24px 28px 50px' }}>
      <div className="webcare-wizard-wrapper" style={{ width: '100%', maxWidth: '100%', margin: '0', boxSizing: 'border-box' }}>
        
        {/* TOP COMMAND BAR */}
        <WizardTopBar
          mode={wizardMode}
          onToggleMode={(newMode) => { if (newMode !== wizardMode) move(1, newMode); }}
          themeMode={themeMode}
          onToggleTheme={toggleThemeMode}
          onOpenBlueprint={() => setIsBlueprintModalOpen(true)}
        />

        {/* WIZARD TAB BAR: Setup Studio | Privacy & Outbound Gate */}
        <div
          className="webcare-firewall-section-group"
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '10px',
            padding: '10px 20px',
            borderLeft: '1px solid var(--webcare-border)',
            borderRight: '1px solid var(--webcare-border)',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button" aria-pressed={wizardTab === 'studio'}
              className={`webcare-findings-subtab-btn ${wizardTab === 'studio' ? 'is-active' : ''}`}
              onClick={() => selectWizardTab('studio')}
            >
              <Sparkles size={14} />
              <span>{__('Setup Studio', 'webcare-pro-security')}</span>
            </button>
            <button
              type="button" aria-pressed={wizardTab === 'privacy'}
              className={`webcare-findings-subtab-btn ${wizardTab === 'privacy' ? 'is-active' : ''}`}
              onClick={() => selectWizardTab('privacy')}
            >
              <Globe size={14} />
              <span>{__('Privacy & Outbound Gate', 'webcare-pro-security')}</span>
            </button>
          </div>
          {privacyNotice && <span role="status">{privacyNotice}</span>}
        </div>

        {/* PRIVACY & OUTBOUND GATE TAB */}
        {wizardTab === 'privacy' ? (
          <div
            className="webcare-firewall-rule-card"
            style={{
              padding: '24px',
              borderTop: 'none',
              borderRadius: '0 0 18px 18px',
              boxShadow: '0 8px 30px rgba(0, 0, 0, 0.05)',
            }}
          >
            <h1>{__('Setup privacy help', 'webcare-pro-security')}</h1>
            <PrivacyControlCard
              apiRequest={apiRequest}
              settings={privacySettings}
              onUpdateSetting={handleUpdatePrivacySetting}
              onSave={handleSavePrivacy}
              draftRevision={privacyRevision}
              onDiscard={discardPrivacy}
              onLocalChange={setSavedLocal}
              saving={savingPrivacy}
            />
            <button type="button" className="webcare-btn webcare-btn-secondary" onClick={() => selectWizardTab('studio')}>
              {__('Return to setup', 'webcare-pro-security')}
            </button>
          </div>
        ) : (
        /* TWO-COLUMN STUDIO GRID */
        <div
          className="webcare-wizard-grid"
          style={{
            display: 'grid',
            gridTemplateColumns: '280px minmax(0, 1fr)',
            width: '100%',
            boxSizing: 'border-box',
            background: 'var(--webcare-bg-panel, #ffffff)',
            border: '1px solid var(--webcare-border, #e2e8f0)',
            borderTop: 'none',
            borderRadius: '0 0 18px 18px',
            overflow: 'hidden',
            minHeight: '780px',
            boxShadow: '0 8px 30px rgba(0, 0, 0, 0.05)',
          }}
        >
          {/* LEFT TELEMETRY & FREE-JUMP NAVIGATION RAIL */}
          <WizardNavigationRail
            currentStep={step}
            mode={wizardMode}
            onSelectStep={target => move(target)}
            configuredSteps={configuredSteps}
            saving={saving || savingStep}
            failed={failed}
            visited={visited}
            edited={edited}
          />

          {/* MAIN INTERACTIVE CONFIGURATION STAGE */}
          <main
            ref={stage}
            tabIndex={-1}
            className="webcare-wizard-stage-main"
            style={{
              padding: '32px 36px',
              overflowY: 'auto',
              minWidth: 0,
              width: '100%',
              boxSizing: 'border-box',
              background: 'var(--webcare-bg-panel, #ffffff)',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            {saveMessage && <div id="webcare-setup-message" role={saving ? 'status' : 'alert'} tabIndex={-1} className="webcare-report-notice">
              {saveMessage} {savedFinal && <a href={buildAdminUrl('webcare-pro-scanner','malware')}>{__('Check Scanner', 'webcare-pro-security')}</a>}
            </div>}
            {step === 1 && <div className="webcare-setup-intro">
              <h2>{__('Set up WebCare Pro', 'webcare-pro-security')}</h2>
              <p>{__('Start with the three-step guide. Express and Developer show more choices. Changing steps does not save settings.', 'webcare-pro-security')}</p>
              <p>{__('Keep local protection without an account. Check for overlapping plugins and confirm a way to sign in before changing login or firewall settings.', 'webcare-pro-security')}</p>
              <a href={buildAdminUrl('webcare-pro-settings', 'doctor', 'conflicts')}>{__('Plugin Conflict Checker', 'webcare-pro-security')}</a>
            </div>}
            <fieldset key={`step-stage-${wizardMode}-${step}`} className="webcare-setup-stage" disabled={savingStep || saving} onChangeCapture={markEdited}>
              {wizardMode === 'calm' ? renderCalmStep() : (wizardMode === 'express' ? renderExpressStep() : renderDeveloperStep())}
            </fieldset>

            <div className="webcare-report-bar webcare-setup-footer">
              <button type="button" className="webcare-btn webcare-btn-secondary" disabled={step <= 1 || savingStep || saving} onClick={() => move(step - 1)}>
                <ArrowLeft size={16}/>{__('Back', 'webcare-pro-security')}
              </button>
              <div className="webcare-report-actions">
                {isFinalStep && <button type="button" className="webcare-btn webcare-btn-secondary" disabled={connectionBusy || saving || savingPrivacy || savingWhitelist}
                  onClick={() => void advance(false)}>{savedFinal ? __('Open Overview', 'webcare-pro-security') : __('Save and open Overview', 'webcare-pro-security')}</button>}
                <button type="button" className="webcare-btn webcare-btn-primary" disabled={connectionBusy || saving || savingStep || savingPrivacy || savingWhitelist}
                  onClick={() => void advance(isFinalStep)}>
                  {savingStep || saving ? <Loader2 size={16} className="webcare-spin" /> : <ArrowRight size={16}/>}
                  {savingStep || saving ? __('Please wait…', 'webcare-pro-security') : failed === step ? __('Retry save', 'webcare-pro-security')
                    : !isFinalStep ? __('Save and continue', 'webcare-pro-security')
                    : savedFinal ? __('Retry scan', 'webcare-pro-security')
                    : scope === 'full' ? __('Save and run full scan', 'webcare-pro-security') : __('Save and run quick scan', 'webcare-pro-security')}
                </button>
              </div>
            </div>
          </main>
        </div>
        )}
      </div>

      {isBlueprintModalOpen && <BlueprintModal
        isOpen={isBlueprintModalOpen}
        onClose={() => setIsBlueprintModalOpen(false)}
        currentConfig={currentBlueprintConfig}
        onImportConfig={handleImportBlueprint}
      />}
    </div>
  );
};
