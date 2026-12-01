export interface DocEntry {
  slug: string;
  label: string;
}

const DOCS_BASE_URL = 'https://webcarepro.dev/blog/docs/security';

const PAGE_TAB_DOCS_MAP: Record<string, Record<string, DocEntry>> = {
  'webcare-pro-security': {
    default: {
      slug: 'security-command-center-and-quick-jump',
      label: 'Learn more about Security Command Center',
    },
  },
  'webcare-pro-setup': {
    default: {
      slug: 'setup-studio-onboarding-modes',
      label: 'Learn more about Setup Studio & Zero-Lockout',
    },
  },
  'webcare-pro-firewall': {
    default: {
      slug: 'core-waf-and-preload-micro-waf',
      label: 'Learn more about Core WAF & Preload Micro-WAF',
    },
    rules: {
      slug: 'core-waf-and-preload-micro-waf',
      label: 'Learn more about Core WAF & Preload Micro-WAF',
    },
    traffic: {
      slug: 'live-waf-traffic-stream',
      label: 'Learn more about Live WAF Traffic Stream',
    },
    stream: {
      slug: 'live-waf-traffic-stream',
      label: 'Learn more about Live WAF Traffic Stream',
    },
    cloudflare: {
      slug: 'cloudflare-4-plus-1-edge-proxy-trust',
      label: 'Learn more about Cloudflare "4 + 1" Edge Rules',
    },
    bots: {
      slug: 'behavioral-waf-bots-and-seo-crawlers',
      label: 'Learn more about Bot Recon & SEO Crawlers',
    },
    behavioral: {
      slug: 'caf-2-and-zero-ban-commerce',
      label: 'Learn more about CAF 2.0 & Behavioral WAF',
    },
    crawlers: {
      slug: 'behavioral-waf-bots-and-seo-crawlers',
      label: 'Learn more about Verified Search Engines & Custom Crawlers',
    },
    'form-quarantine': {
      slug: 'behavioral-waf-bots-and-seo-crawlers',
      label: 'Learn more about Form Quarantine & Anti-Spam',
    },
    form_quarantine: {
      slug: 'behavioral-waf-bots-and-seo-crawlers',
      label: 'Learn more about Form Quarantine & Anti-Spam',
    },
    'custom-rules': {
      slug: 'custom-waf-rules-studio-and-track-b',
      label: 'Learn more about Custom WAF Rules Studio',
    },
    custom_rules: {
      slug: 'custom-waf-rules-studio-and-track-b',
      label: 'Learn more about Custom WAF Rules Studio',
    },
    adaptive: {
      slug: 'caf-2-and-zero-ban-commerce',
      label: 'Learn more about CAF 2.0 & StackGuard',
    },
    caf: {
      slug: 'caf-2-and-zero-ban-commerce',
      label: 'Learn more about CAF 2.0 & StackGuard',
    },
    'virtual-patches': {
      slug: 'virtual-patching-and-stackguard',
      label: 'Learn more about Virtual Patching & StackGuard',
    },
    vpatch: {
      slug: 'virtual-patching-and-stackguard',
      label: 'Learn more about Virtual Patching & StackGuard',
    },
    'ai-defense': {
      slug: 'ai-era-mcp-and-prompt-injection-defense',
      label: 'Learn more about AI & MCP Prompt Injection Defense',
    },
    ai_defense: {
      slug: 'ai-era-mcp-and-prompt-injection-defense',
      label: 'Learn more about AI & MCP Prompt Injection Defense',
    },
    'supply-chain': {
      slug: 'supply-chain-ssrf-egress-and-js-skimmers',
      label: 'Learn more about Supply-Chain, SSRF & JS Skimmers',
    },
    supply_chain: {
      slug: 'supply-chain-ssrf-egress-and-js-skimmers',
      label: 'Learn more about Supply-Chain, SSRF & JS Skimmers',
    },
    server: {
      slug: 'server-armor-http-headers-and-htaccess-vault',
      label: 'Learn more about Server Armor & .htaccess Vault',
    },
    server_sec: {
      slug: 'server-armor-http-headers-and-htaccess-vault',
      label: 'Learn more about Server Armor & .htaccess Vault',
    },
    drill: {
      slug: 'attack-simulation-drill-and-threat-intel',
      label: 'Learn more about Attack Simulation Drill',
    },
    intel: {
      slug: 'attack-simulation-drill-and-threat-intel',
      label: 'Learn more about Threat Intelligence Feeds',
    },
  },
  'webcare-pro-logs': {
    default: {
      slug: 'waf-incident-logs-and-kill-chain',
      label: 'Learn more about WAF Logs & Kill-Chain Forensics',
    },
    firewall: {
      slug: 'waf-incident-logs-and-kill-chain',
      label: 'Learn more about WAF Logs & Kill-Chain Forensics',
    },
    'bans-allow-lists': {
      slug: 'bans-allowlists-and-scoped-policies',
      label: 'Learn more about IP Bans & Scoped Allowlists',
    },
    'cloudflare-waf-logs': {
      slug: 'cloudflare-logs-activity-ledger-and-scan-history',
      label: 'Learn more about Cloudflare Edge WAF Logs',
    },
    activity: {
      slug: 'cloudflare-logs-activity-ledger-and-scan-history',
      label: 'Learn more about Activity Ledger',
    },
    scans: {
      slug: 'cloudflare-logs-activity-ledger-and-scan-history',
      label: 'Learn more about Scan History',
    },
  },
  'webcare-pro-scanner': {
    default: {
      slug: 'memory-safe-malware-scanner-and-auto-cure',
      label: 'Learn more about Malware Scanner & Auto-Cure',
    },
    malware: {
      slug: 'memory-safe-malware-scanner-and-auto-cure',
      label: 'Learn more about Malware Scanner & Auto-Cure',
    },
    risks: {
      slug: 'cve-vulnerabilities-and-update-advisor',
      label: 'Learn more about CVE Vulnerabilities',
    },
    'file-changes': {
      slug: 'real-time-fim-and-visual-diff',
      label: 'Learn more about File Integrity (FIM) & Visual Diff',
    },
    targeted: {
      slug: 'targeted-single-purpose-audits',
      label: 'Learn more about Targeted Security Audits',
    },
  },
  'webcare-pro-login': {
    default: {
      slug: 'two-factor-authentication-2fa',
      label: 'Learn more about Two-Factor Authentication (2FA)',
    },
    '2fa': {
      slug: 'two-factor-authentication-2fa',
      label: 'Learn more about Two-Factor Authentication (2FA)',
    },
    passkeys: {
      slug: 'webauthn-biometric-passkeys',
      label: 'Learn more about WebAuthn Biometric Passkeys',
    },
    lockouts: {
      slug: 'brute-force-lockouts-and-active-sessions',
      label: 'Learn more about Brute-Force Lockouts & Sessions',
    },
    rules: {
      slug: 'brute-force-lockouts-and-active-sessions',
      label: 'Learn more about Login Rules & Rate Limits',
    },
    sessions: {
      slug: 'active-sessions-sentinel',
      label: 'Learn more about Active Session Sentinel',
    },
    admins: {
      slug: 'admin-protection-and-app-passwords',
      label: 'Learn more about Admin Protection',
    },
    zero_trust: {
      slug: 'active-sessions-sentinel',
      label: 'Learn more about Zero-Trust Identity & Session Forensics',
    },
    'app-passwords': {
      slug: 'rest-application-passwords-sentinel',
      label: 'Learn more about REST Application Passwords',
    },
    app_passwords: {
      slug: 'rest-application-passwords-sentinel',
      label: 'Learn more about REST Application Passwords',
    },
    settings: {
      slug: 'brute-force-lockouts-and-active-sessions',
      label: 'Learn more about Login Rate Limits & Spray Defense',
    },
  },
  'webcare-pro-backups': {
    default: {
      slug: 'database-backups-and-file-rollback',
      label: 'Learn more about Database Backups & File Rollback',
    },
    database: {
      slug: 'database-backups-and-file-rollback',
      label: 'Learn more about Database Backups (.sql.gz)',
    },
    rollback: {
      slug: 'database-backups-and-file-rollback',
      label: 'Learn more about File Rollback',
    },
    quarantine: {
      slug: 'quarantine-vault-and-permissions',
      label: 'Learn more about Quarantine Vault',
    },
    server: {
      slug: 'quarantine-vault-and-permissions',
      label: 'Learn more about Permissions & Hardening',
    },
    secrets: {
      slug: 'aes-256-gcm-secret-vault-and-object-cache-sentinel',
      label: 'Learn more about AES-256-GCM Secret Vault',
    },
    diagnostics: {
      slug: 'object-cache-sentinel',
      label: 'Learn more about Object Cache Sentinel',
    },
  },
  'webcare-pro-settings': {
    default: {
      slug: 'system-doctor-and-safe-mode',
      label: 'Learn more about System Doctor & 15m Safe Mode',
    },
    doctor: {
      slug: 'system-doctor-and-safe-mode',
      label: 'Learn more about System Doctor & Conflict Check',
    },
    troubleshooter: {
      slug: 'system-doctor-and-safe-mode',
      label: 'Learn more about System Doctor & Conflict Check',
    },
    lockdown: {
      slug: 'zero-lockout-and-emergency-recovery',
      label: 'Learn more about Emergency Lockdown & Safe Mode',
    },
    containment: {
      slug: 'zero-lockout-and-emergency-recovery',
      label: 'Learn more about Emergency Containment',
    },
    alerts: {
      slug: 'notifications-schedules-and-webhooks',
      label: 'Learn more about 68-Event Alerts',
    },
    email: {
      slug: 'notifications-schedules-and-webhooks',
      label: 'Learn more about Email Notification Settings',
    },
    schedules: {
      slug: 'cron-manager-and-scheduled-scans',
      label: 'Learn more about Scan Schedules',
    },
    schedule: {
      slug: 'cron-manager-and-scheduled-scans',
      label: 'Learn more about Scan Schedules',
    },
    webhooks: {
      slug: 'notifications-schedules-and-webhooks',
      label: 'Learn more about Async Webhooks',
    },
    cloudflare: {
      slug: 'cloudflare-4-plus-1-edge-proxy-trust',
      label: 'Learn more about Cloudflare Integration',
    },
    cron: {
      slug: 'cron-manager-and-scheduled-scans',
      label: 'Learn more about Cron Manager',
    },
    headers: {
      slug: 'http-security-headers',
      label: 'Learn more about HTTP Security Headers',
    },
    threat_intel: {
      slug: 'attack-simulation-drill-and-threat-intel',
      label: 'Learn more about Threat Intel Config',
    },
    ai: {
      slug: 'ai-forensics-mcp-server-and-wp-cli',
      label: 'Learn more about AI Forensics Providers',
    },
    mcp: {
      slug: 'mcp-agent-surface',
      label: 'Learn more about MCP Agent Surface',
    },
    performance: {
      slug: 'ai-forensics-mcp-server-and-wp-cli',
      label: 'Learn more about Performance & Worker Tuning',
    },
    'import-export': {
      slug: 'ai-forensics-mcp-server-and-wp-cli',
      label: 'Learn more about Import & Export',
    },
    import_export: {
      slug: 'ai-forensics-mcp-server-and-wp-cli',
      label: 'Learn more about Import & Export',
    },
    updates: {
      slug: 'installation-and-system-requirements',
      label: 'Learn more about Plugin Updates & Requirements',
    },
    data: {
      slug: 'installation-and-system-requirements',
      label: 'Learn more about Data & Clean Uninstall',
    },
    cleanup: {
      slug: 'installation-and-system-requirements',
      label: 'Learn more about Data Retention & Clean Uninstall',
    },
    activity_logs: {
      slug: 'cloudflare-logs-activity-ledger-and-scan-history',
      label: 'Learn more about Activity Ledger',
    },
    support: {
      slug: 'zero-lockout-and-emergency-recovery',
      label: 'Learn more about Support & Emergency Recovery',
    },
  },
};

export function getDocsEntry(page: string, tab?: string): DocEntry {
  const pageMap = PAGE_TAB_DOCS_MAP[page];
  if (pageMap) {
    if (tab && pageMap[tab]) {
      return pageMap[tab];
    }
    if (pageMap.default) {
      return pageMap.default;
    }
  }
  return {
    slug: '',
    label: 'Browse Security Plugin Docs',
  };
}

export function getDocsUrl(slug?: string): string {
  if (!slug) return DOCS_BASE_URL;
  return `${DOCS_BASE_URL}/${slug}`;
}
