/** Keep the dashboard and offline export fallback aligned with Findings/RiskScorer. */
interface ScanSignal {
  type: string;
  engine?: string;
  severity: string;
  confidence?: number;
  status?: string;
  file_path?: string;
  is_whitelisted?: boolean;
  malware_corroborated?: boolean;
  has_cve?: boolean;
  cves?: unknown[];
  evidence?: string | null;
}

const SURGICAL_CLEAN_ENGINES = new Set([
  'malware',
  'malware-webshell',
  'malware-obfuscation',
  'malware-deobfuscator',
  'malware-heuristic',
  'malware-hash',
  'malware-strings',
  'malware-javascript',
  'uploads-scanner',
  'self-healing-loop',
  'lotl-hook-sentinel',
]);

const SURGICAL_CLEAN_TYPES = new Set([
  'modified',
  'modified_core_file',
  'modified_plugin_file',
  'modified_theme_file',
  'injected_critical_file',
  'injected_wp_config',
  'backdoored_dropin_file',
  'backdoored_mu_plugin',
  'malicious_dropin',
  'malicious_mu_plugin',
  'self_healing_malware_resurrection',
]);

export function canSurgicalClean(item: ScanSignal | null | undefined): boolean {
  if (!item || (item.status && item.status !== 'open') || isReviewOnly(item)) {
    return false;
  }
  const path = String(item.file_path || '').toLowerCase();
  if (!/\.(?:php|phtml|inc)$/.test(path)) {
    return false;
  }
  const type = String(item.type || '');
  const engine = String(item.engine || '');
  const severity = String(item.severity || '').toLowerCase();
  const corroborated = Boolean(item.malware_corroborated);

  if (
    type === 'unsafe_permissions' ||
    type === 'perms_changed' ||
    type === 'owner_changed' ||
    type === 'symlink_created' ||
    type === 'exposed_config_backup' ||
    type === 'exposed_db_tool' ||
    type === 'username_enumeration_risk' ||
    type === 'generic_admin_username' ||
    type.startsWith('wp_debug') ||
    type.includes('missing_')
  ) {
    return false;
  }
  if ((type === 'unknown_plugin_file' || type === 'unknown_theme_file') && !corroborated) {
    return false;
  }
  if (!corroborated && (severity === 'info' || severity === 'low')) {
    return false;
  }

  return corroborated || SURGICAL_CLEAN_ENGINES.has(engine) || SURGICAL_CLEAN_TYPES.has(type);
}

export function isCoverageNotice(item: ScanSignal): boolean {
  return item.type?.endsWith('_checksums_unavailable') === true;
}

export function isReviewOnly(item: ScanSignal): boolean {
  return isCoverageNotice(item) || item.engine === 'extension-review' ||
    ['inactive_plugin_artifact', 'dropin_review', 'exposed_sensitive_file'].includes(item.type);
}

function isRoutineUpdate(item: ScanSignal): boolean {
  if (!['outdated_plugin', 'outdated_theme', 'outdated_core'].includes(item.type) || item.has_cve || item.cves?.length) return false;
  if (!item.evidence) return true;
  try {
    const metadata = JSON.parse(item.evidence);
    return !metadata?.has_cve && !metadata?.cves?.length;
  } catch {
    return true;
  }
}

export function scanRisk(items: ScanSignal[]) {
  let points = 0;
  let reviewPoints = 0;
  let unverified = 0;
  let maintenance = 0;
  let reviews = 0;
  const weights: Record<string, number> = { critical: 40, high: 15, medium: 5, low: 1, info: 0 };
  for (const item of items) {
    if ((item.status && item.status !== 'open') || item.is_whitelisted) continue;
    if (isCoverageNotice(item)) {
      unverified++;
      continue;
    }
    if (isRoutineUpdate(item)) {
      maintenance++;
      continue;
    }
    const raw = Number(item.confidence ?? 100);
    const confidence = raw > 1 ? raw / 100 : raw;
    const severity = item.severity?.toLowerCase();
    const value = (weights[severity] ?? 5) * confidence;
    if (item.engine === 'extension-review' && ['info', 'medium'].includes(severity)) {
      reviews++;
      reviewPoints += value;
    } else {
      points += value;
    }
  }
  return { risk: Math.min(100, Math.round(points + Math.min(10, reviewPoints))), unverified, maintenance, reviews };
}
