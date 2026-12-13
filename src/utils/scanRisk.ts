/** Keep the dashboard and offline export fallback aligned with Findings/RiskScorer. */
interface ScanSignal {
  type: string;
  engine?: string;
  severity: string;
  confidence?: number;
  status?: string;
  is_whitelisted?: boolean;
  has_cve?: boolean;
  cves?: unknown[];
  evidence?: string | null;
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
