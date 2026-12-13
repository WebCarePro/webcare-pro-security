import React, { useEffect, useRef, useState } from 'react';
import { Bot, Layers, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../utils/api';
import { copyToClipboard } from '../utils/clipboard';

const guides = {
  cache: {
    label: 'Cache Rules',
    action: 'Bypass cache for private requests',
    detail: 'Place this after any broader cache eligibility rule. Review custom login, checkout, membership and download URLs too. A bypass can increase origin traffic. It only covers matching requests. Keep HTML caching off until you have tested two independent sessions.',
    doc: 'cache/how-to/cache-rules/order/',
  },
  redirect: {
    label: 'Single Redirects',
    action: 'Redirect HTTP page visits to HTTPS',
    detail: 'Use a dynamic target, preserve the query string and start with a temporary 302. Check the certificate and existing redirects for loops first. This filter covers GET and HEAD only. Disable the rule to undo it.',
    doc: 'rules/url-forwarding/single-redirects/settings/',
  },
  compression: {
    label: 'Compression Rules',
    action: 'Try Zstandard for styles, scripts and SVG files',
    detail: 'Choose Enable compression with browser fallback. Compare transfer sizes with the current defaults first. Compression saves bandwidth. It does not reduce PHP requests on a cache miss.',
    doc: 'rules/compression-rules/settings/',
  },
  configuration: {
    label: 'Configuration Rules',
    action: 'Disable Cloudflare Real User Monitoring on this hostname',
    detail: 'Use Disable Real User Monitoring if Cloudflare Web Analytics is already injecting its beacon. It does not remove analytics scripts added separately in WordPress.',
    doc: 'rules/configuration-rules/settings/',
  },
  transform: {
    label: 'Transform Rules',
    action: 'Remove the X-Powered-By response header',
    detail: 'Choose Modify Response Header and remove X-Powered-By if it is present. This is optional header cleanup. The budget is shared across URL rewrites, request headers and response headers.',
    doc: 'rules/transform/response-header-modification/',
  },
  custom: {
    label: 'Custom WAF rules',
    action: 'Review leaked-password matches on standard WordPress sign-in',
    detail: 'Free detects a previously leaked password. A match can belong to a real customer. This optional filter targets the standard login POST. Review recovery and custom login flows before any action. Each separate rule uses a custom slot.',
    doc: 'waf/detections/leaked-credentials/',
  },
  rate: {
    label: 'Rate limiting',
    action: 'Choose one rate limit for the entire zone',
    detail: 'Cloudflare offers a leaked-password template. It competes with the login burst rule for a single slot. Do not apply a zone-wide login limit to a shared zone. Keep local account protection and recovery enabled.',
    doc: 'waf/detections/leaked-credentials/get-started/',
  },
} as const;

type Family = keyof typeof guides;
type Recipe = { expression: string; target?: string };
interface Preview {
  advisor: {
    host: string;
    can_check: boolean;
    families: Record<Family, { limit: number; reserved: number }>;
    recipes: Partial<Record<Family, Recipe>>;
  };
  rules: { slot: number; name: string; action: string; expression: string; notes: string; valid: boolean }[];
  rate_limit_preview: { period_secs: number; requests_max: number; notes: string };
}

interface Inventory {
  success: boolean;
  family?: Family;
  shared?: boolean | null;
  used?: number | null;
  available?: number | null;
  checked_at?: number;
}

function Expression({ value, label, disabled }: { value: string; label: string; disabled: boolean }) {
  const [notice, setNotice] = useState('');
  const copy = async () => {
    const copied = await copyToClipboard(value);
    setNotice(copied ? 'Copied.' : 'Select and copy the text below.');
  };

  return (
    <div className="wcp-cf-expression">
      <div className="wcp-dash-cf-preview-item-head">
        <strong>{label}</strong>
        <span role="status">{notice}</span>
        <button type="button" className="wcp-dash-triage-link-btn" disabled={disabled} onClick={copy}>
          Copy {label.toLowerCase()}
        </button>
      </div>
      <pre className="wcp-dash-cf-preview-code" dir="ltr" tabIndex={0} aria-label={label}><code>{value}</code></pre>
    </div>
  );
}

function RuleGuide({ preview, family }: { preview: Preview; family: Family }) {
  const [checking, setChecking] = useState(false);
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const { advisor, rules, rate_limit_preview: rate } = preview;
  const guide = guides[family];
  const quota = advisor.families[family];
  const recipe = advisor.recipes[family];
  const verified = inventory?.success && inventory.family === family
    && typeof inventory.used === 'number' && typeof inventory.available === 'number';
  const unavailable = !!verified && inventory?.available === 0;

  const check = async () => {
    if (controller.current) return;
    const request = new AbortController();
    controller.current = request;
    setChecking(true);
    setInventory(null);
    try {
      const result = await apiRequest<Inventory>({
        path: '/cloudflare/free-capacity', method: 'POST', data: { family }, signal: request.signal,
      });
      if (!request.signal.aborted) setInventory(result || { success: false });
    } catch {
      if (!request.signal.aborted) setInventory({ success: false });
    } finally {
      controller.current = null;
      if (!request.signal.aborted) setChecking(false);
    }
  };

  return (
    <div className="wcp-dash-cf-preview-item">
      <div className="wcp-dash-cf-preview-item-head">
        <strong>Free plan limit · {quota.limit} {quota.limit === 1 ? 'rule' : 'rules'}</strong>
        {advisor.can_check && (
          <button type="button" className="wcp-dash-triage-link-btn wcp-cf-check" disabled={checking} onClick={check}>
            {checking ? 'Checking...' : 'Check capacity with Cloudflare'}
          </button>
        )}
      </div>
      <p className="wcp-dash-cf-preview-notes">
        {quota.reserved > 0 && 'WebCare Pro reserves one custom slot for the zone owner. '}
        {advisor.can_check
          ? 'Checking reads zone details and rule lists for this group using the saved token. No changes are made.'
          : 'Offline preview. Confirm the available slots in Cloudflare before adding a rule.'}
      </p>
      <div role="status" aria-live="polite" className="wcp-cf-capacity">
        {checking ? 'Reading the selected rule group...' : verified && inventory ? (
          <>
            <strong>{inventory.used} counted · {inventory.available} available for new rules</strong>
            {inventory.checked_at && <span> · Checked {new Date(inventory.checked_at * 1000).toLocaleTimeString()}</span>}
            <p>Counts include disabled rules. Check rule order and conflicts before making changes.</p>
          </>
        ) : inventory ? <strong>Capacity unknown. Check permissions and the rule list in Cloudflare.</strong> : null}
        {inventory?.shared && <p>Shared parent zone. Limit changes to this hostname and leave zone-wide controls unchanged.</p>}
        {unavailable && <p>No additional slot is available for this plan. Keep the existing rules.</p>}
      </div>
      <strong>{guide.action}</strong>
      <p>{guide.detail}</p>
      {recipe && (
        <>
          <Expression value={recipe.expression} label="Filter" disabled={checking || unavailable} />
          {recipe.target && <Expression value={recipe.target} label="Target" disabled={checking || unavailable} />}
        </>
      )}
      {family === 'redirect' && !recipe && <p>Confirm HTTPS in both WordPress address settings before creating this redirect.</p>}
      {family === 'rate' && <p>WebCare Pro proposes {rate.requests_max} requests in {rate.period_secs} seconds. {rate.notes}</p>}
      {family === 'custom' && rules.map(rule => (
        <details key={rule.slot}>
          <summary>{rule.name} · {rule.action.replace(/_/g, ' ')}</summary>
          <p>{rule.notes}</p>
          {rule.valid
            ? <Expression value={rule.expression} label="Filter" disabled={checking || unavailable} />
            : <p>This filter did not pass the local checks. Leave it disabled.</p>}
        </details>
      ))}
      <a href={'https://developers.cloudflare.com/' + guide.doc} target="_blank" rel="noopener noreferrer">
        Cloudflare documentation for {guide.label} (opens in a new tab)
      </a>
    </div>
  );
}

export default function CloudflareFreePlanner({ onClose }: { onClose: () => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);
  const [family, setFamily] = useState<Family>('cache');
  const close = useRef<HTMLButtonElement>(null);
  useEffect(() => { close.current?.focus(); }, []);
  useEffect(() => {
    const request = new AbortController();
    setError(false);
    apiRequest<Preview>({ path: '/cloudflare/free-policy-preview', method: 'GET', signal: request.signal })
      .then(data => {
        if (request.signal.aborted) return;
        if (!data?.success || !data.advisor?.families || !data.advisor.recipes || !Array.isArray(data.rules)
          || !data.rate_limit_preview || !Object.keys(guides).every(key => data.advisor.families[key as Family])) {
          setError(true);
          return;
        }
        setPreview(data);
      })
      .catch(() => { if (!request.signal.aborted) setError(true); });
    return () => request.abort();
  }, [retry]);

  return (
    <div id="webcare-free-planner" className="wcp-dash-cf-preview-drawer" role="region" aria-label="Cloudflare Free planner"
      onKeyDown={event => { if (event.key === 'Escape') onClose(); }}>
      <div className="wcp-dash-cf-preview-header">
        <div>
          <strong className="wcp-cf-title">Cloudflare Free planner</strong>
          <p>Local recommendations{preview?.advisor.host && <> for <bdi>{preview.advisor.host}</bdi></>}. This planner never publishes rules.</p>
        </div>
        <button type="button" className="wcp-dash-triage-link-btn" ref={close} onClick={onClose}>Close</button>
      </div>
      {error ? (
        <div role="alert">The local preview could not load. <button type="button" className="wcp-dash-triage-link-btn"
          onClick={() => setRetry(count => count + 1)}>Try again</button></div>
      ) : !preview ? <p role="status">Preparing local recommendations...</p> : (
        <>
          <div className="wcp-cf-start">
            <div><strong><Layers size={17} aria-hidden="true" />Reduce repeat downloads</strong>
              <p>Review <a href="https://developers.cloudflare.com/cache/how-to/tiered-cache/" target="_blank" rel="noreferrer noopener">Smart Tiered Cache</a> in Cloudflare. Another cache can serve eligible misses before they reach the origin. Confirm the zone owner agrees first.</p></div>
            <div><strong><ShieldCheck size={17} aria-hidden="true" />Use built-in protection</strong>
              <p>Verify the Free Managed Ruleset and DDoS protection for proxied traffic. <a href="https://developers.cloudflare.com/waf/detections/leaked-credentials/" target="_blank" rel="noreferrer noopener">Leaked-password detection</a> is on by default. You choose how to respond.</p></div>
            <div><strong><Bot size={17} aria-hidden="true" />Review crawler traffic</strong>
              <p>Free <a href="https://developers.cloudflare.com/ai-crawl-control/features/manage-ai-crawlers/" target="_blank" rel="noreferrer noopener">AI Crawl Control</a> uses user agents. Blocking an individual crawler creates or updates a custom rule. Review search and agent access separately.</p></div>
          </div>
          {!preview.advisor.host ? <p role="status">Check the WordPress and site addresses. A single unambiguous hostname is required for filters.</p> : (
            <>
              <label className="wcp-cf-select">Explore a rule group
                <select className="webcare-input" value={family} onChange={e => setFamily(e.target.value as Family)}>
                  {(Object.keys(guides) as Family[]).map(key => <option key={key} value={key}>{guides[key].label}</option>)}
                </select>
              </label>
              <RuleGuide key={family} family={family} preview={preview} />
            </>
          )}
          <p>Review each filter in the Cloudflare dashboard. Test sign-in, checkout and downloads before and after. Disable the new rule if a workflow changes.</p>
        </>
      )}
    </div>
  );
}
