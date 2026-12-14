import React, { useState } from 'react';

const groups = [
  ['zone', 'Zone'],
  ['zone_waf', 'Zone WAF'],
  ['Transform Rules', 'Transform Rules'],
  ['cache_rules', 'Cache Rules'],
  ['Single Redirect', 'Single Redirect'],
  ['config_rules', 'Config Rules'],
  ['response_compression', 'Response Compression'],
  ['AI Crawl Control', 'AI Crawl Control'],
] as const;

export default function CloudflareTokenGenerator({ zoneId, optionalFeatures = {} }: { zoneId?: string; optionalFeatures?: Record<string, boolean> }) {
  const [deploy, setDeploy] = useState(false);
  const [extras, setExtras] = useState(false);
  const zone = /^[a-f0-9]{32}$/i.test(zoneId?.trim() || '') ? zoneId!.trim() : '';
  const featurePermission: Record<string, string> = {
    cache_bypass: 'cache_rules', https_redirect: 'single_redirect', compression: 'response_compression',
    header_cleanup: 'Transform Rules', disable_rum: 'config_rules', ai_crawler_review: 'AI Crawl Control',
    leaked_credentials_review: 'zone_waf',
  };
  const selectedPermissions = new Set(Object.entries(optionalFeatures).filter(([, enabled]) => enabled).map(([key]) => featurePermission[key]));
  const permissions = groups.map(([key, label]) => ({
    key, label, type: deploy || selectedPermissions.has(key) ? 'edit' : 'read',
  }));
  const scopes: Array<{ key: string; label: string; type: string }> = [...permissions];
  if (extras) scopes.push(
    { key: 'firewall_services', label: 'Firewall Services', type: 'edit' },
    { key: 'analytics', label: 'Analytics', type: 'read' },
    { key: 'cache', label: 'Cache Purge', type: 'purge' },
  );
  const params = new URLSearchParams({
    name: 'WebCare Pro Security',
    permissionGroupKeys: JSON.stringify(scopes.map(({ key, type }) => ({ key, type }))),
    accountId: '*', zoneId: zone || 'all',
  });
  const tokenUrl = 'https://dash.cloudflare.com/profile/api-tokens?' + params.toString();
  return (
    <div className="webcare-firewall-rule-card" style={{ padding: 16, marginBlock: 16 }}>
      <strong>Cloudflare API token permissions</strong>
      <p>Read-only access covers the Free planner. Enable additional permissions only for features you use.</p>
      <label style={{ display: 'block' }}>
        <input type="checkbox" checked={deploy} onChange={e => setDeploy(e.target.checked)} />
        Allow WAF, rate limit and origin header deployment
      </label>
      <label style={{ display: 'block' }}>
        <input type="checkbox" checked={extras} onChange={e => setExtras(e.target.checked)} />
        Include IP access rule changes, analytics and cache purging
      </label>
      <ul aria-live="polite" style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
        {scopes.map(({ key, label, type }) => (
          <li key={key} className="webcare-badge-pill">{label} &middot; {type === 'read' ? 'Read' : type === 'edit' ? 'Edit' : 'Purge'}</li>
        ))}
      </ul>
      <p>Check each Zone permission above and add any missing entries. Under Zone Resources select <strong>Include &gt; Specific zone</strong>.
        {zone ? ' Confirm the selected zone matches the Zone ID.' : ' The form defaults to all zones. Narrow it before creating the token, or enter your Zone ID below first.'}</p>
      <a key={tokenUrl} className="button button-primary" target="_blank" rel="noopener noreferrer"
        href={tokenUrl}>
        Create Cloudflare API token &nearr;
      </a>
      <p>Review and create the token in Cloudflare, then paste it below. Keep your Global API Key private.</p>
    </div>
  );
}
