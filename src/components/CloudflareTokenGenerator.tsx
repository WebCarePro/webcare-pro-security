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

const accountGroups = [
  ['c8fed203ed3043cba015a93ad1616f1f', 'Zone'],
  ['fb6778dc191143babbfaa57993f1d275', 'Zone WAF'],
  ['0ac90a90249747bca6b047d97f0803e9', 'Transform Rules'],
  ['9ff81cbbe65c400b97d92c3c1033cab6', 'Cache Rules'],
  ['74e1036f577a48528b78d2413b40538d', 'Single Redirect'],
  ['06f0526e6e464647bd61b63c54935235', 'Config Rules'],
  ['4bd3fb513a23494aa1341a7e1eb6e080', 'Response Compression'],
  ['5af6a2f284144e95a89840408439adef', 'Firewall for AI'],
] as const;
const accountRead = new Map([
  ['Zone', 'c8fed203ed3043cba015a93ad1616f1f'], ['Zone WAF', 'dbc512b354774852af2b5a5f4ba3d470'],
  ['Transform Rules', '211a4c0feb3e43b3a2d41f1443a433e7'], ['Cache Rules', '3245da1cf36c45c3847bb9b483c62f97'],
  ['Single Redirect', 'd8e12db741544d1586ec1d6f5d3c7786'], ['Config Rules', '20e5ea084b2f491c86b8d8d90abff905'],
  ['Response Compression', '93ae59e7a40c4287a57ff6e501186a63'], ['Firewall for AI', 'a2c61201f92a4e06a901f156795388a9'],
]);

export default function CloudflareTokenGenerator({ zoneId, optionalFeatures = {} }: { zoneId?: string; optionalFeatures?: Record<string, boolean> }) {
  const [deploy, setDeploy] = useState(false);
  const [extras, setExtras] = useState(false);
  // Personal user tokens are the least-privilege, portable default.
  const [accountMode, setAccountMode] = useState(false);
  const [accountId, setAccountId] = useState('');
  const zone = /^[a-f0-9]{32}$/i.test(zoneId?.trim() || '') ? zoneId!.trim() : '';
  const featurePermission: Record<string, string> = {
    cache_bypass: 'cache_rules', https_redirect: 'single_redirect', compression: 'response_compression',
    header_cleanup: 'Transform Rules', disable_rum: 'config_rules', ai_crawler_review: 'AI Crawl Control',
    leaked_credentials_review: 'zone_waf',
  };
  const selectedPermissions = new Set(Object.entries(optionalFeatures).filter(([, enabled]) => enabled).map(([key]) => featurePermission[key]));
  const selectedLabels = new Set(Object.entries(optionalFeatures).filter(([, enabled]) => enabled).map(([key]) => ({
    cache_rules: 'Cache Rules', single_redirect: 'Single Redirect', response_compression: 'Response Compression',
    'Transform Rules': 'Transform Rules', config_rules: 'Config Rules', 'AI Crawl Control': 'Firewall for AI', zone_waf: 'Zone WAF',
  } as Record<string, string>)[featurePermission[key]]));
  const permissions = groups.map(([key, label]) => ({
    key, label, type: deploy || selectedPermissions.has(key) ? 'edit' : 'read',
  }));
  const scopes: Array<{ key: string; label: string; type: string }> = accountMode
    ? accountGroups.map(([key, label]) => {
      const selected = selectedLabels.has(label) || (deploy && label !== 'Zone');
      return { key: selected ? key : (accountRead.get(label) || key), label, type: selected ? 'edit' : 'read' };
    })
    : [...permissions];
  if (extras) scopes.push(
    accountMode ? { key: '43137f8d07884d3198dc0ee77ca6e79b', label: 'Firewall Services', type: 'edit' } : { key: 'firewall_services', label: 'Firewall Services', type: 'edit' },
    accountMode ? { key: '9c88f9c5bce24ce7af9a958ba9c504db', label: 'Analytics', type: 'read' } : { key: 'analytics', label: 'Analytics', type: 'read' },
    accountMode ? { key: 'e17beae8b8cb423a99b1730f21238bed', label: 'Cache Purge', type: 'purge' } : { key: 'cache', label: 'Cache Purge', type: 'purge' },
  );
  const params = new URLSearchParams({
    name: 'WebCare Pro Security',
    permissionGroupKeys: JSON.stringify(scopes.map(({ key, type }) => ({ key, type }))),
    ...(accountMode ? { to: `/${accountId || ':account'}/api-tokens` } : { accountId: '*', zoneId: zone || 'all' }),
  });
  const tokenUrl = 'https://dash.cloudflare.com/' + (accountMode ? '?' : 'profile/api-tokens?') + params.toString();
  return (
    <div className="webcare-firewall-rule-card" style={{ padding: 16, marginBlock: 16 }}>
      <strong>Cloudflare API token permissions</strong>
      <p>Account-token mode uses Cloudflare’s canonical permission-group IDs so optional features are preserved.</p>
      <label style={{ display: 'block' }}><input type="radio" name="wcp-cf-token-mode" checked={accountMode} onChange={() => setAccountMode(true)} /> Create account API token</label>
      <label style={{ display: 'block' }}><input type="radio" name="wcp-cf-token-mode" checked={!accountMode} onChange={() => setAccountMode(false)} /> Create personal user token</label>
      {accountMode && <label style={{ display: 'block', marginBlock: 8 }}>Cloudflare Account ID <input className="webcare-input" value={accountId} onChange={e => setAccountId(e.target.value.trim())} placeholder="Enter your 32-character Account ID" /></label>}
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
