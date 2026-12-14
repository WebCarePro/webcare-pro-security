import React, { useId, useState } from 'react';
import { ChevronDown, ExternalLink, Key, LifeBuoy, ListChecks, Sliders } from 'lucide-react';

export function CloudflareDetails({ title, description, icon, children }: {
  title: string;
  description: string;
  icon: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <details className="webcare-cf-disclosure">
      <summary>
        <span className="webcare-cf-icon" aria-hidden="true">{icon}</span>
        <span><strong>{title}</strong><small>{description}</small></span>
        <ChevronDown className="webcare-cf-chevron" size={18} aria-hidden="true" />
      </summary>
      <div className="webcare-cf-disclosure-body">{children}</div>
    </details>
  );
}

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

export default function CloudflareTokenGenerator({ zoneId, optionalFeatures = {}, children }: { zoneId?: string; optionalFeatures?: Record<string, boolean>; children?: React.ReactNode }) {
  const [deploy, setDeploy] = useState(true);
  const [extras, setExtras] = useState(true);
  const [accountMode, setAccountMode] = useState(false);
  const [accountId, setAccountId] = useState('');
  const modeGroup = useId();
  const account = /^[a-f0-9]{32}$/i.test(accountId) ? accountId : '';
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
  const deploymentGroups = new Set(['Zone WAF', 'Transform Rules']);
  const included = (label: string) => label === 'Zone' || label === 'Zone WAF'
    || (deploy && deploymentGroups.has(label)) || selectedLabels.has(label)
    || (label === 'AI Crawl Control' && selectedPermissions.has('AI Crawl Control'));
  const canEdit = (label: string) => deploy && (deploymentGroups.has(label)
    || (selectedLabels.has(label) && label !== 'Firewall for AI'));
  const scopes: Array<{ key: string; label: string; type: string }> = accountMode
    ? accountGroups.filter(([, label]) => included(label)).map(([writeKey, label]) => ({
      key: canEdit(label) ? writeKey : accountRead.get(label) ?? writeKey,
      label,
      type: canEdit(label) ? 'edit' : 'read',
    }))
    : groups.filter(([, label]) => included(label)).map(([key, label]) => ({
      key,
      label,
      type: canEdit(label) ? 'edit' : 'read',
    }));
  if (extras) scopes.push(
    accountMode ? { key: '43137f8d07884d3198dc0ee77ca6e79b', label: 'Firewall Services', type: 'edit' } : { key: 'firewall_services', label: 'Firewall Services', type: 'edit' },
    accountMode ? { key: '9c88f9c5bce24ce7af9a958ba9c504db', label: 'Analytics', type: 'read' } : { key: 'analytics', label: 'Analytics', type: 'read' },
    accountMode ? { key: 'e17beae8b8cb423a99b1730f21238bed', label: 'Cache Purge', type: 'purge' } : { key: 'cache', label: 'Cache Purge', type: 'purge' },
  );
  const params = new URLSearchParams({
    name: 'WebCare Pro Security',
    permissionGroupKeys: JSON.stringify(scopes.map(({ key, type }) => ({ key, type }))),
    ...(accountMode ? { to: `/${account || ':account'}/api-tokens` } : { accountId: '*', zoneId: zone || 'all' }),
  });
  const tokenUrl = 'https://dash.cloudflare.com/' + (accountMode ? '?' : 'profile/api-tokens?') + params.toString();
  return (
    <section className="webcare-firewall-rule-card webcare-cf-setup-panel">
      <h3 className="webcare-cf-step"><span className="webcare-cf-icon" aria-hidden="true"><Key size={20} /></span>1. Create a Cloudflare API token</h3>
      <p>A token is a private code that lets WebCare Pro connect to your website in Cloudflare.</p>
      <a className="webcare-btn webcare-btn-primary webcare-cf-action webcare-cf-action-primary" target="_blank" rel="noopener noreferrer" href={tokenUrl}>
        One Click Cloudflare API Generator <ExternalLink size={16} aria-hidden="true" />
      </a>
      <p>Opens the token form in a new tab. Keep this WordPress page open.</p>
      <ol className="webcare-cf-instructions">
        <li>Sign in to Cloudflare. Under <strong>Zone Resources</strong>, pick only the domain for this WordPress site. Cloudflare calls a domain a zone.</li>
        <li>Check the permissions against the checklist below, then choose <strong>Continue to summary</strong> and <strong>Create token</strong>.</li>
        <li>Copy the token while it is visible. Cloudflare shows the private code once. Return to WordPress and paste it into the token field.</li>
      </ol>
      <section className="webcare-cf-permissions">
        <h4><ListChecks size={18} aria-hidden="true" /> Permissions for this token</h4>
        <p>Compare this list with the Cloudflare form and add any missing permissions before creating the token.</p>
        <ul aria-label="Permissions for this token" aria-live="polite">
          {scopes.map(({ key, label, type }) => (
            <li key={key}>
              <span>{label}</span>
              <strong>{type === 'read' ? 'Read' : type === 'edit' ? 'Edit' : 'Purge'}</strong>
            </li>
          ))}
        </ul>
      </section>
      <CloudflareDetails title="Advanced token options" icon={<Sliders size={18} />}
        description="Choose who owns the token and which features it can access.">
        <p>Rule publishing, IP blocks, Cloudflare stats, and cache clearing are selected by default. Clear either option to request less access.</p>
        <fieldset className="webcare-cf-choices">
          <legend>Who owns the token?</legend>
          <label style={{ display: 'block' }}><input type="radio" name={modeGroup} checked={!accountMode} onChange={() => setAccountMode(false)} /> Personal user token (recommended)</label>
          <label style={{ display: 'block' }}><input type="radio" name={modeGroup} checked={accountMode} onChange={() => setAccountMode(true)} /> Account API token (for teams)</label>
        </fieldset>
        {accountMode && <label style={{ display: 'block', marginBlock: 8 }}>
          Cloudflare Account ID (optional){' '}
          <input className="webcare-input" value={accountId} onChange={e => setAccountId(e.target.value.trim())} aria-invalid={!!accountId && !account} />
          <small style={{ display: 'block' }}>{accountId && !account ? 'Enter a 32-character Account ID or leave it blank to choose in Cloudflare.' : 'Leave blank to choose your account in Cloudflare.'}</small>
        </label>}
        <label className="webcare-cf-choice">
          <input type="checkbox" checked={deploy} onChange={e => setDeploy(e.target.checked)} />
          Allow WebCare Pro to publish rule changes you approve
        </label>
        <label className="webcare-cf-choice">
          <input type="checkbox" checked={extras} onChange={e => setExtras(e.target.checked)} />
          Include access to IP blocks, Cloudflare stats, and cache clearing
        </label>
        {children}
      </CloudflareDetails>
      <CloudflareDetails title="Cloudflare opened without the form?" icon={<LifeBuoy size={18} />}
        description="Follow the manual steps to create the token.">
        <p>In Cloudflare, open {accountMode ? 'Manage account → Account API tokens' : 'My Profile → API Tokens'}, choose <strong>Create token</strong>, and start from scratch. Use the permission checklist above and select only your website’s domain.</p>
      </CloudflareDetails>
    </section>
  );
}
