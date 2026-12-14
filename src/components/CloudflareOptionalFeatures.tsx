import React, { useState } from 'react';
import { apiRequest } from '../utils/api';

type Feature = { key: string; label: string; detail: string; permission: string };
const FEATURES: Feature[] = [
  { key: 'cache_bypass', label: 'Protect private sessions from edge caching', detail: 'Suggests bypass coverage for login, admin, REST, checkout, membership and download requests.', permission: 'Cache Rules · Read or Edit to publish' },
  { key: 'https_redirect', label: 'Redirect HTTP visits to HTTPS', detail: 'Uses a temporary host-scoped redirect for GET and HEAD requests while you test certificates and loops.', permission: 'Single Redirect · Read or Edit to publish' },
  { key: 'compression', label: 'Use edge compression for static assets', detail: 'Reviews Zstandard and browser fallback for CSS, JavaScript and SVG responses.', permission: 'Response Compression · Read or Edit to publish' },
  { key: 'header_cleanup', label: 'Remove the X-Powered-By response header', detail: 'Offers optional response-header cleanup for this hostname.', permission: 'Transform Rules · Read or Edit to publish' },
  { key: 'disable_rum', label: 'Disable Cloudflare Real User Monitoring', detail: 'Keeps the Cloudflare beacon off when the owner does not want it on this hostname.', permission: 'Config Rules · Read or Edit to publish' },
  { key: 'ai_crawler_review', label: 'Review AI crawler activity', detail: 'Shows a review path for AI crawler access. Blocking a crawler consumes a WAF custom-rule slot.', permission: 'AI Crawl Control · Read for review, Zone WAF · Edit to publish' },
  { key: 'leaked_credentials_review', label: 'Review leaked-password detections', detail: 'Keeps review available for the standard login path. A match never creates a permanent ban automatically.', permission: 'Zone WAF · Read for review or Edit to publish' },
];

export default function CloudflareOptionalFeatures({ initial = {}, configured, onChange }: { initial?: Record<string, boolean>; configured: boolean; onChange?: (values: Record<string, boolean>) => void }) {
  const [values, setValues] = useState<Record<string, boolean>>(initial);
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const toggle = async (feature: Feature) => {
    const next = !values[feature.key];
    const previous = values;
    const updated = { ...values, [feature.key]: next };
    setValues(updated); onChange?.(updated); setBusy(feature.key); setMessage('');
    try {
      await apiRequest({ path: '/settings', method: 'POST', data: { cloudflare_optional_features: { ...values, [feature.key]: next } } });
      setMessage(`${feature.label} ${next ? 'enabled' : 'disabled'}.`);
    } catch (error: any) {
      setValues(previous); onChange?.(previous); setMessage(error?.message || 'Could not save this Cloudflare feature.');
    } finally { setBusy(''); }
  };
  return <section className="webcare-firewall-rule-card" aria-labelledby="wcp-cf-optional-title" style={{ padding: 16, marginBlock: 16 }}>
    <h3 id="wcp-cf-optional-title" style={{ marginTop: 0 }}>Optional Cloudflare Features</h3>
    <p>These switches save local preferences. They never publish a Cloudflare change by themselves. Review the planner and approve each provider change separately.</p>
    <div role="status" aria-live="polite">{message}</div>
    {!configured && <p><strong>Connect a zone to check or apply these features.</strong> The switches remain available for local planning.</p>}
    <div style={{ display: 'grid', gap: 10 }}>
      {FEATURES.map(feature => <div key={feature.key} style={{ display: 'grid', gridTemplateColumns: '52px 1fr auto', gap: 10, alignItems: 'start' }}>
        <button type="button" role="switch" aria-checked={!!values[feature.key]} aria-label={feature.label} disabled={busy !== ''} onClick={() => toggle(feature)} style={{ width: 48, height: 26, border: 0, borderRadius: 999, padding: 3, cursor: busy === '' ? 'pointer' : 'wait', background: values[feature.key] ? 'linear-gradient(135deg,#4285f4,#34a853)' : 'var(--webcare-border-strong,#94a3b8)', transition: 'background .2s ease' }}>
          <span aria-hidden="true" style={{ display: 'block', width: 20, height: 20, borderRadius: '50%', background: '#fff', transform: values[feature.key] ? 'translateX(22px)' : 'translateX(0)', transition: 'transform .2s ease', boxShadow: '0 1px 3px rgba(0,0,0,.25)' }} />
        </button>
        <span><strong>{feature.label}</strong><br /><small>{feature.detail}<br /><em>{feature.permission}</em></small></span>
        {busy === feature.key && <span role="status">Saving…</span>}
      </div>)}
    </div>
  </section>;
}
