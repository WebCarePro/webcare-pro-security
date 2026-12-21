import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { RefreshCw } from 'lucide-react';

type Value = string | boolean;
const fields: Array<[string, string, Value]> = [
  ['header_hsts', __('Require HTTPS in returning browsers (HSTS)', 'webcare-pro-security'), true],
  ['header_hsts_preload', __('HSTS preload directive', 'webcare-pro-security'), false],
  ['header_x_frame_options', __('Restrict embedding in frames', 'webcare-pro-security'), true],
  ['header_x_frame_options_mode', __('Frame policy', 'webcare-pro-security'), 'SAMEORIGIN'],
  ['header_nosniff', __('Prevent MIME sniffing', 'webcare-pro-security'), true],
  ['header_referrer_policy', __('Limit referrer information', 'webcare-pro-security'), true],
  ['header_referrer_policy_value', __('Referrer policy', 'webcare-pro-security'), 'strict-origin-when-cross-origin'],
  ['header_permissions_policy', __('Restrict browser permissions', 'webcare-pro-security'), true],
  ['header_permissions_policy_value', __('Permissions policy', 'webcare-pro-security'), 'geolocation=(), camera=(), microphone=(), payment=()'],
  ['header_xss_protection', __('XSS response header', 'webcare-pro-security'), true],
  ['disable_file_editing', __('Disable the WordPress file editor', 'webcare-pro-security'), true],
  ['block_user_enumeration', __('Restrict author lookups', 'webcare-pro-security'), true],
  ['hide_wp_version', __('Hide the WordPress version', 'webcare-pro-security'), true],
  ['block_sensitive_files', __('Restrict access to sensitive files', 'webcare-pro-security'), true],
  ['waf_disable_xmlrpc', __('Disable XML-RPC', 'webcare-pro-security'), true],
];

function describe(value: Value) {
  if (typeof value === 'string') return value || __('Empty', 'webcare-pro-security');
  return value ? __('On', 'webcare-pro-security') : __('Off', 'webcare-pro-security');
}

export function HardeningPreview({ draft, https, busy, locked, refresh, add }: {
  draft: object;
  https?: boolean;
  busy: boolean;
  locked: boolean;
  refresh: () => void;
  add: (updates: Record<string, Value>) => void;
}) {
  const [review, setReview] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const proposals = fields.filter(([key,,value]) => {
    const current = Reflect.get(draft, key);
    return typeof current === typeof value && current !== value && (key !== 'header_hsts' || https === true);
  });
  const changes = proposals.filter(([key]) => selected.includes(key));
  return <section className="webcare-card webcare-hardening-preview">
    <h3>{__('Review site and browser settings', 'webcare-pro-security')}</h3>
    <p role="status">{busy ? __('Checking this connection…', 'webcare-pro-security')
      : https === true ? __('WordPress reports HTTPS for this request.', 'webcare-pro-security')
      : https === false ? __('WordPress did not report HTTPS. Verify your site address and proxy before enabling HSTS.', 'webcare-pro-security')
      : __('HTTPS status unavailable. HSTS is excluded from the suggestions.', 'webcare-pro-security')}</p>
    <div className="webcare-rescue-actions">
      <button type="button" className="webcare-owner-button" onClick={refresh} disabled={busy}>
        <RefreshCw size={14} aria-hidden="true"/>{__('Check again', 'webcare-pro-security')}
      </button>
      <button type="button" className="webcare-owner-button" aria-expanded={review}
        onClick={() => { setReview(!review); setSelected([]); }} disabled={busy || locked}>
        {review ? __('Close suggestions', 'webcare-pro-security') : __('Review suggested changes', 'webcare-pro-security')}
      </button>
    </div>
    {review && (proposals.length === 0 ? <p>{__('No suggested changes for the available settings.', 'webcare-pro-security')}</p> :
      <fieldset>
        <legend>{__('Choose changes to add to your draft', 'webcare-pro-security')}</legend>
        <p>{__('Test checkout, sign-in, embeds and connected apps after saving. A permissions policy may restrict browser payment features. Older apps can need XML-RPC. Browsers can keep enforcing HSTS even after you turn it off.', 'webcare-pro-security')}</p>
        {proposals.map(([key, label, value]) => <label key={key}>
          <input type="checkbox" checked={selected.includes(key)} onChange={event => setSelected(
            event.target.checked ? [...selected, key] : selected.filter(k => k !== key)
          )} />
          <span><strong>{label}</strong><br/>{describe(Reflect.get(draft, key))} → {describe(value)}</span>
        </label>)}
        <button type="button" className="webcare-owner-button" disabled={!changes.length || locked || busy}
          onClick={() => {
            add(Object.fromEntries(changes.map(([key,,value]) => [key, value])));
            setReview(false);
            setSelected([]);
          }}>{__('Add selected changes to draft', 'webcare-pro-security')}</button>
      </fieldset>)}
  </section>;
}
