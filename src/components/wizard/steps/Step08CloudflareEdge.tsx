import { lazy, Suspense, useEffect, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Eye, EyeOff } from 'lucide-react';
import { apiRequest } from '../../../utils/api';
import { buildAdminUrl } from '../../../utils/routeRegistry';
import { confirmAction } from '../../ui/ConfirmModal';

const Planner = lazy(() => import('../../CloudflareFreePlanner'));
const TokenGuide = lazy(() => import('../../CloudflareTokenGenerator'));
const mask = '••••••••';

interface Step08Props {
  status: { cloudflare_status?: { has_saved_token: boolean; zone_id: string } } | null;
  cfToken: string;
  setCfToken: (value: string) => void;
  cfZone: string;
  setCfZone: (value: string) => void;
  onGoToPrivacyStep: () => void;
  onVerification: (value: 'verified' | 'failed' | 'blocked' | 'unknown') => void;
  onSaved: (zone: string) => void;
  onBusy: (busy: boolean) => void;
  local?: boolean;
}

type Feedback = { error?: boolean; blocked?: boolean; text: string };
type VerifyResponse = { zone_id?: string; privacy_blocked?: boolean; code?: string };

export function Step08CloudflareEdge({
  status, cfToken, setCfToken, cfZone, setCfZone, onGoToPrivacyStep,
  onVerification, onSaved, onBusy, local,
}: Step08Props) {
  const [pending, setPending] = useState(false);
  const [visible, setVisible] = useState(false);
  const [preview, setPreview] = useState(false);
  const [guide, setGuide] = useState(false);
  const [message, setMessage] = useState<Feedback | null>(null);
  const request = useRef<AbortController | null>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const saved = !!status?.cloudflare_status?.has_saved_token;
  const token = cfToken.trim() === mask ? '' : cfToken.trim();
  const zone = cfZone.trim();
  const changed = !!token || zone !== (status?.cloudflare_status?.zone_id || '');
  const invalid = (!saved && !token) || (!!zone && !/^[a-f0-9]{32}$/.test(zone));

  useEffect(() => () => request.current?.abort(), []);

  const verify = async () => {
    if (pending || invalid) return;
    const check = new AbortController();
    request.current = check;
    setMessage(null);
    setPending(true);
    onBusy(true);
    onVerification('unknown');
    try {
      if (local) throw {privacy_blocked: true};
      const res = await apiRequest<VerifyResponse>({
        path: '/cloudflare/verify', method: 'POST', signal: check.signal,
        data: { token: token || undefined, zone_id: zone || undefined },
      });
      if (check.signal.aborted) return;
      if (!res?.success || !res.zone_id || !/^[a-f0-9]{32}$/.test(res.zone_id) || (zone && zone !== res.zone_id)) throw res;
      setCfZone(res.zone_id);
      onVerification('verified');
      setMessage({text: __('Cloudflare confirmed the zone. Save any new connection details separately.', 'webcare-pro-security')});
    } catch (error: any) {
      if (check.signal.aborted) return;
      const blocked = !!(error?.privacy_blocked || error?.data?.privacy_blocked ||
        /privacy|strict.local/i.test(String(error?.code || '') + ' ' + String(error?.message || '')));
      onVerification(blocked ? 'blocked' : 'failed');
      setMessage({ error: true, blocked, text: blocked
        ? __('Verification is blocked by your privacy choices. You can continue with local protection.', 'webcare-pro-security')
        : __('Could not verify this connection. Check the selected zone and token permissions.', 'webcare-pro-security') });
    } finally {
      setPending(false);
      onBusy(false);
    }
  };

  const save = async () => {
    if (pending || invalid || !changed) return;
    if (saved && !await confirmAction({
      title: __('Replace the saved Cloudflare connection?', 'webcare-pro-security'),
      message: __('This changes the saved token or zone for existing Cloudflare features. Check the zone first. Your sharing choices will stay in place.', 'webcare-pro-security'),
      confirmLabel: __('Replace connection', 'webcare-pro-security'), variant: 'warning',
    })) return;
    setMessage(null);
    setPending(true);
    onBusy(true);
    try {
      const before = await apiRequest<{revision: number;settings: {has_cloudflare_key?: boolean}}>({path:'/settings'});
      if (!before.success || !Number.isInteger(before.revision) || before.settings?.has_cloudflare_key !== saved) throw new Error();
      const res = await apiRequest<{revision: number;settings: {has_cloudflare_key?: boolean; cloudflare_enabled?: boolean}}>({
        path: '/settings', method: 'POST', data: {
          expected_revision: before.revision,
          cloudflare_enabled: true,
          ...(token ? {cloudflare_api_token: token} : {}),
          ...(zone ? {cloudflare_zone_id: zone} : {}),
        },
      });
      if (res?.success !== true || res.revision !== before.revision + 1 ||
        res.settings?.has_cloudflare_key !== true || !res.settings.cloudflare_enabled) throw new Error();
      onSaved(zone);
      setVisible(false);
      setMessage({text: __('Saved in WebCare Pro. No edge rules were published.', 'webcare-pro-security')});
    } catch {
      setMessage({error:true, text: __('Save unconfirmed. Check the connection in Settings before trying again.', 'webcare-pro-security')});
    } finally {
      setPending(false);
      onBusy(false);
    }
  };

  return <section className="webcare-card webcare-setup-connection">
    <h2>{__('Cloudflare is optional', 'webcare-pro-security')}</h2>
    <p>{__('Start with a local preview. It uses this site’s settings and does not need a token. Check the available rule slots and the effect on sign-in, checkout and recovery before making any change.', 'webcare-pro-security')}</p>
    <button ref={opener} type="button" className="webcare-owner-button" aria-expanded={preview}
      onClick={() => setPreview(!preview)}>{__('Preview rules locally', 'webcare-pro-security')}</button>
    {preview && <Suspense fallback={<p role="status">{__('Opening preview…', 'webcare-pro-security')}</p>}>
      <Planner onClose={() => {setPreview(false); opener.current?.focus();}}/>
    </Suspense>}

    <h3>{__('Connection details', 'webcare-pro-security')}</h3>
    <p>{saved ? __('A token is saved.', 'webcare-pro-security') : __('No token was reported as saved.', 'webcare-pro-security')}
      {' '}{__('Checking sends the token and zone or site domain to Cloudflare. Saving enables the connection for features you allow. Manage permissions or disconnect in Settings. Disconnecting leaves published rules and provider records in place.', 'webcare-pro-security')}</p>
    <button type="button" className="webcare-owner-button" aria-expanded={guide}
      onClick={() => setGuide(!guide)}>{__('How to get a scoped token', 'webcare-pro-security')}</button>
    {guide && <Suspense fallback={<p role="status">{__('Opening guide…', 'webcare-pro-security')}</p>}>
      <TokenGuide zoneId={zone || status?.cloudflare_status?.zone_id}/>
    </Suspense>}
    <fieldset disabled={pending}>
      <legend>{__('Optional credentials', 'webcare-pro-security')}</legend>
      <label htmlFor="webcare-setup-token">{__('Cloudflare API token', 'webcare-pro-security')}</label>
      <div className="webcare-connection-token">
        <input id="webcare-setup-token" type={visible ? 'text' : 'password'} className="webcare-input"
          placeholder={saved ? __('Leave blank to use the saved token', 'webcare-pro-security') : ''}
          autoComplete="off" spellCheck={false} value={cfToken === mask ? '' : cfToken}
          onChange={event => {setCfToken(event.target.value); setMessage(null);}}/>
        <button type="button" className="webcare-owner-button" aria-label={visible ? __('Hide token', 'webcare-pro-security') : __('Show token', 'webcare-pro-security')} onClick={() => setVisible(!visible)}>
          {visible ? <EyeOff size={15} aria-hidden="true"/> : <Eye size={15} aria-hidden="true"/>}
        </button>
      </div>
      <label htmlFor="webcare-setup-zone">{__('Zone ID', 'webcare-pro-security')}</label>
      <input id="webcare-setup-zone" className="webcare-input" autoComplete="off" spellCheck={false}
        value={cfZone} maxLength={32} dir="ltr" aria-describedby="webcare-setup-zone-note"
        onChange={event => {setCfZone(event.target.value); setMessage(null);}}/>
      <p id="webcare-setup-zone-note">{__('Use the 32-character Zone ID or leave it blank to check for a matching zone.', 'webcare-pro-security')}</p>
      <div className="webcare-rescue-actions">
        <button type="button" className="webcare-owner-button" disabled={invalid} onClick={verify}>{__('Check connection', 'webcare-pro-security')}</button>
        <button type="button" className="webcare-owner-button" disabled={invalid || !changed} onClick={save}>{__('Save connection', 'webcare-pro-security')}</button>
      </div>
    </fieldset>
    {pending && <p role="status">{__('Please wait…', 'webcare-pro-security')}</p>}
    {message && <div role={message.error ? 'alert' : 'status'}>
      <p>{message.text}</p>
      {message.blocked && <button type="button" className="webcare-owner-button" onClick={onGoToPrivacyStep}>
        {__('Review privacy choices', 'webcare-pro-security')}
      </button>}
    </div>}
    <a href={buildAdminUrl('webcare-pro-settings', 'cloudflare')} target="_blank" rel="noopener noreferrer">
      {__('Manage Cloudflare in Settings (opens in a new tab)', 'webcare-pro-security')}
    </a>
  </section>;
}
