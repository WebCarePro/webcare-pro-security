import { useEffect, useRef, useState } from '@wordpress/element';
import { apiRequest } from '../utils/api';

export const groups = {
  custom: 'Custom WAF rules',
  rate: 'Rate limiting',
  cache: 'Cache Rules',
  redirect: 'Single Redirects',
  compression: 'Compression Rules',
  configuration: 'Configuration Rules',
  transform: 'Transform Rules',
};
export type Family = keyof typeof groups;

const guidance = new Map([
  ['permission_required', 'Check your saved token and Cloudflare access under Privacy & Outbound Channels.'],
  ['site_scope', 'Check that both WordPress addresses use the same public hostname.'],
  ['zone_unverified', 'Check that this domain belongs to an active Cloudflare Free zone.'],
  ['access_denied', 'Cloudflare denied access. Check the token permissions for this domain and rule group.'],
  ['rate_limited', 'Cloudflare asked us to slow down. Wait before checking again.'],
  ['no_entrypoint', 'Cloudflare could not find a ruleset for this group. Review the group in Cloudflare before adding rules.'],
  ['resource_unavailable', 'Cloudflare could not find the requested resource. Check the selected domain.'],
  ['rules_omitted', 'Cloudflare returned the ruleset without its list of rules. Check the list in Cloudflare.'],
  ['read_failed', 'Cloudflare did not return a usable response. Try again later.'],
]);

interface Inventory {
  success: boolean;
  reason?: string;
  family?: Family;
  shared?: boolean | null;
  used?: number | null;
  available?: number | null;
  checked_at?: number;
}

// Mount with a family key so changing groups cancels any outstanding read.
export function useCapacity(family: Family) {
  const [checking, setChecking] = useState(false);
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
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
      if (request.signal.aborted) return;
      if (result?.success === true && result.family === family
          && Number.isSafeInteger(result.used) && Number.isSafeInteger(result.available)
          && (result.used ?? -1) >= 0 && (result.available ?? -1) >= 0) {
        setInventory(result);
      } else {
        setInventory({ success: false, reason: result?.reason, shared: result?.shared });
      }
    } catch {
      if (!request.signal.aborted) setInventory({ success: false });
    } finally {
      controller.current = null;
      if (!request.signal.aborted) setChecking(false);
    }
  };
  const unavailable = inventory?.success === true && inventory.available === 0;
  return { checking, inventory, check, unavailable };
}

export function CapacityStatus({ state }: { state: ReturnType<typeof useCapacity> }) {
  const { checking, inventory, unavailable } = state;
  return (
    <div role="status" aria-live="polite" className="wcp-cf-capacity">
      {checking ? 'Reading the selected rule group...' : inventory?.success ? (
        <>
          <strong>{inventory.used} counted &middot; {inventory.available} available for new rules</strong>
          {inventory.checked_at && <span> &middot; Checked {new Date(inventory.checked_at * 1000).toLocaleTimeString()}</span>}
          <p>Counts include disabled rules. Check rule order and conflicts before making changes.</p>
        </>
      ) : inventory ? (
        <p><strong>Capacity unknown. </strong>{guidance.get(inventory.reason || '') || 'Check the rule list in Cloudflare before adding rules.'}</p>
      ) : null}
      {inventory?.shared && <p>Shared parent zone. Limit changes to this hostname and leave zone-wide controls unchanged.</p>}
      {unavailable && <p>No additional slot is available for this plan. Keep the existing rules.</p>}
    </div>
  );
}

function Lookup({ family }: { family: Family }) {
  const state = useCapacity(family);
  return <>
    <button type="button" className="webcare-btn webcare-cf-action" disabled={state.checking} onClick={state.check}>
      {state.checking ? 'Checking...' : 'Check capacity with Cloudflare'}
    </button>
    <CapacityStatus state={state} />
  </>;
}

export default function CloudflareCapacity() {
  const [family, setFamily] = useState<Family>('custom');
  return (
    <section className="webcare-firewall-rule-card webcare-cf-setup-panel" aria-labelledby="wcp-capacity-title">
      <h3 id="wcp-capacity-title">Check your Cloudflare Free rule slots</h3>
      <p>Choose a group to check how many rules you can add. WebCare Pro reads the zone and selected rules only when you click the button. It reserves one custom rule for the zone owner.</p>
      <label htmlFor="wcp-capacity-group">Rule group</label>
      <select className="webcare-input" id="wcp-capacity-group" value={family} onChange={e => setFamily(e.target.value as Family)}>
        {Object.entries(groups).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
      </select>
      <Lookup key={family} family={family} />
    </section>
  );
}
