import { useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { ReportRequest } from '../hooks/useScanRecords';
import { buildAdminUrl } from '../utils/routeRegistry';

const sources = {
  scanner: __('Latest saved scan', 'webcare-pro-security'),
  firewall: __('Firewall today (UTC)', 'webcare-pro-security'),
  watchdog: __('File monitoring after repairs', 'webcare-pro-security'),
};
const states = {
  none: __('No saved records', 'webcare-pro-security'),
  unavailable: __('Could not read this source', 'webcare-pro-security'),
  sample: __('Sample read', 'webcare-pro-security'),
  partial: __('Some records could not be read', 'webcare-pro-security'),
};
const labels = {
  changed_after_repair: __('File changed after repair', 'webcare-pro-security'),
  access: __('Account or access check', 'webcare-pro-security'),
  code: __('Code or file check', 'webcare-pro-security'),
  database: __('Database check', 'webcare-pro-security'),
  startup: __('Startup or scheduled activity', 'webcare-pro-security'),
  probe: __('Probe or decoy check', 'webcare-pro-security'),
  other: __('Other activity', 'webcare-pro-security'),
};
type Source = keyof typeof sources;
type Observation = { id:number; source:Source; kind:keyof typeof labels; time:number|null; finding:number };
type Comparison = {
  success:true; scan_id:number|null; open:number|null; generated_at:number;
  sources:Record<Source,keyof typeof states>; observations:Observation[];
  connections:{ kind:'address'|'resource'; observations:number[] }[];
};
const names = Object.keys(sources) as Source[];
const has = (obj:object, key:string) => Object.prototype.hasOwnProperty.call(obj,key);
const valid = (n:unknown) => Number.isSafeInteger(n) && Number(n) > 0;
function check(data: Comparison) {
  if (data?.success !== true || !valid(data.generated_at) || !data.sources ||
      !names.every(n => has(states, data.sources[n])) || !Array.isArray(data.observations) || data.observations.length > 140 ||
      !Array.isArray(data.connections) || data.connections.length > 70 ||
      data.observations.some((row,i) => row?.id !== i+1 || !has(sources,row.source) || !has(labels,row.kind)
        || (row.time !== null && !valid(row.time)) || (row.source === 'scanner' && (!valid(data.scan_id) || !valid(row.finding)))) ||
      data.connections.some(c => !['address','resource'].includes(c?.kind) || !Array.isArray(c.observations)
        || c.observations.length < 2 || c.observations.some((id:number) => !valid(id) || id > data.observations.length))) throw Error();
  return data;
}

export function ThreatCorrelationHierarchyCard({ apiRequest }: { apiRequest:ReportRequest }) {
  const [attempt, refresh] = useState(0);
  const [data, setData] = useState<Comparison|null>();
  const [visible, setVisible] = useState(25);
  useEffect(() => {
    const controller = new AbortController();
    let current=true;
    setData(undefined);
    setVisible(25);
    const timer=window.setTimeout(()=>controller.abort(),20000);
    void apiRequest({path:'/webcare-pro-security/v1/correlation/hierarchy', signal:controller.signal})
      .then(result => { if (current) setData(controller.signal.aborted ? null : check(result)); })
      .catch(() => { if (current) setData(null); })
      .finally(() => clearTimeout(timer));
    return () => { current=false; controller.abort(); clearTimeout(timer); };
  },[apiRequest,attempt]);

  return <section className="webcare-related-list" aria-busy={data === undefined} aria-label={__('Compare activity','webcare-pro-security')}>
    <header>
      <h2>{__('Compare activity','webcare-pro-security')}</h2>
      <button type="button" className="webcare-btn webcare-btn-secondary" disabled={data === undefined} onClick={()=>refresh(i=>i+1)}>
        {data === null ? __('Try again','webcare-pro-security') : __('Refresh','webcare-pro-security')}
      </button>
    </header>
    <p>{__('This local sample covers up to 50 open findings, 40 recent firewall entries and 50 file alerts. A shared address can represent several people. Matching records alone do not confirm an intrusion.', 'webcare-pro-security')}</p>
    {data === undefined ? <p role="status">{__('Reading local records…','webcare-pro-security')}</p>
      : data === null ? <p role="alert">{__('Activity is unavailable. Try again or review each source separately.', 'webcare-pro-security')}</p>
      : <>
        <ul>{names.map(n => <li key={n}>
          <strong>{sources[n]}</strong>
          <span>{states[data.sources[n]]}
            {['sample','partial'].includes(data.sources[n]) && <> · {data.observations.filter(o=>o.source===n).length}
              {n==='scanner' && Number.isSafeInteger(data.open) && <> / {data.open}</>}</>}</span>
        </li>)}</ul>
        <section className="webcare-firewall-rule-card">
          <h3>{__('Possible connections in this sample','webcare-pro-security')} ({data.connections.length})</h3>
          {data.connections.length ? <ul>{data.connections.map((group,i)=><li key={i}>
            <span>{group.kind==='resource' ? __('Same resource', 'webcare-pro-security') : __('Shared network address','webcare-pro-security')}</span>
            <span>{group.observations.map(id=>'#'+id).join(', ')}</span>
          </li>)}</ul> : <p>{__('No repeated resource or address was available to compare in this sample.', 'webcare-pro-security')}</p>}
        </section>
        <section className="webcare-firewall-rule-card">
          <h3>{__('Observations','webcare-pro-security')} ({data.observations.length})</h3>
          <ul>{data.observations.slice(0,visible).map(item => <li key={item.id}>
            <div>
              <strong>#{item.id} · {labels[item.kind]}</strong>
              <p>{sources[item.source]} · {item.time ? new Date(item.time*1000).toLocaleString() : __('Unknown time','webcare-pro-security')}</p>
            </div>
            {item.source === 'scanner' && data.scan_id && <a href={buildAdminUrl('webcare-pro-scanner','malware','issues',{scan_id:data.scan_id,finding:item.finding})}>
              {/* translators: %d: saved finding ID. */}
              {sprintf(__('Review finding #%d', 'webcare-pro-security'),item.finding)}
            </a>}
          </li>)}</ul>
          {visible < data.observations.length && <button type="button" className="webcare-btn webcare-btn-secondary"
            onClick={()=>setVisible(n=>n+25)}>{__('Show more observations','webcare-pro-security')}</button>}
        </section>
      </>}
    <footer>
      <a href={buildAdminUrl('webcare-pro-scanner','malware','attack_chain')}>{__('Review related findings', 'webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-firewall','traffic')}>{__('Review firewall events','webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-backups','diagnostics','watchdog')}>{__('Review file alerts','webcare-pro-security')}</a>
    </footer>
  </section>;
}
