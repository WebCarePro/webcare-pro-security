import { useEffect, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import type { ReportRequest } from '../hooks/useScanRecords';
import { buildAdminUrl } from '../utils/routeRegistry';

const groups = {
  exposure: __('Updates and exposure', 'webcare-pro-security'),
  account: __('Accounts and permissions', 'webcare-pro-security'),
  persistence: __('Startup scripts and scheduled tasks', 'webcare-pro-security'),
  network: __('Network activity', 'webcare-pro-security'),
  files: __('File changes', 'webcare-pro-security'),
  other: __('Other observations', 'webcare-pro-security'),
};
type Item = { id:number; type:string; severity:string };
type Page = { has_scan:true; scan_id:number; status:string; returned:number; total:number; snapshot:string;
  groups: Record<string,Item[]>; chains: {ids:number[]; stages:string[]}[] };
type Props = { apiRequest:ReportRequest; scanId?:number };
const valid = (v:unknown) => Number.isSafeInteger(v) && Number(v)>0;
const limit = 25;

function checked(data:any, id:number|undefined, offset:number, snapshot:string): Page | null {
  if (data?.success !== true) throw Error();
  if (data.has_scan === false && !id && offset === 0) return null;
  if (data.has_scan !== true || !valid(data.scan_id) || (id && data.scan_id !== id) || data.limit !== limit
      || data.offset !== offset || !Number.isSafeInteger(data.total) || data.total < offset
      || data.returned !== Math.min(limit, data.total - offset) || !/^[a-f0-9]{64}$/.test(data.snapshot)
      || (snapshot && data.snapshot !== snapshot) || !data.groups || !Array.isArray(data.chains)) throw Error();
  const seen = new Set<number>();
  for (const [key, items] of Object.entries(data.groups)) {
    if (!Object.prototype.hasOwnProperty.call(groups,key) || !Array.isArray(items)) throw Error();
    for (const row of items) {
      if (!valid(row?.id) || typeof row.type !== 'string' || typeof row.severity !== 'string') throw Error();
      seen.add(row.id);
    }
  }
  if (seen.size !== data.returned || data.chains.some((c:any) => !Array.isArray(c.ids)
    || c.ids.length<2 || !c.ids.every((n:number)=>seen.has(n)))) throw Error();
  return data;
}

export function AttackChainCard({ apiRequest, scanId }: Props) {
  return <RelatedFindings key={scanId ?? 'latest'} apiRequest={apiRequest} scanId={scanId} />;
}

function RelatedFindings({ apiRequest, scanId }: Props) {
  const [query, setQuery] = useState({id:scanId, offset:0, snapshot:''});
  const [page, setPage] = useState<Page|null>();
  const [error, setError] = useState(false);
  const [loading, setLoading] = useState(true);
  const refresh = () => setQuery({id:scanId,offset:0,snapshot:''});
  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), 20000);
    const args = new URLSearchParams({offset:String(query.offset)});
    if (query.id) args.set('scan_id',String(query.id));
    if (query.snapshot) args.set('snapshot',query.snapshot);
    let current=true;
    setLoading(true);
    setError(false);
    setPage(undefined);
    void apiRequest({path:'/webcare-pro-security/v1/attack-chain/audit?' + args,signal:controller.signal})
      .then(data => {
        if (controller.signal.aborted) throw Error();
        if (current) setPage(checked(data, query.id, query.offset, query.snapshot));
      })
      .catch(() => { if(current) setError(true); })
      .finally(() => { window.clearTimeout(timer); if(current) setLoading(false); });
    return () => { current=false; controller.abort(); window.clearTimeout(timer); };
  }, [apiRequest,query]);
  const review = (id:number) => buildAdminUrl('webcare-pro-scanner','malware','issues',{scan_id:page?.scan_id ?? 0,finding:id});
  const button='webcare-btn webcare-btn-secondary';
  return <section className="webcare-related-list" aria-busy={loading} aria-label={__('Related findings','webcare-pro-security')}>
    <header>
      <h2>{__('Related findings','webcare-pro-security')}</h2>
      <button type="button" className={button} onClick={refresh} disabled={loading}>
        {error ? __('Retry first page','webcare-pro-security') : __('Refresh','webcare-pro-security')}
      </button>
    </header>
    <p>{__('Compare open findings in one saved scan. A shared target is a reason to investigate. It cannot establish a sequence of events or confirm an intrusion.', 'webcare-pro-security')}</p>
    {loading ? <p role="status">{__('Reading the saved scan…','webcare-pro-security')}</p> : error
      ? <p role="alert">{__('The scan changed or could not be read. Reload the first page.', 'webcare-pro-security')}</p>
      : page === null ? <p role="status">{__('No scan is saved yet.', 'webcare-pro-security')}</p>
      : page && <>
        <p role="status">{/* translators: 1: saved scan ID, 2: records on the page, 3: total number of open findings. */}
          {sprintf(__('Scan #%1$d · Showing %2$d of %3$d open findings', 'webcare-pro-security'), page.scan_id, page.returned, page.total)}</p>
        {page.status !== 'completed' && <p className="webcare-badge-pill webcare-badge-warning">
          {__('This scan did not finish. Review its coverage first.', 'webcare-pro-security')}</p>}
        {page.chains.length > 0 ? <div className="webcare-firewall-rule-card">
          <h3>{__('Possible connections on this page', 'webcare-pro-security')}</h3>
          {page.chains.map(c => <p key={c.ids.join('-')}>
            {__('Different checks flagged the same resource', 'webcare-pro-security')} · {c.ids.map(n =>
              <a key={n} href={review(n)}>#{n} </a>)}</p>)}
        </div> : <p>{__('No connection between different checks was found on this page. Other pages and scans are separate.', 'webcare-pro-security')}</p>}
        {Object.entries(page.groups).map(([key,items]) => <section key={key} className="webcare-firewall-rule-card">
          <h3>{groups[key as keyof typeof groups]} ({items.length})</h3>
          <ul>{items.map(item => <li key={item.id}>
            <span><strong>#{item.id}</strong> · {item.type.replace(/[_-]/g,' ') || __('Finding','webcare-pro-security')} · {item.severity}</span>
            <a className={button} href={review(item.id)}>
              {/* translators: %d: saved finding ID. */}
              {sprintf(__('Review finding #%d','webcare-pro-security'),item.id)}
            </a>
          </li>)}</ul>
        </section>)}
        {page.total > limit && <footer>
          <button type="button" disabled={!query.offset} className={button}
            onClick={()=>setQuery({id:page.scan_id,offset:query.offset-limit,snapshot:page.snapshot})}>{__('Previous','webcare-pro-security')}</button>
          <span>{/* translators: 1: page number, 2: number of pages. */}
            {sprintf(__('Page %1$d of %2$d','webcare-pro-security'),1+query.offset/limit,Math.ceil(page.total/limit))}</span>
          <button type="button" disabled={query.offset+limit>=page.total} className={button}
            onClick={()=>setQuery({id:page.scan_id,offset:query.offset+limit,snapshot:page.snapshot})}>{__('Next','webcare-pro-security')}</button>
        </footer>}
      </>}
    <footer>
      <a href={buildAdminUrl('webcare-pro-scanner','malware','issues',page ? {scan_id:page.scan_id} : {})}>{__('Open Scanner','webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-scanner','malware','persistence')}>{__('Check startup scripts','webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-firewall','traffic')}>{__('Review firewall events','webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-backups','quarantine')}>{__('Open quarantine','webcare-pro-security')}</a>
    </footer>
  </section>;
}
