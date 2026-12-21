import { useEffect, useMemo, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { RefreshCw } from 'lucide-react';
import { AdvisoryHealth, localDate } from './components/AdvisoryHealth';
import type { SiteStatus } from './hooks/useSiteStatus';
import type { ReportRequest } from './hooks/useScanRecords';
import { buildAdminUrl } from './utils/routeRegistry';

const kinds = {
  core: __('WordPress core', 'webcare-pro-security'),
  plugin: __('Plugin', 'webcare-pro-security'),
  theme: __('Theme', 'webcare-pro-security'),
  'mu-plugin': __('Must-use plugin', 'webcare-pro-security'),
  dropin: __('Drop-in', 'webcare-pro-security'),
};
type Kind = keyof typeof kinds;
type RecordItem = {
  cve_id?: string; title?: string; severity?: string; cvss?: number; fixed_in?: string; fixed_version?: string;
  cve_details?: string; source?: string; reference?: string;
};
type Component = {
  type: Kind; slug: string; name: string; file: string; installed_version: string; latest_version: string;
  is_active: boolean | null; has_cve: boolean; is_outdated: boolean; cves: RecordItem[];
  snapshot_verdict: 'affected' | 'unaffected' | 'unknown';
};
type Inventory = {
  rows: Component[];
  advisory: SiteStatus['advisory'];
  counts: {total_components: number; vulnerable_count: number; outdated_count: number; without_data_count: number;
    with_data_count: number; timestamp: number; themes_inspection_incomplete: boolean;
    update_checks: {core: number; plugins: number; themes: number}};
};
const filters = {
  all: __('All components', 'webcare-pro-security'),
  matches: __('Advisory matches', 'webcare-pro-security'),
  updates: __('Update offered', 'webcare-pro-security'),
  missing: __('Without snapshot data', 'webcare-pro-security'),
};
type Filter = keyof typeof filters;
const inGroup = (item: Component, filter: Filter) =>
  filter === 'all' || (filter === 'matches' && item.has_cve) || (filter === 'updates' && item.is_outdated)
    || (filter === 'missing' && item.snapshot_verdict === 'unknown');

function readInventory(res: any): Inventory {
  const report = res?.report;
  const counts = report?.summary;
  if (res?.success !== true || !counts?.update_checks || !report?.advisory ||
      ![report.plugins, report.themes, report.mu_plugins, report.dropins].every(Array.isArray)) throw Error('Missing report');
  const rows: Component[] = [report.core, ...report.plugins, ...report.themes, ...report.mu_plugins, ...report.dropins];
  if (rows.length !== counts.total_components || !Number.isSafeInteger(counts.timestamp) ||
      rows.some(item => !item || !Object.hasOwn(kinds, item.type) || typeof item.name !== 'string' ||
        typeof item.slug !== 'string' || typeof item.installed_version !== 'string' || !Array.isArray(item.cves) ||
        item.has_cve !== Boolean(item.cves.length) || typeof item.is_outdated !== 'boolean' ||
        !['unknown','affected','unaffected'].includes(item.snapshot_verdict) ||
        item.cves.some(cve => !cve || typeof cve !== 'object')) ||
      rows.filter(row => row.has_cve).length !== counts.vulnerable_count ||
      rows.filter(row => row.is_outdated).length !== counts.outdated_count ||
      rows.filter(row => row.snapshot_verdict === 'unknown').length !== counts.without_data_count ||
      counts.with_data_count + counts.without_data_count !== rows.length) {
    throw Error('Incomplete report');
  }
  rows.sort((a, b) => Number(b.has_cve) - Number(a.has_cve) || Number(b.is_outdated) - Number(a.is_outdated)
    || a.name.localeCompare(b.name));
  return {rows, counts, advisory: report.advisory};
}

function reference(value?: string) {
  if (!value) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password ? url.href : null;
  } catch { return null; }
}

const perPage = 25;
const primary = 'webcare-btn webcare-btn-primary';
const secondary = 'webcare-btn webcare-btn-secondary';
const updates = 'update-core.php';

function ComponentRow({item}: {item: Component}) {
  const missing = item.snapshot_verdict === 'unknown';
  const status = item.has_cve ? __('Review advisories', 'webcare-pro-security')
    : item.is_outdated ? __('Update available', 'webcare-pro-security')
    : missing ? __('No snapshot data', 'webcare-pro-security') : __('No match in this snapshot', 'webcare-pro-security');
  return <details className="webcare-report-item">
    <summary>
      <strong>{item.name}</strong>
      <span>{kinds[item.type]} · {item.installed_version || __('Version unknown', 'webcare-pro-security')}</span>
      <span className={`webcare-badge-pill ${item.has_cve || item.is_outdated ? 'webcare-badge-warning' : 'webcare-badge-info'}`}>{status}</span>
    </summary>
    <p><code>{item.file || item.slug}</code>{item.is_active !== null && <> · {item.is_active ? __('Active', 'webcare-pro-security') : __('Inactive', 'webcare-pro-security')}</>}</p>
    <p>{missing
      ? __('This snapshot has no usable version range for this component. Check the publisher’s release notes.', 'webcare-pro-security')
      : item.snapshot_verdict === 'affected'
        ? __('The installed version matches a range in the signed snapshot. Check the advisory and available fixes.', 'webcare-pro-security')
        : __('The installed version did not match the ranges in this snapshot. Other local sources may have additional records.', 'webcare-pro-security')}</p>
    {item.is_outdated && <p>{__('WordPress lists an update to', 'webcare-pro-security')} <strong>{item.latest_version}</strong></p>}
    {item.cves.map((entry, index) => {
      const link = reference(entry.reference);
      return <details className="webcare-waf-forensic-accordion" key={index}>
        <summary>{entry.cve_id || __('Advisory', 'webcare-pro-security')} · {entry.title || item.name}</summary>
        <p>{entry.severity || __('Severity unreported', 'webcare-pro-security')}
          {Number.isFinite(entry.cvss) && <> · CVSS {entry.cvss}</>} · {entry.source || __('Source unknown', 'webcare-pro-security')}</p>
        {entry.cve_details && <p>{entry.cve_details}</p>}
        {(entry.fixed_version || entry.fixed_in) && <p>{__('Listed fix', 'webcare-pro-security')} {entry.fixed_version || entry.fixed_in}</p>}
        {link && <a href={link} target="_blank" rel="noopener noreferrer">{__('Read external advisory', 'webcare-pro-security')} ({new URL(link).hostname}) ↗</a>}
      </details>;
    })}
    {(item.has_cve || item.is_outdated) && <p>{__('Confirm the right version and make a restorable backup before updating.', 'webcare-pro-security')}</p>}
    <div className="webcare-report-actions">
      {item.type !== 'dropin' && item.type !== 'mu-plugin' && <a className={secondary} href={updates}>{__('Review WordPress updates', 'webcare-pro-security')}</a>}
      {item.has_cve && <a href={buildAdminUrl('webcare-pro-firewall', 'virtual-patches')}>{__('Review virtual patches', 'webcare-pro-security')}</a>}
    </div>
  </details>;
}

export default function VulnerabilitiesPage({apiRequest}: {apiRequest: ReportRequest}) {
  const [report, setReport] = useState<Inventory | null>(null);
  const [revision, setRevision] = useState(0);
  const [loading, setLoading] = useState(true);
  const [failed, setFailed] = useState(false);
  const [filter, setFilter] = useState<Filter>('all');
  const [kind, setKind] = useState('all');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setFailed(false);
    const timeout = window.setTimeout(() => {
      controller.abort();
      setLoading(false);
      setFailed(true);
    }, 30000);
    void apiRequest({path: '/vulnerabilities/report', signal: controller.signal}).then(res => {
      if (controller.signal.aborted) return;
      setReport(readInventory(res));
      setPage(1);
    }).catch(() => {
      if (!controller.signal.aborted) setFailed(true);
    }).finally(() => {
      window.clearTimeout(timeout);
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => {
      controller.abort();
      window.clearTimeout(timeout);
    };
  }, [revision, apiRequest]);

  const counts = report?.counts;
  const items = useMemo(() => (report?.rows ?? []).filter(row => inGroup(row, filter)
    && (kind === 'all' || row.type === kind)
    && [row.name, row.slug, row.file, ...row.cves.map(entry => entry.cve_id)].some(value => value?.toLowerCase().includes(query.toLowerCase().trim()))),
    [report, query, kind, filter]);
  const pages = Math.max(1, Math.ceil(items.length / perPage));
  const changePage = (value: number) => { setPage(value); heading.current?.focus(); };

  return <div className="webcare-reports webcare-risk-report">
    <section className="webcare-report-card">
      <div className="webcare-report-bar">
        <h2>{__('Plugin & Theme Risks', 'webcare-pro-security')}</h2>
        <button type="button" className={secondary} disabled={loading} onClick={() => setRevision(n => n + 1)}>
          <RefreshCw size={15}/> {failed ? __('Retry', 'webcare-pro-security') : __('Refresh local report', 'webcare-pro-security')}
        </button>
      </div>
      {loading && <p role="status">{__('Reading local records…', 'webcare-pro-security')}</p>}
      {failed && <p className="webcare-report-notice" role="alert">{report
        ? __('Refresh failed. You’re viewing the last confirmed report. Retry before acting on it.', 'webcare-pro-security')
        : __('Report unavailable. Check memory and private storage, then retry.', 'webcare-pro-security')}</p>}
      {report && counts && <>
        <p>{__('Last confirmed', 'webcare-pro-security')} {localDate(counts.timestamp)}</p>
        <p>{__('This inventory uses local advisories and WordPress update records. A missing match cannot establish that a component is safe.', 'webcare-pro-security')}</p>
        {counts.themes_inspection_incomplete && <p role="alert" className="webcare-report-notice">{__('Theme inventory unavailable. These totals exclude themes.', 'webcare-pro-security')}</p>}
        <div className="webcare-report-actions" role="group" aria-label={__('Filter installed components', 'webcare-pro-security')}>
          {(Object.keys(filters) as Filter[]).map(key =>
            <button key={key} type="button" className={key === filter ? primary : secondary}
              aria-pressed={key === filter} onClick={() => { setFilter(key); setPage(1); }}>
              {filters[key]} ({report.rows.filter(row => inGroup(row, key)).length})
            </button>)}
        </div>
        <p>{__('A component may appear in more than one group. Matches include local records outside the signed snapshot.', 'webcare-pro-security')}</p>
        <AdvisoryHealth advisory={report.advisory}/>
        <p>{__('Components with usable ranges', 'webcare-pro-security')} {counts.with_data_count} / {counts.total_components}
          {' · '}{__('Components without data', 'webcare-pro-security')} {counts.without_data_count}</p>
        <details>
          <summary>{__('WordPress update records and related tools', 'webcare-pro-security')}</summary>
          <p>{__('Last update checks recorded by WordPress', 'webcare-pro-security')}</p>
          <ul>
            <li>{__('Core', 'webcare-pro-security')} · {localDate(counts.update_checks.core)}</li>
            <li>{__('Plugins', 'webcare-pro-security')} · {localDate(counts.update_checks.plugins)}</li>
            <li>{__('Themes', 'webcare-pro-security')} · {localDate(counts.update_checks.themes)}</li>
          </ul>
          <div className="webcare-report-actions">
            <a className={secondary} href={updates}>{__('WordPress Updates', 'webcare-pro-security')}</a>
            <a href={buildAdminUrl('webcare-pro-firewall','supply-chain','gatekeeper')}>{__('Update Guard and rollback', 'webcare-pro-security')}</a>
            <a href={buildAdminUrl('webcare-pro-scanner','file-changes','checksums')}>{__('Verify files', 'webcare-pro-security')}</a>
            <a href={buildAdminUrl('webcare-pro-settings','threat_intel')}>{__('Manage advisory sources', 'webcare-pro-security')}</a>
          </div>
        </details>
      </>}
    </section>
    {report && <section className="webcare-report-card" aria-busy={loading}>
      <div className="webcare-report-bar">
        <h3 ref={heading} tabIndex={-1}>{filters[filter]}</h3>
        <span role="status">{__('Matching components', 'webcare-pro-security')} {items.length} / {report.rows.length}</span>
      </div>
      <div className="webcare-report-fields">
        <label>{__('Search by name, slug or CVE', 'webcare-pro-security')}
          <input type="search" autoComplete="off" className="webcare-input" value={query} maxLength={100}
            onChange={e => { setQuery(e.target.value); setPage(1); }}/>
        </label>
        <label>{__('Component type', 'webcare-pro-security')}
          <select className="webcare-input" value={kind} onChange={e => { setKind(e.target.value); setPage(1); }}>
            <option value="all">{__('All types', 'webcare-pro-security')}</option>
            {Object.entries(kinds).map(([type, label]) => <option key={type} value={type}>{label}</option>)}
          </select>
        </label>
      </div>
      <div className="webcare-report-list">
        {!items.length && <>
          <p>{__('No components match the current filters.', 'webcare-pro-security')}</p>
          <button type="button" className={secondary} onClick={() => { setFilter('all'); setQuery(''); setKind('all'); setPage(1); }}>
            {__('Show all components', 'webcare-pro-security')}
          </button>
        </>}
        {items.slice((page - 1) * perPage, page * perPage).map(row =>
          <ComponentRow key={[row.type, row.slug, row.file].join('/')} item={row}/>)}
      </div>
      {pages > 1 && <div className="webcare-report-actions">
        <button type="button" className={secondary} disabled={page <= 1} onClick={() => changePage(page - 1)}>{__('Previous', 'webcare-pro-security')}</button>
        <span>{__('Page', 'webcare-pro-security')} {page} / {pages}</span>
        <button type="button" className={secondary} disabled={page >= pages} onClick={() => changePage(page + 1)}>{__('Next', 'webcare-pro-security')}</button>
      </div>}
    </section>}
  </div>;
}
