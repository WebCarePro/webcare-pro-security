import { lazy, Suspense, useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import {
  ArrowRight, ChevronDown, CircleAlert, Clock, FileSearch, HardDrive, KeyRound,
  Lock, Play, RefreshCw, Shield, ShieldCheck, ChevronRight, CalendarClock, RotateCcw, LifeBuoy, Boxes,
} from 'lucide-react';
import { apiRequest } from '../utils/api';
import { startScan } from '../utils/startScan';
import { buildAdminUrl } from '../utils/routeRegistry';
import { reportLink, scanLink, scanScope } from '../utils/scanScope';
import { overviewAction, risks, setup } from '../utils/overviewAction';
import type { useSiteStatus } from '../hooks/useSiteStatus';
import { CoastalScene } from './CoastalScene';
import { AdvisoryHealth, localDate } from './AdvisoryHealth';

const Planner = lazy(() => import('./CloudflareFreePlanner'));
const unknown = __('Unknown', 'webcare-pro-security');
const backupPage = buildAdminUrl('webcare-pro-backups', 'database');
const choices = [
  ['plugins_themes', __('Quick check of plugins and themes', 'webcare-pro-security')],
  ['full', __('Complete Website Scan', 'webcare-pro-security')],
  ['core_integrity', __('WordPress core files only', 'webcare-pro-security')],
  ['suspicious_uploads', __('Uploads and media', 'webcare-pro-security')],
];

function ScanChooser({primary}: {primary: boolean}) {
  const [open, setOpen] = useState(false);
  const [launching, setLaunching] = useState('');
  const [error, setError] = useState('');
  const control = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const outside = (event: Event) => {
      if (!control.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);

  async function launch(target: string) {
    if (launching) return;
    setOpen(false);
    setLaunching(target);
    setError('');
    try {
      const result = await startScan(apiRequest, target);
      window.location.href = scanLink(target, result.scan_id);
    } catch {
      setLaunching('');
      setError(scanScope({scan_target: target}));
      requestAnimationFrame(() => trigger.current?.focus());
    }
  }

  return (
    <div ref={control} className="webcare-overview-scan" onKeyDown={event => {
      if (event.key === 'Escape' && open) {
        event.preventDefault();
        setOpen(false);
        trigger.current?.focus();
      }
    }} onBlur={event => {
      if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget as Node)) setOpen(false);
    }}>
      <div className="webcare-overview-actions">
        {primary && <button className="webcare-btn webcare-btn-primary" type="button" disabled={!!launching}
          onClick={() => launch('plugins_themes')}>
          <Play size={15} aria-hidden="true" />{__('Run quick scan', 'webcare-pro-security')}
        </button>}
        <button type="button" ref={trigger} className="webcare-owner-button"
          aria-expanded={open} aria-controls="webcare-overview-choices" disabled={!!launching}
          onClick={() => setOpen(!open)}>
          {__('Choose scan type', 'webcare-pro-security')} <ChevronDown size={15} aria-hidden="true" />
        </button>
      </div>
      <div hidden={!open} id="webcare-overview-choices">
        {choices.map(([id, label]) => <button type="button" key={id} disabled={!!launching} onClick={() => launch(id)}>
          {label}<ArrowRight size={15} aria-hidden="true"/>
        </button>)}
      </div>
      {launching && <p role="status">{__('Checking scan start…', 'webcare-pro-security')}</p>}
      {error && <p role="alert">
        {/* translators: %s: scan scope requested by the owner. */}
        {sprintf(__('Could not confirm the start of “%s”. Check Scanner before trying again.', 'webcare-pro-security'), error)}
        {' '}<a href={scanLink()}>{__('Open Scanner', 'webcare-pro-security')}</a>
      </p>}
    </div>
  );
}

interface Props {
  status: ReturnType<typeof useSiteStatus>;
  onOpenRescueModal: () => void;
}

export function DashboardOverview({status, onOpenRescueModal}: Props) {
  const { summary: data, failed, checking, checked, refresh } = status;
  const [planner, setPlanner] = useState(false);
  const plannerButton = useRef<HTMLButtonElement>(null);
  const last = data?.last_scan;
  const next = overviewAction(data);
  const protection = data?.protection;
  const paused = data?.safe_mode?.paused;
  const firewall = paused ? __('Paused', 'webcare-pro-security')
    : protection?.waf_enabled === false || protection?.waf_mode === 'disabled' ? __('Off in settings', 'webcare-pro-security')
    : protection?.waf_enabled !== true || paused !== false ? unknown
    : ['learning','monitor'].includes(protection.waf_mode || '') ? __('Monitor only', 'webcare-pro-security')
    : protection.waf_mode === 'enabled' ? __('Enabled in settings', 'webcare-pro-security') : unknown;
  const twoFactor = data?.account?.two_factor;
  const local = protection?.strict_local_mode;
  const advisory = data?.advisory;
  const current = advisory?.coverage_status === 'verified' && advisory.verified_signature &&
    advisory.stale === false && Number(advisory.entry_count) > 0;
  const monitoring = protection?.waf_enabled && ['learning','monitor'].includes(protection.waf_mode || '');
  const cards = [
    { icon: Shield, label: __('Local firewall', 'webcare-pro-security'), state: firewall,
      tone: paused ? 'attention' : firewall === unknown ? 'neutral' : monitoring ? 'info'
        : protection?.waf_enabled && protection.waf_mode === 'enabled' ? 'positive' : 'neutral',
      hint: paused ? __('Review the pause before resuming checks.', 'webcare-pro-security')
        : monitoring && firewall !== unknown ? __('Watches traffic without blocking it.', 'webcare-pro-security')
        : __('Choose how to handle suspicious visits.', 'webcare-pro-security'),
      link: buildAdminUrl('webcare-pro-firewall', 'rules') },
    { icon: KeyRound, label: __('Two-step sign-in', 'webcare-pro-security'),
      tone: twoFactor ? 'positive' : 'neutral',
      hint: twoFactor ? __('Manage your sign-in and recovery codes.', 'webcare-pro-security')
        : __('Add a second check to your login.', 'webcare-pro-security'),
      state: twoFactor === true ? __('Enabled', 'webcare-pro-security') : twoFactor === false ? __('Off', 'webcare-pro-security') : unknown,
      link: buildAdminUrl('webcare-pro-login', '2fa') },
    { icon: Lock, label: __('Privacy', 'webcare-pro-security'), tone: local ? 'positive' : 'neutral',
      hint: local ? __('Optional connections are off.', 'webcare-pro-security') : __('Manage what this plugin can share.', 'webcare-pro-security'),
      state: local === true ? __('Strict Local Mode', 'webcare-pro-security')
        : local === false ? __('Selective connections', 'webcare-pro-security') : unknown,
      link: buildAdminUrl('webcare-pro-settings', 'privacy') },
    { icon: Boxes, label: __('Plugin and theme risks', 'webcare-pro-security'), link: risks,
      tone: current ? 'info' : 'attention',
      state: current ? __('List up to date', 'webcare-pro-security') : advisory?.has_snapshot && advisory.stale
        ? __('Out of date', 'webcare-pro-security') : __('Check coverage', 'webcare-pro-security'),
      hint: current ? __('See which plugins and themes are covered.', 'webcare-pro-security')
        : __('The local list may be missing recent risks.', 'webcare-pro-security') },
  ];
  const tasks = [
    {icon: HardDrive, label: __('Back up my database', 'webcare-pro-security'), link: backupPage},
    {icon: CalendarClock, label: __('Schedule a scan', 'webcare-pro-security'), link: buildAdminUrl('webcare-pro-settings','schedules')},
    {icon: RotateCcw, label: __('Undo a change', 'webcare-pro-security'), link: buildAdminUrl('webcare-pro-backups','rollback')},
    {icon: LifeBuoy, label: __('Fix a site problem', 'webcare-pro-security'), link: buildAdminUrl('webcare-pro-settings','doctor')},
  ];
  const backupLabels: Record<string, string> = {
    completed: __('Backup finished', 'webcare-pro-security'), cancelled: __('Backup cancelled', 'webcare-pro-security'),
    failed: __('Backup interrupted', 'webcare-pro-security'), running: __('Backup in progress', 'webcare-pro-security'),
    none: __('No recent backup recorded', 'webcare-pro-security'),
  };
  const backup = data?.backup;
  const storage = data?.storage_health;
  const edge = data?.cloudflare;
  const activity = buildAdminUrl('webcare-pro-logs','activity');
  const Icon = next.warning || failed ? CircleAlert : data?.scan?.is_running ? Clock : next.scan && last?.has_scan ? ShieldCheck : FileSearch;
  const scope = data?.scan.is_running ? data.scan : last?.has_scan ? last : null;
  const showScope = scope && !storage?.degraded && storage?.vault_writable !== false && !data?.containment && !paused && !backup?.is_running && !['failed','unavailable'].includes(backup?.status || '');
  const count = scope?.scanned_files;
  const total = scope?.total_files;

  return (
    <div className="webcare-overview">
      <div className="webcare-overview-heading">
        <strong>{__('Site overview', 'webcare-pro-security')}</strong>
        <div>
          {checked && <span><span className="webcare-last-checked">{__('Last checked', 'webcare-pro-security')} </span><time dateTime={checked.toISOString()}>{checked.toLocaleString(undefined, {month:'short', day:'numeric', hour:'numeric', minute:'2-digit'})}</time></span>}
          <button type="button" className="webcare-owner-button" disabled={checking} onClick={refresh}>
            <RefreshCw size={14} aria-hidden="true" />{__('Refresh status', 'webcare-pro-security')}
          </button>
        </div>
      </div>

      {failed && data && <p className="webcare-overview-notice" role="status">
        {__('Status unavailable. Showing the last confirmed information. Refresh before acting.', 'webcare-pro-security')}
      </p>}
      <section className={`webcare-overview-next${next.warning || failed ? ' needs-review' : ''}`}>
        <CoastalScene />
        <div className="webcare-overview-message">
          <span className="webcare-overview-eyebrow"><Icon size={18} aria-hidden="true"/>
            {showScope ? scanScope(scope) : __('Next step', 'webcare-pro-security')}
          </span>
          <h1 aria-live="polite">{failed && !data ? __('Status unavailable', 'webcare-pro-security') : next.title}</h1>
          {next.reason && <p><bdi>{next.reason}</bdi></p>}
          {showScope && typeof count === 'number' && !!total && count >= 0 && count <= total && (
            <div className="webcare-overview-coverage">
              <progress value={count} max={total} aria-label={__('Files processed', 'webcare-pro-security')}/>
              <span dir="auto">
                {/* translators: 1: files checked, 2: total files in this scan. */}
                {sprintf(__('%1$s of %2$s files checked', 'webcare-pro-security'), count.toLocaleString(), total.toLocaleString())}
              </span>
            </div>
          )}
          <div className="webcare-overview-actions">
            {data && !data.scan.is_running && !failed && !backup?.is_running && next.scan && <ScanChooser primary />}
            {next.url && !(next.scan && next.url === setup) && <a className={next.scan || failed ? 'webcare-overview-link' : 'webcare-btn webcare-btn-primary'} href={next.url}>
              {next.label}<ArrowRight size={16} aria-hidden="true"/>
            </a>}
            {next.action && !failed && <button type="button" className="webcare-btn webcare-btn-primary" disabled={checking}
              onClick={next.action === 'rescue' ? onOpenRescueModal : refresh}>{next.label}</button>}
            {data && !data.scan.is_running && !failed && !backup?.is_running && !next.scan && <ScanChooser primary={false} />}
          </div>
        </div>
      </section>

      <div className="webcare-overview-columns">
        <section className="webcare-protections">
          <h2>{__('Your protections', 'webcare-pro-security')}</h2>
          {cards.map(card => <a key={card.link} href={card.link} className="webcare-overview-work">
            <span className="webcare-overview-icon"><card.icon size={20} aria-hidden="true"/></span>
            <span>{card.label}<small>{card.hint}</small></span>
            <span className="webcare-badge-pill" data-status={card.tone}>{card.state}</span>
            <ChevronRight size={16} aria-hidden="true"/>
          </a>)}
        </section>
        <section className="webcare-overview-shortcuts">
          <h2>{__('Quick actions', 'webcare-pro-security')}</h2>
          <div>{tasks.map(task => <a key={task.link} href={task.link}>
            <span className="webcare-overview-icon"><task.icon size={22} aria-hidden="true"/></span>
            {task.label}
          </a>)}</div>
        </section>
      </div>
      <section className="webcare-overview-recent">
          <div className="webcare-overview-heading">
            <h2>{__('Recent activity', 'webcare-pro-security')}</h2>
            <a href={activity}>{__('View activity', 'webcare-pro-security')}</a>
          </div>
          <a href={reportLink(last?.id)} className="webcare-overview-work">
            <FileSearch size={18} aria-hidden="true"/>
            <span>{last?.has_scan ? scanScope(last) : __('Scan history', 'webcare-pro-security')}
              <small>{last?.has_scan
                ? <><bdi>{last.completed_at || last.created_at || unknown}</bdi> · {last.coverage_complete ? __('Coverage complete', 'webcare-pro-security') : __('Review coverage', 'webcare-pro-security')}</>
                : last?.available && last.has_scan === false ? __('No scans recorded', 'webcare-pro-security') : unknown}</small>
            </span><ArrowRight size={16} aria-hidden="true"/>
          </a>
          <a href={backupPage} className="webcare-overview-work">
            <HardDrive size={18} aria-hidden="true"/>
            <span>{__('Database backup', 'webcare-pro-security')}
              <small>{backupLabels[backup?.status ?? ''] || unknown}
                {!!backup?.session?.state?.stop_time && <> · {localDate(backup.session.state.stop_time)}</>}
              </small>
            </span><ArrowRight size={16} aria-hidden="true"/>
          </a>
      </section>

      <details className="webcare-overview-details">
        <summary>{__('Technical details and scheduled checks', 'webcare-pro-security')}</summary>
        <dl>
          <div><dt>{__('Early firewall on this request', 'webcare-pro-security')}</dt>
            <dd>{protection?.preload_active ? __('Loaded', 'webcare-pro-security') : __('Not confirmed', 'webcare-pro-security')}</dd></div>
          <div><dt>{__('Local state storage', 'webcare-pro-security')}</dt>
            <dd>{storage?.vault_writable === true ? __('Writable', 'webcare-pro-security') : unknown}</dd></div>
          <div><dt>{__('Your remaining recovery codes', 'webcare-pro-security')}</dt>
            <dd>{data?.account?.recovery_codes_remaining ?? unknown}</dd></div>
          <div><dt><a href={buildAdminUrl('webcare-pro-settings','schedules')}>{__('Next scheduled scan', 'webcare-pro-security')}</a></dt>
            <dd>{data?.schedule?.enabled === false ? __('Off', 'webcare-pro-security') : localDate(data?.schedule?.next_run)}</dd></div>
          <div><dt><a href={buildAdminUrl('webcare-pro-firewall','cloudflare')}>{__('Cloudflare connection', 'webcare-pro-security')}</a></dt>
            <dd>{edge?.status === 'disconnected' ? __('Not configured', 'webcare-pro-security')
              : edge?.status === 'pending' ? __('Pending verification', 'webcare-pro-security')
              : edge?.status === 'applied' && edge.confirmed_at ? <>{__('Last confirmed', 'webcare-pro-security')} {localDate(edge.confirmed_at)}</>
              : edge?.status === 'connected' ? __('Configured, enforcement unconfirmed', 'webcare-pro-security') : unknown}</dd></div>
        </dl>
        <button type="button" ref={plannerButton} className="webcare-owner-button" aria-expanded={planner}
          onClick={() => setPlanner(!planner)}>{__('Preview Cloudflare rules locally', 'webcare-pro-security')}</button>
        {planner && <Suspense fallback={<p role="status">{__('Loading local preview…', 'webcare-pro-security')}</p>}>
          <Planner onClose={() => { setPlanner(false); plannerButton.current?.focus(); }}/>
        </Suspense>}
        <AdvisoryHealth advisory={advisory}/>
      </details>
      <footer className="webcare-overview-heading">
        <a href={setup} className="webcare-overview-link"><ShieldCheck size={16} aria-hidden="true"/>
          {__('Quick setup', 'webcare-pro-security')}</a>
        <a href={buildAdminUrl('webcare-pro-settings','support')}>{__('Get help from Mir Alamin (WebCare Pro)', 'webcare-pro-security')}</a>
      </footer>
    </div>
  );
}
