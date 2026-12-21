import { useEffect, useId, useRef, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import {
  Activity, ArrowRight, CircleHelp, LayoutDashboard, Menu, Moon, Radar, RotateCcw,
  Search, Settings, Shield, Sun, UserRound, X,
} from 'lucide-react';
import WebCareBrandLogo from './WebCareBrandLogo';
import { lazyPanel } from './ui/lazyPanel';
import { useWorkspaceMode } from '../hooks/useWorkspaceMode';
import { useWebCareRoute } from '../hooks/useWebCareRoute';
import { buildAdminUrl, navigateToRoute, PILLARS, parseCurrentRoute } from '../utils/routeRegistry';
import { routeLabel } from '../utils/routeLabels';

const Tools = lazyPanel(async () => (await import('./ToolSearch')).ToolSearch);
const icons: Record<string, typeof Shield> = {
  index: LayoutDashboard, scan: Radar, firewall: Shield, auth: UserRound,
  'waf-logs': Activity, vault: RotateCcw, settings: Settings,
};
interface Props {
  dark: boolean;
  toggleTheme: () => void;
  rescue?: () => void;
  guide?: () => void;
  locked?: boolean;
  backup?: {isRunning:boolean; tablesCompleted:number; totalTables:number; percent?:number} | null;
}

export function followLink(event: React.MouseEvent<HTMLAnchorElement>, page: string, tab = '', section = '') {
  if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  navigateToRoute(page,tab,section);
}

export function OwnerNavigation({ dark, toggleTheme, rescue, guide, locked, backup }: Props) {
  const route = useWebCareRoute();
  const {isSimpleMode, setMode} = useWorkspaceMode();
  const [search, setSearch] = useState<'search' | 'browse' | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [help, setHelp] = useState(false);
  const menu = useRef<HTMLButtonElement>(null);
  const helpButton = useRef<HTMLButtonElement>(null);
  const id = useId();
  useEffect(() => {
    const keyboard = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.repeat || document.querySelector('[aria-modal="true"], dialog[open]')) return;
      if (e.key === 'Escape') {
        if (help) { setHelp(false); helpButton.current?.focus(); }
        else if (expanded) { setExpanded(false); menu.current?.focus(); }
      }
      if (e.altKey || e.shiftKey || !(e.metaKey || e.ctrlKey) || e.key.toLowerCase() !== 'k') return;
      const target = e.target;
      if (target instanceof HTMLElement && (target.isContentEditable || target.closest('input,textarea,select,[role="textbox"]'))) return;
      e.preventDefault();
      setSearch('search');
    };
    window.addEventListener('keydown', keyboard);
    return () => window.removeEventListener('keydown', keyboard);
  },[help,expanded]);
  useEffect(() => {
    setExpanded(false);
    setHelp(false);
  },[route.page,route.tab,route.section]);
  const scan = route.page === 'webcare-pro-scanner';
  const recovery = route.page === 'webcare-pro-backups';
  return <>
    <header className="webcare-owner-navigation">
      <div className="webcare-owner-row">
        <a className="webcare-owner-brand" href={buildAdminUrl('webcare-pro-security')}
          onClick={event => followLink(event,'webcare-pro-security')}><WebCareBrandLogo size={30} /><span>WebCare Pro</span></a>
        <button type="button" className="webcare-owner-button webcare-owner-search" aria-haspopup="dialog"
          aria-keyshortcuts="Control+k Meta+k" onClick={() => setSearch('search')}>
          <Search size={16} aria-hidden="true"/> {__('Search', 'webcare-pro-security')}<kbd aria-hidden="true">Ctrl K</kbd>
        </button>
        <button ref={helpButton} type="button" className="webcare-owner-button" aria-expanded={help}
          aria-controls={id+'-help'} onClick={() => setHelp(!help)}>
          <CircleHelp size={16} aria-hidden="true"/> {__('Get help', 'webcare-pro-security')}
        </button>
        <button type="button" className="webcare-owner-button webcare-owner-menu" ref={menu} aria-expanded={expanded}
          aria-controls={id+'-pages'} onClick={() => setExpanded(!expanded)}>
          {expanded ? <X size={16} aria-hidden="true"/> : <Menu size={16} aria-hidden="true"/>}{__('Menu', 'webcare-pro-security')}
        </button>
        <div className="webcare-owner-options" data-expanded={expanded}>
          <button type="button" className="webcare-owner-button" aria-pressed={!isSimpleMode}
            onClick={() => setMode(isSimpleMode ? 'developer' : 'simple')}>
            {__('Developer mode', 'webcare-pro-security')} · {isSimpleMode ? __('Off', 'webcare-pro-security') : __('On', 'webcare-pro-security')}
          </button>
          <button type="button" className="webcare-owner-button" onClick={toggleTheme}
            aria-label={dark ? __('Switch to light mode', 'webcare-pro-security') : __('Switch to dark mode', 'webcare-pro-security')}>
            {dark ? <Sun size={16} aria-hidden="true"/> : <Moon size={16} aria-hidden="true"/>}
          </button>
        </div>
      </div>
      <nav id={id+'-help'} className="webcare-owner-links" aria-label={__('Help and recovery', 'webcare-pro-security')} hidden={!help}>
        <a href={buildAdminUrl('webcare-pro-settings','doctor')}>{__('Site Doctor', 'webcare-pro-security')}</a>
        <a href={buildAdminUrl('webcare-pro-settings','doctor','conflicts')}>{__('Plugin Conflict Checker', 'webcare-pro-security')}</a>
        <a href={buildAdminUrl('webcare-pro-backups','rollback')}>{__('Undo a change', 'webcare-pro-security')}</a>
        <a href={buildAdminUrl('webcare-pro-setup')}>{__('Quick Setup', 'webcare-pro-security')}</a>
        {rescue ? <button type="button" onClick={rescue}>{__('Something stopped working', 'webcare-pro-security')}</button>
          : <a href={buildAdminUrl('webcare-pro-security', '', '', { rescue: 1 })}>{__('Something stopped working', 'webcare-pro-security')}</a>}
        {guide && <button type="button" onClick={guide}>{__('Welcome guide', 'webcare-pro-security')}</button>}
        <a href={buildAdminUrl('webcare-pro-settings','lockdown')}>{__('Emergency lockdown', 'webcare-pro-security')}</a>
        <a href={buildAdminUrl('webcare-pro-settings','support')}>{__('Help from Mir', 'webcare-pro-security')}</a>
      </nav>
      <nav id={id+'-pages'} className="webcare-owner-pages" aria-label={__('WebCare Pro pages', 'webcare-pro-security')} data-expanded={expanded}>
        {PILLARS.filter(item => !item.hidden).map(page => {
          const Icon = icons[page.bundle] || Shield;
          return <a key={page.id} aria-current={page.id === route.page ? 'page' : undefined}
            href={buildAdminUrl(page.id)} onClick={event => followLink(event,page.id)}>
            <Icon size={16} aria-hidden="true" />{routeLabel(page.menu_title)}
          </a>;
        })}
        <button type="button" aria-haspopup="dialog" onClick={() => setSearch('browse')}>{__('Browse all', 'webcare-pro-security')}</button>
      </nav>
    </header>
    {locked && <a className="webcare-owner-button" href={buildAdminUrl('webcare-pro-settings','lockdown')}>{__('Lockdown active · Review', 'webcare-pro-security')}</a>}
    {backup?.isRunning && <a className="webcare-owner-button" href={buildAdminUrl('webcare-pro-backups','database')}>
      {__('Backup in progress', 'webcare-pro-security')}
      {backup.totalTables > 0 && <> · {backup.tablesCompleted}/{backup.totalTables}</>}
      {typeof backup.percent === 'number' && <> ({backup.percent}%)</>}
    </a>}
    {route.breadcrumbs.length > 1 && <nav aria-label={__('Breadcrumb', 'webcare-pro-security')} className="webcare-owner-trail">
      {route.breadcrumbs.map((crumb,i) => <span key={i}>
        {i > 0 && <ArrowRight size={12} aria-hidden="true"/>}
        {crumb.isCurrent ? <strong aria-current="page">{routeLabel(crumb.label)}</strong> :
          <a href={crumb.url} onClick={event => {
            const params = new URLSearchParams(crumb.url?.split('?')[1]);
            followLink(event,params.get('page') || route.page,params.get('tab') || '',params.get('subtab') || '');
          }}>{routeLabel(crumb.label)}</a>}
      </span>)}
    </nav>}
    {parseCurrentRoute().unavailable && <div className="webcare-card" role="status">
      {__('This view is unavailable.', 'webcare-pro-security')} <a href={buildAdminUrl(route.page)}>{__('Open the main page', 'webcare-pro-security')}</a>
    </div>}
    {(scan || recovery) && <nav className="webcare-owner-links" aria-label={scan
      ? __('Scan options', 'webcare-pro-security') : __('Recovery options', 'webcare-pro-security')}>
      {route.pillar?.tabs.filter(tab => !isSimpleMode || tab.mode === 'all' || tab.id === route.tab).map(tab =>
        <a key={tab.id} aria-current={tab.id === route.tab ? 'page' : undefined}
          href={buildAdminUrl(route.page, tab.id)} onClick={event=>followLink(event,route.page,tab.id)}>{routeLabel(tab.label)}</a>)}
      {scan && <a href={buildAdminUrl('webcare-pro-logs','scans')}>{__('Scan history', 'webcare-pro-security')}</a>}
    </nav>}
    {search && <Tools browse={search === 'browse'} close={() => setSearch(null)} />}
  </>;
}
