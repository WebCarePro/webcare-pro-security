import { useEffect, useId, useMemo, useRef, useState } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import { ArrowUpRight, Search, X } from 'lucide-react';
import { useDialogFocus } from '../hooks/useDialogFocus';
import { getRecentNavItems, recordRecentNav, searchNavigation, type NavigationItem } from '../utils/navigationCatalog';
import { navigateToRoute, PILLARS } from '../utils/routeRegistry';
import { useWorkspaceMode } from '../hooks/useWorkspaceMode';
import { routeLabel } from '../utils/routeLabels';

// Keep direct links and exact search matches intact in either view.
const everyday = [
  'webcare-pro-scanner/malware/issues',
  'webcare-pro-logs/scans',
  'webcare-pro-backups/database',
  'webcare-pro-login/2fa',
  'webcare-pro-settings/doctor/health',
  'webcare-pro-backups/rollback',
];

function ownerOrder(item: NavigationItem) {
  const priority = everyday.indexOf(item.id);
  if (priority >= 0) return priority;
  return everyday.length + Number(item.isAdvanced);
}

export function ToolSearch({ browse, close, PageIcon }: {
  browse: boolean;
  close: () => void;
  PageIcon: React.ComponentType<{page: string}>;
}) {
  const {isSimpleMode} = useWorkspaceMode();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState('');
  const [recent] = useState(getRecentNavItems);
  const [index, setIndex] = useState(0);
  const panel = useDialogFocus(true, close);
  const results = useRef<HTMLDivElement>(null);
  const id = useId();
  const items = useMemo(() => {
    const found = searchNavigation(query,filter);
    if (query.trim()) return found;
    if (isSimpleMode) found.sort((a,b) => ownerOrder(a) - ownerOrder(b));
    if (filter || browse) return found;
    const recentIds = new Set(recent.map(item => item.id));
    return [...recent,...found.filter(item => !recentIds.has(item.id))];
  }, [query,filter,browse,recent,isSimpleMode]);

  const show = (item: NavigationItem) => {
    recordRecentNav(item.id);
    close();
    navigateToRoute(item.page, item.tab, item.section, item.extra);
  };
  useEffect(() => {
    const active = results.current?.children[index];
    if (active instanceof HTMLElement) active.scrollIntoView({block:'nearest',inline:'nearest',behavior:'instant'});
  },[items,index]);
  const keys = (e: React.KeyboardEvent) => {
    if (e.nativeEvent.isComposing || !items.length || e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      setIndex(i => (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length);
    } else if (e.key === 'Enter' && items[index]) {
      e.preventDefault();
      show(items[index]);
    }
  };
  const title = browse ? __('Browse all tools', 'webcare-pro-security') : __('Search tools', 'webcare-pro-security');
  return <div className="webcare-search-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) close(); }}>
    <div ref={panel} className="webcare-tool-search" role="dialog" aria-modal="true" aria-labelledby={id} tabIndex={-1}>
      <header>
        <h2 id={id}>{title}</h2>
        <button className="webcare-owner-button" type="button" onClick={close} aria-label={__('Close search', 'webcare-pro-security')}><X size={18} aria-hidden="true"/></button>
      </header>
      <div className="webcare-search-controls">
        <label className="webcare-search-field">
          <Search size={18} aria-hidden="true" />
          <input type="search" data-initial-focus autoComplete="off" spellCheck={false}
            aria-label={__('Find a tool', 'webcare-pro-security')} value={query} maxLength={100}
            placeholder={__('Try “blocked login” or “scan history”', 'webcare-pro-security')}
            role={browse ? undefined : 'combobox'} aria-expanded={browse ? undefined : true}
            aria-controls={id+'-items'} aria-autocomplete={browse ? undefined : 'list'}
            aria-activedescendant={!browse && items[index] ? id+'-'+index : undefined}
            onChange={event => { setQuery(event.target.value); setIndex(0); }}
            onKeyDown={browse ? undefined : keys} />
        </label>
        {browse && <select className="webcare-input" aria-label={__('Filter tools by page', 'webcare-pro-security')} value={filter}
          onChange={event => {setFilter(event.target.value); setIndex(0);}}>
          <option value="">{__('All pages', 'webcare-pro-security')}</option>
          {PILLARS.map(page => <option key={page.id} value={page.id}>{routeLabel(page.menu_title)}</option>)}
        </select>}
      </div>
      <p role="status">
        {sprintf(
          /* translators: %d: number of matching tools. */
          _n('%d matching tool', '%d matching tools', items.length, 'webcare-pro-security'),items.length
        )} · {browse ? __('Select a link to open its page.', 'webcare-pro-security') : __('Use ↑ and ↓ to choose, Enter to open, Escape to close.', 'webcare-pro-security')}
      </p>
      {!items.length && <p>{__('Try a shorter search or a different page.', 'webcare-pro-security')}</p>}
      <div ref={results} className="webcare-tool-results" id={id+'-items'} role={browse ? 'navigation' : 'listbox'}
        aria-label={__('Matching tools', 'webcare-pro-security')} tabIndex={browse ? undefined : 0} onKeyDown={browse ? undefined : keys}>
        {items.map((item,i) => {
          const content = <>
            <PageIcon page={item.page} />
            <span className="webcare-tool-title"><strong>{item.title}</strong><small>{item.path}</small></span>
            {item.isAdvanced && <span className="webcare-badge-pill">{__('Developer', 'webcare-pro-security')}</span>}
            {!browse && !query && recent.includes(item) && <small>{__('Recent', 'webcare-pro-security')}</small>}
            <ArrowUpRight size={16} aria-hidden="true" />
          </>;
          return browse ? <a className="webcare-tool-choice" key={item.id} href={item.href}
            onClick={e => {
              if (e.button !== 0 || e.ctrlKey || e.shiftKey || e.altKey || e.metaKey) return;
              e.preventDefault();
              show(item);
            }}>{content}</a> :
            <div key={item.id} id={id+'-'+i} role="option" aria-selected={i === index}
              className="webcare-tool-choice" onMouseDown={e => e.preventDefault()} onClick={() => show(item)}>{content}</div>;
        })}
      </div>
    </div>
  </div>;
}
