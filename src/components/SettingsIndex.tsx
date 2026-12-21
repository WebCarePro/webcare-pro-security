import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { buildAdminUrl, PILLAR_MAP } from '../utils/routeRegistry';
import { routeLabel } from '../utils/routeLabels';
import { followLink } from './OwnerNavigation';

const page = 'webcare-pro-settings';
const tabs = PILLAR_MAP[page].tabs;
const groups = ['Troubleshooting','Notifications','Schedule','Privacy and connections','Advanced controls','Data'];

export function SettingsIndex({tab, section, simple}: {tab: string; section: string; simple: boolean}) {
  const [query,setQuery] = useState('');
  const term = query.normalize('NFKC').toLocaleLowerCase().trim();
  const rows = tabs.flatMap(item => {
    const choices = [item, ...(item.id === 'doctor' ? item.sections?.filter(child => child.id === 'conflicts') ?? [] : [])];
    return choices.map(choice => ({
      tab: item.id,
      section: choice === item ? '' : choice.id,
      title: routeLabel(choice.label),
      group: item.group,
      advanced: item.mode === 'developer',
      terms: (choice.search ?? []).join(' '),
    }));
  }).filter(item => term ? (item.title + ' ' + item.terms + ' ' + routeLabel(item.group || '')).toLocaleLowerCase().includes(term)
    : !simple || !item.advanced);
  return <nav className="webcare-settings-index" aria-label={__('Settings directory','webcare-pro-security')}>
    <div className="webcare-settings-tools">
      <label htmlFor="webcare-find-setting">{__('Find a setting','webcare-pro-security')}</label>
      <input id="webcare-find-setting" className="webcare-input" type="search" value={query}
        placeholder={__('Try “privacy” or “schedule”','webcare-pro-security')} maxLength={90}
        autoComplete="off" onChange={event=>setQuery(event.target.value)}/>
      <a href={buildAdminUrl('webcare-pro-setup')}>{__('Quick Setup','webcare-pro-security')}</a>
      <a href={buildAdminUrl('webcare-pro-logs','activity')}>{__('Admin activity','webcare-pro-security')}</a>
    </div>
    {!rows.length && <p role="status">{__('No matching settings. Try another word.', 'webcare-pro-security')}</p>}
    <div className="webcare-settings-groups">
      {groups.map(group => {
        const links = rows.filter(row => row.group === group);
        if (!links.length) return null;
        return <section key={group}><h2>{routeLabel(group)}</h2>
          {links.map(row => {
            const active = tab === row.tab && (tab !== 'doctor' || (section === 'conflicts') === (row.section === 'conflicts'));
            return <a key={row.title} href={buildAdminUrl(page,row.tab,row.section)}
              aria-current={active ? 'page' : undefined}
              onClick={event => {followLink(event,page,row.tab,row.section);setQuery('');}}>
              {row.title} {row.advanced && simple && <small>{__('Developer', 'webcare-pro-security')}</small>}
            </a>;
          })}
        </section>;
      })}
    </div>
  </nav>;
}
