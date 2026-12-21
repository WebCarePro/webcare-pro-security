import { __ } from '@wordpress/i18n';
import {
  Activity, Bell, Bot, Calendar, ChevronRight, Clock, Cloud, Copy, Download, Gauge,
  LifeBuoy, Lock, Mail, MessageSquare, Shield, ShieldAlert, ShieldCheck, Sparkles,
  Stethoscope, Trash2, Workflow,
} from 'lucide-react';
import { buildAdminUrl, PILLAR_MAP } from '../utils/routeRegistry';
import { routeLabel } from '../utils/routeLabels';
import { followLink } from './OwnerNavigation';

const page = 'webcare-pro-settings';
const tabs = PILLAR_MAP[page].tabs;

const groups = [
  { tone: 'rose', title: __('Health & Rescue', 'webcare-pro-security'), ids: ['doctor', 'lockdown'] },
  { tone: 'sky', title: __('Alerts & Schedules', 'webcare-pro-security'), ids: ['schedules', 'cron', 'email', 'alerts', 'webhooks', 'threat_intel'] },
  { tone: 'violet', title: __('Hardening & AI', 'webcare-pro-security'), ids: ['headers', 'cloudflare', 'ai', 'mcp'] },
  { tone: 'amber', title: __('Logs & Activity', 'webcare-pro-security'), ids: ['activity_logs'] },
  { tone: 'teal', title: __('System & Maintenance', 'webcare-pro-security'), ids: ['privacy', 'performance', 'import-export', 'data', 'support'] },
];

const icons: Record<string, typeof Shield> = {
  doctor: Stethoscope, conflicts: Workflow, lockdown: ShieldAlert, schedules: Calendar, cron: Clock,
  email: Mail, alerts: Bell, webhooks: MessageSquare, threat_intel: Shield, headers: ShieldCheck,
  cloudflare: Cloud, ai: Sparkles, mcp: Bot, activity_logs: Activity, privacy: Lock,
  performance: Gauge, 'import-export': Download, data: Trash2, support: LifeBuoy,
};

interface Props {
  tab: string;
  section: string;
  simple: boolean;
  onCopy: () => void;
  copied: boolean;
}

export function SettingsIndex({ tab, section, simple, onCopy, copied }: Props) {
  const activeTab = tabs.find(item => item.id === tab);
  const activeGroup = groups.find(group => group.ids.includes(tab));
  const activeSection = activeTab?.sections?.find(item => item.id === section);

  return <nav className="webcare-settings-index" aria-label={__('Settings directory', 'webcare-pro-security')}>
    <div className="webcare-settings-groups">
      {groups.map(group => {
        const items = group.ids.flatMap(id => {
          const item = tabs.find(candidate => candidate.id === id);
          if (!item || (simple && item.mode === 'developer' && tab !== id)) return [];
          const conflict = id === 'doctor' ? item.sections?.find(child => child.id === 'conflicts') : undefined;
          const rows = [{ id, section: '', label: item.label, description: item.description }];
          if (conflict) rows.push({
            id, section: conflict.id, label: conflict.label,
            description: __('Check for overlapping protections and plugin conflicts.', 'webcare-pro-security'),
          });
          return rows;
        });
        if (!items.length) return null;
        return <section key={group.title} data-tone={group.tone} className={group === activeGroup ? 'is-active' : undefined}>
          <h2>{group.title}</h2>
          {items.map(item => {
            const active = tab === item.id && (tab !== 'doctor' || (section === 'conflicts') === !!item.section);
            const Icon = icons[item.section || item.id] || Shield;
            return <a key={item.id + '/' + item.section} href={buildAdminUrl(page, item.id, item.section)}
              aria-current={active ? 'page' : undefined}
              onClick={event => followLink(event, page, item.id, item.section)}>
              <span className="webcare-settings-tile-icon"><Icon size={17} aria-hidden="true" /></span>
              <span className="webcare-settings-tile-copy">
                <strong>{routeLabel(item.label)}</strong>
                {item.description && <small>{routeLabel(item.description)}</small>}
              </span>
              {active && <ChevronRight size={15} aria-hidden="true" />}
            </a>;
          })}
        </section>;
      })}
    </div>
    <div className="webcare-settings-directory-footer">
      <div className="webcare-settings-current">
        <span>{__('Active module', 'webcare-pro-security')}</span>
        {activeGroup && <span className="webcare-badge-pill">{activeGroup.title}</span>}
        {activeTab && <strong>{routeLabel(activeSection?.label || activeTab.label)}</strong>}
      </div>
      <div className="webcare-settings-banner-actions">
        <a className="webcare-btn webcare-btn-secondary" href={buildAdminUrl(page, 'cron')}
          onClick={event => followLink(event, page, 'cron')}>
          <Clock size={15} aria-hidden="true" />{__('Cron Manager', 'webcare-pro-security')}
        </a>
        <a className="webcare-btn webcare-btn-secondary" href={buildAdminUrl('webcare-pro-setup')}>{__('Quick Setup', 'webcare-pro-security')}</a>
        <button type="button" className="webcare-btn webcare-btn-secondary" onClick={onCopy}>
          <Copy size={14} aria-hidden="true" />{copied ? __('Link copied', 'webcare-pro-security') : __('Copy direct link', 'webcare-pro-security')}
        </button>
      </div>
    </div>
  </nav>;
}
