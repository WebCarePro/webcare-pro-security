import type * as React from 'react';
import { __ } from '@wordpress/i18n';
import { DeveloperDeepDive } from '../DeveloperDeepDive';

interface Step14Props {
  archetype: string;
  connectionSaved: boolean;
  connectionSelected: boolean;
  verification: {status: 'verified' | 'blocked' | 'failed' | 'unknown'; time?: string};
  isPreloadActive: boolean;
  local: boolean | undefined;
  schedule: string;
  scope: 'plugins_themes' | 'full';
  onScope: (value: 'plugins_themes' | 'full') => void;
  saved: boolean;
  governanceSettings: {
    logRetentionDays: number;
    deleteDataOnUninstall: boolean;
    dropTablesOnUninstall: boolean;
  };
  setGovernanceSettings: React.Dispatch<React.SetStateAction<any>>;
}

export function Step14LedgerLaunch({
  archetype, connectionSaved, connectionSelected, verification, isPreloadActive, local, schedule,
  scope, onScope, saved, governanceSettings, setGovernanceSettings,
}: Step14Props) {
  return <div className="webcare-wizard-step-container">
    <h2>{__('Review your choices', 'webcare-pro-security')}</h2>
    <p>{__('Saving applies the selected protection settings. A scan reviews files and records findings. Review any proposed repair separately.', 'webcare-pro-security')}</p>
    <dl className="webcare-setup-review">
      <div><dt>{__('Site profile', 'webcare-pro-security')}</dt>
        <dd>{archetype} · {saved ? __('Saved', 'webcare-pro-security') : __('Selected', 'webcare-pro-security')}</dd></div>
      <div><dt>{__('Privacy', 'webcare-pro-security')}</dt>
        <dd>{local === true ? __('Strict Local Mode', 'webcare-pro-security') : local === false ? __('Individual service choices', 'webcare-pro-security') : __('Not checked', 'webcare-pro-security')}</dd></div>
      <div><dt>{__('Early firewall', 'webcare-pro-security')}</dt>
        <dd>{isPreloadActive ? __('Reported active', 'webcare-pro-security') : __('Not confirmed', 'webcare-pro-security')}</dd></div>
      <div><dt>Cloudflare</dt>
        <dd>{connectionSaved ? __('Token saved', 'webcare-pro-security') : __('Optional', 'webcare-pro-security')}
          {connectionSelected && <> · {__('Connection edits unsaved', 'webcare-pro-security')}</>}
          {' · '}{verification.status === 'verified' ? __('Zone verified', 'webcare-pro-security')
            : verification.status === 'blocked' ? __('Verification blocked by privacy settings. Continue locally or review privacy choices.', 'webcare-pro-security')
            : verification.status === 'failed' ? __('Verification needs attention', 'webcare-pro-security')
            : __('Not checked', 'webcare-pro-security')} {verification.time}</dd></div>
      <div><dt>{__('Scheduled checks', 'webcare-pro-security')}</dt><dd>{schedule}</dd></div>
    </dl>
    <label>{__('First scan', 'webcare-pro-security')}
      <select className="webcare-input" value={scope} onChange={e => onScope(e.target.value === 'full' ? 'full' : 'plugins_themes')}>
        <option value="plugins_themes">{__('Quick scan of plugins and themes', 'webcare-pro-security')}</option>
        <option value="full">{__('Full website scan', 'webcare-pro-security')}</option>
      </select>
    </label>
    <p>{__('You can follow progress in Scanner and return to Activity for the report. No external connection is required.', 'webcare-pro-security')}</p>
    <DeveloperDeepDive title={__('Retention and removal', 'webcare-pro-security')} badge="Settings">
      <label>{__('Activity log retention in days', 'webcare-pro-security')}
        <select className="webcare-input" value={governanceSettings.logRetentionDays}
          onChange={e => setGovernanceSettings((prev: any) => ({...prev, logRetentionDays: Number(e.target.value)}))}>
          {[14,30,60,90,180,365].map(n => <option key={n}>{n}</option>)}
        </select>
      </label>
      <p>{__('These choices apply only when you uninstall WebCare Pro. Removing data cannot be undone.', 'webcare-pro-security')}</p>
      <label><input type="checkbox" checked={governanceSettings.deleteDataOnUninstall}
        onChange={e => setGovernanceSettings((prev: any) => ({...prev, deleteDataOnUninstall: e.target.checked}))}/>
        {__('Remove plugin data on uninstall', 'webcare-pro-security')}</label>
      <label><input type="checkbox" checked={governanceSettings.dropTablesOnUninstall}
        onChange={e => setGovernanceSettings((prev: any) => ({...prev, dropTablesOnUninstall: e.target.checked}))}/>
        {__('Remove WebCare Pro tables on uninstall', 'webcare-pro-security')}</label>
    </DeveloperDeepDive>
  </div>;
}
