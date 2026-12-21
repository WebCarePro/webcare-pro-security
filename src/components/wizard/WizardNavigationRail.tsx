import { __ } from '@wordpress/i18n';
import { Check } from 'lucide-react';
import { wizardSteps, type WizardMode, type WizardStep } from '../../utils/wizardRoute';

const names: Record<WizardStep, string> = {
  site: __('Check this site', 'webcare-pro-security'),
  protection: __('Choose protection', 'webcare-pro-security'),
  finish: __('Review and start', 'webcare-pro-security'),
  server: __('Server and hosting', 'webcare-pro-security'),
  learning: __('Traffic learning', 'webcare-pro-security'),
  connections: __('Privacy and connections', 'webcare-pro-security'),
  accounts: __('Login and scans', 'webcare-pro-security'),
  recovery: __('Recovery access', 'webcare-pro-security'),
  firewall: __('Firewall', 'webcare-pro-security'),
  commerce: __('Store protection', 'webcare-pro-security'),
  privacy: __('Privacy choices', 'webcare-pro-security'),
  callbacks: __('Callbacks and crawlers', 'webcare-pro-security'),
  edge: __('Cloudflare', 'webcare-pro-security'),
  login: __('Login and passkeys', 'webcare-pro-security'),
  headers: __('Server headers', 'webcare-pro-security'),
  scanner: __('Scan settings', 'webcare-pro-security'),
  alerts: __('Schedule and connections', 'webcare-pro-security'),
};

interface Props {
  mode: WizardMode;
  currentStep: number;
  configuredSteps: Set<number>;
  visited: Set<number>;
  edited: Set<number>;
  failed: number | null;
  saving: boolean;
  onSelectStep: (step: number) => void;
}

export function WizardNavigationRail({mode, currentStep, onSelectStep, configuredSteps, visited, edited, failed, saving}: Props) {
  const steps = wizardSteps[mode];
  return <nav className="webcare-setup-steps" aria-label={__('Setup steps', 'webcare-pro-security')}>
    <strong aria-live="polite">{__('Step', 'webcare-pro-security')} {currentStep} {__('of', 'webcare-pro-security')} {steps.length}</strong>
    <ol>
      {steps.map((key, index) => {
        const n = index + 1;
        const current = n === currentStep;
        const saved = configuredSteps.has(n) && !edited.has(n);
        const state = current && saving ? __('Saving…', 'webcare-pro-security')
          : failed === n ? __('Save failed', 'webcare-pro-security')
          : edited.has(n) ? __('Edited', 'webcare-pro-security')
          : saved ? __('Saved', 'webcare-pro-security')
          : current || visited.has(n) ? __('Visited', 'webcare-pro-security')
          : n < currentStep ? __('Skipped', 'webcare-pro-security') : '';
        return <li key={key}>
          <button type="button" aria-current={current ? 'step' : undefined} disabled={saving} onClick={() => onSelectStep(n)}>
            <span>{saved && failed !== n ? <Check size={15} /> : n}</span>
            <span>{names[key]}{state && <small>{state}</small>}</span>
          </button>
        </li>;
      })}
    </ol>
  </nav>;
}
