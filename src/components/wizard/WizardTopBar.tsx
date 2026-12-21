import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { type WizardMode } from '../../utils/wizardRoute';
import { OwnerNavigation } from '../OwnerNavigation';

interface WizardTopBarProps {
  mode: WizardMode;
  onToggleMode: (mode: WizardMode) => void;
  themeMode: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenBlueprint: () => void;
}

export function WizardTopBar({mode,onToggleMode,themeMode,onToggleTheme,onOpenBlueprint}: WizardTopBarProps) {
  const [customize,setCustomize] = useState(false);
  const modes = {
    calm: __('Guided · 3 steps', 'webcare-pro-security'),
    express: __('Express · 6 steps', 'webcare-pro-security'),
    developer: __('Developer · 14 steps', 'webcare-pro-security'),
  };
  return <>
    <OwnerNavigation dark={themeMode === 'dark'} toggleTheme={onToggleTheme} />
    <section className="webcare-owner-links" aria-label={__('Setup options', 'webcare-pro-security')}>
      <strong>{modes[mode]}</strong>
      <button type="button" className="webcare-owner-button" aria-expanded={customize}
        aria-controls="webcare-setup-modes" onClick={() => setCustomize(!customize)}>
        {__('Customize setup', 'webcare-pro-security')}
      </button>
      <div className="webcare-owner-links" id="webcare-setup-modes" hidden={!customize}>
        {(Object.keys(modes) as WizardMode[]).map(option =>
          <button type="button" className="webcare-owner-button" key={option} aria-pressed={mode===option}
            onClick={() => {onToggleMode(option);setCustomize(false);}}>{modes[option]}</button>
        )}
        <button type="button" className="webcare-owner-button" onClick={onOpenBlueprint}>
          {__('Import or export settings', 'webcare-pro-security')}
        </button>
      </div>
    </section>
  </>;
}
