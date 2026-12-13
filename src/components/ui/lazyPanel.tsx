import { lazy, Suspense, type ComponentType } from 'react';
import { __ } from '@wordpress/i18n';

function LoadError() {
  return (
    <div className="webcare-firewall-rule-card" role="alert">
      <p>{__('This panel could not load. Save any open changes before reloading.', 'webcare-pro-security')}</p>
      <button type="button" className="button" onClick={() => window.location.reload()}>
        {__('Reload page', 'webcare-pro-security')}
      </button>
    </div>
  );
}

// Declare once at module scope so re-renders preserve panel state.
export function lazyPanel<P extends object>(load: () => Promise<ComponentType<P>>) {
  const Panel: ComponentType<P> = lazy(async () => ({ default: await load().catch(() => LoadError) }));
  return function DeferredPanel(props: P) {
    return (
      <Suspense fallback={<div role="status">{__('Loading panel…', 'webcare-pro-security')}</div>}>
        <Panel {...props} />
      </Suspense>
    );
  };
}
