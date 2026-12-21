import { __ } from '@wordpress/i18n';
import { scanOutcome } from '../scanProgress';

const labels = {
  clear: __('No open findings in the selected scope', 'webcare-pro-security'),
  review: __('Review findings', 'webcare-pro-security'),
  partial: __('Limited coverage', 'webcare-pro-security'),
  stopped: __('Scan stopped', 'webcare-pro-security'),
  unknown: __('Coverage unknown', 'webcare-pro-security'),
  running: __('Scan in progress', 'webcare-pro-security'),
};

const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value.toLocaleString() : '—';

export function RunStatus({ scan, detail }: { scan: any; detail?: any }) {
  const { state, unchecked } = scanOutcome(scan, detail);
  return <div className="webcare-run-status">
    <strong className={`webcare-badge-pill webcare-run-${state}`}>{labels[state]}</strong>
    <span>{number(scan.scanned_files)} / {number(scan.total_files)} {__('files processed', 'webcare-pro-security')}</span>
    {unchecked !== null && unchecked > 0 && <span>{number(unchecked)} {__('unchecked', 'webcare-pro-security')}</span>}
  </div>;
}
