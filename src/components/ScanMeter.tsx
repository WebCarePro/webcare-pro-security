import { __ } from '@wordpress/i18n';

export function ScanMeter({ percent, stale = false }: { percent: number; stale?: boolean }) {
  const value = Math.min(100, Math.max(0, Math.round(percent)));
  return (
    <div className={`webcare-scan-meter${stale ? ' is-stale' : ''}`} role="progressbar"
      aria-label={stale ? __('Last confirmed scan progress', 'webcare-pro-security') : __('Scan progress', 'webcare-pro-security')}
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
      <span style={{width: `${value}%`}} />
    </div>
  );
}
