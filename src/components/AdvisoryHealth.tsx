import { __ } from '@wordpress/i18n';
import type { SiteStatus } from '../hooks/useSiteStatus';

export function localDate(seconds?: number) {
  if (!Number.isSafeInteger(seconds) || !seconds || seconds < 0) return __('Unknown', 'webcare-pro-security');
  const stamp = new Date(seconds * 1000);
  if (!Number.isFinite(stamp.getTime())) return __('Unknown', 'webcare-pro-security');
  return <time dateTime={stamp.toISOString()}>{stamp.toLocaleString()}</time>;
}

export function AdvisoryHealth({ advisory }: { advisory?: SiteStatus['advisory'] }) {
  const verified = advisory?.verified_signature === true;
  const fresh = verified && advisory?.coverage_status === 'verified' && advisory?.stale === false && Number(advisory.entry_count) > 0;
  const source = Array.isArray(advisory?.sources)
    ? advisory.sources.filter(item => typeof item === 'string').join(', ') : '';
  const unknown = __('Unknown', 'webcare-pro-security');
  const age = advisory?.age_seconds;
  const origin = advisory?.source === 'bundled_seed' ? __('Bundled with the plugin', 'webcare-pro-security')
    : advisory?.source === 'advisory_snapshot_store' ? __('Imported snapshot', 'webcare-pro-security')
    : advisory?.source === 'vault_live' ? __('Downloaded snapshot', 'webcare-pro-security') : unknown;
  return (
    <section className="webcare-advisory-health">
      <h3>{__('Local advisory snapshot', 'webcare-pro-security')}</h3>
      <p>{fresh
        ? __('The signature and date checks passed. Coverage depends on which components appear in the snapshot.', 'webcare-pro-security')
        : __('Coverage is limited. An old, missing or unverified snapshot may miss known risks.', 'webcare-pro-security')}</p>
      <dl>
        <div><dt>{__('Source', 'webcare-pro-security')}</dt><dd>{origin}{source && <> · {source}</>}</dd></div>
        <div><dt>{__('Coverage', 'webcare-pro-security')}</dt><dd>{fresh ? __('Current snapshot', 'webcare-pro-security')
          : advisory?.coverage_status === 'stale' ? __('Older than seven days', 'webcare-pro-security')
          : __('Unconfirmed', 'webcare-pro-security')}</dd></div>
        <div><dt>{__('Generation', 'webcare-pro-security')}</dt><dd>{advisory?.snapshot_version || unknown}</dd></div>
        <div><dt>{__('Generated', 'webcare-pro-security')}</dt><dd>{localDate(advisory?.generated_at)}</dd></div>
        <div><dt>{__('Age in days', 'webcare-pro-security')}</dt><dd>{typeof age === 'number' && Number.isSafeInteger(age) && age >= 0 ? Math.floor(age / 86400) : unknown}</dd></div>
        <div><dt>{__('Last successful import', 'webcare-pro-security')}</dt><dd>{advisory?.imported_at === 0 ? __('None recorded', 'webcare-pro-security') : localDate(advisory?.imported_at)}
          {advisory?.imported_version && advisory.imported_version !== advisory.snapshot_version && <> · {advisory.imported_version}</>}
        </dd></div>
        <div><dt>{__('Signature', 'webcare-pro-security')}</dt><dd>{verified ? __('Verified', 'webcare-pro-security') : __('Unconfirmed', 'webcare-pro-security')}</dd></div>
        <div><dt>{__('Advisory records', 'webcare-pro-security')}</dt><dd>{advisory?.entry_count ?? unknown}
          {typeof advisory?.withdrawn_count === 'number' && advisory.withdrawn_count > 0 && <> · {__('Withdrawn', 'webcare-pro-security')} {advisory.withdrawn_count}</>}
        </dd></div>
      </dl>
    </section>
  );
}
