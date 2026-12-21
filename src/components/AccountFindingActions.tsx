import { __ } from '@wordpress/i18n';
import type { IssueData, UserRemediation } from '../App';

export function AccountFindingActions({ issue, choose }: {
  issue: IssueData;
  choose: (issue: IssueData, action: UserRemediation) => void;
}) {
  if (issue.status !== 'open' || issue.engine !== 'wordpress-users' || issue.is_current_user || (issue.user_id ?? 0) <= 1) return null;
  const button = 'webcare-btn webcare-btn-secondary';
  if (issue.type === 'user_missing_capabilities') return (
    <button className={button} type="button" onClick={() => choose(issue, 'assign_default_role')}>
      {__('Review Subscriber role', 'webcare-pro-security')}
    </button>
  );
  if (!['suspicious_user_capabilities', 'injected_user_capabilities'].includes(issue.type)) return null;
  return <>
    {!issue.is_admin && <button className={button} type="button" onClick={() => choose(issue, 'strip_capabilities')}>
      {__('Review direct permissions', 'webcare-pro-security')}
    </button>}
    {issue.type === 'injected_user_capabilities' && <details>
      <summary>{__('More account actions', 'webcare-pro-security')}</summary>
      <button className={button} type="button" onClick={() => choose(issue, 'delete_user')}>
        {__('Review account removal', 'webcare-pro-security')}
      </button>
    </details>}
  </>;
}
