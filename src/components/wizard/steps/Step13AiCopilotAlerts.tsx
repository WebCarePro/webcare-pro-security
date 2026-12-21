import { __ } from '@wordpress/i18n';
import { buildAdminUrl } from '../../../utils/routeRegistry';

interface Props {
  local?: boolean;
  onReviewPrivacy: () => void;
  scanSchedule: string;
  setScanSchedule: (value: string) => void;
}

export function Step13AiCopilotAlerts({ local, onReviewPrivacy, scanSchedule, setScanSchedule }: Props) {
  return <section className="webcare-profile webcare-setup-schedule">
    <h3>{__('Local scan schedule', 'webcare-pro-security')}</h3>
    <p id="webcare-schedule-note">{__('WordPress runs scheduled tasks when traffic or a server scheduler triggers them. Busy or quiet sites may start later than planned.', 'webcare-pro-security')}</p>
    <label htmlFor="webcare-setup-frequency">{__('When should scans run?', 'webcare-pro-security')}</label>
    <select id="webcare-setup-frequency" className="webcare-input" value={scanSchedule}
      aria-describedby="webcare-schedule-note" onChange={event => setScanSchedule(event.target.value)}>
      <option value="manual">{__('Only when I start a scan', 'webcare-pro-security')}</option>
      <option value="weekly">{__('Weekly', 'webcare-pro-security')}</option>
      <option value="daily">{__('Daily', 'webcare-pro-security')}</option>
      <option value="twicedaily">{__('Twice a day', 'webcare-pro-security')}</option>
      <option value="hourly">{__('Hourly', 'webcare-pro-security')}</option>
    </select>
    <details>
      <summary>{__('Optional email, webhooks and AI', 'webcare-pro-security')}</summary>
      <p>{local === true
        ? __('Strict Local Mode blocks email, webhooks and AI requests from WebCare Pro.', 'webcare-pro-security')
        : local === false ? __('Each service requires its own privacy permission.', 'webcare-pro-security')
          : __('Review saved privacy choices before connecting a service.', 'webcare-pro-security')}</p>
      <button type="button" className="webcare-btn webcare-btn-secondary" onClick={onReviewPrivacy}>
        {__('Review Privacy', 'webcare-pro-security')}
      </button>
      <p>{__('Setup leaves existing connections and notification choices unchanged. These settings open in a new tab.', 'webcare-pro-security')}</p>
      <ul>
        <li><a target="_blank" rel="noopener noreferrer" href={buildAdminUrl('webcare-pro-settings','alerts')}>{__('Choose events and notification channels', 'webcare-pro-security')}</a></li>
        <li><a target="_blank" rel="noopener noreferrer" href={buildAdminUrl('webcare-pro-settings','email')}>{__('Set email recipients', 'webcare-pro-security')}</a></li>
        <li><a target="_blank" rel="noopener noreferrer" href={buildAdminUrl('webcare-pro-settings','webhooks')}>{__('Manage webhook destinations', 'webcare-pro-security')}</a></li>
        <li><a target="_blank" rel="noopener noreferrer" href={buildAdminUrl('webcare-pro-settings','ai')}>{__('Configure the AI assistant', 'webcare-pro-security')}</a></li>
      </ul>
    </details>
  </section>;
}
