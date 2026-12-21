import { useEffect, useRef, useState } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Clock, RefreshCw, X } from 'lucide-react';
import { apiRequest, type RescuePause, type RescueStatus } from '../utils/api';
import { buildAdminUrl } from '../utils/routeRegistry';
import { useDialogFocus } from '../hooks/useDialogFocus';

interface Props {
  isOpen: boolean;
  onClose: () => void;
  onPauseChange: (pause: RescuePause) => void;
}

const tasks = {
  login: __('Signing in', 'webcare-pro-security'),
  checkout: __('Checkout or payment', 'webcare-pro-security'),
  editor: __('Editing or publishing', 'webcare-pro-security'),
  forms: __('Sending a form', 'webcare-pro-security'),
  other: __('Other request', 'webcare-pro-security'),
};
const decisions = {
  blocked: __('Blocked locally', 'webcare-pro-security'),
  challenged: __('Challenged locally', 'webcare-pro-security'),
  rate_limited: __('Rate limited locally', 'webcare-pro-security'),
};

export function RescueAssistantModal({ isOpen, onClose, onPauseChange }: Props) {
  const [snapshot, setSnapshot] = useState<RescueStatus | null>(null);
  const [readAt, setReadAt] = useState(0);
  const [seconds, setSeconds] = useState(0);
  const [task, setTask] = useState('');
  const [pending, setPending] = useState(false);
  const [changing, setChanging] = useState(false);
  const [stale, setStale] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [message, setMessage] = useState('');
  const [verified, setVerified] = useState<'yes' | 'no' | ''>('');
  const read = useRef<AbortController | null>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const review = useRef<HTMLButtonElement>(null);
  const receipt = useRef<HTMLDivElement>(null);
  const close = () => {
    if (changing) return;
    if (confirm) {
      setConfirm(false);
      requestAnimationFrame(() => review.current?.focus());
    } else onClose();
  };
  const panel = useDialogFocus(isOpen, close, changing);
  const readStatus = async () => {
    read.current?.abort();
    const controller = new AbortController();
    read.current = controller;
    setPending(true);
    setMessage('');
    try {
      const res = await apiRequest<RescueStatus>({ path: '/rescue/status?minutes=15', signal: controller.signal });
      if (controller.signal.aborted) return;
      const status = res?.pause_status;
      if (!res?.success || !Array.isArray(res.recent_blocks) || typeof status?.paused !== 'boolean' ||
          !Number.isInteger(status.seconds_remaining) || status.seconds_remaining < 0 ||
          (status.seconds_remaining > 0) !== status.paused) throw new Error();
      setSnapshot(res);
      setReadAt(Date.now());
      setSeconds(status.seconds_remaining);
      setStale(false);
      onPauseChange(status);
      return status;
    } catch {
      if (!controller.signal.aborted) setStale(true);
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  };

  useEffect(() => {
    if (!isOpen) return;
    setTask('');
    setConfirm(false);
    setVerified('');
    setSnapshot(null);
    setReadAt(0);
    setStale(false);
    void readStatus();
    return () => read.current?.abort();
  }, [isOpen]);

  useEffect(() => {
    if (confirm) cancel.current?.focus();
  }, [confirm]);
  useEffect(() => {
    if (message) receipt.current?.focus();
  }, [message]);
  useEffect(() => {
    if (!isOpen || !snapshot?.pause_status.paused || pending || changing || stale) return;
    const expires = readAt + snapshot.pause_status.seconds_remaining * 1000;
    let timer: ReturnType<typeof setTimeout>;
    const tick = () => {
      clearTimeout(timer);
      if (document.hidden) return;
      const left = Math.max(0, Math.ceil((expires - Date.now()) / 1000));
      setSeconds(left);
      if (left === 0) void readStatus();
      else timer = setTimeout(tick, 1000);
    };
    tick();
    document.addEventListener('visibilitychange', tick);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', tick);
    };
  }, [isOpen, readAt, snapshot, pending, changing, stale]);

  const change = async (pause: boolean) => {
    if (pending || changing || !snapshot || (pause && (!confirm || stale))) return;
    setChanging(true);
    setConfirm(false);
    setMessage('');
    setVerified('');
    let accepted = false;
    try {
      const res = await apiRequest<RescuePause>({ path: pause ? '/rescue/pause-15m' : '/rescue/resume', method: 'POST' });
      accepted = res?.success === true && res.paused === pause;
    } catch {
      // A lost acknowledgement can follow a committed change. Read once without replaying the write.
    }
    const current = await readStatus();
    setChanging(false);
    if (!accepted || current?.paused !== pause) {
      setMessage(__('Could not confirm the change. Refresh status before trying again.', 'webcare-pro-security'));
      return;
    }
    setMessage(pause ? __('Pause confirmed.', 'webcare-pro-security') : __('Pause ended.', 'webcare-pro-security'));
  };

  if (!isOpen) return null;
  const busy = pending || changing;
  const paused = snapshot?.pause_status.paused;
  const rows = snapshot?.recent_blocks.filter(row => !task || row.task === task) || [];
  return (
    <div className="webcare-rescue-backdrop" onClick={close}>
      <div className="webcare-rescue-dialog" role="dialog" ref={panel} tabIndex={-1} aria-modal="true"
        aria-labelledby="webcare-rescue-title" onClick={event => event.stopPropagation()}>
        <header>
          <h2 id="webcare-rescue-title">{__('Something stopped working', 'webcare-pro-security')}</h2>
          <button type="button" className="webcare-owner-button" onClick={close} disabled={changing}
            aria-label={__('Close troubleshooting', 'webcare-pro-security')}><X size={18} aria-hidden="true"/></button>
        </header>
        {confirm ? <section className="webcare-firewall-rule-card">
          <h3>{__('Pause strict checks across this site?', 'webcare-pro-security')}</h3>
          <p>{__('Safe Mode reduces local firewall blocking for everyone for 15 minutes. Other protections, plugins and edge rules may still block requests. No trusted exception will be added.', 'webcare-pro-security')}</p>
          <p>{__('Keep this window open. Repeat only a safe test in another window, then choose Resume now here. Avoid repeating a real payment.', 'webcare-pro-security')}</p>
          <div className="webcare-rescue-actions">
            <button type="button" className="webcare-owner-button" ref={cancel} onClick={close}>{__('Keep current settings', 'webcare-pro-security')}</button>
            <button type="button" className="webcare-owner-button" onClick={() => change(true)} disabled={busy || stale}>
              {__('Confirm 15-minute pause', 'webcare-pro-security')}
            </button>
          </div>
        </section> : <>
          <div className="webcare-rescue-actions">
            <button type="button" className="webcare-owner-button" disabled={busy} onClick={() => readStatus()}>
              <RefreshCw size={15} aria-hidden="true"/>{__('Refresh status', 'webcare-pro-security')}
            </button>
            {readAt > 0 && <span>{__('Last checked', 'webcare-pro-security')} <time dateTime={new Date(readAt).toISOString()}>{new Date(readAt).toLocaleTimeString()}</time></span>}
          </div>
          {busy && <p role="status">{__('Checking local status…', 'webcare-pro-security')}</p>}
          {stale && <p role="alert">{__('Current status unavailable. Any previous result below may be out of date.', 'webcare-pro-security')}</p>}
          {message && <div ref={receipt} tabIndex={-1} role="status">{message}</div>}
          {paused && <section className="webcare-firewall-rule-card">
            <h3><Clock aria-hidden="true" size={16}/> {__('Safe Mode', 'webcare-pro-security')}</h3>
            {!stale && seconds > 0 && <p>
              {sprintf(
                /* translators: %s is the remaining time in minutes and seconds. */
                __('Strict checks are paused across the site for up to %s.', 'webcare-pro-security'),
                String(Math.floor(seconds / 60)).padStart(2, '0') + ':' + String(seconds % 60).padStart(2, '0')
              )}
            </p>}
            <button className="webcare-owner-button" type="button" disabled={busy} onClick={() => change(false)}>{__('Resume now', 'webcare-pro-security')}</button>
            <p>{__('Did the task work in a safe test?', 'webcare-pro-security')}</p>
            <div className="webcare-rescue-actions">
              <button type="button" className="webcare-owner-button" aria-pressed={verified === 'yes'} onClick={() => setVerified('yes')}>{__('Yes', 'webcare-pro-security')}</button>
              <button type="button" className="webcare-owner-button" aria-pressed={verified === 'no'} onClick={() => setVerified('no')}>{__('No', 'webcare-pro-security')}</button>
              <span role="status">{!verified ? __('Awaiting verification', 'webcare-pro-security') : verified === 'yes'
                ? __('You reported that it worked. Resume now and compare the original event.', 'webcare-pro-security')
                : __('Resume now and check for overlapping protections.', 'webcare-pro-security')}</span>
            </div>
          </section>}
          <label>{__('Which task failed?', 'webcare-pro-security')}
            <select className="webcare-input" value={task} onChange={event => setTask(event.target.value)}>
              <option value="">{__('All recent tasks', 'webcare-pro-security')}</option>
              {Object.entries(tasks).map(([id,label]) => <option key={id} value={id}>{label}</option>)}
            </select>
          </label>
          <section>
            <h3>{__('Local firewall decisions in the last 15 minutes', 'webcare-pro-security')}</h3>
            <p>{__('This sample covers up to 12 recent events. A match is a clue. The application response and edge action are unknown here.', 'webcare-pro-security')}</p>
            {snapshot && rows.length === 0 && <p>{__('No matching events in this sample.', 'webcare-pro-security')}</p>}
            {rows.map((row, index) => <div className="webcare-firewall-rule-card" key={index}>
              <strong>{tasks[row.task]} · {decisions[row.action_taken]}</strong>
              <div>{row.occurred_at && <time dateTime={row.occurred_at}>{new Date(row.occurred_at).toLocaleString()}</time>} {row.request_method} {row.route_family?.toUpperCase()} {row.rule_id}</div>
            </div>)}
            <div className="webcare-rescue-actions">
              <a href={buildAdminUrl('webcare-pro-logs','firewall')}>{__('Review firewall activity', 'webcare-pro-security')}</a>
              <a href={buildAdminUrl('webcare-pro-settings','doctor','conflicts')}>{__('Plugin Conflict Checker', 'webcare-pro-security')}</a>
            </div>
          </section>
          {!paused && <section>
            <h3>{__('Safe Mode', 'webcare-pro-security')}</h3>
            {snapshot && !stale && <p>{__('No temporary pause is active.', 'webcare-pro-security')}</p>}
            <button ref={review} className="webcare-owner-button" type="button" onClick={() => setConfirm(true)} disabled={busy || !snapshot || stale}>
              {__('Review a 15-minute pause', 'webcare-pro-security')}
            </button>
          </section>}
        </>}
      </div>
    </div>
  );
}
