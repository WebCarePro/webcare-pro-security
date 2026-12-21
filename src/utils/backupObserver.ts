interface ObserverClock {
  set: (callback: () => Promise<void>, delay: number) => number;
  clear: (id: number) => void;
}

/** Follow one durable job. A read must establish ownership before assisting an idle worker. */
export function observeBackup(
  request: (path: string, options: RequestInit) => Promise<any>,
  id: string,
  receive: (session: any) => void,
  unavailable: () => void,
  view: Pick<Document, 'hidden' | 'addEventListener' | 'removeEventListener'> = document,
  clock: ObserverClock = { set: (callback, delay) => window.setTimeout(callback, delay), clear: id => window.clearTimeout(id) },
) {
  let stopped = false;
  let timer = 0;
  let failures = 0;
  let checkpoint = '';
  let current: AbortController | undefined;

  const schedule = (delay: number) => {
    if (!stopped && !view.hidden) timer = clock.set(tick, delay);
  };
  const tick = async () => {
    if (stopped || view.hidden || current) return;
    const controller = new AbortController();
    current = controller;
    const signal = controller.signal;
    const obsolete = () => stopped || current !== controller || view.hidden;
    const deadline = setTimeout(() => controller.abort(), 30000);
    try {
      const res = await request('/backup/active', { signal });
      if (obsolete()) return;
      if (signal.aborted || res?.success !== true) throw new Error();
      const owns = res.session?.session_id === id;
      let session = owns ? res.session :
        await request(`/backup/session/status?session_id=${encodeURIComponent(id)}`, { signal });
      if (obsolete()) return;
      if (signal.aborted || session?.state?.session_id !== id || (!owns && session.success !== true)) throw new Error();
      if (session.state.status === 'running') {
        if (!owns || !res.is_running) throw new Error();
        const progress = [session.state.committed_bytes, session.state.tables_completed, session.state.total_rows_processed].join('/');
        if (checkpoint === progress) {
          // A background worker can make progress without any browser. The server holds the writer lock.
          session = await request('/backup/session/step', { method: 'POST', body: JSON.stringify({ session_id: id }), signal });
          if (obsolete()) return;
          if (signal.aborted || session?.state?.session_id !== id ||
              (!session.success && session.state.status !== 'failed')) throw new Error();
        }
        checkpoint = progress;
      }
      const status = session.state.status;
      if (!['completed', 'failed', 'cancelled', 'running'].includes(status)) throw new Error();
      failures = 0;
      receive(session);
      if (status !== 'running') stopped = true;
      else schedule(session.busy ? 3000 : 1500);
    } catch {
      if (obsolete()) return;
      if (++failures >= 3) {
        stopped = true;
        unavailable();
      } else schedule(1000 * 2 ** (failures - 1));
    } finally {
      clearTimeout(deadline);
      if (current === controller) current = undefined;
    }
  };
  const onVisibility = () => {
    clock.clear(timer);
    current?.abort();
    current = undefined;
    checkpoint = '';
    schedule(0);
  };
  view.addEventListener('visibilitychange', onVisibility);
  schedule(0);
  return () => {
    stopped = true;
    view.removeEventListener('visibilitychange', onVisibility);
    clock.clear(timer);
    current?.abort();
  };
}
