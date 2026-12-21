type View = Pick<Document, 'hidden' | 'addEventListener' | 'removeEventListener'>;
interface Clock {
  set: (callback: () => void, delay: number) => number;
  clear: (id: number) => void;
}

/** One read per visible panel. Only the latest request can publish or schedule another read. */
export function observeVisible<T>(
  read: (signal: AbortSignal) => Promise<T>,
  receive: (value: T) => number | null,
  failed: () => void,
  view: View = document,
  clock: Clock = {set: (callback, delay) => window.setTimeout(callback, delay), clear: id => window.clearTimeout(id)},
) {
  let stopped = false;
  let attempt = 0;
  let timer: number | undefined;
  let deadline: number | undefined;
  let pending: AbortController | null = null;

  function cancel() {
    if (timer !== undefined) clock.clear(timer);
    if (deadline !== undefined) clock.clear(deadline);
    timer = deadline = undefined;
    pending?.abort();
    pending = null;
  }

  function schedule(delay: number | null) {
    if (delay !== null && !stopped && !view.hidden) timer = clock.set(tick, delay);
  }

  function failure() {
    failed();
    schedule(Math.min(120000, 5000 * Math.pow(2, Math.min(attempt++, 5))));
  }

  async function tick() {
    if (stopped || view.hidden || pending) return;
    const controller = new AbortController();
    pending = controller;
    deadline = clock.set(() => {
      if (pending !== controller) return;
      cancel();
      if (!view.hidden && !stopped) failure();
    }, 20000);
    try {
      const result = await read(controller.signal);
      if (pending !== controller || view.hidden || stopped) return;
      const delay = receive(result);
      attempt = 0;
      schedule(delay);
    } catch {
      if (pending === controller && !view.hidden && !stopped) failure();
    } finally {
      if (pending === controller) {
        pending = null;
        if (deadline !== undefined) clock.clear(deadline);
        deadline = undefined;
      }
    }
  }

  function refresh() {
    cancel();
    if (!stopped && !view.hidden) void tick();
  }
  view.addEventListener('visibilitychange', refresh);
  refresh();

  return {
    refresh,
    stop() {
      stopped = true;
      view.removeEventListener('visibilitychange', refresh);
      cancel();
    },
  };
}
