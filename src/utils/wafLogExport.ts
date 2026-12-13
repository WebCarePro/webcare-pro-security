/** A download is usable only after its final count matches every batch. */
export async function readWafExport<T>(
  response: Response,
  signal: AbortSignal,
  append: (rows: T[]) => void,
): Promise<number> {
  const failure = 'The log export was interrupted or incomplete. Try a smaller date range.';
  if (!response.ok || !response.body) throw new Error(failure);
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let pending = '';
  let count = 0;
  let bytes = 0;
  let complete = false;
  const cancel = () => { void reader.cancel().catch(() => undefined); };
  signal.addEventListener('abort', cancel, { once: true });
  try {
    for (;;) {
      signal.throwIfAborted();
      const { value, done } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 64 * 1024 * 1024) throw new Error('Export exceeds 64 MiB. Select one day or the current page.');
      const lines = (pending + decoder.decode(value, { stream: true })).split('\n');
      pending = lines.pop() ?? '';
      for (const line of lines) {
        if (complete || line.length > 8 * 1024 * 1024) throw new Error(failure);
        const batch = JSON.parse(line);
        if (batch?.complete === true && batch.total === count) {
          complete = true;
        } else if (batch?.offset === count && Array.isArray(batch.logs) && batch.logs.length <= 100) {
          append(batch.logs);
          count += batch.logs.length;
        } else {
          throw new Error(failure);
        }
      }
      if (pending.length > 8 * 1024 * 1024) throw new Error(failure);
    }
    if (!complete || pending || decoder.decode()) throw new Error(failure);
    return count;
  } catch (error) {
    cancel();
    if (error instanceof SyntaxError) throw new Error(failure);
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
}
