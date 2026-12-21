type Transport = (request: { path: string; method?: string; data?: any; signal?: AbortSignal }) => Promise<any>;
type Intent = { target: string; custom_options?: Record<string, boolean>; operation_id: string };
let pending: { signature: string; promise: Promise<any> } | undefined;

async function submit(request: Transport, intent: Intent) {
  const matches = (response: any) => Number.isSafeInteger(response?.scan_id) && response.scan_id > 0
    && response.operation_id === intent.operation_id && response.scan_target === intent.target;
  const submitController = new AbortController();
  const timer = setTimeout(() => submitController.abort(), 90000);
  try {
    const result = await request({path: '/scan/start', method: 'POST', data: intent, signal: submitController.signal});
    if (result?.success === true && matches(result)) return result;
  } catch (error: any) {
    // Private storage preflight failed before any job was created. Keep the recovery instructions.
    if (error?.code === 'scan_storage_owner_mismatch' || error?.code === 'scan_storage_unavailable') throw error;
    // A validation failure is definitive. A gateway timeout may arrive after the server accepted the job.
    if (error?.data?.status >= 400 && error.data.status < 500 && error.data.status !== 408) throw error;
  } finally {
    clearTimeout(timer);
  }

  const probe = new AbortController();
  const deadline = setTimeout(() => probe.abort(), 10000);
  try {
    const active = await request({ path: '/scan/active', signal: probe.signal }).catch(() => null);
    if (active?.is_running === true && matches(active)) return { ...active, success: true, resumed: true };
  } finally {
    clearTimeout(deadline);
  }
  throw new Error('The scan start could not be confirmed. Check the Scanner before retrying the same scope.');
}

/** One operation per deliberate launch, shared by setup, Overview and both Scanner modes. */
export function startScan(request: Transport, target: string, options?: Record<string, boolean>) {
  const signature = JSON.stringify([target, options]);
  if (pending) {
    if (pending.signature === signature) return pending.promise;
    return Promise.reject(new Error('A scan is starting. Check its progress before choosing another scan.'));
  }
  const operation_id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
  const promise = submit(request, { target, custom_options: options, operation_id }).finally(() => { pending = undefined; });
  pending = {signature, promise};
  return promise;
}
