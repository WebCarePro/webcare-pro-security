/** Settings are JSON values. Object key order carries no meaning, array order does. */
function equal(a: unknown, b: unknown): boolean {
  if (Object.is(a,b)) return true;
  if (typeof a !== 'object' || !a || typeof b !== 'object' || !b || Array.isArray(a) !== Array.isArray(b)) return false;
  const fields = Object.keys(a);
  return fields.length === Object.keys(b).length && fields.every(k =>
    Object.prototype.hasOwnProperty.call(b,k) && equal(Reflect.get(a,k), Reflect.get(b,k)));
}

export function settingsPatch<T extends object>(committed: T, draft: T): Partial<T> {
  return Object.fromEntries(Object.entries(draft).filter(([key, value]) =>
    value !== undefined && !equal(Reflect.get(committed, key), value))) as Partial<T>;
}

/** Only a server receipt updates Discard. Unsubmitted fields and typing since the request survive. */
export function acceptSettings<T extends object>(
  baseline: T, submitted: T, current: T, receipt: Partial<T>, consumed: string[] = [],
) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) || !Object.keys(receipt).length ||
    consumed.some(key => !Object.prototype.hasOwnProperty.call(receipt, key))) {
    throw new Error('The saved values could not be verified. Review the latest settings.');
  }
  const committed = { ...baseline, ...receipt } as T;
  const draft = { ...committed };
  const conflicts: string[] = [];
  const saved = new Set(consumed);
  for (const key of Object.keys(current) as (keyof T & string)[]) {
    const changedWhileSaving = !equal(current[key], submitted[key]);
    if (!changedWhileSaving && (saved.has(key) || equal(current[key],baseline[key]))) continue;
    draft[key] = current[key];
    if (!saved.has(key) && !equal(committed[key], baseline[key]) && !equal(committed[key], draft[key])) conflicts.push(key);
  }
  return { committed, draft, conflicts };
}
