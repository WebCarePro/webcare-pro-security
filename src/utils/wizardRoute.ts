export const wizardSteps = {
  calm: ['site', 'protection', 'finish'],
  express: ['site', 'server', 'learning', 'connections', 'accounts', 'finish'],
  developer: ['site', 'server', 'learning', 'recovery', 'firewall', 'commerce', 'privacy', 'callbacks', 'edge', 'login', 'headers', 'scanner', 'alerts', 'finish'],
} as const;
export type WizardMode = keyof typeof wizardSteps;
export type WizardTab = 'studio' | 'privacy';
export type WizardStep = (typeof wizardSteps)[WizardMode][number];

function isMode(value: unknown): value is WizardMode {
  return typeof value === 'string' && Object.hasOwn(wizardSteps, value);
}

export function wizardRoute(search: string, saved?: { wizard_mode?: unknown; wizard_current_step?: number }) {
  const params = new URLSearchParams(search);
  const requested = params.get('mode');
  const mode = isMode(requested) ? requested : isMode(saved?.wizard_mode) ? saved.wizard_mode : 'calm';
  const tab: WizardTab = params.get('tab') === 'privacy' ? 'privacy' : 'studio';
  const value = params.get('step');
  const fallback = mode === saved?.wizard_mode ? saved?.wizard_current_step : 1;
  const step = value === null ? Number(fallback) : /^[1-9]\d?$/.test(value) ? Number(value) : 1;
  return { mode, tab, step: Number.isInteger(step) && step > 0 && step <= wizardSteps[mode].length ? step : 1 };
}

export function confirmedSave(receipt: any, mode: WizardMode, step: number, next: number, revision: number) {
  return receipt?.success === true && receipt.wizard_mode === mode && receipt.saved_step === step
    && receipt.current_step === next && receipt.wizard_revision === revision + 1
    && Array.isArray(receipt.wizard_saved_steps) && receipt.wizard_saved_steps.includes(step)
    && receipt.wizard_completed === (step === wizardSteps[mode].length);
}
