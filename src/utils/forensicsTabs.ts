export type ForensicsSubTab = 'persistence' | 'watchdog' | 'baseline' | 'files' | 'attack_chain' | 'correlation' | 'whitelist' | 'transactions' | 'self_defense';

export const FORENSICS_TABS: ForensicsSubTab[] = ['persistence', 'watchdog', 'baseline', 'files', 'attack_chain', 'correlation', 'whitelist', 'transactions', 'self_defense'];

export const normalizeForensicsSection = (raw: string | null): ForensicsSubTab | null => {
  if (!raw) return null;
  if (['snapshots', 'preloaders', 'reputation'].includes(raw)) return 'watchdog';
  if (raw === 'self-defense' || raw === 'self_defense') return 'self_defense';
  if (raw === 'attack-chains' || raw === 'attack_chain') return 'attack_chain';
  if (raw === 'allowlist' || raw === 'whitelist') return 'whitelist';
  return FORENSICS_TABS.find((value) => value === raw) ?? null;
};

export function forensicsSectionId(tab: ForensicsSubTab) {
  if (tab === 'attack_chain') return 'attack-chains';
  if (tab === 'whitelist') return 'allowlist';
  return tab;
}
