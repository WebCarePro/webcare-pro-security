import { PILLARS, buildAdminUrl, type RoutePillar, type RouteTab, type RouteSection } from './routeRegistry';
import { routeLabel } from './routeLabels';

export interface NavigationItem {
  id: string;
  page: string;
  tab: string;
  section: string;
  title: string;
  path: string;
  description: string;
  keywords: string[];
  extra: Record<string, number>;
  isAdvanced: boolean;
  href: string;
}

function makeItem(pillar: RoutePillar, tab?: RouteTab, section?: RouteSection, action?: NonNullable<RoutePillar['actions']>[number]): NavigationItem {
  const page = pillar.id;
  const extra = action?.extra ?? {};
  const tabId = tab?.id ?? '';
  const sectionId = section?.id ?? '';
  const defaultView = !section || sectionId === tab?.default_section;
  const title = routeLabel(action?.label || section?.label || tab?.label || pillar.menu_title);
  const path = [pillar.menu_title, ...(section && tab ? [tab.label] : [])].map(routeLabel).join(' › ');
  return {
    id: [page,tabId,sectionId,action?.id].filter(Boolean).join('/'),
    page, tab: tabId, section: sectionId, title, path, extra,
    description: tab?.description || pillar.description,
    keywords: [
      ...(action?.search ?? []), ...(section?.search ?? []),
      ...(defaultView && tab ? [tab.label, ...(tab.search ?? [])] : []),
      ...(!action && !tab ? pillar.search ?? [] : []),
    ],
    isAdvanced: section?.mode === 'developer' || tab?.mode === 'developer',
    href: buildAdminUrl(page,tabId,sectionId,extra),
  };
}

// The default child and its parent share a destination. Search lists it once, with both sets of terms.
export const NAVIGATION_CATALOG: NavigationItem[] = PILLARS.flatMap(pillar => [
  ...(!pillar.tabs.length ? [makeItem(pillar)] : []),
  ...(pillar.actions ?? []).map(action => makeItem(pillar,undefined,undefined,action)),
  ...pillar.tabs.flatMap(tab => tab.sections?.length
    ? tab.sections.map(section => makeItem(pillar,tab,section))
    : [makeItem(pillar,tab)]),
]);

const normalize = (value: string) => value.normalize('NFKC').toLocaleLowerCase().replace(/[-_\s]+/g, ' ').trim();

export function searchNavigation(query: string, page = '') {
  const q = normalize(query);
  const words = q.split(' ');
  const matches = NAVIGATION_CATALOG.filter(item => !page || item.page === page);
  if (!q) return matches;
  return matches.map(item => {
    const title = normalize(item.title);
    const terms = item.keywords.map(normalize);
    const text = [title,...terms,normalize(item.path)].join(' ');
    const score = q === title ? 6 : terms.includes(q) ? 5 : title.startsWith(q) ? 4 :
      title.includes(q) ? 3 : words.every(word => text.includes(word)) ? 2 :
      words.every(word => (text+' '+normalize(item.description)).includes(word)) ? 1 : 0;
    return {item,score};
  }).filter(result => result.score > 0).sort((a,b) => b.score-a.score).map(result => result.item);
}

const RECENT_NAV_KEY = 'webcare_recent_nav';
export function getRecentNavItems(): NavigationItem[] {
  try {
    const raw: unknown = JSON.parse(window.localStorage.getItem(RECENT_NAV_KEY) ?? '[]');
    if (!Array.isArray(raw)) return [];
    return [...new Set(raw.slice(0,5))].flatMap(id => NAVIGATION_CATALOG.filter(item => item.id === id));
  } catch { return []; }
}

export function recordRecentNav(id: string) {
  if (!NAVIGATION_CATALOG.some(item => item.id === id)) return;
  try {
    const recent = getRecentNavItems().map(item => item.id).filter(key => key !== id);
    window.localStorage.setItem(RECENT_NAV_KEY, JSON.stringify([id,...recent].slice(0,5)));
  } catch { /* Local storage is optional. */ }
}
