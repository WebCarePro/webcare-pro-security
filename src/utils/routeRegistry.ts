import { requestNavigation } from './navigationGuard';
import { wizardRoute } from './wizardRoute';
import { routeLabel } from './routeLabels';
import routesData from '../../includes/Admin/routes.json';

export interface RouteSection {
  search?: string[];
  view?: string;
  id: string;
  label: string;
  mode: 'all' | 'developer';
}

export interface RouteTab {
  search?: string[];
  id: string;
  label: string;
  mode: 'all' | 'developer';
  group?: string;
  description?: string;
  default_section?: string;
  sections?: RouteSection[];
}

export interface RoutePillar {
  search?: string[];
  actions?: {id: string; label: string; search: string[]; extra: Record<string,number>}[];
  aliases?: Record<string, string>;
  id: string;
  title: string;
  menu_title: string;
  page_title: string;
  description: string;
  bundle: string;
  icon: string;
  default_tab: string;
  mode: 'all' | 'developer';
  hidden?: boolean;
  tabs: RouteTab[];
}

export interface NavigationSchema {
  version: string;
  pillars: RoutePillar[];
}

export const navigationSchema: NavigationSchema = routesData as NavigationSchema;

export const PILLARS: RoutePillar[] = navigationSchema.pillars;

export const PILLAR_MAP: Record<string, RoutePillar> = PILLARS.reduce((acc, pillar) => {
  acc[pillar.id] = pillar;
  return acc;
}, {} as Record<string, RoutePillar>);

export function resolveCanonicalTabId(pillarId: string, rawTabId: string): string {
  const aliases = PILLAR_MAP[pillarId]?.aliases;
  return aliases && Object.hasOwn(aliases, rawTabId) ? aliases[rawTabId] : rawTabId;
}

type Extra = Record<string, string | number>;

function resolve(page: string, tabId = '', sectionId = '') {
  const pillar = Object.hasOwn(PILLAR_MAP, page) ? PILLAR_MAP[page] : PILLAR_MAP['webcare-pro-security'];
  let tab = resolveCanonicalTabId(pillar.id, tabId);
  if (pillar.id === 'webcare-pro-firewall' && tab === 'server' && ['attack-test','threat-feeds'].includes(sectionId)) {
    tab = sectionId === 'attack-test' ? 'drill' : 'intel';
    sectionId = '';
  }
  const selected = pillar.tabs.find(item => item.id === tab);
  const activeTab = selected || pillar.tabs.find(item => item.id === pillar.default_tab);
  const requested = (!tab || selected) && sectionId
    ? activeTab?.sections?.find(item => item.id === sectionId || item.view === sectionId) : undefined;
  const activeSection = requested || activeTab?.sections?.find(item => item.id === activeTab.default_section);
  return {
    page: pillar.id, tab: activeTab?.id || '', section: activeSection?.id || '',
    pillar, activeTab, activeSection,
    unavailable: page !== pillar.id || !!(tab && !selected) || !!(sectionId && !requested),
  };
}

function routeParams(route: ReturnType<typeof resolve>, extras: Extra) {
  const {page, tab, section} = route;
  const params = new URLSearchParams({page});
  if (tab) params.set('tab', tab);
  if (section) params.set('subtab', section);
  const addId = (key: string) => {
    const value = String(extras[key] ?? '');
    if (/^[1-9]\d{0,15}$/.test(value) && Number.isSafeInteger(Number(value))) params.set(key,value);
  };
  if (page === 'webcare-pro-logs' && tab === 'scans') addId('scanresults');
  if (page === 'webcare-pro-scanner' && ['malware','targeted'].includes(tab)) addId('scan_id');
  if (params.has('scan_id') && tab === 'malware' && section === 'issues') addId('finding');
  if (page === 'webcare-pro-login' && tab === '2fa') {
    for (const key of ['setup','forced']) if (String(extras[key]) === '1') params.set(key,'1');
  }
  if (page === 'webcare-pro-security' && String(extras.rescue) === '1') params.set('rescue','1');
  if (page === 'webcare-pro-setup' && (extras.mode !== undefined || extras.step !== undefined)) {
    const input = new URLSearchParams({mode:String(extras.mode ?? ''),step:String(extras.step ?? '')});
    const wizard = wizardRoute(input.toString());
    params.set('mode',wizard.mode);
    params.set('step',String(wizard.step));
  }
  return params;
}

export function buildAdminUrl(pillarId: string, tabId = '', sectionId = '', extraArgs: Extra = {}): string {
  const route = resolve(pillarId,tabId,sectionId);
  return `admin.php?${routeParams(route,extraArgs)}`;
}

/** A pure read. A render never creates, replaces or repairs a history entry. */
export function parseCurrentRoute() {
  const params = new URLSearchParams(window.location.search);
  const page = params.get('page') || 'webcare-pro-security';
  const tabAlias = page === 'webcare-pro-settings' && !params.get('tab') ? params.get('subtab') : '';
  const tab = params.get('tab') || tabAlias || '';
  const section = (!tabAlias && params.get('subtab')) || params.get('section') || '';
  const route = resolve(page,tab,section);
  return { ...route, unavailable: route.unavailable || !!window.history.state?.webcareUnavailable };
}

let index = 0;
let initialized = false;
let restoring = false;
let replay = false;

function describe(route: ReturnType<typeof resolve>) {
  const title = [route.activeSection?.label, route.activeTab?.label, route.pillar.menu_title].filter(Boolean);
  document.title = `${title.map(value => routeLabel(value!)).join(' · ')} ‹ WebCare Pro`;
}

export function updateDocumentTitle(page: string, tab = '', section = '') {
  describe(resolve(page, tab, section));
}

function locationFor(params: URLSearchParams) {
  return `${window.location.pathname}?${params}${window.location.hash}`;
}

function entry(route: ReturnType<typeof resolve>, position: number) {
  return { page:route.page, tab:route.tab, subtab:route.section, webcareIndex:position, webcareUnavailable:route.unavailable };
}

/** Set up one history owner before mounting any surface, including standalone WordPress bundles. */
export function initializeNavigation() {
  if (initialized) return;
  initialized = true;
  const route = parseCurrentRoute();
  index = Number.isSafeInteger(history.state?.webcareIndex) ? history.state.webcareIndex : 0;
  const params = new URLSearchParams(window.location.search);
  const url = routeParams(route,Object.fromEntries(params.entries()));
  if (params.toString() !== url.toString() || history.state?.webcareIndex === undefined) {
    history.replaceState({...history.state,...entry(route,index)},'',locationFor(url));
  }
  describe(route);
  window.addEventListener('popstate', event => {
    const target = event.state?.webcareIndex;
    if (restoring) {
      restoring = false;
      event.stopImmediatePropagation();
      return;
    }
    if (!replay && Number.isSafeInteger(target) && target !== index) {
      const delta = target - index;
      let immediate = true;
      let allowed = false;
      requestNavigation(() => {
        if (immediate) allowed = true;
        else {
          replay = true;
          history.go(delta);
        }
      });
      immediate = false;
      if (!allowed) {
        event.stopImmediatePropagation();
        restoring = true;
        history.go(-delta);
        return;
      }
    }
    replay = false;
    if (Number.isSafeInteger(target)) index = target;
    describe(parseCurrentRoute());
  },true);
}

export function navigateToRoute(
  page: string, tab = '', section = '', extra: Extra = {},
  options: { replace?: boolean; onTabChange?: (tab: string, section?: string) => void } = {}
): void {
  const route = resolve(page,tab,section);
  const current = parseCurrentRoute();
  const params = routeParams(route,extra);
  const samePage = current.page === route.page;
  if (samePage && `?${params}` === window.location.search && !current.unavailable && !route.unavailable) return;
  const proceed = () => {
    if (!samePage) {
      window.location.assign(`admin.php?${params}`);
      return;
    }
    if (options.replace) history.replaceState({...history.state,...entry(route,index)},'',locationFor(params));
    else history.pushState(entry(route,++index),'',locationFor(params));
    describe(route);
    window.dispatchEvent(new CustomEvent('webcare:route-change', { detail: {
      page:route.page, tab:route.tab, section:route.section, subtab:route.section,
    }}));
    options.onTabChange?.(route.tab,route.section);
  };
  if (options.replace) proceed();
  else requestNavigation(proceed);
}
