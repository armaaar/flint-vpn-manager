/** Hash routing — one place that turns `location.hash` into a view and back. */

export type View = 'dashboard' | 'settings' | 'networks' | 'bypass' | 'split-vpns' | 'activity';

export type ActivityScopeKind = 'all' | 'network' | 'group' | 'device';

export interface ActivityRoute {
  scope: ActivityScopeKind;
  id: string | null;
  range: string;
}

export interface Route {
  view: View;
  tab: string;               // settings tab
  activity: ActivityRoute;
}

export const DEFAULT_RANGE = '24h';
const SCOPES: ActivityScopeKind[] = ['all', 'network', 'group', 'device'];
const SIMPLE: View[] = ['networks', 'bypass', 'split-vpns'];

function defaultActivity(): ActivityRoute {
  return { scope: 'all', id: null, range: DEFAULT_RANGE };
}

/** `#activity/device/aa:bb:..?range=7d` → Route */
export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#/, '');
  const [path, query = ''] = raw.split('?');
  const parts = path.split('/');
  const route: Route = { view: 'dashboard', tab: '', activity: defaultActivity() };

  if (parts[0] === 'settings') {
    route.view = 'settings';
    route.tab = parts[1] || '';
  } else if (SIMPLE.includes(parts[0] as View)) {
    route.view = parts[0] as View;
  } else if (parts[0] === 'activity') {
    route.view = 'activity';
    const kind = (parts[1] || 'all') as ActivityScopeKind;
    if (SCOPES.includes(kind)) {
      route.activity.scope = kind;
      const id = parts.slice(2).join('/');
      route.activity.id = kind === 'all' ? null : (id ? decodeURIComponent(id) : null);
      if (kind !== 'all' && !route.activity.id) route.activity.scope = 'all';
    }
    const params = new URLSearchParams(query);
    route.activity.range = params.get('range') || DEFAULT_RANGE;
  }
  return route;
}

export function activityHash(a: Partial<ActivityRoute> = {}): string {
  const scope = a.scope || 'all';
  const range = a.range || DEFAULT_RANGE;
  const path = scope === 'all' || !a.id ? 'activity/all' : `activity/${scope}/${encodeURIComponent(a.id)}`;
  return range === DEFAULT_RANGE ? path : `${path}?range=${range}`;
}

export function viewHash(view: View, tab = ''): string {
  if (view === 'settings') return tab ? `settings/${tab}` : 'settings';
  if (view === 'activity') return activityHash();
  if (view === 'dashboard') return '';
  return view;
}

/** Navigate to an activity scope from anywhere (device modal, group card, network card). */
export function openActivity(scope: ActivityScopeKind, id: string | null = null): void {
  window.location.hash = activityHash({ scope, id });
}
