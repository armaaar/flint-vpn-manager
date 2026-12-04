/** Activity API client. */

import { request } from '../../lib/api';
import type { CaptureStatus, ConnRow, DnsRow, DomainDetail, Page, ScopeKind, Summary } from './types';

export interface Query { scope: ScopeKind; id: string | null; range: string }

function qs(q: Query, extra: Record<string, string | number | undefined> = {}): string {
  const p = new URLSearchParams({ scope: q.scope, range: q.range });
  if (q.scope !== 'all' && q.id) p.set('id', q.id);
  for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== '') p.set(k, String(v));
  return p.toString();
}

export const activityApi = {
  summary: (q: Query, top = 15) => request<Summary>(`/api/activity/summary?${qs(q, { top })}`),
  dns: (q: Query, opts: { q?: string; outcome?: string; limit?: number; offset?: number } = {}) =>
    request<Page<DnsRow>>(`/api/activity/dns?${qs(q, opts)}`),
  connections: (q: Query, opts: { q?: string; limit?: number; offset?: number } = {}) =>
    request<Page<ConnRow>>(`/api/activity/connections?${qs(q, opts)}`),
  domain: (site: string, q: Query) =>
    request<DomainDetail>(`/api/activity/domain/${encodeURIComponent(site)}?${qs(q)}`),
  status: () => request<CaptureStatus>('/api/activity/status'),
  setCapture: (enabled: boolean) =>
    request<CaptureStatus>('/api/activity/capture', { method: 'PUT', body: { enabled } }),
};

export { qs as _qs };
