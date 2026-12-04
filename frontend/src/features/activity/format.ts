/** Display helpers for activity data (pure — unit tested). */

import type { Labels, UsageRow } from './types';
import { formatBytes } from '../../lib/utils/format';
import { countryFlag } from '../../lib/utils/country';

export function deviceName(mac: string | null | undefined, labels: Labels | null): string {
  if (!mac) return 'Unknown device';
  return labels?.devices?.[mac] || mac;
}

export function groupName(id: string | null | undefined, labels: Labels | null): string {
  if (!id) return 'No group';
  return labels?.groups?.[id]?.name || id;
}

export function networkName(zone: string | null | undefined, labels: Labels | null): string {
  if (!zone) return 'Unknown network';
  return labels?.networks?.[zone] || zone;
}

export function egressLabel(egress: string | null | undefined, labels: Labels | null = null): string {
  if (!egress) return 'Unknown';
  const group = labels?.egress?.[egress];
  if (group) return `VPN · ${group}`;
  if (egress === 'wan') return 'Direct (WAN)';
  if (egress === 'blocked') return 'Blocked';
  if (egress.startsWith('split:')) return `Split VPN ${egress.slice(6)}`;
  if (egress.startsWith('vpn:')) return `VPN · ${egress.slice(4)}`;
  return egress;
}

export const OUTCOME_LABELS: Record<string, string> = {
  forwarded: 'Resolved upstream',
  cached: 'From cache',
  blocked: 'Blocked',
  local: 'Local name',
  nxdomain: 'No such domain',
  nodata: 'No record',
  unanswered: 'No answer',
};

// Fixed order so a category/outcome keeps its colour across views.
export const OUTCOME_ORDER = ['forwarded', 'cached', 'blocked', 'local', 'nxdomain', 'nodata', 'unanswered'];

export function outcomeLabel(o: string): string {
  return OUTCOME_LABELS[o] || o;
}

export function flag(country: string | null | undefined): string {
  return country ? countryFlag(country) : '';
}

export function compact(n: number): string {
  if (!n) return '0';
  if (n < 1000) return String(n);
  if (n < 1e6) return (n / 1e3).toFixed(n < 1e4 ? 1 : 0) + 'k';
  return (n / 1e6).toFixed(1) + 'M';
}

export function shortTime(iso: string | null | undefined, withDate = false): string {
  if (!iso) return '—';
  const d = new Date(iso.endsWith('Z') || iso.includes('+') ? iso : iso + 'Z');
  return withDate
    ? d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function duration(startIso: string | null, endIso: string | null): string {
  if (!startIso || !endIso) return '—';
  const s = (Date.parse(endIso) - Date.parse(startIso)) / 1000;
  if (s < 1) return '<1s';
  if (s < 60) return `${Math.round(s)}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

/** Minutes online (one presence sample per minute) → "45m", "3h 20m". */
export function onlineTime(minutes: number): string {
  if (!minutes) return '';
  if (minutes < 60) return `${minutes}m`;
  const m = minutes % 60;
  return m ? `${Math.floor(minutes / 60)}h ${m}m` : `${minutes / 60}h`;
}

/** Sub-line of a usage row: directions, "flows" when not router-counted, online time. */
export function usageSub(u: UsageRow): string {
  const parts = [`↓ ${formatBytes(u.download)} ↑ ${formatBytes(u.upload)}`];
  if (u.source === 'connections') parts.push('flows');
  const on = onlineTime(u.online_minutes);
  if (on) parts.push(`${on} online`);
  return parts.join(' · ');
}

export const RANGES = [
  { id: '1h', label: '1h' },
  { id: '6h', label: '6h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: '90d', label: '90d' },
];
