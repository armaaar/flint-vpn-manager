/** Shapes returned by /api/activity/* (backend/modules/activity). */

export type ScopeKind = 'all' | 'network' | 'group' | 'device';

export interface Kpis {
  queries: number; blocked: number; sites: number; devices: number;
  connections: number; bytes_up: number; bytes_down: number;
  destinations: number; bytes_unattributed: number;
}

export interface SeriesPoint { t: string; queries: number; blocked: number; bytes_up: number; bytes_down: number }

export interface SiteRow {
  site: string; queries: number; blocked: number; devices: number;
  bytes: number; connections: number; country: string | null;
  category: string | null; app: string | null;
}

export interface EntityRow {
  id: string | null; queries: number; blocked: number;
  connections: number; bytes_up: number; bytes_down: number;
}

export interface CountRow { bytes?: number; connections?: number; queries?: number; [k: string]: unknown }

/** `source`: router = gl-clients counters (br-lan, includes offloaded traffic); connections = summed flow bytes. */
export interface UsageRow { mac: string; download: number; upload: number; online_minutes: number; last_online: string | null; source: 'router' | 'connections' }

export interface Labels {
  devices: Record<string, string>;
  groups: Record<string, { name: string; type: string; color: string | null; icon: string | null }>;
  networks: Record<string, string>;
  egress?: Record<string, string>;   // vpn:<tunnel> → group name
}

export interface Summary {
  kpis: Kpis;
  series: SeriesPoint[];
  top_sites: SiteRow[];
  top_sites_by_bytes: SiteRow[];
  categories: CountRow[];
  countries: CountRow[];
  outcomes: Record<string, number>;
  egress: CountRow[];
  top_devices: EntityRow[] | null;
  top_groups: EntityRow[] | null;
  top_networks: EntityRow[] | null;
  usage: UsageRow[];
  labels: Labels;
  scope: { kind: ScopeKind; id: string | null };
  range: { start: string; end: string; bucket_seconds: number };
}

export interface DnsRow {
  ts: string; mac: string | null; client_ip: string; group_id: string | null; zone: string | null;
  qname: string; site: string | null; qtype: string; outcome: string; answers: string[] | null;
  upstream: string | null; category: string | null; app: string | null;
}

export interface ConnRow {
  ts_start: string | null; ts_end: string; mac: string | null; src_ip: string; group_id: string | null;
  zone: string | null; proto: string; dst_ip: string; dst_port: number | null; domain: string | null;
  site: string | null; egress: string | null; bytes_up: number; bytes_down: number;
  country: string | null; city: string | null; org: string | null; category: string | null; app: string | null;
}

export interface Page<T> { total: number; items: T[]; labels: Labels }

export interface DomainDetail {
  site: string; category: string | null; app: string | null; source: string | null;
  names: { qname: string; queries: number; blocked: number }[];
  devices: EntityRow[];
  ips: { ip: string; bytes: number; connections: number; country: string | null; city: string | null; org: string | null }[];
  first_seen: string | null; last_seen: string | null; labels: Labels;
}

export interface CaptureStatus {
  capture_enabled: boolean;
  service_running: boolean;
  router: { spool_files: number; spool_bytes: number; live_log_bytes: number; dropped_chunks: number; router_time: string | null };
  last_collect: string | null;
  last_result: { chunks: number; dns: number; connections: number; skipped: number; errors: string[]; safety_tripped: boolean } | null;
  store: { dns_queries: number; connections: number; chunks: number; open_connections: number;
           first_event: string | null; last_event: string | null; db_bytes: number;
           unlabelled_sites: number; unlabelled_ips: number };
}
