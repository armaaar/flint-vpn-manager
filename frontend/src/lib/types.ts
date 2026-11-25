/** Shared TypeScript types for the Flint VPN Manager frontend. */

// ── Profile Types ──────────────────────────────────────────────────────────

export type ProfileType = 'vpn' | 'no_vpn' | 'no_internet';
export type HealthStatus = 'green' | 'amber' | 'red' | 'connecting' | 'loading' | 'unknown';
export type VpnProtocol = 'wireguard' | 'wireguard-tcp' | 'wireguard-tls' | 'openvpn';

export interface VpnOptions {
  netshield?: number;         // 0 | 1 | 2
  moderate_nat?: boolean;
  nat_pmp?: boolean;
  vpn_accelerator?: boolean;
  smart_protocol?: boolean;
  port?: number;
  custom_dns?: string;
  ovpn_protocol?: string;     // 'udp' | 'tcp'
}

export interface RouterInfo {
  rule_name: string;
  vpn_protocol: string;
  peer_id?: string;
  peer_num?: string;
  client_id?: string;
  client_uci_id?: string;
  group_id?: string;
  tunnel_id?: number;
  tunnel_name?: string;
  ipset_name?: string;
  ipv6?: boolean;
}

export interface ServerInfo {
  id: string;
  name: string;
  country: string;
  country_code: string;
  city: string;
  load: number;
  score?: number;
  endpoint?: string;
  entry_country_code?: string;
  physical_server_domain?: string;
  protocol?: string;
  features?: string[];
  p2p?: boolean;
  streaming?: boolean;
  secure_core?: boolean;
  tor?: boolean;
  ipv6?: boolean;
  enabled?: boolean;
  // UI-added fields
  blacklisted?: boolean;
  favourite?: boolean;
  latency?: number | null;
}

export interface ServerScope {
  country?: string;
  city?: string;
  server_id?: string;
  feature?: string;
}

export interface Profile {
  id: string;
  type: ProfileType;
  name: string;
  color: string;
  icon: string;
  is_guest: boolean;
  health?: HealthStatus;
  kill_switch?: boolean;
  server?: ServerInfo;
  server_id?: string;
  server_scope?: ServerScope;
  options?: VpnOptions;
  router_info?: RouterInfo;
  device_count: number;
  display_order?: number;
  adblock?: boolean;
  wg_key?: string;
  cert_expiry?: string;
  _orphan?: boolean;
  _ghost?: boolean;
}

// ── Device Types ───────────────────────────────────────────────────────────

export interface Device {
  mac: string;
  ip: string;
  display_name: string;
  hostname: string;
  device_class: string;
  label: string;
  profile_id: string | null;
  iface: string;
  network: string;
  network_zone: string;
  router_online: boolean;
  last_seen: string | null;
  signal_dbm: number | null;
  link_speed_mbps: number | null;
  rx_speed: number;
  tx_speed: number;
  total_rx: number;
  total_tx: number;
  ipv6_addresses?: string[];
  reserved_ip?: string | null;
  // DnD requires an id field
  id?: string;
}

// ── SSE Event ──────────────────────────────────────────────────────────────

export interface SSEEvent {
  tunnel_health?: Record<string, HealthStatus>;
  kill_switch?: Record<string, boolean>;
  profile_names?: Record<string, string>;
  server_info?: Record<string, ServerInfo>;
  devices?: Device[];
  device_count?: number;
  smart_protocol_status?: Record<string, SmartProtocolStatus>;
  timestamp?: number;
  error?: string;
}

export interface SmartProtocolStatus {
  attempting: string;
  attempt: number;
  total: number;
  elapsed?: number;
}

// ── Settings Types ─────────────────────────────────────────────────────────

export interface AppSettings {
  router_ip: string;
  alternative_routing?: boolean;
  global_ipv6_enabled?: boolean;
  auto_optimize?: {
    enabled: boolean;
    time: string;
  };
  server_blacklist?: string[];
  server_favourites?: string[];
  adblock?: AdblockSettings;
}

export interface AdblockSettings {
  blocklist_sources?: string[];
  custom_domains?: string[];
  last_updated?: string;
  domain_count?: number;
  presets?: Record<string, { name: string; url: string; description: string }>;
}

// ── LAN Access Types ───────────────────────────────────────────────────────

export interface LanNetwork {
  zone_id: string;
  name: string;
  subnet: string;
  ssids?: LanSSID[];
  device_count?: number;
  enabled?: boolean;
  isolated?: boolean;
  ipv6_enabled?: boolean;
  is_lan?: boolean;
  is_guest?: boolean;
}

export interface LanSSID {
  iface: string;
  ssid: string;
  band: string;
  encryption: string;
  key: string;
  hidden: boolean;
  disabled: boolean;
}

export interface AccessRule {
  src: string;
  dest: string;
  allowed: boolean;
}

export interface LanException {
  id: string;
  from_type: string;
  from_id: string;
  from_label?: string;
  to_type: string;
  to_id: string;
  to_label?: string;
  direction: string;
}


// ── VPN Bypass Types ──────────────────────────────────────────────────────

export interface BypassRule {
  type: 'cidr' | 'domain' | 'port';
  value: string;
  protocol?: string;   // 'tcp' | 'udp' (port rules only)
}

export interface BypassRuleBlock {
  label?: string;
  rules: BypassRule[];
}

export interface BypassException {
  id: string;
  name: string;
  preset_id: string | null;
  enabled: boolean;
  scope: 'global' | 'group' | 'device';
  scope_target: string[] | null;
  rule_blocks: BypassRuleBlock[];
}

export interface BypassPreset {
  id: string;
  name: string;
  builtin: boolean;
  rule_blocks: BypassRuleBlock[];
}

export interface BypassOverview {
  exceptions: BypassException[];
  presets: Record<string, BypassPreset>;
  dnsmasq_full_installed: boolean;
}

// ── Split VPN Types ───────────────────────────────────────────────────────

export type SplitVpnTunnelMode = 'TCP' | 'UDP' | 'HYBRID';

/** Client type, chosen at create time and fixed afterwards. */
export type SplitVpnType = 'barracuda' | 'netextender';

export interface SplitVpnStatus {
  state: string;
  ip?: string;
  gateway?: string;
  dns?: string[];
  routes?: string[];
  connected: boolean;
  error?: string;
}

export type SplitVpnConnectMode = 'always' | 'presence';

export type SplitVpnAutoStateName = 'connected' | 'standby' | 'releasing' | 'connecting' | 'paused' | 'off';
export type SplitVpnAutoStateCode = 'home' | 'away' | 'own_tunnel' | 'always' | 'manual' | 'disabled' | 'no_devices';

/** Read-only auto-connect state computed by the backend (why the session is held or released). */
export interface SplitVpnAutoState {
  state: SplitVpnAutoStateName;
  code: SplitVpnAutoStateCode;
  /** MACs relevant to the reason (e.g. the present laptop, or the device running its own client). */
  devices: string[];
  since: number | null;        // unix seconds of the last state change
  release_at: number | null;   // unix seconds when the session will be released (state "releasing")
}

export interface SplitVpn {
  id: string;
  type: SplitVpnType;
  slot: number;
  name: string;
  server: string;
  port: number;
  /** Barracuda only (NetExtender always tunnels over TLS). */
  tunnel_mode: SplitVpnTunnelMode;
  username: string;
  /** NetExtender only: the SonicWall login/authentication domain (e.g. an AD domain), not a DNS split domain. */
  login_domain?: string;
  /** NetExtender only: pinned SHA-256 of the gateway's TLS cert (64 lowercase hex); '' = learn on next connect. */
  cert_sha256?: string;
  group_ids: string[];
  domains: string[];
  cidrs: string[];
  use_pushed_routes: boolean;
  auto_connect: boolean;
  enabled: boolean;
  pushed_routes: string[];
  pushed_dns: string[];
  last_connected_at?: number;   // unix seconds
  has_password: boolean;
  has_totp: boolean;
  secret_ref?: string | null;
  credentials_source?: 'app' | 'sops';
  credentials_error?: string | null;
  /** "always" holds the session; "presence" holds it only while presence_macs are home. */
  connect_mode?: SplitVpnConnectMode;
  presence_macs?: string[];        // lowercase MACs
  presence_grace_min?: number;     // minutes to keep the session after the devices leave
  yield_to_device_tunnel?: boolean; // stand by while a presence device runs its own client
  auto_state?: SplitVpnAutoState | null;
  status?: SplitVpnStatus;
}

export interface SplitVpnRuntime {
  installed: boolean;
  files?: Record<string, boolean>;
  /**
   * Install sources cached on the app host, in the local runtime/ folder.
   * Barracuda: {barracuda_archive, qemu} — must be put there by hand.
   * NetExtender: {netextender, libc6, bsdutils} — missing ones are downloaded on install.
   */
  local_files?: Record<string, boolean>;
  error?: string;
}

/** Runtime state per client type. */
export type SplitVpnRuntimes = Partial<Record<SplitVpnType, SplitVpnRuntime>>;

export interface SplitVpnOverview {
  vpns: SplitVpn[];
  runtime: SplitVpnRuntimes;
  max: number;
}

export interface SplitVpnConnectResult extends SplitVpnStatus {
  log?: string;
  rc?: number;
  /** NetExtender: fingerprint of the certificate the gateway presented. */
  cert_sha256?: string | null;
}

// ── Toast ──────────────────────────────────────────────────────────────────

export interface ToastMessage {
  text: string;
  error: boolean;
}

// ── App Status ─────────────────────────────────────────────────────────────

export type AppStatus = 'loading' | 'setup-needed' | 'locked' | 'unlocked';
