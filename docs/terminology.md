# Terminology

| Term | Meaning |
|------|---------|
| **Group** | A profile devices are assigned to. Three types: VPN, NoVPN (direct), NoInternet (LAN-only). |
| **Device** | A network client identified by MAC. Discovered live from DHCP + `ubus gl-clients`. |
| **Rule** | A `route_policy` UCI entry mapping device MACs (via `src_mac{tunnel_id}` ipset + `from_mac` list) to a tunnel via fwmark routing. |
| **Peer** | A WireGuard peer in `/etc/config/wireguard` (`peer_9001`–`peer_9050`). |
| **Client** | An OpenVPN client in `/etc/config/ovpnclient` (`28216_9051`–`28216_9099`) + `.ovpn` file in `/etc/openvpn/profiles/`. |
| **Kill Switch** | Route policy flag. When the tunnel drops, assigned devices' packets are blackholed instead of leaking. Live from `route_policy.{rule}.killswitch`. |
| **Private MAC** | Randomized MAC (2nd hex char ∈ `{2,6,A,E}`). VPN routing by MAC won't persist across reconnects. |
| **Server Scope** | How a group selects its server. Three levels (`country_code`, `city`, `server_id`) + `features` filter. Cascade: null forces narrower levels to null. `entry_country_code` only for `secure_core=true`. See `profile_store.normalize_server_scope`. |
| **Auto-Optimizer** | Background thread switching VPN groups to better servers within scope. Applies blacklist/favourites/latency. Skipped for pinned `server_id`. |
| **Server Blacklist** | IDs excluded from auto-selection. `config.json`. Mutually exclusive with favourites. |
| **Server Favourites** | IDs preferred when scores are close (30% tolerance). `config.json`. |
| **Latency Probe** | TCP connect-time to port 443. **Always from router** (never local). `curl -w "%{time_connect}"`. Tiebreaker within 15% score. |
| **NetShield** | DNS ad/malware blocking. 0=off, 1=malware, 2=malware+ads+trackers. |
| **Guest Group** | Auto-assign target for new MACs. Any group type. |
| **DNS Ad Blocker** | Per-group DNS-level blocking via `addn-hosts` injection into per-tunnel dnsmasq conf-dirs. Blocklist file at `/etc/fvpn/blocklist.hosts` with dual-stack entries (IPv4 `0.0.0.0` + IPv6 `::`). Profile field `adblock: true/false`. VPN + NoVPN groups only. `sync_adblock(ifaces)` manages snippet lifecycle. |
| **Anonymous section** | `@rule[N]` from GL.iNet UI edits. Self-healed to `fvpn_rule_*` by `heal_anonymous_rule_section`. |
| **proton-wg** | Userspace WG (TCP/TLS). ARM64 binary at `/usr/bin/proton-wg`. Flint VPN Manager-managed. |
| **Persistent cert** | 365-day WG cert, `Mode: "persistent"`. Per-profile Ed25519 key. No local agent needed. |
| **Smart Protocol** | Auto protocol fallback: 45s timeout → cycles WG UDP → OVPN UDP → OVPN TCP → WG TCP → WG TLS. See [smart-protocol.md](internals/smart-protocol.md). |
| **Custom DNS** | Per-profile DNS override (**kernel WG UDP only**). Single IPv4 (`ipaddress.IPv4Address`). Disables NetShield DNS. |
| **Port Override** | Alternate ports per protocol from Proton's `clientconfig`. |
| **Alternative Routing** | DoH fallback for API calls via `proton-vpn-api-core`'s `AutoTransport`. |
| **Tor Server** | Tor exit node routing via `tor` feature flag in `server_scope.features`. |
| **Network (LAN Access)** | A zone on the router with its own bridge, subnet, and (optionally) SSIDs. Discovered from UCI `wireless`/`network`/`firewall`. Identified by zone name (e.g. `lan`, `guest`). |
| **Zone Forwarding** | A `firewall.forwarding` UCI entry allowing traffic between two fw3 zones. Presence = allowed, absence = blocked. Managed by `router_lan_access.set_zone_forwarding()`. |
| **AP Isolation** | Per-SSID `wireless.*.isolate` flag. When enabled, WiFi clients on the same SSID cannot communicate directly (packets go through the router). Toggled via `router_lan_access.set_wifi_isolation()`. |
| **Device Exception** | An iptables ACCEPT rule in `forwarding_rule` chain allowing a specific device (by IP) to communicate across blocked networks. Persisted in `config.json` under `lan_access.exceptions`, re-applied on unlock. |
| **Split VPN** | A third-party VPN (currently Barracuda CloudGen/TINA, e.g. a work VPN) running **on the router** that carries only selected destinations (work domains/CIDRs + server-pushed routes) for selected groups; those groups keep their Proton tunnel for everything else. Runs the Barracuda 5.3.10 client (daemon + CLI) in its own network namespace (`fvpn_sv<N>`) under patched qemu x86-64 emulation; the runtime is uploaded from the local `runtime/` folder. Logs in with a stored password + a code generated from the stored TOTP secret; auto-reconnects. See [split-vpn-internals.md](internals/split-vpn-internals.md). |
| **Split VPN slot** | 0–3. Fixes the namespace/veth (`fvpn_sv<N>`, `fvsv<N>h`/`fvsv<N>n`, `10.250.<N>.0/30`), fwmark (`0xA000+N·0x1000`), routing table (`1010+N`) and destination ipset (`fvpn_sv<N>_dst`). |
| **Activity** | Per-device history of DNS lookups, connections and usage, collected from the router and stored locally (DuckDB). See [activity-internals.md](internals/activity-internals.md). |
| **Capture** | Router-side activity collection (`fvpn-activity` procd service + dnsmasq query logging). On/off in Settings → Activity; router flag `/etc/fvpn/dnsmasq_query_log.on`. |
| **Chunk** | One minute of captured logs + device snapshots, gzipped in `/tmp/fvpn_activity/spool/<boot_id>-<seq>.gz`; deleted from the router once stored. |
| **Scope (Activity)** | What an activity view covers: whole network, one LAN network, one group, or one device. Attributed at event time, so history survives regrouping. |
| **Site** | A domain's registrable part (`www.cdn.example.co.uk` → `example.co.uk`), used to group lookups and traffic. |
| **Egress** | Where a connection actually left the router: a group's VPN tunnel, `wan` (direct), or a split VPN slot. Derived from the conntrack reply tuple, not from configuration. |
