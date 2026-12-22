# REST API

```
GET/POST /api/status|setup|unlock|lock  → auth lifecycle
GET/POST/PUT/DELETE /api/profiles[/:id] → CRUD, reorder
PUT  /api/profiles/:id/server|protocol|type|guest → server switch, protocol change, type change, guest
POST /api/profiles/:id/connect|disconnect → tunnel up/down (connect accepts {smart_protocol?: true})
GET/PUT /api/devices[/:mac/profile|label] → device list, assign, label
PUT/DELETE /api/devices/:mac/reserved-ip → reserve or release a static IP
POST /api/refresh                       → trigger device poll + score refresh
POST /api/probe-latency                 → {server_ids:[]} → {latencies:{id:ms}}
GET  /api/stream                        → SSE (10s): health, kill_switch, names, server_info, smart_protocol, devices
GET  /api/router-ip|available-ports|vpn-status|server-countries → router WAN IPv4/IPv6, port list, Proton account status, country browse
POST /api/proton/login                  → {username, password, captcha_token?} → {status: logged_in|twofa_required|captcha_required, captcha_url?, captcha_token?}; 401 bad credentials, 502 Proton unreachable/refused
POST /api/proton/2fa                    → {code} → {status: logged_in}; 401 {error, restart} (restart = enter the password again)
GET/PUT /api/settings[/server-preferences|credentials|master-password|adblock] → config CRUD
GET  /api/settings/adblock/domains         → paginated blocklist search (?search=&page=&limit=)
POST /api/settings/adblock/update-now      → immediate blocklist download + upload
POST/DELETE /api/settings/server-preferences/blacklist|favourites/:id → toggle
GET/DELETE /api/logs[/:name]            → log viewer
GET  /api/lan-access/networks          → discovered networks (zones, SSIDs, subnets, device counts)
GET  /api/lan-access/networks/:zone/devices → devices in a specific network
POST /api/lan-access/networks          → create a new network (zone, bridge, SSID, subnet, firewall)
PUT    /api/lan-access/networks/:zone  → update an existing network (SSIDs, password, etc.)
DELETE /api/lan-access/networks/:zone  → delete a network and all its resources
PUT  /api/lan-access/rules             → update cross-network zone forwarding rules
PUT  /api/lan-access/isolation/:zone   → toggle WiFi AP isolation for a network
PUT  /api/lan-access/ipv6/:zone       → toggle IPv6 for a network
GET/POST /api/lan-access/exceptions    → list / add device exceptions
DELETE /api/lan-access/exceptions/:id  → remove a device exception
GET  /api/vpn-bypass                   → list exceptions + presets + dnsmasq status
POST /api/vpn-bypass/exceptions        → create bypass exception (from preset or custom rules)
PUT  /api/vpn-bypass/exceptions/:id    → update bypass exception
DELETE /api/vpn-bypass/exceptions/:id  → delete bypass exception
PUT  /api/vpn-bypass/exceptions/:id/toggle → enable/disable bypass exception
POST /api/vpn-bypass/presets           → save custom preset
PUT  /api/vpn-bypass/presets/:id       → update custom preset
DELETE /api/vpn-bypass/presets/:id     → delete custom preset
POST /api/vpn-bypass/dnsmasq-install   → install dnsmasq-full on router
GET  /api/split-vpns[?live=0]          → split VPNs (+ live tunnel status, auto_state {state, code, devices, since, release_at}), runtime install state per client type ({barracuda: {...}, netextender: {...}}, same shape as GET /runtime), max slots
POST /api/split-vpns                   → create {type? (barracuda|netextender, default barracuda; fixed afterwards), name, server, port? (default 691 barracuda / 4433 netextender), tunnel_mode? (barracuda only: TCP|UDP|HYBRID), login_domain? (netextender only: SonicWall login/authentication domain, e.g. ad.example.com — not the DNS split domains), cert_sha256? (netextender only: pinned SHA-256 of the gateway's TLS cert; hex, colons/upper case accepted, stored as 64 lowercase hex; empty = learned on the next connect), username, password, totp_secret?, master_password, group_ids, domains, cidrs, use_pushed_routes?, enabled?, auto_connect?, connect_mode? (always|presence), presence_macs?, presence_grace_min?, yield_to_device_tunnel?}
PUT  /api/split-vpns/:id               → update (same fields minus type; password/totp_secret + master_password only when changing credentials; cert_sha256: "" clears the pin so the next connect re-learns it)
DELETE /api/split-vpns/:id             → tear down tunnel/namespace and delete
POST /api/split-vpns/:id/connect       → {otp?} (default: generated from stored TOTP secret) → start the client in its namespace (≤ ~150s); returns status + client log tail + rc, plus error? (e.g. "server certificate changed") and cert_sha256 (netextender: the certificate the gateway presented; pinned automatically when none is stored)
POST /api/split-vpns/:id/disconnect    → stop the client and remove its namespace
GET  /api/split-vpns/:id/log           → client connect log tail
GET  /api/split-vpns/runtime           → per client type: {barracuda: {installed, files, local_files: {barracuda_archive, qemu}, error?}, netextender: {installed, files, local_files: {netextender, libc6, bsdutils}, error?}}. installed/files = the client files on the router (sha256-checked); local_files = install sources in the local runtime/ folder (barracuda: required, put there by hand; netextender: cache only, missing ones are downloaded on install)
POST /api/split-vpns/runtime/install   → {type? (barracuda|netextender, default barracuda)} → that type's runtime status. barracuda: no download — verify the local runtime/ files (Barracuda 5.3.10 archive, pinned sha256; qemu-x86_64-flint from tools/qemu/build.sh) and upload them; netextender: download (or reuse cached) SonicWall's public ARM64 NetExtender build + Debian arm64 glibc/bsdutils, verify every archive and extracted file against pinned sha256s, upload; 400 {error} names a missing file, failed download or checksum mismatch
GET  /api/activity/summary             → ?scope=all|network|group|device&id=&range=1h|6h|24h|7d|30d|90d|365d (or start=&end= ISO) &top= → kpis, series, top_sites(+by bytes), categories, countries, outcomes, egress, top_devices/groups/networks, usage (per device: download, upload, online_minutes, last_online, source=router|connections), labels
GET  /api/activity/dns                 → same scope/range + q= (domain or client IP), outcome=, limit= (≤500), offset= → {total, items, labels}
GET  /api/activity/connections         → same scope/range + q= (domain or destination IP), limit=, offset= → {total, items, labels}
GET  /api/activity/domain/:site        → same scope/range → names looked up, devices, server IPs (geo), first/last seen
GET  /api/activity/status              → capture_enabled, service_running, router buffer (spool files/bytes, live log bytes, dropped chunks), last collect, store stats
PUT  /api/activity/capture             → {enabled: bool} → install/remove router capture (restarts dnsmasq once; disabling collects first)
POST /api/activity/collect             → pull buffered chunks now
```
