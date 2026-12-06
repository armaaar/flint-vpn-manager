# Split VPN internals

A **split VPN** is a third-party VPN that runs on the router and carries only
selected destinations for selected groups; those groups keep their Proton
tunnel for everything else. Two client types:

- **Barracuda CloudGen Firewall** (`barracuda`, proprietary TINA protocol,
  TCP/UDP 691), x86 client under qemu, see below.
- **SonicWall NetExtender** (`netextender`, SSL VPN, e.g. SonicOS on TCP 4433),
  SonicWall's native ARM64 client, see "NetExtender" below.

Several split VPNs (one per slot) run at the same time, each in its own
namespace, next to the group's Proton tunnel or without it.

Code: module `backend/modules/split_vpn/` (rules in its `CLAUDE.md`):
`adapters/outbound/router_split_vpn.py` (router side, pure builders are
unit-tested), `application/service.py`, `domain/` (settings, records, TOTP,
constants), `adapters/inbound/{http,mcp_tools}.py`;
UI in `frontend/src/features/split_vpn/`.

## Why it looks like this

- **TINA has no open-source client** and the gateway answers IKEv2 with
  `NO_PROPOSAL_CHOSEN` for every common suite (site-to-site only), so the
  official client is the only option. Barracuda only ships it for **x86**;
  the Flint 2 is ARM64 → the statically linked **Barracuda VPN Client 5.3.10**
  (`barracudavpn` CLI + `barracudavpn-daemon`) runs under **`qemu-x86_64`
  user-mode emulation**, using a patched static qemu we build ourselves
  (see "Runtime" below). Throughput is CPU-bound but fine for work traffic.
- **Why 5.3.10 and not 5.1.4.** 5.1.4 (2020) is the last *public* Linux build,
  but current gateways drop it right after the TLS handshake, before
  authentication. 5.3.x is only on the vendor portal (account required), so
  the app can't download it; it's installed from local files.
- **Network namespace per VPN.** The client installs routes, creates its
  tunnel interface and wants to rewrite `/etc/resolv.conf`. Inside `fvpn_sv<N>`
  none of that can affect the router. Namespace DNS (`/etc/netns/fvpn_svN/resolv.conf`)
  is **public resolvers (1.1.1.1, 9.9.9.9)**, never the WAN's: company VPNs
  can push private ranges that overlap the home side (seen live, e.g. the gateway
  pushes `10.0.0.0/22` while the WAN is `10.0.1.0/24` with the modem's
  DNS at `10.0.1.1`), which would send the client's own lookups into the tunnel.
- **Fail closed.** Each slot's table has `blackhole default metric 10000`
  under the veth route, and the namespace's FORWARD policy is DROP except
  veth→`tun+`/`tap+`/`snwl+` (Barracuda 5.3 creates an L3 `tap0`, NetExtender
  `snwl_ssltunnel`). Work traffic is dropped
  when the tunnel is down — never sent through Proton or the WAN.

## Router layout (slot N = 0..3)

| Thing | Value |
|---|---|
| Namespace / veth | `fvpn_svN`, host `fvsvNh` (`10.250.N.1/30`) ↔ ns `fvsvNn` (`10.250.N.2/30`) |
| fwmark / table / rule prio | `0xA000 + N·0x1000` / `1010+N` / `90` (before bypass 100 and tunnels 6000) |
| Destination ipset | `fvpn_svN_dst` (`hash:net`) |
| Source ipset | `fvpn_svN_src` (`hash:mac`): the groups' member MACs, see "Group tunnel down" |
| Mangle chain | `FVPN_SPLITVPN`, jumped from `ROUTE_POLICY` position 1 (like `FVPN_BYPASS`) |
| Filter chain | `FVPN_SPLITVPN_FWD`, jumped from `FORWARD` position 1 |
| Files | `/etc/fvpn/splitvpn/bin/{qemu-x86_64,barracudavpn,barracudavpn-daemon}` (Barracuda), `/etc/fvpn/splitvpn/bin/nx/` (NetExtender + glibc), `/etc/fvpn/splitvpn/svctl.sh`, `/etc/fvpn/splitvpn/svN/{barracudavpn.toml or nx.conf,daemon.log,connect.log}` (dir root-owned, 0700; the config file name tells svctl the slot's type) |
| Daemon run dir | `/tmp/fvsvNrun`, bind-mounted over `/run` inside the namespace (socket `barracudavpn/daemon.sock`) |
| Persistence | firewall include `fvpn_splitvpn` → `/etc/fvpn/splitvpn_rules.sh` (reload=1); everything under `/etc/fvpn/` is in the sysupgrade keep-list |
| DNS | `fvpn-splitvpn.conf` in the group's dnsmasq conf-dir (`/tmp/dnsmasq.d.<wgclientN|protonwgN>`) **and always** the main `/tmp/dnsmasq.d`: `server=/dom/<VPN DNS>` + `ipset=/dom/fvpn_svN_dst` |

Packet path: LAN device → `ROUTE_POLICY` → `FVPN_SPLITVPN` marks if
`src ∈ group MAC ipset or fvpn_svN_src` **and** `dst ∈ fvpn_svN_dst` → tunnel chains skip
marked packets → `ip rule fwmark … lookup 1010+N` → `default via 10.250.N.2
dev fvsvNh` → namespace → `tap0` (MASQUERADE) → work network. Replies come
back the same way; `fvsvNh` has `rp_filter=0` because the reply
source (a work IP) is otherwise routed via WAN.

The client's own outer connection leaves the namespace via `10.250.N.1`
and is NATed out of the WAN (`MASQUERADE -s 10.250.N.2`), i.e. **not**
through Proton — corporate gateways often block VPN exit IPs.

The VPN's DNS servers get host routes `/32 via 10.250.N.2` so dnsmasq (on
the router) can query them through the tunnel, **plus** a prio-80 rule
`to <dns>/32 lookup 1010+N`. GL's `dns_mark.ko` copies the asking client's
mark onto dnsmasq's upstream query. With the group's Proton tunnel off, the
client's DNS carries `TUNNEL100`'s `0x8000`, and `fwmark 0x8000 lookup 1008`
(prio 100, table 1008 = WAN) beats the main/9910 routes. The query went out
`eth1` and was never answered (seen live 2026-12-06: router-side `nslookup`
worked, the work laptop's lookups all timed out). Check with
`ip route get <dns> mark 0x8000` — it must say `dev fvsvNh`.
The router's own traffic into the namespace is SNATed to `10.250.N.1`
(nat chain `FVPN_SPLITVPN_NAT`, `-o fvsvNh --src-type LOCAL`). Seen live:
dnsmasq sometimes sent work-DNS queries from the WAN address
(e.g. `10.0.1.20`). When a pushed route covers the WAN subnet (e.g. pushed
`10.0.0.0/22`, WAN `10.0.1.0/24`), the namespace routes the replies into the
tunnel, so about 4 in 5 lookups timed out on clients.

## Client specifics (Barracuda 5.3.10: daemon + CLI)

- **Two processes.** `barracudavpn-daemon` owns the tunnel; the
  `barracudavpn` CLI only talks to it over `/run/barracudavpn/daemon.sock`
  (plus POSIX message queues). `svctl.sh start` launches the daemon
  (`-f -c $DIR -x $DIR/daemon.log`) in the namespace, waits up to 20s for the
  socket, then runs the CLI.
- **Shared `/run`.** OpenWrt has no `/run`, and every `ip netns exec` gets its
  own mount namespace, so a bind mount made for the daemon is invisible to a
  later CLI call. Both are started through the same wrapper (`nsx`), which
  bind-mounts the per-slot dir `/tmp/fvsvNrun` over `/run` before `exec`.
- **Config** = `barracudavpn.toml` (format taken from the 5.3.10 daemon's own
  auto-generated file, built by `build_client_toml`): `[profile.Default]`
  with `server`, `serverport`, `tunnelmode`, `dynssa = 2` (user/password),
  `otpmode = "STATIC"` (send the one-time password at login), `writedns = "NO"`,
  `connecttimeout = 30` (AD+OTP auth is slow); then `[state] active_profile = "Default"`.
  The daemon refuses a config dir that isn't root-owned or is group/world-
  writable, so svctl does `chown -R root:root` + `chmod 700` on every start.
  Tunnel mode TCP works through NAT.
- **Secrets.** Without a TTY the 5.3 CLI does not prompt, so the server
  password and OTP must be passed as `--serverpwd` / `--onetimepwd`. They
  still reach the router via a 0600 file on svctl's **stdin** (never in an SSH
  command string or a log); svctl reads them into shell variables and puts
  them on the CLI's argv, so they're visible in the router's process list
  (root only) for the few seconds the CLI runs.
- **Server cert (TOFU).** On first contact the CLI asks
  `Accept Server Cert (Y/N)?`; svctl pipes `Y`. Afterwards the pinned cert
  must match.
- **Tunnel interface** is an L3 **`tap0`** (5.1.x used `tun0`); the namespace
  firewall allows both `tun+` and `tap+`.
- `--status` (via the daemon) shows STATE, IPv4, DNSv4, ROUTESv4
  (`parse_status`). Stop = `--stop` + kill everything in `ip netns pids`.
- **Process names**: workers don't show as `qemu-x86_64`. Kill by
  `ip netns pids <ns>`. Never `pgrep -f`/`pkill -f` on a path that appears in
  your own SSH command line — it matches (and kills) your own shell.
- **busybox gotchas** hit in svctl: `sleep` takes whole seconds only (no
  `sleep 0.5`); `timeout` can only run binaries, not shell functions (the
  connect line repeats the `nsx` command inline instead of `timeout … nsx`).
- **Limitation: one Barracuda instance at a time.** busybox has no
  `unshare`, so slots only get network + per-call mount namespaces; the
  daemon's POSIX message queues are **not** separated per slot. Up to 4
  slots are configurable, but only one connected Barracuda VPN is
  guaranteed to work.

### Verified live (2026-11-18)

Connected to `vpn.example.com` (TCP 691). Pushed routes `10.99.10.0/24`,
`10.99.20.0/24`, `10.99.30.0/24`, `10.0.0.0/22`; pushed DNS `10.99.1.53`
(`DC01.corp.example`). `corp.example` resolves through the tunnel from
the Work group's dnsmasq; Work-group traffic to the pushed ranges goes
through the namespace; everything else from the Work group goes via Proton.

## NetExtender (SonicWall SSL VPN)

- **Native, no emulation.** Since 10.3.0 SonicWall ships an ARM64 Linux build.
  `NEService` (daemon, owns the tunnel) and `nxcli` are Go binaries
  dynamically linked against glibc only (`libc`, `libresolv`, `libpthread`,
  `libdl`). The router is musl, so Debian bookworm's arm64 glibc loader and
  those libraries are installed into `/etc/fvpn/splitvpn/bin/nx/` and every
  call goes through `ld-linux-aarch64.so.1 --library-path <dir> <binary>`
  (binaries unmodified, so their hashes stay checkable). No
  `/lib/ld-linux-aarch64.so.1` symlink is created.
- **Installed by download.** Unlike Barracuda, all of it is public:
  `NetExtender-linux-arm64-10.3.6-39.tar.gz` (software.sonicwall.com),
  `libc6_2.36-9+deb12u14_arm64.deb` and `bsdutils_2.38.1-5+deb12u3_arm64.deb`
  (deb.debian.org, falling back to snapshot.debian.org by SHA-1 when the point
  release has left the pool). Each archive and each extracted file is
  sha256-pinned in `domain/constants.py::SPLITVPN_NETEXTENDER`; downloads are cached in
  `runtime/`.
- **IPC.** `nxcli` talks to `NEService` on TCP `:51330`, inside the namespace
  (its own loopback, so one daemon per slot). NEService keeps its settings
  in `/etc/SonicWall/NetExtender/` and its log in
  `/var/log/SonicWall/NetExtender/neservice.log`. Both are global (no
  `unshare`), so only one NetExtender slot is guaranteed to work.
  It wants `/dev/shm` (svctl creates it).
- **nxcli needs a TTY.** Every command, even `--help`, fails with "Failed to
  set terminal to raw mode" without one. util-linux `script -qefc` (from the
  bsdutils deb, same glibc) supplies a pty. For connect, `script` reads from
  a FIFO that svctl holds open and answers the 2FA dialogue from
  `connect.log` (line-based prompts):
  `Do you want to proceed? (I:Input Passcode, Q:Quit)` → `I`, then
  `Input the passcode:` → the TOTP code. The pty echoes the code, so
  svctl replaces it with `******` in the log afterwards.
- **Secrets** reach svctl on stdin from a 0600 tmpfs file (as for Barracuda),
  then the pty shell's environment (`NXPW`, `NXLOGIN`), never the
  `script -c` command string. The inner shell expands them onto nxcli's argv,
  which only root on the router can see, while the CLI runs.
- **Certificate pinning.** nxcli can only prompt or `--always-trust`. svctl
  first fetches the gateway certificate with the router's `openssl s_client`
  from inside the namespace, prints `CERT: <sha256>` and refuses to connect
  (`ERR: server certificate changed`) if it differs from `NX_PIN`. With no pin
  yet, the service stores the one it saw (trust on first use, `cert_sha256`).
  Only then does it run nxcli with `--always-trust`. Clearing the pin re-learns
  it. This matters: gateways run with expired certs (seen live), which
  `--always-trust` alone would accept from anyone.
- **Login domain** (`login_domain`) is the SonicWall authentication domain
  (nxcli `-d`, e.g. an AD domain), not one of the DNS split domains.
- **Status**: `nxcli status -f` (JSON: `ipv4`, `nameServers`, `routesv4`,
  `tunnelAll`, no state field), then `nxcli status` ("NetExtender has been
  connected." / "is disconnected."), parsed by `parse_nx_status`. Native, so
  a status call takes <0.1 s. NEService uses ~16 MB RSS.
- **Tunnel-all servers.** SonicOS pushes `0.0.0.0/1` + `128.0.0.0/1`
  (`tunnelAll: true`) when the gateway routes everything. Routing those
  would divert the groups' entire traffic, so `parse_nx_status` drops them,
  and the service never routes a pushed route broader than /8 for any type
  (`_MIN_PUSHED_PREFIX`, `tunnel_all` is recorded on the VPN). Such a VPN
  only carries its configured **domains** (resolved by its DNS) and **ranges**.
  Split-horizon DNS helps here: the company domain resolves to internal
  addresses through the tunnel.

### Verified live (2026-11-25)

SonicOS gateway on TCP 4433, AD login domain, TOTP: login + 2FA + tunnel in
~5 s, running in slot 1 next to the Barracuda VPN in slot 0, both carrying
the same group. The server pushed tunnel-all and two DNS servers; the company
domain was configured as a split domain plus three internal /24s. Split DNS
works through the router's dnsmasq (internal names → internal addresses,
the gateway name → its public address), TCP to the domain controllers
works from the LAN path (veth → namespace → `snwl_ssltunnel`), and all rules
survive `firewall reload`. The gateway's certificate had expired; the pin
learned on first connect is what protects the connection.

## Replies to LAN clients leave the namespace via the veth (connmark)

A tunnel-all client installs `0.0.0.0/1` + `128.0.0.0/1` via its tunnel inside
the namespace. Those beat the namespace's `default via 10.250.N.1`, so replies
to LAN clients (de-MASQUERADEd back to e.g. `192.168.11.x`) were routed back
into the tunnel and dropped by FORWARD. Seen live with NetExtender: conntrack
stuck in `SYN_RECV`, while the same server answered fine from inside the
namespace (its own tunnel-address source was fine, only forwarded LAN traffic
broke). `ns_up` therefore adds, inside the namespace:

```
iptables -t mangle -A PREROUTING -i fvsvNn -j CONNMARK --set-mark 0x1/0x1
iptables -t mangle -A PREROUTING ! -i fvsvNn -m connmark --mark 0x1/0x1 -j MARK --set-mark 0x1/0x1
ip rule add fwmark 0x1/0x1 lookup 100 priority 100
ip route replace default via 10.250.N.1 dev fvsvNn table 100
```

Only packets of connections that entered from the veth are steered. The
client's own outer connection starts locally (OUTPUT, never connmarked), and
forward-direction packets from the veth keep normal routing into the tunnel.

## The VPN gateway is never routed into its own tunnel

With split-horizon DNS the gateway's own name often sits under the routed
domain (`vpn.corp.example` resolves to an internal address through the tunnel).
If its address landed in the slot's destination set, a group device running
its own client would try to reach the gateway through the router's tunnel. So
for every VPN:

- its server's public IPs (resolved on the app host, cached 10 min) are added
  to `fvpn_svN_dst` as **`nomatch`** entries, which win over covering ranges.
  dnsmasq's later `ipset add` of the same /32 fails (already present), so the
  exclusion holds;
- when the server name is under one of its domains, the dnsmasq snippet adds
  `server=/<server>/#`, so it keeps resolving through the normal upstream.

## Data

- `config.json` → `split_vpns.vpns[]`: `id, type, slot, name, server, port,
  tunnel_mode, username, group_ids, domains, cidrs, use_pushed_routes,
  enabled, pushed_routes, pushed_dns, last_connected_at`, and for NetExtender
  `login_domain, cert_sha256`. Default port per type: 691 / 4433.
- **Or SOPS**: with `secret_ref` set, `split_vpns.<ref>.{username,password,totp_secret}`
  is decrypted from `secrets/flint.enc.yaml` on demand (see `docs/sops-secrets.md`);
  nothing is copied into `secrets.enc`.
- `secrets.enc` → `split_vpn_credentials: {id: {password, totp}}` (`totp` =
  parsed secret: base32 + digits/period/algorithm, from a bare secret or an
  `otpauth://totp/` URI); written with the master password (UI asks for it),
  loaded into memory on unlock.
- One-time codes are generated on demand (`modules/split_vpn/domain/totp.py`, RFC 6238,
  stdlib only) and never stored. If the current code has <10s left the
  connect waits for the next window (the emulated handshake is slow).

## Lifecycle

- **Connect** (`POST /api/split-vpns/:id/connect`, optional `{otp}` override): write ctl script +
  client config → `svctl.sh start` (sets up namespace, starts client, ≤150s)
  → `--status` → record pushed routes/DNS → `reapply_all()`.
- **reapply_all** runs on unlock and after every change, for all enabled VPNs
  with groups, tunnel up or not (fail-closed semantics). dnsmasq is only
  restarted when the snippet content changed (restart blips DNS for everyone).
- **Auto-connect monitor** (the module's `split-vpn-monitor` job running
  `SplitVpnService.check_and_reconnect`, started on unlock, stopped on lock): every 60s, for enabled VPNs with `auto_connect`
  and stored password + TOTP, reconnects when the tunnel is down. Failures
  back off exponentially (2 min → 1 h) so a wrong password can't lock the
  account. A manual disconnect pauses it until the next manual connect.
- After a router reboot the namespace is gone; the firewall include restores
  the routing rules (marked traffic hits the blackhole) and the monitor
  reconnects within a minute (while the app is unlocked).

## Runtime install

Nothing is downloaded. The runtime is three files built/obtained on the app
host and kept in the gitignored `runtime/` folder (see `tools/qemu/README.md`):

| File in `runtime/` | Source | Check |
|---|---|---|
| `VPNClient_5.3.10_Linux.tar.gz` | Barracuda download portal (dlportal.barracudanetworks.com → NAC / VPN Client, account required). May also sit in the repo root or `~/Downloads`. | archive sha256 pinned in `domain/constants.py::SPLITVPN_BARRACUDA`, plus per-binary sha256 for `barracudavpn` and `barracudavpn-daemon` (extracted from the `.deb` inside) |
| `qemu-x86_64-flint` (+ `.sha256`) | `tools/qemu/build.sh` (Docker): Debian's qemu 10.0.13 (hash-checked source) + `tools/qemu/rtnetlink-passthrough.patch`, static ARM64 | must match its `.sha256` |

Why the qemu patch: stock qemu-user rejects rtnetlink message types it has no
translator for (e.g. `RTM_*RULE`) with `EOPNOTSUPP`; the 5.3 daemon sends
policy-rule messages at startup and aborts with
`PNLNetlink Object could not be retrieved`. Passing unknown types through
unchanged is safe because x86-64 and ARM64 share byte order and LP64 struct
layout.

`POST /api/split-vpns/runtime/install` verifies the local files, extracts in
Python (no `ar`/`tar` binaries needed) and uploads with
`RouterAPI.write_bytes` (`scp -O` — the router has no sftp-server) to
`/etc/fvpn/splitvpn/bin/{qemu-x86_64,barracudavpn,barracudavpn-daemon}`.
`GET /api/split-vpns/runtime` returns `installed`, `files` (router copies
sha256-checked; qemu against the local `.sha256` when present) and
`local_files: {barracuda_archive, qemu}` (which install sources exist
locally; the UI names the missing ones).

## Group tunnel down ("Proton off, work VPN on")

A group can disconnect its Proton tunnel and keep using the split VPN. Two things
would otherwise break, both seen live:

- **GL empties `src_mac_<tunnel>`** when a kernel WG/OpenVPN rule is disabled
  (`from_mac` in UCI stays). Matching only that set leaves the tunnel up but
  unused. So each slot also matches its own `fvpn_svN_src` (`hash:mac`),
  filled from the group members (`AssignmentService.resolve_assignments`: UCI
  `from_mac` + proton-wg store) on every `reapply_all`, in the firewall
  include too, and refreshed after each device assignment
  (`on_assignment_changed`, on the `AssignmentChanged` event that
  `PUT /api/devices/<mac>/profile` publishes).
  The group-ipset rule is kept as well, so a device the tracker auto-assigns
  works right away while the tunnel is up.
- **The tunnel's dnsmasq instance disappears** with the tunnel, and the group's
  DNS falls back to the main dnsmasq. The snippet is therefore always written to
  `/tmp/dnsmasq.d` too. Side effect: other main-dnsmasq clients can resolve the
  work domains, but their traffic isn't marked (wrong source), so they can't
  reach them.

While Proton is disconnected, the group's other traffic leaves through the WAN
directly (GL drops the disabled rule's kill switch too; seen live 2026-11-24).
Work traffic still takes the split VPN's prio-90 rule.

## rp_filter on the host veth must be 0

Replies from work hosts arrive on `fvsvNh` while the router's own route to them points at the WAN. Even loose reverse-path filtering (`2`) drops them: the kernel validates the source with `iif lo`, and GL's `iif lo` policy rules (table 16800, rtp2 local policy) don't return a unicast route for work ranges, so validation fails with `EXDEV` (`ip route get <client> from <work-ip> iif fvsvNh` → "Cross-device link"). Symptom: ICMP/TCP replies are counted in conntrack (TCP stuck in `SYN_RECV`) but never forwarded to the client. `svctl.sh` sets `rp_filter=0` on the veth; the namespace firewall only admits tunnel replies, so this doesn't open anything.

## Presence mode ("the router steps aside")

The work account allows **one session**, so a router that reconnects within a minute would kick the laptop whenever it connects from outside. With `connect_mode: "presence"` the monitor (`SplitVpnService._decide`, every 60 s) holds the session only while one of `presence_macs` is home:

| Situation | Decision (`auto_state`) |
|---|---|
| Device home (WiFi association on any `ra*/rax*`, or ARP `REACHABLE/DELAY/PROBE` — `STALE` lingers after leaving) and no own tunnel | hold / reconnect — `connected`, `home` |
| Device runs its own client (conntrack flow from its IP to the gateway IP; the router's client connects from `10.250.N.2`, never a LAN IP) and `yield_to_device_tunnel` | release immediately, never reconnect — `standby`, `own_tunnel` |
| Device left, within `presence_grace_min` (default 5) of last seen | keep the session — `releasing`, `release_at` |
| Grace over / still away | release; **never reconnect while away** — `standby`, `away` |

One read-only SSH call per pass (`build_presence_command` / `parse_presence`); the gateway IP is resolved on the app host and cached 10 min. A failed probe keeps the current state (never flaps the tunnel). A manual Disconnect still pauses everything (`paused`, `manual`). Releases go straight to the router (they don't set the manual pause). `auto_state` is exposed on `GET /api/split-vpns` and shown on the card; decisions are logged in `logs/app.log`.
