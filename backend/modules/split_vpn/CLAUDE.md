# modules/split_vpn — third-party VPNs for selected destinations

Read `docs/internals/split-vpn-internals.md` first. A split VPN (Barracuda
CloudGen/TINA or SonicWall NetExtender) runs on the router in netns
`fvpn_sv<N>` and carries only the configured domains/CIDRs (+ usable pushed
routes) for the selected groups; everything else keeps the group's tunnel.

## Shape

- `domain/` (pure): `constants.py` (slots, marks 0xA000+N·0x1000, tables
  1010+N, chains, paths, runtime pins), `settings.py` (address/domain/pin
  normalisation, client config rendering = validation), `vpns.py` (record
  defaults, slot allocation, field rules, pushed-route filter, connected
  test, routing instance), `totp.py` (RFC 6238).
- `application/service.py` — CRUD, credentials (app vault or SOPS ref),
  connect/disconnect, `reapply_all`, the auto-connect / presence monitor
  (`check_and_reconnect`), runtime install. Ports in `ports.py`.
- `adapters/outbound/` — `router_split_vpn.py` (svctl script, routing
  commands, dnsmasq snippets, presence probe), `runtime_artifacts.py` (local
  pinned archives, `runtime/`), `config_store.py` (`split_vpns`),
  `dns_resolver.py`, `legacy_bridges.py` (secrets vault, SOPS, group
  lookups via `modules/vpn_routing/application/group_directory.py` until vpn_routing/devices migrate).
- `module.py` — unlock: load credentials from the session secrets,
  `reapply_all`, start the `split-vpn-monitor` job (60s). Reacts to
  `GroupDeleted` (drop the group) and `AssignmentChanged` (refresh device sets).

## Rules

- Routing is applied whether or not the tunnel is up: marked traffic hits a
  blackhole while it's down (fail closed). Never route pushed routes broader
  than /8 (tunnel-all servers push 0.0.0.0/1 + 128.0.0.0/1).
- Credentials never appear in config.json, SSH command strings or logs.
- Auto-connect backs off exponentially (2 min → 1 h) so a wrong password
  can't lock the work account; a manual disconnect pauses it.
- Presence mode: the work account allows one session — the router holds it
  only while a presence device is home and not running its own client, then
  releases it after the grace period.
- Every runtime byte uploaded to the router is sha256-verified first.

The Barracuda 5.3.10 client (`barracudavpn-daemon` + `barracudavpn` CLI) runs
in netns `fvpn_sv<N>` under a patched `qemu-x86_64` (tools/qemu/); the
generated `svctl.sh` is the only thing that starts/stops it. Daemon and CLI
share `/tmp/fvsv<N>run` bind-mounted over `/run` (OpenWrt has no `/run`, and
each `ip netns exec` has its own mount namespace). The tunnel is an L3 **`tap0`**
(the namespace firewall allows `tun+` and `tap+`). Credentials reach svctl on
stdin from a 0600 tmpfs file — never put a password or OTP in an SSH command
string or a log (svctl itself passes them to the CLI as args, root-visible on
the router only while it runs). OTPs come from `domain/totp.py`. Only one
connected Barracuda instance is guaranteed (no `unshare`, so the daemon's
message queues aren't per-slot).

**NetExtender** slots (`nx.conf` in the slot dir) run SonicWall's native ARM64
`NEService`/`nxcli` through the bundled glibc loader in `bin/nx/`
(`ld-linux-aarch64.so.1 --library-path`, the router is musl). nxcli needs
a pty: it runs under util-linux `script` reading a FIFO, and svctl answers
"(I:Input Passcode, Q:Quit)" with `I`, then "Input the passcode:" with the
OTP (each answer newline-terminated). svctl pins the gateway cert itself
(`openssl s_client`) before running nxcli with `--always-trust`.
