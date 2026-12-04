# backend/shared — the shared kernel

Technical plumbing every module may use. **No business rules here**, and
`shared` must never import `modules` or a legacy package (`services`,
`router`, `vpn`, `routes`, `background`, `persistence`, `proton_vpn`) —
enforced by `.importlinter` (`tests/architecture`).

| Path | What |
|---|---|
| `router/ssh.py` | `RouterSsh` transport: `exec`, `exec_bytes`, `read_file`, `write_file`, `write_bytes` |
| `router/guard.py` | `CommandGuard` — refuses forbidden commands before they are sent |
| `router/tools/` | generic CLI wrappers: `Uci`, `Ipset`, `Iptables`/`Ip6tables`, `Iproute`, `ServiceCtl`, `wg_show`, `Files` (hash-checked deploy), `Procd` (fvpn-* services) |
| `router/coordination/` | one owner per shared router resource: `uci_transaction`/`uci_atomic`, tunnel IDs, `DnsmasqInstances`, `Ipv6Forward`, `ChainOrder`, firewall reloads |
| `module.py` | `Module` protocol + `UnlockContext` |
| `jobs.py` | `BackgroundJob` (interval daemon thread) |
| `events.py` | in-process `EventBus` (`bus`) + events (`GroupDeleted`, `GroupChanged`, `AssignmentChanged`, `DevicesChanged`, `NetworksChanged`) — modules react to each other through these, never by calling each other from routes |
| `persistence/config_store.py` | `ConfigStore`: locked, atomic (`os.replace`) read-modify-write of `config.json`; `mutate(fn)` for nested sections; `ConfigSection` for one section |
| `persistence/profile_store.py` | `profile_store.json` (groups, device assignments, display order) — atomic JSON, router backup is its truth on unlock |
| `persistence/secrets_manager.py` | Fernet-encrypted `secrets.enc` (master password) + the process-wide `config_store()` |
| `persistence/sops_store.py` | SOPS-encrypted secrets (`secrets/*.enc.yaml`): auto-unlock password, split VPN credentials |

`router/hub.py` — `RouterHub(RouterSsh)`: the transport plus lazily-built
tools (`uci`, `ipset_tool`, `iptables`, `ip6tables`, `iproute`,
`service_ctl`) and `get_router_fingerprint()`. What modules get as
`UnlockContext.router` (VPN routing's `RouterAPI` extends it with facades).

## Transport rules

- **CommandGuard** blocks `network reload|restart`, `firewall restart`,
  `rtp2.sh`, `ifup`/`ifdown`, `conntrack -D|-F`. Opting out takes
  `exec(..., allow_unsafe=("<rule>",))` plus a comment saying why — today
  only the new-LAN-bridge `ifup` in `modules/lan_access/adapters/outbound/router_lan_access.py` does.
  Never widen the guard's allow-list to make a test pass.
- Only connect/reconnect is locked. `exec` runs concurrently — never add a
  global exec lock (split-VPN connect takes ~180s).
- Writes are atomic through a hidden `.<name>.fvpn-tmp` sibling (dnsmasq
  `conf-dir` skips dotfiles) and keep the target's mode (busybox has **no
  `stat`**: `cp -p` first). Pre-create secret files with `umask 077; : > f`
  before writing — the mode carries over.
- The router has **no sftp-server**: ≥1MB writes go via `scp -O`.
- `exec` raises only when exit≠0 **and** stderr non-empty (legacy contract);
  `exec_bytes` raises on any non-zero exit.
- Tests replace `exec` on the instance; `read_file` goes through `self.exec`
  on purpose. Keep it that way.

## Shared router resources — go through a coordinator

- **UCI staging is global**: a `uci commit X` persists everything anyone
  staged for X. Hold `uci_transaction()` across the whole set→commit —
  `@uci_atomic` on short methods, `with uci_transaction():` around just the
  set→commit region when the method also restarts vpn-client or wifi (don't
  block other writers for 90s). `Uci.commit/multi/batch*/ensure_firewall_include`
  take it themselves. Re-entrant; only serialises our own threads.
- **Tunnel IDs (300–399)**: only `coordination.tunnel_ids.next_tunnel_id`.
- **`/etc/fvpn/ipv6_forward.sh`**: only `coordination.ipv6_forward.Ipv6Forward`
  (`write(accepts)` from the proton-wg IPv6 rebuild; `ensure_present()` on unlock
  never overwrites an existing script).
- **dnsmasq**: `DnsmasqInstances`. GL instances (main `cfgXXXX`,
  `wgclientN`) run in a **procd ujail** that mounts only the UCI
  `logfacility` path writable — a `log-facility=` in a conf-dir snippet
  kills LAN DNS. Query logging = UCI `logqueries`/`logfacility` for GL,
  config lines for our standalone `protonwgN` (written by the proton-wg
  facade from `standalone_log_lines()` / `STANDALONE_LOG_SHELL`). The
  router-side flag `/etc/fvpn/dnsmasq_query_log.on` is the truth. Query logs
  are `/tmp/fvpn_dnslog_<instance>.log` — **directly in /tmp, never a
  subdirectory**: GL's init `touch`es the path before the jail mount, and at
  boot a subdirectory doesn't exist yet → dnsmasq fails to start.
  `/etc/init.d/dnsmasq restart` blips DNS for the whole LAN — rate-limited,
  never from a firewall include. Standalone configs pass `dnsmasq --test`
  before a restart.
- **Chain heads**: our jumps from shared chains (`FORWARD`, mangle
  `ROUTE_POLICY`, nat `POSTROUTING`) are ordered and de-duplicated by
  `coordination.chain_order` — `/etc/fvpn/chain_order.sh`, the **last**
  firewall include, also run via `ChainOrder.apply()` after any runtime
  `-I <chain> 1`. Adding a new head jump? Add it to `HEADS` in the right
  place. `Uci.ensure_firewall_include` keeps `fvpn_chain_order` last.
- **Firewall reloads / vpn-client restarts**: `ServiceCtl.reload("firewall")`
  and `ServiceCtl.restart("vpn-client")` are serialised and coalesced
  (`coordination.firewall_reload`) — never put a raw `/etc/init.d/vpn-client
  restart` in an exec string (two in parallel run two `rtp2.sh` side by side,
  fighting over the xtables lock — seen live on a quick disconnect+connect).

## Router shell rules that bit us (all modules)

- **Never `pgrep -f`/`pkill -f` on a string that also appears in your own
  command line** (local shell or the remote `sh -c` over SSH) — it matches
  and kills the shell running it. Kill by PID, by exact process name
  (`pgrep -x`), by exact `/proc/<pid>/cmdline` match (see
  `DnsmasqInstances.restart_standalone`), or by namespace.
- **busybox**: `sleep` takes whole seconds; `timeout` runs binaries, not
  shell functions; no `stat`, `unshare`, `nc -z`, `date +%N`, `grep -P`.
  Test generated scripts against busybox (`ssh root@192.168.8.1 sh -n`).
- Put command *construction* in pure functions so tests assert strings.
- Every iptables rule we own lives in an `fvpn_*` firewall include
  (`reload='1'`) so it survives `firewall reload`. `--comment` tags must not
  contain spaces.
- Our procd services are named `fvpn-*` (`Procd` refuses anything else).

## fwmark / table map (mask 0xf000)

| Mark | Owner | Table |
|---|---|---|
| 0x1000–0x5000 | GL vpn-client (kernel WG / OVPN) | 1001–1005, prio 6000 |
| 0x6000, 0x7000, 0x9000, 0xf000 | proton-wg | 1006, 1007, 1009, 1015, prio 6000 |
| 0x8000 | VPN bypass (WAN) | 1008, prio 100 |
| 0xa000–0xd000 | split VPN slots 0–3 | 1010–1013, prio 90 |

Pick new marks only from what's left, and update this table. The connmark
is only saved for DNS flows — conntrack entries of normal traffic show
`mark=0`, so don't derive egress from conntrack marks.
