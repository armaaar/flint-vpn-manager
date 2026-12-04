# Router Layer Internals

How the backend talks to the GL.iNet Flint 2 over SSH. For the overall
package layout see [backend-structure.md](backend-structure.md); the
transport and coordinator rules are in
[backend/shared/CLAUDE.md](../../backend/shared/CLAUDE.md).

## Three-Layer Architecture

```
Feature adapters  each module's adapters/outbound/router_*.py
                  vpn_routing: router_policy, router_tunnel, router_firewall,
                    router_assignments, router_wireguard, router_openvpn,
                    router_proton_wg (+ ipset_ops, noint_sync) — wired into RouterAPI
                  other modules: router_devices, router_lan_access, router_mdns,
                    router_adblock, router_vpn_bypass, router_split_vpn,
                    router_log_source — built in each module.py
                  ↓ tool methods + raw ssh.exec()        ↘ shared/router/coordination
Tool layer        shared/router/tools/: uci, ipset, iptables (+Ip6tables), iproute,
                  service_ctl, wg_show, files, procd
                  ↓ ssh.exec()
SSH transport     shared/router/ssh.py (RouterSsh) + shared/router/guard.py (CommandGuard)
                  shared/router/hub.py (RouterHub) = transport + lazy tools
```

Coordination (`shared/router/coordination/`) sits beside the tool layer: any
router resource that more than one adapter touches has exactly one owner
there — UCI transactions (`uci_lock`), tunnel IDs (`tunnel_ids`), dnsmasq
instances (`dnsmasq`), `/etc/fvpn/ipv6_forward.sh` (`ipv6_forward`), chain
heads (`chain_order`), firewall reloads / vpn-client restarts
(`firewall_reload`). Adapters call coordinators; they never re-implement them.

## SSH Transport (`shared/router/ssh.py`, `shared/router/guard.py`)

`RouterSsh` manages the Paramiko connection: `connect()`, `disconnect()`,
`exec(command)`, `exec_bytes(command)`, `read_file(path)`,
`write_file(path, content)`, `write_bytes(path, data)`.

- Only connect/reconnect is locked; commands run concurrently (split-VPN
  connect takes ~180s — never add a global exec lock).
- `CommandGuard` refuses forbidden commands (network reload/restart,
  firewall restart, `rtp2.sh`, `ifup`/`ifdown`, `conntrack -D|-F`) before
  they are sent. Opting out takes `exec(..., allow_unsafe=("<rule>",))` plus
  a comment — today only the new-bridge `ifup` in
  `modules/lan_access/adapters/outbound/router_lan_access.py`.
- **A command is never re-sent.** Reconnect-and-retry happens only when the
  channel failed to open. Once a command is sent, a timeout or a dropped
  connection raises — re-sending a `vpn-client restart` that was still
  running once left half-created tunnels behind. The read timeout has an
  idle ceiling of `LONG_COMMAND_IDLE` (900s).
- Writes are atomic (hidden `.<name>.fvpn-tmp` sibling + `mv`, mode kept);
  ≥1MB goes via `scp -O` (no sftp-server on the router).
- `exec` raises only when exit≠0 **and** stderr is non-empty; `exec_bytes`
  raises on any non-zero exit.

## The hubs: `RouterHub` and `RouterAPI`

- **`RouterHub(RouterSsh)`** (`shared/router/hub.py`) — transport plus
  lazily-built, cached tools: `uci`, `ipset_tool`, `iptables`, `ip6tables`,
  `iproute`, `service_ctl`, and `get_router_fingerprint()` (br-lan MAC).
  This is the contract of `UnlockContext.router`.
- **`RouterAPI(RouterHub)`**
  (`modules/vpn_routing/adapters/outbound/router_api.py`) — adds VPN
  routing's facades as lazy properties: `policy`, `tunnel`, `firewall`,
  `devices`, `wireguard`, `openvpn`, `proton_wg`, `ipset_ops`, `noint`. No
  business logic. `modules.vpn_routing.module.build_router()` builds it, and
  the system module's `SessionService` hands it to every module on unlock.

Other modules use only the hub part: each `module.py` has a
`build_router_adapter(router)` that constructs its own adapter from the hub's
tools (`router.uci`, `router.iptables`, …, `router` as the SSH executor).
`tests/architecture/test_router_hub_usage.py` checks that every
`ctx.router.<attr>` a `module.py` reads actually exists on `RouterAPI`.

## Tool Layer (`shared/router/tools/`)

Typed wrappers with consistent quoting, error handling and idempotency.
Each takes an `SshExecutor` (anything with `exec`/`write_file`/`read_file` —
normally the hub) and builds the shell command.

| Class | Wraps | Key conventions |
|-------|-------|-----------------|
| `Uci` | `uci` CLI | `_quote()` single-quote escaping, `batch_set()` / `batch_sections()`, `parse_show()`, `ensure_firewall_include()` (keeps `fvpn_chain_order` last); `commit`/`multi`/`batch*` take the UCI transaction lock themselves |
| `Ipset` | `ipset` CLI | `-exist` on create/add, `2>/dev/null \|\| true` on remove/destroy, `members()` parses awk output |
| `Iptables` / `Ip6tables` | `iptables` / `ip6tables` | `ensure_chain()` / `delete_chain()`, `insert_if_absent()` for the `-C \|\| -I` pattern |
| `Iproute` | `ip` CLI | `link_exists()` / `link_delete()` / `route_add()` / `rule_add()` / `neigh_show()` … |
| `ServiceCtl` | `/etc/init.d/*` + `wifi` | `reload/restart/start/stop/enable/disable` + `wifi_*`; firewall reload and vpn-client restart are serialised and coalesced via `coordination.firewall_reload` |
| `Files` | file deploy | `deploy()` is sha256-checked (skips the upload when unchanged); `ensure_dir`, `remove`, `exists` |
| `Procd` | `fvpn-*` procd services | refuses any service not named `fvpn-*` |
| `wg_show` | `wg show` | `parse_handshake_age()`, `parse_transfer()` — shared by `RouterTunnel` and `RouterProtonWG` |

**Raw `exec()` vs tool layer**: other router commands (`wg show`, `cat`,
`grep`, `pidof`, `ifstatus`, `ubus call`, `iwinfo`, `curl`, `mkdir`, `rm`,
`chmod`, `sed`) are fine as raw `exec()` calls — they're infrequent and
don't benefit from a wrapper. Put command *construction* in pure functions
so tests can assert the strings.

## Feature Adapters (facades)

Each adapter groups the router operations of one subsystem and receives its
tool dependencies explicitly — never the whole hub as a bag of tools:

```python
class RouterPolicy:
    def __init__(self, uci, ssh):
        self._uci = uci      # typed tool dependency
        self._ssh = ssh      # raw exec for grep/pipe queries only
```

**VPN routing** (`modules/vpn_routing/adapters/outbound/`, exposed on `RouterAPI`):

| Property | Class / file | Constructor dependencies |
|---|---|---|
| `policy` | `RouterPolicy` — `router_policy.py` | `(uci, ssh)` |
| `tunnel` | `RouterTunnel` — `router_tunnel.py` | `(uci, service_ctl, ssh, ipv6_mangle_rebuild=None)` |
| `firewall` | `RouterFirewall` — `router_firewall.py` | `(uci, ipset, service_ctl, ssh)` |
| `devices` | `RouterDevices` — `router_assignments.py` (device → VPN assignment) | `(uci, ipset, iproute, service_ctl, policy, ssh)` |
| `wireguard` | `RouterWireguard` — `router_wireguard.py` | `(uci, service_ctl, alloc_tunnel_id, ssh)` |
| `openvpn` | `RouterOpenvpn` — `router_openvpn.py` | `(uci, service_ctl, alloc_tunnel_id, ssh)` |
| `proton_wg` | `RouterProtonWG` — `router_proton_wg.py` | `(uci, ipset, iptables, iproute, service_ctl, alloc_tunnel_id, ssh)` |
| `ipset_ops` | `IpsetOps` — `ipset_ops.py` | proton-wg `pwg_mac_*` membership + reconciliation |
| `noint` | `NointSync` — `noint_sync.py` | `fvpn_noint_ips` ipset + WAN REJECT rule |

`alloc_tunnel_id` is `shared.router.coordination.tunnel_ids.next_tunnel_id`
(scans route_policy, ipsets and proton-wg `.env` files for the next free ID,
300–399). `router_types.py` holds the TypedDicts (`WgRouterInfo`,
`OvpnRouterInfo`, `ProtonWgRouterInfo`, `TunnelStatus`, `DhcpLease`,
`FlintVpnRule`). VPN-routing application code reaches these only through the
injected router (`router.ipset_ops`, `router.noint`, …), never by importing
the adapter modules.

**Other modules** (built in each `module.py`):

| Module | Class / file | Constructor dependencies |
|---|---|---|
| devices | `RouterDeviceInventory` — `modules/devices/adapters/outbound/router_devices.py` | `(uci, iproute, service_ctl, ssh)` |
| lan_access | `RouterLanAccess` — `modules/lan_access/adapters/outbound/router_lan_access.py` | `(uci, iptables, service_ctl, ssh, ip6tables=None)` |
| lan_access | `RouterMdns` — `modules/lan_access/adapters/outbound/router_mdns.py` | `(uci, service_ctl, ssh)` |
| dns_filtering | `RouterAdblock` — `modules/dns_filtering/adapters/outbound/router_adblock.py` | `(uci, ipset, iptables, service_ctl, ssh, ip6tables=None)` |
| vpn_bypass | `RouterVpnBypass` — `modules/vpn_bypass/adapters/outbound/router_vpn_bypass.py` | `(uci, ipset, iptables, iproute, service_ctl, ssh, ip6tables=None)` |
| split_vpn | `RouterSplitVpn` — `modules/split_vpn/adapters/outbound/router_split_vpn.py` | `(uci, ssh)` |
| activity | `RouterActivityLogSource` — `modules/activity/adapters/outbound/router_log_source.py` | `(ssh, dnsmasq: DnsmasqInstances, files=None, procd=None)` |

The constructor tells you at a glance what an adapter depends on; using a
tool it wasn't given is an `AttributeError`, not a silent success.

## Access Pattern

```python
from modules.vpn_routing.module import build_router

router = build_router("192.168.8.1", key_filename="~/.ssh/id_ed25519")  # RouterAPI

# VPN routing (application code, via the injected router)
router.policy.get_flint_vpn_rules()
router.tunnel.get_tunnel_health(rule_name)
router.wireguard.upload_wireguard_config(...)
router.devices.set_device_vpn(mac, rule_name)

# Any other module (module.py, on unlock)
from modules.lan_access.module import build_router_adapter
lan = build_router_adapter(ctx.router)   # RouterLanAccess over the hub's tools
lan.get_networks()
```

Tools and facades are created on first property access and cached for the
lifetime of the hub.

## Testing Patterns

Shared fixtures: `tests/router_fakes.py` provides mock `ssh`, `uci`,
`ipset`, `iptables`, `iproute`, `service_ctl` (import with
`from tests.router_fakes import *` in a conftest).

### Pattern 1: Real `RouterAPI` with mocked `exec` (facade integration)

`tests/test_vpn_routing/test_router_api.py`. A real `RouterAPI` whose
`exec()` is replaced by a pattern-matching mock:

```python
@pytest.fixture
def mock_router():
    router = RouterAPI("192.168.8.1", password="test")
    router._client = MagicMock()
    router._exec_responses = {}
    router._exec_calls = []
    def mock_exec(command, timeout=30):
        router._exec_calls.append(command)
        for pattern, response in router._exec_responses.items():
            if pattern in command:
                return response
        return ""
    router.exec = mock_exec
    return router
```

Facades are lazy and receive the `RouterAPI` as their SSH executor, so
`mock_router.tunnel.get_tunnel_health(...)` builds a real `RouterTunnel`
that calls the mocked exec. Replace `exec` on the instance — `read_file`
goes through `self.exec` on purpose.

### Pattern 2: Adapter unit tests with mock tools

`tests/test_vpn_routing/router_adapters/` (one file per facade) and each
module's `tests/test_<module>/test_router_adapter.py`. Build the adapter
from the `router_fakes` fixtures and assert on tool calls / command strings:

```python
@pytest.fixture
def lan(uci, iptables, service_ctl, ssh):
    return RouterLanAccess(uci, iptables, service_ctl, ssh)
```

Adapters with many raw commands use a small recording fake SSH instead
(e.g. `RecordingSsh` in `tests/test_activity/test_adapters.py`).

### Pattern 3: Full `MagicMock` router (use-case / service tests)

`tests/test_vpn_routing/test_vpn_service.py`, `test_assignment_service.py`,
`test_tunnel_strategy.py`, `test_module.py`. The router is a `MagicMock()`,
so facade calls auto-create sub-mocks:

```python
mock_router = MagicMock()
mock_router.policy.get_flint_vpn_rules.return_value = [...]
mock_router.tunnel.get_tunnel_health.return_value = "green"
```

Modules with ports (lan_access, split_vpn, activity, …) test their use cases
against in-memory fakes of the ports instead.

### Pattern 4: Tool-layer and transport unit tests

`tests/test_shared/tools/` (one file per tool) and `tests/test_shared/`
(`test_ssh.py`, `test_guard.py`, `test_coordination.py`,
`test_files_procd.py`). Each tool takes a `MagicMock()` SSH executor and
tests assert the exact shell command:

```python
def test_set_simple(uci, ssh):
    uci.set("route_policy.rule.enabled", "1")
    ssh.exec.assert_called_once_with("uci set route_policy.rule.enabled='1'")
```

`tests/test_shared/tools/test_integration.py` runs against the live router
and is `@pytest.mark.integration` (excluded by default).

## Key Design Decisions

1. **Tools don't call other tools**: each tool class only calls
   `self._ssh.exec()`. Cross-tool orchestration happens in the adapters.

2. **Idempotency is built into tools**: `Ipset.create()` always uses
   `-exist`, `Iptables.delete_chain()` suppresses errors, `Uci.delete()`
   uses `2>/dev/null; true`. Callers don't add error suppression.

3. **Firewall reload is explicit**: tool methods never reload the firewall
   implicitly. The adapter decides when to reload after a batch of changes —
   through `ServiceCtl.reload("firewall")`, which coalesces concurrent
   reloads.

4. **Constructor injection**: adapters declare exactly which tools they use,
   which keeps dependencies visible and prevents accidental coupling.

5. **The hubs hold no business logic**: `RouterHub` is transport + tools;
   `RouterAPI` adds VPN routing's facade properties and nothing else.

6. **Shared resources have one owner**: anything two adapters could both
   write (UCI staging, dnsmasq conf-dirs and restarts, chain heads, tunnel
   IDs, `ipv6_forward.sh`) goes through `shared/router/coordination`.

7. **Raw `exec()` is OK for non-tool commands**: wrapping `cat`, `ubus call`
   or `iwinfo` would add ceremony without benefit.
