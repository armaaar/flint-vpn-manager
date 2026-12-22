# modules/vpn_bypass — traffic that skips the VPN

Exceptions (destination CIDRs, domains, ports — optionally per group or
device) that leave via WAN even for VPN groups. Router side:
`docs/internals/router-features-translation.md` (VPN bypass section).

## Shape

- `domain/exceptions.py` — the rules: rule blocks (AND inside, OR between),
  scope validation, preset resolution, dropping a deleted group.
  `domain/presets.py` — built-in presets (Riot, …).
- `application/service.py` — CRUD + apply, against ports (`BypassRouter`,
  `BypassStore`, `GroupIpsets`).
- `adapters/outbound/router_vpn_bypass.py` — `FVPN_BYPASS` mangle chain
  (mark 0x8000), `fvpn_byp_*` ipsets, table 1008 / prio 100, dnsmasq `ipset=`
  lines (needs dnsmasq-full), firewall include `/etc/fvpn/vpn_bypass.sh`.
  `config_store.py` — the `vpn_bypass` section of config.json via the locked
  `ConfigStore`. `peers.py` — `GroupIpsets`, group→ipset lookup over the
  vpn_routing public API.
- `module.py` — `VpnBypassModule`: reapplies on unlock, subscribes to
  `GroupDeleted` (drops the group from scoped exceptions; an exception left
  with no target is disabled).

## Rules

- `FVPN_BYPASS` must stay ahead of every tunnel MARK chain in
  `ROUTE_POLICY` — `shared.router.coordination.chain_order` owns that order
  (and the adapter calls `ChainOrder.apply()` after inserting).
- Domain rules go into **every** dnsmasq conf-dir (main + per tunnel), and a
  re-apply must not flush learned domain IPs: dnsmasq adds an IP only on an
  upstream answer, so cached names would fall back to the VPN.
- Never write `config.json` directly — always `BypassStore.mutate`.
- Test data: `10.x` / `192.0.2.x` CIDRs, example domains.
