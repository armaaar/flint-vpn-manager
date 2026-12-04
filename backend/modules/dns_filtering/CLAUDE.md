# modules/dns_filtering — DNS ad/tracker blocking

The merged blocklist `/etc/fvpn/blocklist.hosts` (`0.0.0.0 d` + `:: d`) is
loaded with an `addn-hosts` snippet (`fvpn-adblock`) in the conf-dir of each
dnsmasq instance serving a group with `adblock` on: `/tmp/dnsmasq.d` (main,
no-VPN groups) or `/tmp/dnsmasq.d.<iface>` (VPN tunnel). Router details:
`docs/internals/router-features-translation.md` (DNS ad blocking).

## Shape

- `domain/blocklist.py` — presets, hosts parsing, merge/render, hash,
  legacy `blocklist_url` migration (pure).
- `application/service.py` — settings, `update_now`, `daily_update`,
  `sync` (targets → router), blocked-domain search. Ports: router adapter,
  config.json `adblock` section, an HTTPS fetcher, and `FilterTargets`
  (which dnsmasq serves each adblock group — a legacy bridge over the
  profile store + route_policy until vpn_routing migrates).
- `module.py` — subscribes to `GroupChanged` (→ `sync`), runs the
  `dns-filtering-daily` job while unlocked.

## Rules

- Snippets are injected **only** when the blocklist file has content; an
  empty/missing file removes them all (no stale blocking after a failed
  update). `sync` re-downloads first if groups want it and the file is gone
  (new router).
- Removing a snippet needs a dnsmasq **restart** of that instance
  (`DnsmasqInstances.restart_for_ifaces`): SIGHUP does not unload
  `addn-hosts`. Adding/keeping only needs SIGHUP. Never `pgrep -f`.
- The conf-dirs are shared with split VPN and proton-wg: touch only
  `fvpn-adblock`, never wipe a directory.
- `/etc/fvpn/adblock_rules.sh` (fw3 include) re-injects snippets after a
  firewall reload from `/etc/fvpn/adblock_ifaces.txt`.
- Daily refresh: once per local day; a restart the same day (saved
  `last_updated`) or a first check with the list already on the router
  skips the download; identical content (sha256) skips the upload.
- Blocked-domain search runs on the router (100K+ lines); the term is
  shell-quoted and matched literally.
