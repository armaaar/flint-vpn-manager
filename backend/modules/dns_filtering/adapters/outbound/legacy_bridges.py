"""Temporary bridges into not-yet-migrated legacy code.

- ``config_store`` → ``persistence.secrets_manager.config_store`` (config.json)
- ``filter_targets`` → which dnsmasq instance serves each group with
  ``adblock`` on, from the profile store + route_policy. Becomes the
  vpn_routing module's public API when it migrates.
"""

from __future__ import annotations


def config_store():
    import persistence.secrets_manager as sm
    return sm.config_store()


def filter_targets(router):
    def targets() -> set[str]:
        import persistence.profile_store as ps
        from consts import (
            PROFILE_TYPE_NO_INTERNET, PROFILE_TYPE_NO_VPN, PROFILE_TYPE_VPN,
            PROTO_WIREGUARD_TCP, PROTO_WIREGUARD_TLS,
        )
        profiles = ps.load().get("profiles", [])
        wanted = [p for p in profiles if p.get("adblock")]
        if not wanted:
            return set()
        rp_rules = router.uci.show("route_policy")  # one SSH call
        out: set[str] = set()
        for p in wanted:
            ptype = p.get("type")
            if ptype == PROFILE_TYPE_NO_INTERNET:
                continue
            if ptype == PROFILE_TYPE_NO_VPN:
                out.add("main")
                continue
            if ptype != PROFILE_TYPE_VPN:
                continue
            ri = p.get("router_info", {})
            if ri.get("vpn_protocol", "") in (PROTO_WIREGUARD_TCP, PROTO_WIREGUARD_TLS):
                # proton-wg tunnels run their own standalone dnsmasq
                if ri.get("tunnel_name"):
                    out.add(ri["tunnel_name"])
            elif ri.get("rule_name"):
                via = rp_rules.get(ri["rule_name"], {}).get("via", "")
                if via and via != "novpn":
                    out.add(via)
        return out
    return targets
