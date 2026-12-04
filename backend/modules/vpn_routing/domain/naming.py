"""Router artifact names owned by VPN routing."""

# proton-wg device membership ipset: ``pwg_mac_<tunnel_id>`` (immune to
# vpn-client restarts, which flush GL's ``src_mac_*`` sets).
PWG_IPSET_PREFIX = "pwg_mac_"
