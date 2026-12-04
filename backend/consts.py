"""Shared constants for Flint VPN Manager.

Centralizes magic strings used across multiple modules to eliminate
connascence of meaning.
"""

# Profile types
PROFILE_TYPE_VPN = "vpn"
PROFILE_TYPE_NO_VPN = "no_vpn"
PROFILE_TYPE_NO_INTERNET = "no_internet"
VALID_PROFILE_TYPES = {PROFILE_TYPE_VPN, PROFILE_TYPE_NO_VPN, PROFILE_TYPE_NO_INTERNET}

# VPN protocols
PROTO_WIREGUARD = "wireguard"
PROTO_WIREGUARD_TCP = "wireguard-tcp"
PROTO_WIREGUARD_TLS = "wireguard-tls"
PROTO_OPENVPN = "openvpn"

# Per-protocol tunnel MTU (bytes). The wg-tls / wg-tcp values account for
# Proton's TCP+TLS re-encapsulation overhead (~120B vs ~60B for plain WG).
# Used at create-time; stored per-tunnel in the proton-wg .env so it
# survives reconnects and informs MSS clamping in mangle_rules.sh.
# Override per-profile via profile.options["mtu"].
PROTO_DEFAULT_MTU = {
    PROTO_WIREGUARD: 1420,      # plain UDP — current default
    PROTO_WIREGUARD_TCP: 1380,  # TCP framing, no TLS
    PROTO_WIREGUARD_TLS: 1320,  # TLS-over-TCP — needs the most headroom
}
# IPv6 minimum MTU; never clamp below this on a v6-enabled tunnel.
MTU_FLOOR_V6 = 1280

# IPv6 dual-stack support
IPV6_FWD_SCRIPT = "/etc/fvpn/ipv6_forward.sh"  # owner: shared.router.coordination.ipv6_forward
IPV6_MANGLE_SCRIPT = "/etc/fvpn/ipv6_mangle_rules.sh"
PROTON_WG_IPV6_ADDR = "2a07:b944::2:2/128"
PROTON_IPV6_DNS = "2a07:b944::2:1"

# Tunnel health states
HEALTH_GREEN = "green"
HEALTH_AMBER = "amber"
HEALTH_RED = "red"
HEALTH_CONNECTING = "connecting"
