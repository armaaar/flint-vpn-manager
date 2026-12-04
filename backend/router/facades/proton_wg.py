"""Router proton-wg facade — userspace WireGuard TCP/TLS tunnel lifecycle.

Extracted from router_api.py. Manages the full lifecycle of proton-wg
tunnels: process, interface, routing, firewall zones, mangle rules,
and init.d boot persistence.
"""

import re
import time

from consts import (
    HEALTH_AMBER,
    HEALTH_CONNECTING,
    HEALTH_GREEN,
    HEALTH_RED,
    MTU_FLOOR_V6,
    PROTO_DEFAULT_MTU,
    PROTO_WIREGUARD_TCP,
    PROTO_WIREGUARD_TLS,
)
from router.tools.uci import Uci
from shared.router.coordination.dnsmasq import (
    QUERY_LOG_FLAG,
    STANDALONE_LOG_SHELL,
    standalone_kill_shell,
    standalone_log_lines,
    standalone_running_test,
    standalone_start_shell,
)
from shared.router.coordination.uci_lock import uci_atomic, uci_transaction

PROTON_WG_MARKS = ["0x6000", "0x7000", "0x9000", "0xf000"]
PROTON_WG_DIR = "/etc/fvpn/protonwg"
PROTON_WG_BIN = "/usr/bin/proton-wg"
# Sysctl file emitted from code so a fresh router reproduces the same state.
# tcp_mtu_probing=1 lets the router's own TCP stack escape PMTU black holes
# inside Proton's wg-tls tunnels, where ICMP "Packet Too Big" is unreliable.
FVPN_SYSCTL_PATH = "/etc/sysctl.d/99-fvpn.conf"
FVPN_SYSCTL_CONTENT = "net.ipv4.tcp_mtu_probing=1\n"
# Tag for our generated MSS clamp rules so we can find/remove them.
_MSS_COMMENT = "fvpn-mss"


def _default_mtu_for_socket_type(socket_type: str) -> int:
    """Map a proton-wg socket_type ("tcp"/"tls") to its default MTU."""
    proto = {"tcp": PROTO_WIREGUARD_TCP, "tls": PROTO_WIREGUARD_TLS}.get(
        socket_type, PROTO_WIREGUARD_TCP,
    )
    return PROTO_DEFAULT_MTU[proto]


def _read_env_mtu(env_content: str) -> int:
    """Resolve a tunnel's MTU from its .env content.

    Prefers explicit ``FVPN_MTU`` then falls back to the per-protocol default
    derived from ``PROTON_WG_SOCKET_TYPE``. Older envs (pre-MTU support) have
    only the latter — they must keep working without a config rewrite.
    """
    socket_type = "tcp"
    for line in env_content.splitlines():
        if line.startswith("FVPN_MTU="):
            try:
                return int(line.split("=", 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith("PROTON_WG_SOCKET_TYPE="):
            socket_type = line.split("=", 1)[1].strip()
    return _default_mtu_for_socket_type(socket_type)


def _mss_for_mtu(mtu: int, family: str) -> int:
    """Compute the MSS to clamp at, given the tunnel MTU and IP family.

    IPv4 reserves 40 bytes for IP+TCP headers; IPv6 reserves 60 bytes
    (40 byte v6 header + 20 byte TCP). Floored at the IPv6 minimum so a
    user-supplied low MTU never produces a negative or sub-1280 MSS.
    """
    overhead = 60 if family == "ip6" else 40
    return max(MTU_FLOOR_V6 - overhead, mtu - overhead)


def _build_mss_clamp_cmds(tunnels: list) -> list[str]:
    """Build idempotent fixed-MSS clamp commands for proton-wg tunnels.

    Emits, per tunnel and per direction (forward/reverse), one IPv4 rule
    and (when v6 is enabled on that tunnel) one IPv6 rule. Each rule is
    tagged with a ``fvpn-mss`` comment scoped to the interface so the
    leading ``-D`` cleanup removes any prior copy before ``-I`` re-adds
    it — re-running the script is a no-op on the live state.

    Inserted at position 1 of FORWARD so the deterministic floor wins
    over fw3's ``--clamp-mss-to-pmtu`` rule (whose PMTUD source is
    unreliable inside wg-tls).
    """
    cmds: list[str] = []
    # Comment-based sweep first: removes any prior fvpn-mss rules regardless
    # of their MSS value (handles MTU changes between rebuilds).
    for bin_ in ("iptables", "ip6tables"):
        cmds.append(
            f"{bin_} -t mangle -S FORWARD 2>/dev/null | "
            f"grep -F '{_MSS_COMMENT}' | sed 's/^-A /-D /' | "
            f"while read -r line; do "
            f"{bin_} -t mangle $line 2>/dev/null; "
            f"done; true"
        )
    for iface, _mark, _ipset, _tid, mtu, ipv6_enabled in tunnels:
        v4_mss = _mss_for_mtu(mtu, "ip")
        v6_mss = _mss_for_mtu(mtu, "ip6")
        tag = f"{_MSS_COMMENT}-{iface}"
        for direction in ("-o", "-i"):
            cmds.append(
                f"iptables -t mangle -I FORWARD 1 {direction} {iface} "
                f"-p tcp --tcp-flags SYN,RST SYN "
                f"-m comment --comment '{tag}' -j TCPMSS --set-mss {v4_mss}"
            )
            if ipv6_enabled:
                cmds.append(
                    f"ip6tables -t mangle -I FORWARD 1 {direction} {iface} "
                    f"-p tcp --tcp-flags SYN,RST SYN "
                    f"-m comment --comment '{tag}' -j TCPMSS --set-mss {v6_mss}"
                )
    return cmds


# ── GL 4.11 VPN IP conflict check — gl_vpn_instance marker ─────────────────
#
# GL firmware 4.11 added "VPN IP address conflict detection": when a kernel
# WireGuard tunnel (wgclientN, GL vpn-client) comes up, the hotplug script
# /etc/hotplug.d/wireguard/ifup.sh runs client_check_ip_validity
# (/lib/functions/vpn_client_func.sh). It lists every local IPv4 address and
# treats one equal to the tunnel's own address as a conflict -- unless
# ``uci get network.<ifname>.gl_vpn_instance`` is '1', which marks the holder
# as another VPN client. Every Proton WG client uses 10.2.0.2/32, and our
# userspace protonwgN interfaces hold it without any network.* section, so a
# kernel WG tunnel (re)connected while a proton-wg tunnel is up gets stuck
# "connecting" forever (GL writes vpn_if_info/wgclientN/conflict_info).
#
# The fix is a marker-only network section per proton-wg interface. It has
# no device and is disabled, so netifd never manages it: NO network reload is
# needed (and network reload/restart is forbidden anyway).
_PWG_IFACE_RE = re.compile(r"protonwg[0-9]+")


def _check_pwg_iface(iface: str) -> str:
    """Refuse anything that isn't a protonwgN name (it becomes a UCI path)."""
    if not _PWG_IFACE_RE.fullmatch(iface or ""):
        raise ValueError(f"not a proton-wg interface name: {iface!r}")
    return iface


def build_gl_vpn_instance_marker_cmds(ensure=(), remove=()) -> list[str]:
    """Build the uci commands that add/remove gl_vpn_instance markers.

    For each interface in *ensure*, writes (idempotently)::

        network.<iface>=interface
        network.<iface>.proto='none'
        network.<iface>.disabled='1'
        network.<iface>.gl_vpn_instance='1'

    For each in *remove*, deletes ``network.<iface>`` -- but only if it is
    one of our markers (``gl_vpn_instance=1``), never another network.
    Ends with ``uci commit network`` and ``sync`` (flush to flash before
    anything risky happens; see backend/router/CLAUDE.md). Returns ``[]``
    when there is nothing to do. Never emits a network reload/restart.
    """
    cmds: list[str] = []
    for iface in ensure:
        sec = f"network.{_check_pwg_iface(iface)}"
        cmds += [
            f"uci set {sec}=interface",
            f"uci set {sec}.proto='none'",
            f"uci set {sec}.disabled='1'",
            f"uci set {sec}.gl_vpn_instance='1'",
        ]
    for iface in remove:
        sec = f"network.{_check_pwg_iface(iface)}"
        cmds.append(
            f"{{ [ \"$(uci -q get {sec}.gl_vpn_instance)\" != 1 ] || "
            f"uci -q delete {sec} || true; }}"
        )
    if cmds:
        cmds += ["uci commit network", "sync"]
    return cmds


# Proton-wg ipsets use a distinct prefix so vpn-client restart (which
# flushes all src_mac_* ipsets) never touches proton-wg device assignments.
PWG_IPSET_PREFIX = "pwg_mac_"
# Zones that should never be forwarded to a proton-wg tunnel.
_NON_FORWARD_ZONES = {"wan"}
_VPN_ZONE_PREFIXES = ("wgclient", "ovpnclient", "protonwg", "wgserver", "ovpnserver")



def stale_proton_wg_chains(listing: str) -> list[str]:
    """``TUNNELn_ROUTE_POLICY`` chains not owned by a GL route_policy rule.

    *listing*: chain names, then ``@@GL``, then ``uci show route_policy``
    ``.tunnel_id=`` lines. Used only when no proton-wg tunnel remains.
    """
    chains_part, _, gl_part = listing.partition("@@GL")
    owned = {"100"}
    for line in gl_part.splitlines():
        if ".tunnel_id=" in line:
            owned.add(line.split("=", 1)[1].strip().strip("'\""))
    out = []
    for chain in chains_part.split():
        tid = chain[len("TUNNEL"):-len("_ROUTE_POLICY")]
        if chain.startswith("TUNNEL") and chain.endswith("_ROUTE_POLICY") and tid.isdigit() \
                and tid not in owned:
            out.append(chain)
    return out

class RouterProtonWG:
    """Facade for proton-wg (WireGuard TCP/TLS) on the GL.iNet Flint 2."""

    def __init__(self, uci, ipset, iptables, iproute, service_ctl, alloc_tunnel_id, ssh):
        self._uci = uci
        self._ipset = ipset
        self._iptables = iptables
        self._iproute = iproute
        self._service_ctl = service_ctl
        self._alloc_tunnel_id = alloc_tunnel_id
        self._ssh = ssh  # raw exec for wg, pidof, kill, cat, ip link show, etc.; write_file for configs

    def _get_lan_side_zones(self) -> list[str]:
        """Return all firewall zones eligible to forward into a proton-wg tunnel.

        Excludes ``wan`` and any zone whose name matches a VPN tunnel
        prefix. Returns a deterministic, sorted list (so callers can build
        idempotent UCI sections).
        """
        raw = self._ssh.exec("uci show firewall 2>/dev/null") or ""
        firewall = Uci.parse_show(raw, "firewall")
        zones: list[str] = []
        for fields in firewall.values():
            if fields.get("_type") != "zone":
                continue
            name = fields.get("name", "")
            if not name or name in _NON_FORWARD_ZONES:
                continue
            if any(name.startswith(p) for p in _VPN_ZONE_PREFIXES):
                continue
            zones.append(name)
        return sorted(zones)

    # ── Persistent MAC file management ──────────────────────────────────────
    #
    # Each proton-wg tunnel has a .macs file on the router containing the
    # MAC addresses of devices assigned to it (one per line, lowercase).
    # The firewall include script reads these files to populate ipsets,
    # making device routing survive firewall reloads, vpn-client restarts,
    # and reboots WITHOUT the app needing to intervene.

    def write_tunnel_macs(self, iface: str, macs: list[str]) -> None:
        """Write the full MAC list for a tunnel (overwrites)."""
        content = "\n".join(m.lower() for m in macs if m) + ("\n" if macs else "")
        self._ssh.write_file(f"{PROTON_WG_DIR}/{iface}.macs", content)

    def add_tunnel_mac(self, iface: str, mac: str) -> None:
        """Append a MAC to a tunnel's persistent .macs file + ipset add."""
        mac = mac.lower()
        self._ssh.exec(
            f"grep -qxF '{mac}' {PROTON_WG_DIR}/{iface}.macs 2>/dev/null || "
            f"echo '{mac}' >> {PROTON_WG_DIR}/{iface}.macs"
        )

    def remove_tunnel_mac(self, iface: str, mac: str) -> None:
        """Remove a MAC from a tunnel's persistent .macs file."""
        mac = mac.lower()
        self._ssh.exec(
            f"sed -i '/^{mac}$/d' {PROTON_WG_DIR}/{iface}.macs 2>/dev/null; true"
        )

    def remove_mac_from_all_tunnels(self, mac: str) -> None:
        """Remove a MAC from ALL proton-wg .macs files (used on unassign)."""
        mac = mac.lower()
        self._ssh.exec(
            f"for f in {PROTON_WG_DIR}/*.macs; do "
            f"[ -f \"$f\" ] && sed -i '/^{mac}$/d' \"$f\"; "
            f"done 2>/dev/null; true"
        )

    def read_tunnel_macs(self, iface: str) -> list[str]:
        """Read the MAC list for a tunnel from the router."""
        raw = self._ssh.exec(
            f"cat {PROTON_WG_DIR}/{iface}.macs 2>/dev/null || true"
        ).strip()
        if not raw:
            return []
        return [m.strip().lower() for m in raw.splitlines() if m.strip()]

    # ── GL 4.11 IP conflict marker (see build_gl_vpn_instance_marker_cmds) ──

    def ensure_gl_vpn_instance_marker(self, iface: str) -> None:
        """Mark *iface* as a VPN client so GL 4.11's IP conflict check skips it.

        Without it, kernel WG tunnels connected while this proton-wg tunnel
        holds 10.2.0.2 stay "connecting" forever. Idempotent; UCI only (no
        network reload). See the comment above
        ``build_gl_vpn_instance_marker_cmds``.
        """
        with uci_transaction():
            self._uci.multi(build_gl_vpn_instance_marker_cmds(ensure=[iface]))

    def remove_gl_vpn_instance_marker(self, iface: str) -> None:
        """Delete *iface*'s gl_vpn_instance marker (tunnel deleted)."""
        with uci_transaction():
            self._uci.multi(build_gl_vpn_instance_marker_cmds(remove=[iface]))

    def reconcile_gl_vpn_instance_markers(self) -> list[str]:
        """Ensure markers for every proton-wg tunnel; drop markers of free slots.

        A tunnel counts if it has a ``.conf`` on the router or a live
        ``protonwgN`` link. Run on unlock so routers already running
        proton-wg tunnels get fixed. Returns the interfaces ensured.
        """
        raw = self._ssh.exec(
            f"ls {PROTON_WG_DIR}/*.conf 2>/dev/null | sed 's#.*/##; s#[.]conf$##'; "
            f"ip -br link 2>/dev/null | grep -o '^protonwg[0-9]*'; true"
        ) or ""
        present = sorted({
            x.strip() for x in raw.splitlines() if _PWG_IFACE_RE.fullmatch(x.strip())
        })
        stale = [
            f"protonwg{i}" for i in range(len(PROTON_WG_MARKS))
            if f"protonwg{i}" not in present
        ]
        self._uci.multi(build_gl_vpn_instance_marker_cmds(ensure=present, remove=stale))
        return present

    # ── Tunnel discovery ────────────────────────────────────────────────────

    def list_tunnel_confs(self) -> set[str]:
        """Return the set of proton-wg interface names that have a .conf on the router.

        A missing .conf means the tunnel was never provisioned (or the router
        was replaced).  Used by profile_list_builder to decide ghost status.
        Single SSH call.
        """
        raw = self._ssh.exec(
            f"ls {PROTON_WG_DIR}/*.conf 2>/dev/null || true"
        ).strip()
        if not raw:
            return set()
        # "/etc/fvpn/protonwg/protonwg0.conf" -> "protonwg0"
        result = set()
        for line in raw.splitlines():
            line = line.strip()
            if line:
                fname = line.rsplit("/", 1)[-1]
                if fname.endswith(".conf"):
                    result.add(fname[:-5])
        return result

    def _next_proton_wg_slot(self) -> tuple[str, str, int]:
        """Find the next available proton-wg slot (4 max)."""
        existing_ifaces = self._ssh.exec(
            "ip link show 2>/dev/null | grep protonwg | awk -F: '{print $2}' | tr -d ' '"
        ).strip().splitlines()
        live = set(x.strip() for x in existing_ifaces if x.strip())

        existing_configs = self._ssh.exec(
            f"ls {PROTON_WG_DIR}/protonwg*.conf {PROTON_WG_DIR}/protonwg*.env 2>/dev/null"
        ).strip()
        reserved = set()
        for path in existing_configs.splitlines():
            path = path.strip()
            fname = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            if fname.startswith("protonwg"):
                reserved.add(fname)

        used = live | reserved

        for i, mark in enumerate(PROTON_WG_MARKS):
            iface = f"protonwg{i}"
            table_num = 1000 + (int(mark, 16) >> 12)

            if iface not in used:
                return iface, mark, table_num

            if iface in live and iface not in reserved:
                pid = self._ssh.exec(
                    f"for p in $(pidof proton-wg 2>/dev/null); do "
                    f"grep -qz 'PROTON_WG_INTERFACE_NAME={iface}' /proc/$p/environ 2>/dev/null && echo $p; "
                    f"done"
                ).strip()
                if not pid:
                    self._ssh.exec(f"ip link del {iface} 2>/dev/null; true")
                    return iface, mark, table_num

        raise RuntimeError("WireGuard TCP/TLS limit reached (4 max)")

    def upload_proton_wg_config(
        self,
        profile_name: str,
        private_key: str,
        public_key: str,
        endpoint: str,
        socket_type: str = "tcp",
        dns: str = "10.2.0.1",
        ipv6: bool = False,
        mtu: int | None = None,
    ) -> dict:
        """Write a proton-wg config and env file to the router."""
        iface, mark, table_num = self._next_proton_wg_slot()
        tunnel_id = self._alloc_tunnel_id(self._ssh)
        if mtu is None:
            mtu = _default_mtu_for_socket_type(socket_type)

        self._ssh.exec(f"mkdir -p {PROTON_WG_DIR}")
        self.ensure_proton_wg_initd()

        allowed_ips = "0.0.0.0/0, ::/0" if ipv6 else "0.0.0.0/0"
        wg_conf = (
            f"[Interface]\n"
            f"PrivateKey = {private_key}\n"
            f"\n"
            f"[Peer]\n"
            f"PublicKey = {public_key}\n"
            f"AllowedIPs = {allowed_ips}\n"
            f"Endpoint = {endpoint}\n"
            f"PersistentKeepalive = 25\n"
        )
        self._ssh.write_file(f"{PROTON_WG_DIR}/{iface}.conf", wg_conf)

        ipv6_flag = "1" if ipv6 else "0"
        env = (
            f"PROTON_WG_INTERFACE_NAME={iface}\n"
            f"PROTON_WG_SOCKET_TYPE={socket_type}\n"
            f"PROTON_WG_SERVER_NAME_STRATEGY=1\n"
            f"FVPN_TUNNEL_ID={tunnel_id}\n"
            f"FVPN_MARK={mark}\n"
            f"FVPN_IPSET={PWG_IPSET_PREFIX}{tunnel_id}\n"
            f"FVPN_IPV6={ipv6_flag}\n"
            f"FVPN_MTU={int(mtu)}\n"
        )
        self._ssh.write_file(f"{PROTON_WG_DIR}/{iface}.env", env)

        # GL 4.11 IP conflict check: mark the iface before it ever holds 10.2.0.2.
        self.ensure_gl_vpn_instance_marker(iface)

        ipset_name = f"{PWG_IPSET_PREFIX}{tunnel_id}"
        self._ipset.create(ipset_name, "hash:mac")

        # Create empty .macs file (populated when devices are assigned)
        self._ssh.write_file(f"{PROTON_WG_DIR}/{iface}.macs", "")

        return {
            "tunnel_name": iface,
            "tunnel_id": tunnel_id,
            "mark": mark,
            "table_num": table_num,
            "ipset_name": ipset_name,
            "socket_type": socket_type,
            "vpn_protocol": {"tcp": PROTO_WIREGUARD_TCP, "tls": PROTO_WIREGUARD_TLS}[socket_type],
            "rule_name": f"fvpn_pwg_{iface}",
            "ipv6": ipv6,
        }

    def start_proton_wg_tunnel(self, iface: str, mark: str, table_num: int,
                                tunnel_id: int, dns: str = "10.2.0.1") -> None:
        """Start a proton-wg tunnel: process, interface, routing, firewall."""
        conf_path = f"{PROTON_WG_DIR}/{iface}.conf"
        env_path = f"{PROTON_WG_DIR}/{iface}.env"
        ipset_name = f"{PWG_IPSET_PREFIX}{tunnel_id}"

        bin_check = self._ssh.exec(f"[ -x {PROTON_WG_BIN} ] && echo ok || echo missing").strip()
        if bin_check != "ok":
            raise RuntimeError(f"proton-wg binary not found at {PROTON_WG_BIN}")

        link = self._ssh.exec(f"ip link show {iface} 2>/dev/null | head -1")
        if iface in link:
            try:
                self.stop_proton_wg_tunnel(iface, mark, table_num, tunnel_id)
            except Exception:
                self._ssh.exec(f"ip link del {iface} 2>/dev/null; true")

        self._ipset.create(ipset_name, "hash:mac")

        # GL 4.11 IP conflict check: without this marker, kernel WG tunnels
        # (re)connected while this one holds 10.2.0.2 never get an address.
        self.ensure_gl_vpn_instance_marker(iface)

        env_exists = self._ssh.exec(f"[ -f {env_path} ] && echo yes || echo no").strip()
        if env_exists != "yes":
            env = (
                f"PROTON_WG_INTERFACE_NAME={iface}\n"
                f"PROTON_WG_SOCKET_TYPE=tcp\n"
                f"PROTON_WG_SERVER_NAME_STRATEGY=1\n"
                f"FVPN_TUNNEL_ID={tunnel_id}\n"
                f"FVPN_MARK={mark}\n"
                f"FVPN_IPSET={ipset_name}\n"
                f"FVPN_IPV6=0\n"
                f"FVPN_MTU={PROTO_DEFAULT_MTU[PROTO_WIREGUARD_TCP]}\n"
            )
            self._ssh.write_file(env_path, env)

        # 1. Start proton-wg process
        self._ssh.exec(
            f"(. {env_path} && export PROTON_WG_INTERFACE_NAME PROTON_WG_SOCKET_TYPE "
            f"PROTON_WG_SERVER_NAME_STRATEGY && "
            f"{PROTON_WG_BIN} > /tmp/{iface}.log 2>&1) &"
        )

        # 2. Wait for interface
        for _ in range(10):
            out = self._ssh.exec(f"ip link show {iface} 2>/dev/null | head -1")
            if iface in out:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"proton-wg interface {iface} did not appear within 5s")

        # 3. Apply WG config
        self._ssh.exec(f"wg setconf {iface} {conf_path}")

        # 4. Set up IP + bring interface up + apply tunnel MTU.
        # MTU is read from the .env (FVPN_MTU). Falls back to the per-protocol
        # default keyed off PROTON_WG_SOCKET_TYPE for envs written before this
        # field existed. Without this, wg-tls tunnels keep the kernel default
        # (1420) and full-MTU TCP segments black-hole inside the TLS-over-TCP
        # outer connection — the Prime Video bug. See debugging-catalogue.md.
        self._iproute.addr_add("10.2.0.2/32", iface)
        self._iproute.link_set_up(iface)

        # Read both ipv6 + mtu hints from env in one go.
        env_content = self._ssh.exec(f"cat {env_path} 2>/dev/null").strip() if env_exists == "yes" else ""
        _ipv6_enabled = "FVPN_IPV6=1" in env_content
        mtu = _read_env_mtu(env_content)
        self._iproute.link_set_mtu(iface, mtu)

        # Ensure router-wide sysctl tweaks are in place. Idempotent and cheap.
        self.ensure_router_sysctl()

        if _ipv6_enabled:
            from consts import PROTON_WG_IPV6_ADDR
            self._iproute.addr_add_v6(PROTON_WG_IPV6_ADDR, iface)

        # 5. Routing table + ip rules
        self._iproute.route_add("default", iface, table_num)
        self._iproute.route_add_blackhole("default", table_num, metric=254)
        self._iproute.rule_add(mark, "0xf000", table_num, 6000)

        if _ipv6_enabled:
            self._iproute.route_add_v6("default", iface, table_num)
            self._iproute.route_add_blackhole_v6("default", table_num, metric=254)
            self._iproute.rule_add_v6(mark, "0xf000", table_num, 6000)

        # 6. Firewall zone + per-LAN-zone forwarding rules via UCI.
        # Devices on any LAN-side zone (lan, guest, fvpn_iot, …) may be
        # assigned to this tunnel, so every non-wan, non-VPN zone needs a
        # forwarding entry into the proton-wg zone — otherwise marked
        # traffic from that zone is dropped by fw3 even though routing,
        # mangle and ipset are all correct.
        zones = self._get_lan_side_zones() or ["lan"]
        cmds = [
            f"uci set firewall.fvpn_zone_{iface}=zone",
            f"uci set firewall.fvpn_zone_{iface}.name='{iface}'",
            f"uci add_list firewall.fvpn_zone_{iface}.device='{iface}'",
            f"uci set firewall.fvpn_zone_{iface}.input='DROP'",
            f"uci set firewall.fvpn_zone_{iface}.output='ACCEPT'",
            f"uci set firewall.fvpn_zone_{iface}.forward='REJECT'",
            f"uci set firewall.fvpn_zone_{iface}.masq='1'",
            f"uci set firewall.fvpn_zone_{iface}.mtu_fix='1'",
            # Drop legacy single-zone forwarding from older app versions
            f"uci -q delete firewall.fvpn_fwd_{iface} 2>/dev/null; true",
        ]
        for zone in zones:
            section = f"fvpn_fwd_{iface}_{zone}"
            cmds.append(f"uci set firewall.{section}=forwarding")
            cmds.append(f"uci set firewall.{section}.src='{zone}'")
            cmds.append(f"uci set firewall.{section}.dest='{iface}'")
        cmds.append("uci commit firewall")
        cmds.append("/etc/init.d/firewall reload >/dev/null 2>&1")
        with uci_transaction():
            self._ssh.exec(" && ".join(cmds))

        # 7. Rebuild ALL proton-wg mangle MARK rules
        self.rebuild_mangle_rules()

        # 8. Per-tunnel dnsmasq (DNS isolation + adblock support)
        self._start_proton_wg_dnsmasq(iface, mark, dns)

        # 9. Wait for WG handshake
        for _ in range(15):
            hs = self._ssh.exec(f"wg show {iface} latest-handshakes 2>/dev/null")
            if hs.strip() and "\t0" not in hs:
                return
            time.sleep(1)

    def stop_proton_wg_tunnel(self, iface: str, mark: str, table_num: int,
                               tunnel_id: int) -> None:
        """Stop a proton-wg tunnel: kill process, clean up routing + firewall."""
        chain = f"TUNNEL{tunnel_id}_ROUTE_POLICY"

        # 0. Tear down per-tunnel dnsmasq first (before firewall reload)
        self._stop_proton_wg_dnsmasq(iface, mark)

        # 1. Remove mangle chain
        self._iptables.delete_chain("mangle", "ROUTE_POLICY", chain)

        # 2. Remove ip rules + routes (IPv4 + IPv6)
        self._iproute.rule_del(mark, "0xf000", table_num)
        self._iproute.route_flush_table(table_num)
        self._iproute.rule_del_v6(mark, "0xf000", table_num)
        self._iproute.route_flush_table_v6(table_num)

        # 3. Kill ONLY this tunnel's proton-wg process
        pid = self._ssh.exec(
            f"for p in $(pidof proton-wg); do "
            f"grep -qz 'PROTON_WG_INTERFACE_NAME={iface}' /proc/$p/environ 2>/dev/null && echo $p; "
            f"done"
        ).strip()
        if pid:
            self._ssh.exec(f"kill {pid} 2>/dev/null; true")
        time.sleep(1)

        # 4. Remove the interface
        self._iproute.link_delete(iface)

        # 5. Remove firewall zone + forwarding (legacy + per-zone), rebuild mangle
        zones = self._get_lan_side_zones()
        with uci_transaction():
            self._uci.delete(f"firewall.fvpn_zone_{iface}")
            self._uci.delete(f"firewall.fvpn_fwd_{iface}")
            for zone in zones:
                self._uci.delete(f"firewall.fvpn_fwd_{iface}_{zone}")
            self._uci.commit("firewall")
        # Rebuild mangle script BEFORE firewall reload so the reload
        # picks up the corrected script (without the stopped tunnel).
        self.rebuild_mangle_rules()
        self._service_ctl.reload("firewall")

        # 6. Clean up log
        self._ssh.exec(f"rm -f /tmp/{iface}.log")

    # ── Per-tunnel dnsmasq for DNS isolation ──────────────────────────

    @staticmethod
    def _dns_port(mark: str) -> int:
        """Compute the dnsmasq port for a proton-wg tunnel from its mark.

        Port = 2000 + (mark >> 12) * 100 + 53, giving:
        0x6000→2653, 0x7000→2753, 0x9000→2953, 0xf000→3553
        """
        return 2000 + (int(mark, 16) >> 12) * 100 + 53

    @staticmethod
    def _ct_zone(mark: str) -> int:
        """Conntrack zone ID = mark value as decimal."""
        return int(mark, 16)

    @staticmethod
    def _dns_iptables_cmds(mark: str, port: int, zone: int) -> list:
        """Build the 3 check-or-append iptables commands for DNS CT zone + REDIRECT.

        Used by both _start_proton_wg_dnsmasq (live apply) and
        rebuild_mangle_rules (firewall include script).
        """
        return [
            (f"iptables -t raw -C pre_dns_deal_conn_zone "
             f"-p udp ! -i lo -m mark --mark {mark}/0xf000 "
             f"-m addrtype --dst-type LOCAL -j CT --zone {zone} 2>/dev/null || "
             f"iptables -t raw -A pre_dns_deal_conn_zone "
             f"-p udp ! -i lo -m mark --mark {mark}/0xf000 "
             f"-m addrtype --dst-type LOCAL -j CT --zone {zone}"),
            (f"iptables -t raw -C out_dns_deal_conn_zone "
             f"-p udp ! -o lo -m udp --sport {port} "
             f"-j CT --zone {zone} 2>/dev/null || "
             f"iptables -t raw -A out_dns_deal_conn_zone "
             f"-p udp ! -o lo -m udp --sport {port} "
             f"-j CT --zone {zone}"),
            (f"iptables -t nat -C policy_redirect "
             f"-p udp -m mark --mark {mark}/0xf000 "
             f"-m addrtype --dst-type LOCAL "
             f"--dport 53 -j REDIRECT --to-ports {port} 2>/dev/null || "
             f"iptables -t nat -A policy_redirect "
             f"-p udp -m mark --mark {mark}/0xf000 "
             f"-m addrtype --dst-type LOCAL "
             f"--dport 53 -j REDIRECT --to-ports {port}"),
        ]

    @staticmethod
    def _dns_mark_register_cmd(iface: str, mark: str, tunnel_id: str) -> str:
        """Build a shell snippet that registers a /proc/dns_mark/ rule for a tunnel.

        The rule_id is the tunnel_id (matches the wgclient convention used by
        GL.iNet's dns_mark_ctl.lua). Idempotent — `echo <id> > create` is a
        no-op if the rule directory already exists, and we re-write the
        mark/flags/macs every time so changes survive firewall reloads.

        Important: do NOT write to ``/proc/dns_mark/clear``. That file wipes
        ALL rules regardless of the value written, which would nuke GL.iNet's
        wgclient rules and leave devices in those groups without internet.

        Empirically observed semantics of the dns_mark.ko procfs ``macs``
        handler (verified live on the Flint 2 against rule302):

        - **Zero-byte writes are no-ops.** ``: > file`` and
          ``cat empty_file > file`` both leave the existing MAC list intact.
          This was the root cause of devices "stuck" in a tunnel after being
          unassigned — the persistent ``.macs`` file is empty but the kernel
          still matches the old MAC.
        - **Single-byte writes clear the list.** ``echo "" > file`` writes
          one ``\\n`` byte and the kernel parses it as "no MACs".
        - **Non-empty writes REPLACE** the entire list (not append).

        The fix: always force-clear with ``echo "" >`` first, then ``cat`` the
        current ``.macs`` file. If ``.macs`` is empty, the cat is a no-op and
        the rule stays cleared from the echo. If ``.macs`` has content, the
        cat replaces whatever was there.
        """
        macs_file = f"{PROTON_WG_DIR}/{iface}.macs"
        return (
            f"if [ -e /proc/dns_mark/create ] && [ -f {macs_file} ]; then "
            f"echo {tunnel_id} > /proc/dns_mark/create 2>/dev/null; "
            f"echo {mark} > /proc/dns_mark/rule{tunnel_id}/mark && "
            f"echo 0 > /proc/dns_mark/rule{tunnel_id}/mac_flag && "
            f"echo 1 > /proc/dns_mark/rule{tunnel_id}/domain_flag && "
            # Force-clear the MAC list with a single-byte write before
            # repopulating. See docstring for why ``cat empty_file`` alone
            # would silently fail to clear stale entries.
            f"echo '' > /proc/dns_mark/rule{tunnel_id}/macs && "
            f"cat {macs_file} > /proc/dns_mark/rule{tunnel_id}/macs; "
            f"fi; true"
        )

    @staticmethod
    def _dns_mark_blacklist_default_cmd(macs_files: list[str]) -> str:
        """Add proton-wg device MACs to rule100's MAC blacklist.

        rule100 is GL.iNet's wan-default catch-all (mark 0x8000) with
        ``mac_flag=1`` (blacklist mode). Empty blacklist = matches every
        device. The dns_mark module evaluates rules in creation order and
        stops at the first match — and rule100 always sorts after our
        per-tunnel rules because lua loads it last and our mangle_rules.sh
        runs after lua.

        Listing proton-wg MACs in rule100's blacklist makes rule100 *not*
        match those devices, so evaluation falls through to our per-tunnel
        rule (e.g. rule303) and DNS gets the right mark. This is
        non-destructive — we never call /proc/dns_mark/clear, so other
        rules (300/301/306/307) are untouched.
        """
        if not macs_files:
            return "true"
        # `cat` empty/missing files cleanly with `2>/dev/null`; sort -u
        # collapses duplicates if a MAC is somehow listed in two tunnels.
        sources = " ".join(macs_files)
        return (
            f"if [ -d /proc/dns_mark/rule100 ]; then "
            f"cat {sources} 2>/dev/null | "
            f"awk 'NF && !seen[$0]++' > /proc/dns_mark/rule100/macs; "
            f"fi; true"
        )

    def _start_proton_wg_dnsmasq(self, iface: str, mark: str,
                                  dns: str = "10.2.0.1") -> None:
        """Set up a per-tunnel dnsmasq instance with CT zone + DNS redirect.

        Replicates the firmware's per-tunnel DNS mechanism (used for
        wgclient1-4) so that proton-wg tunnels get isolated DNS
        resolution and adblock support via conf-dir injection.
        """
        port = self._dns_port(mark)
        zone = self._ct_zone(mark)
        conf_dir = f"/tmp/dnsmasq.d.{iface}"
        conf_path = f"/var/etc/dnsmasq.conf.{iface}"

        # 1. Create conf-dir
        self._ssh.exec(f"mkdir -p {conf_dir}")

        # 2. Write minimal dnsmasq config.
        # Use ``server={dns}@{iface}`` instead of a resolv-file — the proton-wg
        # peer DNS (10.2.0.1) is only reachable via the tunnel with the right
        # fwmark. ``@iface`` forces dnsmasq to bind upstream queries to the
        # tunnel interface so they take the protonwg0 route, not main/wan.
        # Without this, dnsmasq's queries leak out wan and timeout.
        dnsmasq_conf = (
            f"# Auto-generated by Flint VPN Manager — per-tunnel DNS for {iface}\n"
            f"port={port}\n"
            f"bind-dynamic\n"
            f"no-dhcp-interface=\n"
            f"no-hosts\n"
            f"cache-size=1000\n"
            f"server={dns}@{iface}\n"
            f"conf-dir={conf_dir}\n"
        )
        # Query logging (Activity capture) is decided by the router-side flag
        # owned by shared.router.coordination.dnsmasq — log lines must come
        # after conf-dir so a snippet can never override them.
        log_on = self._ssh.exec(
            f"[ -f {QUERY_LOG_FLAG} ] && echo y || true"
        ).strip() == "y"
        dnsmasq_conf += standalone_log_lines(iface, log_on)
        self._ssh.write_file(conf_path, dnsmasq_conf)

        # 3. Start dnsmasq process
        self._ssh.exec(standalone_start_shell(conf_path))

        # 4. CT zone + DNS REDIRECT rules
        for cmd in self._dns_iptables_cmds(mark, port, zone):
            self._ssh.exec(cmd)

    def _stop_proton_wg_dnsmasq(self, iface: str, mark: str) -> None:
        """Tear down the per-tunnel dnsmasq and associated iptables rules.

        Removes only proton-wg's own files. The conf-dir
        ``/tmp/dnsmasq.d.<iface>`` also holds snippets owned by adblock and
        split VPN; wiping it on every stop/reconnect lost their config until
        their next sync. It is removed when the tunnel is deleted
        (``delete_proton_wg_config``).
        """
        port = self._dns_port(mark)
        zone = self._ct_zone(mark)
        conf_path = f"/var/etc/dnsmasq.conf.{iface}"
        resolv_file = f"/tmp/resolv.conf.d/resolv.conf.{iface}"

        # Single batched cleanup: kill dnsmasq, remove iptables rules, delete files
        self._ssh.exec(
            f"{standalone_kill_shell(conf_path)}; "
            f"iptables -t raw -D pre_dns_deal_conn_zone "
            f"-p udp ! -i lo -m mark --mark {mark}/0xf000 "
            f"-m addrtype --dst-type LOCAL -j CT --zone {zone} 2>/dev/null; "
            f"iptables -t raw -D out_dns_deal_conn_zone "
            f"-p udp ! -o lo -m udp --sport {port} "
            f"-j CT --zone {zone} 2>/dev/null; "
            f"iptables -t nat -D policy_redirect "
            f"-p udp -m mark --mark {mark}/0xf000 "
            f"-m addrtype --dst-type LOCAL "
            f"--dport 53 -j REDIRECT --to-ports {port} 2>/dev/null; "
            f"rm -f {resolv_file} {conf_path}; true"
        )

    def ensure_router_sysctl(self) -> None:
        """Persist router-wide sysctl tweaks needed by proton-wg tunnels.

        Currently writes ``net.ipv4.tcp_mtu_probing=1`` to a drop-in under
        ``/etc/sysctl.d/`` so the router's own TCP stack can recover from
        PMTU black holes when ICMP is filtered (typical inside wg-tls).
        Idempotent — re-writes the same file each call. Cheap.
        """
        # Heredoc keeps quoting simple and avoids an Edit tool through Edit.
        self._ssh.exec(
            f"cat > {FVPN_SYSCTL_PATH} <<'__FVPN_EOF__'\n"
            f"{FVPN_SYSCTL_CONTENT}"
            f"__FVPN_EOF__\n"
            f"sysctl -p {FVPN_SYSCTL_PATH} >/dev/null 2>&1; true"
        )

    @uci_atomic
    def rebuild_mangle_rules(self) -> None:
        """Rebuild mangle MARK rules for ALL active proton-wg tunnels."""
        envs = self._ssh.exec(f"ls {PROTON_WG_DIR}/*.env 2>/dev/null || true").strip()
        if not envs:
            self._ssh.exec(
                f"rm -f {PROTON_WG_DIR}/mangle_rules.sh; "
                f"uci delete firewall.fvpn_pwg_mangle 2>/dev/null; "
                f"uci commit firewall 2>/dev/null; true"
            )
            # busybox grep: no -P. Chains of GL route_policy rules (kernel WG /
            # OpenVPN share the 300–399 ID range, plus GL's own 100/201/…)
            # belong to vpn-client — deleting them breaks those tunnels.
            listed = self._ssh.exec(
                "iptables -t mangle -S ROUTE_POLICY 2>/dev/null | "
                "grep -o 'TUNNEL[0-9]*_ROUTE_POLICY' | sort -u; "
                "echo @@GL; uci -q show route_policy | grep '\\.tunnel_id=' || true"
            )
            for chain in stale_proton_wg_chains(listed):
                self._iptables.delete_chain("mangle", "ROUTE_POLICY", chain)
            # Remove any orphan fvpn-mss clamp rules left in FORWARD.
            for bin_ in ("iptables", "ip6tables"):
                self._ssh.exec(
                    f"{bin_} -t mangle -S FORWARD 2>/dev/null | "
                    f"grep -F '{_MSS_COMMENT}' | sed 's/^-A /-D /' | "
                    f"while read -r line; do "
                    f"{bin_} -t mangle $line 2>/dev/null; "
                    f"done; true"
                )
            return

        tunnels = []
        inactive = []
        for env_path in envs.splitlines():
            env_path = env_path.strip()
            if not env_path:
                continue
            env_content = self._ssh.exec(f"cat {env_path} 2>/dev/null").strip()
            vals = {}
            for line in env_content.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    vals[k] = v
            iface = vals.get("PROTON_WG_INTERFACE_NAME", "")
            tid = vals.get("FVPN_TUNNEL_ID", "")
            mark = vals.get("FVPN_MARK", "")
            ipset_name = vals.get("FVPN_IPSET", "")
            mtu = _read_env_mtu(env_content)
            ipv6_enabled = vals.get("FVPN_IPV6", "0") == "1"
            if not (iface and tid and mark and ipset_name):
                continue
            # Only rebuild rules for tunnels whose interface is actually UP
            # (disconnected tunnels keep their .env but have no interface).
            # Without this check, DNS REDIRECT rules point at a dead dnsmasq.
            link = self._ssh.exec(
                f"ip link show {iface} 2>/dev/null | head -1"
            ).strip()
            if not link or "UP" not in link:
                inactive.append((iface, mark, ipset_name, tid))
                continue
            tunnels.append((iface, mark, ipset_name, tid, mtu, ipv6_enabled))

        # Clean up stale mangle chains and DNS rules from inactive tunnels
        for iface, mark, ipset_name, tid in inactive:
            chain = f"TUNNEL{tid}_ROUTE_POLICY"
            self._iptables.delete_chain("mangle", "ROUTE_POLICY", chain)
            port = self._dns_port(mark)
            zone = self._ct_zone(mark)
            self._ssh.exec(
                f"iptables -t raw -D pre_dns_deal_conn_zone "
                f"-p udp ! -i lo -m mark --mark {mark}/0xf000 "
                f"-m addrtype --dst-type LOCAL -j CT --zone {zone} 2>/dev/null; "
                f"iptables -t raw -D out_dns_deal_conn_zone "
                f"-p udp ! -o lo -m udp --sport {port} "
                f"-j CT --zone {zone} 2>/dev/null; "
                f"iptables -t nat -D policy_redirect "
                f"-p udp -m mark --mark {mark}/0xf000 "
                f"-m addrtype --dst-type LOCAL "
                f"--dport 53 -j REDIRECT --to-ports {port} 2>/dev/null; "
                # Drain the dns_mark rule's MAC list so it stops matching
                # anything. We can't delete an individual rule (the only
                # delete API is /proc/dns_mark/clear which wipes ALL rules
                # including GL.iNet's, leaving wgclient devices without
                # internet), so the next-best thing is to empty its macs.
                #
                # Use ``echo '' >`` (writes one \\n byte) NOT ``: >`` —
                # the dns_mark procfs handler treats zero-byte writes as
                # no-ops, so shell truncation alone leaves stale MACs in
                # place. See ``_dns_mark_register_cmd`` for the full
                # empirical observation.
                f"[ -d /proc/dns_mark/rule{tid} ] && "
                f"echo '' > /proc/dns_mark/rule{tid}/macs 2>/dev/null; true"
            )

        cmds = []
        for iface, mark, ipset_name, tid, _mtu, _v6 in tunnels:
            cmds.append(f"ipset create {ipset_name} hash:mac -exist")
            cmds.append(f"ipset flush {ipset_name}")
            # Populate ipset from persistent .macs file (survives any flush)
            cmds.append(
                f"[ -f {PROTON_WG_DIR}/{iface}.macs ] && "
                f"while IFS= read -r mac; do "
                f"[ -n \"$mac\" ] && ipset add {ipset_name} \"$mac\" -exist; "
                f"done < {PROTON_WG_DIR}/{iface}.macs || true"
            )
        for iface, mark, ipset_name, tid, _mtu, _v6 in tunnels:
            chain = f"TUNNEL{tid}_ROUTE_POLICY"
            cmds.append(f"iptables -t mangle -N {chain} 2>/dev/null")
            cmds.append(f"iptables -t mangle -F {chain}")
            cmds.append(
                f"iptables -t mangle -A {chain} -m comment --comment '{iface}' "
                f"-m mark --mark 0x0/0xf000 -m set --match-set {ipset_name} src "
                f"-j MARK --set-xmark {mark}/0xf000"
            )
            cmds.append(
                f"iptables -t mangle -C ROUTE_POLICY -j {chain} 2>/dev/null || "
                f"iptables -t mangle -I ROUTE_POLICY 1 -j {chain}"
            )

        # Fixed-MSS clamp per tunnel (both directions, IPv4 + IPv6 when enabled).
        # fw3's ``mtu_fix=1`` already installs a ``--clamp-mss-to-pmtu`` rule on
        # the zone, but that depends on PMTUD which is unreliable inside Proton's
        # wg-tls outer connection (ICMP "Packet Too Big" gets eaten by the TLS
        # framing). Without an explicit floor, full-MTU TCP segments black-hole
        # mid-stream — the Prime Video bug. We compute MSS deterministically
        # from each tunnel's MTU and pin it. Inserted at position 1 of FORWARD
        # so they take precedence over fw3's PMTU clamp; tagged via a comment
        # so the leading ``-D`` cleanup keeps re-runs idempotent. See
        # debugging-catalogue.md "wg-tls PMTU black hole".
        mss_cmds = _build_mss_clamp_cmds(tunnels)

        # DNS infrastructure: CT zone + REDIRECT for each tunnel's dnsmasq.
        # Also re-spawn the per-tunnel dnsmasq if it has died — the REDIRECT
        # rules point to a fixed port; without a live listener, all DNS for
        # devices in that group silently black-holes (no internet).
        dns_cmds = []
        for iface, mark, ipset_name, tid, _mtu, _v6 in tunnels:
            conf_path = f"/var/etc/dnsmasq.conf.{iface}"
            dns_cmds.append(
                f"if [ -f {conf_path} ] && "
                f"! {standalone_running_test(conf_path)}; then "
                f"/usr/sbin/dnsmasq -C {conf_path} 2>/dev/null || true; "
                f"fi"
            )
            dns_cmds.extend(self._dns_iptables_cmds(
                mark, self._dns_port(mark), self._ct_zone(mark),
            ))
            # GL.iNet's dns_mark.ko kernel module pre-marks every DNS packet
            # *before* iptables based on rules in /proc/dns_mark/. The catch-all
            # rule100 (mark 0x8000 = wan) matches anything not registered, so
            # without an explicit rule for our tunnel, devices in this group
            # get their DNS marked 0x8000 → REDIRECT to per-tunnel dnsmasq
            # never fires → DNS leaks out wan.
            dns_cmds.append(self._dns_mark_register_cmd(iface, mark, tid))
        # The dns_mark module evaluates rules in creation order and stops at
        # the first match. rule100 always sorts AFTER our proton-wg rules
        # (lua loads it last; firewall reloads append ours afterwards), so we
        # blacklist proton-wg MACs in rule100 to make it skip them — then
        # evaluation falls through to our specific rule. This is the
        # non-destructive alternative to clearing+recreating rule100.
        if tunnels:
            macs_files = [
                f"{PROTON_WG_DIR}/{iface}.macs"
                for iface, _, _, _, _, _ in tunnels
            ]
            dns_cmds.append(self._dns_mark_blacklist_default_cmd(macs_files))

        all_cmds = cmds + mss_cmds + dns_cmds

        if all_cmds:
            self._ssh.exec("; ".join(all_cmds))

        script = "#!/bin/sh\n# Auto-generated by Flint VPN Manager — proton-wg mangle + DNS rules\n"
        script += "# Re-applied on every firewall reload\n\n"
        for cmd in all_cmds:
            script += cmd + "\n"
        self._ssh.write_file(f"{PROTON_WG_DIR}/mangle_rules.sh", script)
        self._ssh.exec(f"chmod +x {PROTON_WG_DIR}/mangle_rules.sh")

        self._uci.ensure_firewall_include(
            "fvpn_pwg_mangle", f"{PROTON_WG_DIR}/mangle_rules.sh"
        )

        # Rebuild IPv6 mangle rules for all tunnel types (proton-wg + vpn-client)
        self._rebuild_ipv6_mangle_rules()

    def _rebuild_ipv6_mangle_rules(self) -> None:
        """Rebuild ip6tables mangle MARK + IPv6 routing for ALL active tunnels.

        Covers both proton-wg tunnels (from .env files) and vpn-client
        tunnels (from route_policy UCI rules). Also writes the IPv6
        FORWARD rules (Phase 4 selective forwarding).

        Since vpn-client is IPv4-only, Flint VPN Manager must manage the entire
        IPv6 routing layer for all tunnel types.
        """
        from consts import IPV6_MANGLE_SCRIPT, IPV6_FWD_SCRIPT

        tunnels = []  # (iface, mark, ipset_name, tid, ipv6_enabled)

        # 1. Proton-wg tunnels from .env files
        envs = self._ssh.exec(f"ls {PROTON_WG_DIR}/*.env 2>/dev/null || true").strip()
        for env_path in (envs.splitlines() if envs else []):
            env_path = env_path.strip()
            if not env_path:
                continue
            env_content = self._ssh.exec(f"cat {env_path} 2>/dev/null").strip()
            vals = {}
            for line in env_content.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    vals[k] = v
            iface = vals.get("PROTON_WG_INTERFACE_NAME", "")
            tid = vals.get("FVPN_TUNNEL_ID", "")
            mark = vals.get("FVPN_MARK", "")
            ipset_name = vals.get("FVPN_IPSET", "")
            ipv6_flag = vals.get("FVPN_IPV6", "0")
            if not (iface and tid and mark and ipset_name):
                continue
            tunnels.append((iface, mark, ipset_name, tid, ipv6_flag == "1"))

        # 2. vpn-client tunnels from route_policy UCI rules
        try:
            rp_raw = self._ssh.exec(
                "uci show route_policy 2>/dev/null | grep '\\.enabled=.1.' || true"
            ).strip()
            for line in rp_raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                # route_policy.fvpn_rule_9001.enabled='1'
                rule_name = line.split(".")[1] if "." in line else ""
                if not rule_name.startswith("fvpn_rule"):
                    continue
                via = self._ssh.exec(
                    f"uci -q get route_policy.{rule_name}.via 2>/dev/null || echo ''"
                ).strip()
                tid = self._ssh.exec(
                    f"uci -q get route_policy.{rule_name}.tunnel_id 2>/dev/null || echo ''"
                ).strip()
                from_ipset = self._ssh.exec(
                    f"uci -q get route_policy.{rule_name}.from 2>/dev/null || echo ''"
                ).strip()
                if not (via and tid and from_ipset):
                    continue
                # Compute mark from tunnel_id (vpn-client uses 0x1000 + tunnel_id base)
                try:
                    mark_int = 0x1000 + int(tid)
                    mark = f"0x{mark_int:x}"
                except ValueError:
                    continue
                # vpn-client tunnels: IPv6 support depends on the profile's router_info
                # For now, enable IPv6 mangle for all vpn-client tunnels — the FORWARD
                # rules (Phase 4) will block actual forwarding for non-IPv6 tunnels
                tunnels.append((via, mark, from_ipset, tid, True))
        except Exception:
            pass

        # Build ip6tables mangle commands for IPv6-enabled tunnels
        cmds = []
        fwd_cmds = [
            "ip6tables -F FORWARD 2>/dev/null || true",
            "ip6tables -P FORWARD DROP",
            "ip6tables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT",
        ]

        for iface, mark, ipset_name, tid, ipv6_enabled in tunnels:
            if not ipv6_enabled:
                continue
            # Check interface is UP
            link = self._ssh.exec(f"ip link show {iface} 2>/dev/null | head -1").strip()
            if not link or "UP" not in link:
                continue

            chain = f"FVPN_V6_{tid}"
            cmds.append(f"ipset create {ipset_name} hash:mac -exist")
            # Populate ipset from persistent .macs file (proton-wg tunnels only)
            macs_path = f"{PROTON_WG_DIR}/{iface}.macs"
            cmds.append(
                f"[ -f {macs_path} ] && "
                f"while IFS= read -r mac; do "
                f"[ -n \"$mac\" ] && ipset add {ipset_name} \"$mac\" -exist; "
                f"done < {macs_path} || true"
            )
            cmds.append(f"ip6tables -t mangle -N {chain} 2>/dev/null || true")
            cmds.append(f"ip6tables -t mangle -F {chain}")
            cmds.append(
                f"ip6tables -t mangle -A {chain} "
                f"-m mark --mark 0x0/0xf000 "
                f"-m set --match-set {ipset_name} src "
                f"-j MARK --set-xmark {mark}/0xf000"
            )
            cmds.append(
                f"ip6tables -t mangle -C ROUTE_POLICY -j {chain} 2>/dev/null || "
                f"ip6tables -t mangle -I ROUTE_POLICY 1 -j {chain}"
            )

            # Phase 4: Allow IPv6 forwarding for marked traffic to this tunnel
            fwd_cmds.append(
                f"ip6tables -A FORWARD -m mark --mark {mark}/0xf000 -o {iface} -j ACCEPT"
            )

        # Apply mangle rules
        if cmds:
            self._ssh.exec("; ".join(cmds))

        # Write mangle firewall include script
        mangle_script = "#!/bin/sh\n# Auto-generated by Flint VPN Manager — IPv6 mangle rules\n\n"
        for cmd in cmds:
            mangle_script += cmd + "\n"
        self._ssh.write_file(IPV6_MANGLE_SCRIPT, mangle_script)
        self._ssh.exec(f"chmod +x {IPV6_MANGLE_SCRIPT}")
        self._uci.ensure_firewall_include("fvpn_ipv6_mangle", IPV6_MANGLE_SCRIPT)

        # Write IPv6 FORWARD script (Phase 4 selective forwarding)
        fwd_script = "#!/bin/sh\n# Auto-generated by Flint VPN Manager — IPv6 forwarding rules\n\n"
        for cmd in fwd_cmds:
            fwd_script += cmd + "\n"
        self._ssh.write_file(IPV6_FWD_SCRIPT, fwd_script)
        self._ssh.exec(f"chmod +x {IPV6_FWD_SCRIPT}")
        self._uci.ensure_firewall_include("fvpn_ipv6_fwd", IPV6_FWD_SCRIPT)

    def delete_proton_wg_config(self, iface: str, tunnel_id: int) -> None:
        """Delete proton-wg config files, ipset, GL 4.11 marker; rebuild mangle rules."""
        ipset_name = f"{PWG_IPSET_PREFIX}{tunnel_id}"
        # The tunnel is gone: its conf-dir snippets (adblock, split VPN) would
        # leak into the next tunnel that reuses this interface name.
        self._ssh.exec(
            f"rm -f {PROTON_WG_DIR}/{iface}.conf {PROTON_WG_DIR}/{iface}.env "
            f"{PROTON_WG_DIR}/{iface}.macs; rm -rf /tmp/dnsmasq.d.{iface}"
        )
        self._ipset.destroy(ipset_name)
        self.remove_gl_vpn_instance_marker(iface)
        self.rebuild_mangle_rules()

    def ensure_proton_wg_initd(self) -> None:
        """Install the proton-wg init.d service for boot persistence."""
        script = r"""#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

PROTON_WG_DIR="/etc/fvpn/protonwg"
PROTON_WG_BIN="/usr/bin/proton-wg"

start_service() {
    [ -x "$PROTON_WG_BIN" ] || return
    for envfile in "$PROTON_WG_DIR"/*.env; do
        [ -f "$envfile" ] || continue
        . "$envfile"
        iface="$PROTON_WG_INTERFACE_NAME"
        [ -z "$iface" ] && continue
        conffile="$PROTON_WG_DIR/$iface.conf"
        [ -f "$conffile" ] || continue

        procd_open_instance "$iface"
        procd_set_param env $(cat "$envfile" | tr '\n' ' ')
        procd_set_param command "$PROTON_WG_BIN"
        procd_set_param stdout 1
        procd_set_param stderr 1
        procd_close_instance

        # Wait for interface, then set up networking + routing
        (sleep 3 && \
         wg setconf "$iface" "$conffile" 2>/dev/null && \
         ip addr add 10.2.0.2/32 dev "$iface" 2>/dev/null && \
         ip link set "$iface" up 2>/dev/null && \
         # Per-tunnel MTU. Without this the link keeps the kernel default
         # (1420) and full-MTU TCP segments black-hole inside wg-tls's
         # TLS-over-TCP framing. Mirrors _read_env_mtu(): prefer FVPN_MTU,
         # else fall back to the per-protocol default by socket type.
         mtu="$FVPN_MTU" && \
         if [ -z "$mtu" ]; then case "$PROTON_WG_SOCKET_TYPE" in \
            tls) mtu=1320 ;; tcp) mtu=1380 ;; *) mtu=1420 ;; esac; fi && \
         ip link set dev "$iface" mtu "$mtu" 2>/dev/null && \
         # Routing table + ip rule (from env metadata)
         tid="$FVPN_TUNNEL_ID" && \
         mark="$FVPN_MARK" && \
         table_num=$((1000 + 0x$(echo "$mark" | sed 's/0x//;s/000//'))) && \
         ip route add default dev "$iface" table "$table_num" 2>/dev/null && \
         ip route add blackhole default metric 254 table "$table_num" 2>/dev/null && \
         ip rule add fwmark "$mark"/0xf000 lookup "$table_num" priority 6000 2>/dev/null && \
         # IPv6 routing (if enabled for this tunnel)
         if [ "$FVPN_IPV6" = "1" ]; then \
           ip -6 addr add 2a07:b944::2:2/128 dev "$iface" 2>/dev/null; \
           ip -6 route add default dev "$iface" table "$table_num" 2>/dev/null; \
           ip -6 route add blackhole default metric 254 table "$table_num" 2>/dev/null; \
           ip -6 rule add fwmark "$mark"/0xf000 lookup "$table_num" priority 6000 2>/dev/null; \
         fi && \
         # Per-tunnel dnsmasq for DNS isolation
         dns_port=$((2000 + (0x$(echo "$mark" | sed 's/0x//') / 4096) * 100 + 53)) && \
         conf_dir="/tmp/dnsmasq.d.$iface" && \
         dnsmasq_conf="/var/etc/dnsmasq.conf.$iface" && \
         mkdir -p "$conf_dir" && \
         # ``server=10.2.0.1@$iface`` -- NOT a resolv-file. Proton's peer DNS
         # is only reachable through the tunnel; an unbound query follows the
         # main table and egresses via WAN, where 10.2.0.1 is unroutable, so
         # every lookup times out while the tunnel itself looks healthy.
         # Must stay in sync with _start_proton_wg_dnsmasq().
         # Query logging follows the router-side flag (shared.router.coordination.dnsmasq).
         @@DNSMASQ_LOG_SHELL@@ && \
         printf "port=%s\nbind-dynamic\nno-dhcp-interface=\nno-hosts\ncache-size=1000\nserver=10.2.0.1@%s\nconf-dir=%s\n$dnsmasq_log" \
           "$dns_port" "$iface" "$conf_dir" > "$dnsmasq_conf" && \
         /usr/sbin/dnsmasq -C "$dnsmasq_conf" \
        ) &
    done

    # Apply mangle + DNS rules (firewall include handles subsequent reloads)
    if [ -x "$PROTON_WG_DIR/mangle_rules.sh" ]; then
        (sleep 5 && "$PROTON_WG_DIR/mangle_rules.sh") &
    fi
}
"""
        script = script.replace("@@DNSMASQ_LOG_SHELL@@", STANDALONE_LOG_SHELL)
        self._ssh.write_file("/etc/init.d/fvpn-protonwg", script)
        self._ssh.exec("chmod +x /etc/init.d/fvpn-protonwg")
        self._service_ctl.enable("fvpn-protonwg")

    def get_proton_wg_health(self, iface: str) -> str:
        """Get health of a proton-wg tunnel. Same semantics as get_tunnel_health."""
        if not self._iproute.link_exists(iface):
            return HEALTH_RED
        link = self._ssh.exec(f"ip link show {iface} 2>/dev/null | head -1")
        if "UP" not in link:
            return HEALTH_RED

        from router.tools.wg_show import parse_handshake_age
        age = parse_handshake_age(self._ssh, iface)
        if age is None:
            return HEALTH_CONNECTING
        if age <= 180:
            return HEALTH_GREEN
        if age <= 600:
            return HEALTH_AMBER
        return HEALTH_RED

    def update_config_live(self, iface: str, wg_conf_content: str) -> None:
        """Rewrite the WG config and apply via wg setconf (zero-flicker switch).

        Called by ProtonWGStrategy.switch_server() — absorbs the leaked
        router.write_file + router.exec("wg setconf") calls.
        """
        conf_path = f"{PROTON_WG_DIR}/{iface}.conf"
        self._ssh.write_file(conf_path, wg_conf_content)
        self._ssh.exec(f"wg setconf {iface} {conf_path}")

    def update_tunnel_env(self, iface: str, tunnel_id: int) -> None:
        """Update the FVPN_TUNNEL_ID in a proton-wg .env file.

        Called by ProfileHealer when healing duplicate tunnel IDs.
        """
        env_path = f"{PROTON_WG_DIR}/{iface}.env"
        self._ssh.exec(
            f"sed -i 's/^FVPN_TUNNEL_ID=.*/FVPN_TUNNEL_ID={tunnel_id}/' {env_path}; "
            f"sed -i 's/^FVPN_IPSET=.*/FVPN_IPSET={PWG_IPSET_PREFIX}{tunnel_id}/' {env_path}"
        )
