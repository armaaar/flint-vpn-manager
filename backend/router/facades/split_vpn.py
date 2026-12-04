"""Split VPN facade — third-party VPNs that carry selected destinations only.

A split VPN (e.g. a company's Barracuda CloudGen VPN) runs **on the router**
next to the Proton tunnels, but only for chosen groups and only for chosen
destinations. Everything else keeps using the group's Proton tunnel.

Router layout per slot ``N`` (0..SPLITVPN_MAX-1)::

    LAN device ──► ROUTE_POLICY ─► FVPN_SPLITVPN (mark 0xA000+N*0x1000 if
                                    src ∈ group ipset AND dst ∈ fvpn_svN_dst)
               ──► ip rule prio 90 fwmark → table 1010+N
               ──► default via 10.250.N.2 dev fvsvNh   (veth into namespace)
                   blackhole default metric 10000      (fail closed)
    netns fvpn_svN:  fvsvNn ──FORWARD──► tun/tap/snwl (client tunnel) + MASQUERADE
                     the client's own connection leaves via 10.250.N.1 → WAN

The VPN client runs inside the namespace: Barracuda ``barracudavpn``
(x86-64 only) under ``qemu-x86_64`` user-mode emulation, or SonicWall
NetExtender natively through a bundled glibc. Whatever routes it
installs stay inside the namespace and can never touch the router's own
routing. Inside the namespace FORWARD only allows veth→tun, so when the
tunnel is down work traffic is dropped instead of leaking via WAN.

Destinations: static CIDRs + server-pushed routes go straight into
``fvpn_svN_dst``; domains are added by the group's dnsmasq instance
(``ipset=``) and resolved by the VPN's DNS server (``server=``) through the
tunnel.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
from typing import TYPE_CHECKING

from consts import (
    SPLITVPN_BIN_DIR,
    SPLITVPN_CHAIN,
    SPLITVPN_CTL,
    SPLITVPN_DIR,
    SPLITVPN_DNSMASQ_SNIPPET,
    SPLITVPN_FWD_CHAIN,
    SPLITVPN_NAT_CHAIN,
    SPLITVPN_NETEXTENDER,
    SPLITVPN_NX_BIN_DIR,
    SPLITVPN_IPSET_PREFIX,
    SPLITVPN_MARK_BASE,
    SPLITVPN_MASK,
    SPLITVPN_MAX,
    SPLITVPN_PRIORITY,
    SPLITVPN_SCRIPT_PATH,
    SPLITVPN_TABLE_BASE,
)
from shared.router.coordination.chain_order import ChainOrder
from shared.router.coordination.uci_lock import uci_atomic

if TYPE_CHECKING:
    from router.tools import SshExecutor
    from router.tools.uci import Uci

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
# Logins like DOMAIN\\user or user@domain are normal (AD); the value is
# shell-quoted end to end (shlex.quote → "$LOGIN"), so only control
# characters (newlines would break the stdin protocol) are refused.
_SAFE_LOGIN_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")
_SAFE_DOMAIN_RE = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$"
)
_MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_SAFE_IPSET_RE = re.compile(r"^[A-Za-z0-9_]{1,31}$")
_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_TUNNEL_MODES = ("TCP", "UDP", "HYBRID")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Router-side runtime per client type, as (directory, file names):
#  * barracuda: patched static qemu-x86_64 (see tools/qemu/) and the
#    Barracuda 5.3.x client (CLI + daemon, statically linked x86-64)
#  * netextender: SonicWall's native ARM64 build + Debian glibc + `script`
RUNTIME_FILES = {
    "barracuda": (SPLITVPN_BIN_DIR, ("qemu-x86_64", "barracudavpn", "barracudavpn-daemon")),
    "netextender": (SPLITVPN_NX_BIN_DIR, tuple(SPLITVPN_NETEXTENDER["files"])),
}


# ── Pure helpers (unit-tested) ────────────────────────────────────────────


def slot_mark(slot: int) -> str:
    return hex(SPLITVPN_MARK_BASE + slot * 0x1000)


def slot_table(slot: int) -> int:
    return SPLITVPN_TABLE_BASE + slot


def slot_ipset(slot: int) -> str:
    return f"{SPLITVPN_IPSET_PREFIX}{slot}_dst"


def slot_src_ipset(slot: int) -> str:
    """Slot's own source set (``hash:mac``) of the groups' member devices.

    GL's ``src_mac_<tunnel>`` sets are emptied while a group's tunnel is
    disconnected, so they can't be the only source match: the split VPN must
    keep working for a group whose Proton tunnel is down.
    """
    return f"{SPLITVPN_IPSET_PREFIX}{slot}_src"


def slot_names(slot: int) -> dict:
    """Namespace / veth / addressing for a slot."""
    return {
        "netns": f"fvpn_sv{slot}",
        "host_if": f"fvsv{slot}h",
        "ns_if": f"fvsv{slot}n",
        "host_ip": f"10.250.{slot}.1",
        "ns_ip": f"10.250.{slot}.2",
        "dir": f"{SPLITVPN_DIR}/sv{slot}",
    }


def _check_slot(slot: int) -> int:
    if not isinstance(slot, int) or not 0 <= slot < SPLITVPN_MAX:
        raise ValueError(f"Invalid split VPN slot: {slot!r}")
    return slot


def normalize_cidr(value: str) -> str | None:
    """Return a canonical IPv4 network for a CIDR/IP, or None if invalid
    or a default route (a /0 would hijack all of the group's traffic)."""
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if net.version != 4 or net.prefixlen == 0:
        return None
    return str(net)


def parse_status(raw: str) -> dict:
    """Parse ``barracudavpn --status`` output.

    Example::

        Dumping connection Status:
        STATE:       CONNECTED
        IPv4:        10.20.30.40
        GWv4:        10.20.30.1
        DNSv4:       10.0.0.53 10.0.0.54
        ROUTESv4:    10.0.0.0/8 172.16.0.0/12
    """
    result: dict = {"state": "DOWN", "ip": "", "gateway": "", "dns": [], "routes": []}
    if not raw:
        return result
    current = None
    for line in raw.splitlines():
        m = re.match(r"^\s*(STATE|Status|IPv4|GWv4|DNSv4|ROUTESv4):\s*(.*)$", line)
        if m:
            current, val = m.group(1), m.group(2).strip()
        elif current in ("DNSv4", "ROUTESv4") and line.startswith((" ", "\t")):
            val = line.strip()
        else:
            current = None
            continue
        if current in ("STATE", "Status"):
            result["state"] = val.split()[0].upper() if val else "DOWN"
        elif current == "IPv4":
            result["ip"] = val
        elif current == "GWv4":
            result["gateway"] = val
        elif current == "DNSv4":
            result["dns"] += [
                d for d in re.split(r"[\s,]+", val) if _is_ipv4(d)
            ]
        elif current == "ROUTESv4":
            for tok in re.split(r"[\s,]+", val):
                cidr = normalize_cidr(tok) if "/" in tok or _is_ipv4(tok) else None
                if cidr and cidr not in result["routes"]:
                    result["routes"].append(cidr)
    return result


def _is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


def build_client_toml(cfg: dict) -> str:
    """Render ``barracudavpn.toml`` for the 5.3.x client (daemon + CLI).

    Format learned from the 5.3.10 daemon's own auto-generated file: one
    ``[profile.<name>]`` table per profile plus ``[state] active_profile``.
    ``otpmode = "STATIC"`` makes the client send the one-time password at
    login (the Windows profile's ``oneTimePassword=2``).
    """
    server = str(cfg.get("server", "")).strip()
    if not _SAFE_HOST_RE.match(server):
        raise ValueError(f"Invalid server address: {server!r}")
    port = int(cfg.get("port") or 691)
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid port: {port}")
    mode = str(cfg.get("tunnel_mode") or "TCP").upper()
    if mode not in _TUNNEL_MODES:
        raise ValueError(f"Invalid tunnel mode: {mode}")
    values = {
        "server": server,
        "serverport": port,
        "tunnelmode": mode,
        "tunnelenc": "AES128-MD5",   # proposal; the gateway decides
        "tunnelrekey": 20,
        "dynssa": 2,                 # user/password authentication
        "otpmode": "STATIC",
        "writedns": "NO",            # DNS is handled by the router's dnsmasq
        "dnsfilemode": "RESOLV_CONF",
        "connecttimeout": 30,        # AD + OTP auth can take >10s
        "maxreconnect": 0,
        "ipv6tunneling": "NO",
        "keepalive": 10,
        "special": "NONE",
        "bindip": "",
        "certfile": "",
        "keyfile": "",
        "proxytype": "NO PROXY",
        "proxyaddr": "",
        "proxyport": 8080,
        "proxyuser": "",
    }
    lines = ["# Barracuda VPN client configuration (generated by Flint VPN Manager)", "",
             "[profile]", "", "[profile.Default]"]
    for k, v in values.items():
        lines.append(f'{k} = {v}' if isinstance(v, int) else f'{k} = "{v}"')
    lines += ["", "[global]", "", "[state]", 'active_profile = "Default"', ""]
    return "\n".join(lines)


def build_nx_conf(cfg: dict) -> str:
    """Shell-sourced settings for a NetExtender slot (``nx.conf``).

    The login domain is the SonicWall authentication domain (e.g. an AD
    domain), not a DNS split domain. ``cert_sha256`` pins the gateway's
    certificate; empty = learn it on the next connect (trust on first use).
    """
    server = str(cfg.get("server", "")).strip()
    if not _SAFE_HOST_RE.match(server):
        raise ValueError(f"Invalid server address: {server!r}")
    port = int(cfg.get("port") or 4433)
    if not 1 <= port <= 65535:
        raise ValueError(f"Invalid port: {port}")
    domain = str(cfg.get("login_domain") or "").strip()
    if domain and not _SAFE_DOMAIN_RE.match(domain):
        raise ValueError(f"Invalid login domain: {domain!r}")
    pin = normalize_fingerprint(cfg.get("cert_sha256") or "")
    if pin is None:
        raise ValueError("Certificate pin must be a SHA-256 fingerprint (64 hex digits)")
    return "\n".join([
        "# NetExtender slot settings (generated by Flint VPN Manager)",
        f"NX_HOST={shlex.quote(server)}",
        f"NX_PORT={port}",
        f"NX_DOMAIN={shlex.quote(domain)}",
        f"NX_PIN={shlex.quote(pin)}",
        "",
    ])


def normalize_fingerprint(value: str) -> str | None:
    """``AB:CD:…`` / ``abcd…`` → 64 lowercase hex digits; '' stays ''."""
    v = re.sub(r"[\s:]", "", str(value or "")).lower()
    if not v:
        return ""
    return v if _SHA256_RE.match(v) else None


def parse_nx_status(raw: str) -> dict:
    """Parse svctl's NetExtender status: ``nxcli status -f`` (JSON) followed
    by the plain ``nxcli status`` text.

    Seen live (10.3.6)::

        {"server": "vpn.example.com:4433", "proto": "sslvpn",
         "ipv4": "192.0.2.2", "nameServers": "10.0.0.4,10.0.1.14",
         "domainSuffixes": "", "routesv4": "0.0.0.0/1,128.0.0.0/1",
         "tunnelAll": true, ...}
        NetExtender has been connected.

    The JSON has no state field; the text says "has been connected" /
    "is disconnected". A tunnel-all server pushes 0.0.0.0/1 + 128.0.0.0/1,
    which must never be routed (it would divert the groups' entire traffic),
    so with ``tunnelAll`` the routes are dropped and ``tunnel_all`` is set:
    destinations then come only from the configured domains and ranges.
    """
    import json

    text = raw or ""
    result: dict = {"state": "DOWN", "ip": "", "gateway": "", "dns": [], "routes": [],
                    "tunnel_all": False}
    if re.search(r"\b(has been|is) connected\b", text, re.I):
        result["state"] = "CONNECTED"
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        return result
    try:
        data = json.loads(text[start:end + 1])
    except ValueError:
        return result
    if not isinstance(data, dict):
        return result
    ip = str(data.get("ipv4") or "").strip()
    result["ip"] = ip if _is_ipv4(ip) else ""
    for tok in re.split(r"[\s,;]+", str(data.get("nameServers") or "")):
        if _is_ipv4(tok) and tok not in result["dns"]:
            result["dns"].append(tok)
    result["tunnel_all"] = bool(data.get("tunnelAll"))
    if not result["tunnel_all"]:
        for tok in re.split(r"[\s,;]+", str(data.get("routesv4") or "")):
            cidr = normalize_cidr(tok) if tok else None
            if cidr and cidr not in result["routes"]:
                result["routes"].append(cidr)
    return result


# Router-side runtime control script. Written on every connect so the router
# copy always matches this version of the app.
_CTL_SCRIPT = r"""#!/bin/sh
# Flint VPN Manager - split VPN runtime control (auto-generated, do not edit)
# Usage: svctl.sh up|start|stop|down|status <slot> [login]
#   start reads the server password and the one-time password from stdin.
#   The slot's client type follows from its config file: nx.conf =
#   SonicWall NetExtender, barracudavpn.toml = Barracuda.
BIN=__BIN__
NXB=__NXBIN__
ACT=$1; I=$2
case "$I" in [0-9]) ;; *) echo "ERR: bad slot"; exit 2 ;; esac
NS=fvpn_sv$I; H=fvsv${I}h; N=fvsv${I}n; DIR=__DIR__/sv$I
HIP=10.250.$I.1; NIP=10.250.$I.2

ns_alive() { [ -e /var/run/netns/$NS ] && [ -n "$(ip netns pids $NS 2>/dev/null)" ]; }

kill_ns() {
  for p in $(ip netns pids $NS 2>/dev/null); do kill $p 2>/dev/null; done
  sleep 1
  for p in $(ip netns pids $NS 2>/dev/null); do kill -9 $p 2>/dev/null; done
}

ns_up() {
  [ -e /var/run/netns/$NS ] || ip netns add $NS || return 1
  if ! ip link show $H >/dev/null 2>&1; then
    ip link add $H type veth peer name $N || return 1
    ip link set $N netns $NS || return 1
  fi
  ip addr replace $HIP/30 dev $H
  ip link set $H up
  # No reverse-path check on the veth: replies from work hosts arrive here
  # while the router's own route to them points at the WAN. Even loose mode
  # (2) fails: the kernel validates the source as if it came from lo, and GL's
  # "iif lo" policy rules (table 16800) don't yield a unicast route for work
  # ranges -> EXDEV, replies dropped (TCP stuck in SYN_RECV). The namespace
  # side only admits tunnel replies, so 0 is safe here.
  echo 0 > /proc/sys/net/ipv4/conf/$H/rp_filter
  ip netns exec $NS sh -s <<EOF
ip link set lo up
ip addr replace $NIP/30 dev $N
ip link set $N up
ip route replace default via $HIP
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -P FORWARD DROP
iptables -F FORWARD
iptables -t nat -F POSTROUTING
iptables -t mangle -F FORWARD
iptables -t mangle -F PREROUTING
# Replies to LAN clients must leave via the veth even when the client
# installs tunnel-all routes (NetExtender: 0.0.0.0/1 + 128.0.0.0/1 beat the
# default route, so SYN-ACKs went back into the tunnel). Connections that
# enter from the veth are connmarked; their packets from anywhere else get
# fwmark 1 -> table 100 -> back through the veth.
iptables -t mangle -A PREROUTING -i $N -j CONNMARK --set-mark 0x1/0x1
iptables -t mangle -A PREROUTING ! -i $N -m connmark --mark 0x1/0x1 -j MARK --set-mark 0x1/0x1
ip rule del fwmark 0x1/0x1 lookup 100 2>/dev/null
ip rule add fwmark 0x1/0x1 lookup 100 priority 100
ip route replace default via $HIP dev $N table 100
# Barracuda 5.1.x creates tun0, 5.3.x an L3 tap0; NetExtender snwl_ssltunnel
for T in tun+ tap+ snwl+; do
  iptables -A FORWARD -i $N -o \$T -j ACCEPT
  iptables -A FORWARD -i \$T -o $N -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  iptables -t nat -A POSTROUTING -o \$T -j MASQUERADE
  iptables -t mangle -A FORWARD -o \$T -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
done
EOF
  mkdir -p /etc/netns/$NS
  # Public resolvers, never the WAN's: company VPNs often push private
  # ranges that overlap the home LAN (e.g. 10.0.0.0/22 vs a 10.0.1.1
  # modem), which would route the client's own lookups into the tunnel.
  printf 'nameserver 1.1.1.1\nnameserver 9.9.9.9\n' > /etc/netns/$NS/resolv.conf
  # route the namespace's own (outer) connection out of the WAN
  WAN=$(ip route show default | awk '{print $5; exit}')
  [ -n "$WAN" ] && {
    iptables -t nat -C POSTROUTING -s $NIP/32 -o $WAN -j MASQUERADE 2>/dev/null || \
      iptables -t nat -I POSTROUTING 1 -s $NIP/32 -o $WAN -j MASQUERADE
  }
  iptables -C FORWARD -i $H -s $NIP -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 -i $H -s $NIP -j ACCEPT
  iptables -C FORWARD -o $H -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
    iptables -I FORWARD 1 -o $H -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ip route replace default via $NIP dev $H table __TABLE_BASE_EXPR__ 2>/dev/null
  return 0
}

# Barracuda 5.3.x = daemon + CLI talking over /run/barracudavpn/daemon.sock
# (+ POSIX message queues). OpenWrt has no /run, and every `ip netns exec`
# gets a fresh mount namespace, so both bind the same per-slot directory.
RUN=/tmp/fvsv${I}run
nsx() { mkdir -p /run $RUN; ip netns exec $NS sh -c 'mount --bind "$0" /run && exec "$@"' "$RUN" "$@"; }
client() { nsx $BIN/qemu-x86_64 $BIN/barracudavpn -c $DIR "$@"; }
daemon_up() { ns_alive && [ -S $RUN/barracudavpn/daemon.sock ]; }
stop_client() {
  if is_nx; then nx_up && nxcli disconnect >/dev/null 2>&1
  else daemon_up && client --stop >/dev/null 2>&1; fi
}

# SonicWall NetExtender: native ARM64 glibc binaries, run through the
# bundled loader (the router is musl). NEService owns the tunnel and listens
# on 127.0.0.1:51330 inside the namespace; nxcli needs a TTY, so it runs
# under util-linux `script` (a pty) fed from a FIFO.
NXL="$NXB/ld-linux-aarch64.so.1 --library-path $NXB"
is_nx() { [ -f $DIR/nx.conf ]; }
nxcli() { ip netns exec $NS env SHELL=/bin/sh $NXL $NXB/script -qefc "$NXL $NXB/nxcli $*" /dev/null </dev/null; }
nx_up() { ns_alive && nxcli status >/dev/null 2>&1; }
nx_connected() { nxcli status 2>/dev/null | grep -qiE 'has been connected|is connected'; }

nx_start() {
  LOGIN=$1
  for f in NEService nxcli script ld-linux-aarch64.so.1 libc.so.6; do
    [ -f $NXB/$f ] || { echo "ERR: runtime not installed ($f)"; exit 3; }
  done
  . $DIR/nx.conf
  read -r PW; read -r OTP
  ns_up || { echo "ERR: namespace setup failed"; exit 5; }
  kill_ns
  rm -rf $RUN; mkdir -p $RUN /dev/shm
  chown -R root:root $DIR; chmod 700 $DIR
  : > $DIR/connect.log
  # Pin the gateway certificate ourselves (nxcli only offers "always trust").
  FP=$(timeout 20 ip netns exec $NS sh -c 'openssl s_client -connect "$0:$1" -servername "$0" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256' "$NX_HOST" "$NX_PORT" | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')
  echo "CERT: $FP"
  [ -n "$FP" ] || { echo "ERR: server unreachable"; exit 8; }
  if [ -n "$NX_PIN" ] && [ "$FP" != "$NX_PIN" ]; then echo "ERR: server certificate changed"; exit 9; fi
  (ip netns exec $NS $NXL $NXB/NEService </dev/null >/dev/null 2>&1 &)
  n=0; until nx_up; do n=$((n+1)); [ $n -gt 20 ] && { echo "ERR: NEService did not start"; exit 7; }; sleep 1; done
  FIFO=$RUN/tty.in; rm -f $FIFO; mkfifo -m 600 $FIFO
  # Secrets go through the environment of the pty's shell, never through the
  # command string (root-visible on the router while the CLI runs).
  NXSRV="$NX_HOST:$NX_PORT" NXLOGIN="$LOGIN" NXPW="$PW" NXDOM="$NX_DOMAIN" \
    ip netns exec $NS env SHELL=/bin/sh $NXL $NXB/script -qefc \
    "$NXL $NXB/nxcli \"\$NXSRV\" -u \"\$NXLOGIN\" -p \"\$NXPW\" -d \"\$NXDOM\" --always-trust" \
    /dev/null < $FIFO > $DIR/connect.log 2>&1 &
  CPID=$!
  exec 3>$FIFO
  # 2FA dialogue (line-based prompts on the pty):
  #   "Do you want to proceed? (I:Input Passcode, Q:Quit)" -> I
  #   "Input the passcode:"                                 -> code
  STEP=0; n=0; RC=1
  while :; do
    if [ $STEP = 0 ] && grep -q 'I:Input Passcode' $DIR/connect.log; then printf 'I\n' >&3; STEP=1; fi
    if [ $STEP -lt 2 ] && grep -q 'Input the passcode' $DIR/connect.log; then printf '%s\n' "$OTP" >&3; STEP=2; fi
    if nx_connected; then RC=0; break; fi
    kill -0 $CPID 2>/dev/null || break
    n=$((n+1)); [ $n -gt 150 ] && break
    sleep 1
  done
  exec 3>&-
  # the pty echoes the typed code; it's digits only, so safe in a sed pattern
  case "$OTP" in *[!0-9]*|'') ;; *) sed -i "s/$OTP/******/g" $DIR/connect.log ;; esac
  unset PW OTP
  echo "RC: $RC"
}

case "$ACT" in
  up) ns_up && echo OK ;;
  start)
    is_nx && { nx_start "$3"; exit 0; }
    LOGIN=$3
    for f in qemu-x86_64 barracudavpn barracudavpn-daemon; do
      [ -x $BIN/$f ] || { echo "ERR: runtime not installed ($f)"; exit 3; }
    done
    [ -f $DIR/barracudavpn.toml ] || { echo "ERR: no client config"; exit 4; }
    # stdin: server password, then the one-time password
    read -r PW; read -r OTP
    ns_up || { echo "ERR: namespace setup failed"; exit 5; }
    kill_ns
    rm -rf $RUN; mkdir -p $RUN
    # the daemon refuses group/world-writable or non-root config dirs
    chown -R root:root $DIR; chmod 700 $DIR
    : > $DIR/daemon.log
    (nsx $BIN/qemu-x86_64 $BIN/barracudavpn-daemon -f -c $DIR -x $DIR/daemon.log </dev/null >/dev/null 2>&1 &)
    # busybox sleep has no fractions
    n=0; until daemon_up; do n=$((n+1)); [ $n -gt 20 ] && { echo "ERR: daemon did not start"; exit 7; }; sleep 1; done
    # 'Y' answers the first-contact "Accept Server Cert (Y/N)?" (trust on
    # first use; afterwards the pinned cert must match). Without a TTY the
    # CLI doesn't prompt for secrets, so they are passed as arguments here
    # (visible only to root on the router, for the few seconds the CLI runs).
    # (timeout can't run the nsx shell function, so the same command inline)
    printf 'Y\n' | timeout 150 ip netns exec $NS sh -c 'mount --bind "$0" /run && exec "$@"' "$RUN" \
      $BIN/qemu-x86_64 $BIN/barracudavpn -c $DIR \
      --start --login "$LOGIN" --serverpwd "$PW" --onetimepwd "$OTP" > $DIR/connect.log 2>&1
    echo "RC: $?"
    unset PW OTP
    ;;
  stop) stop_client; kill_ns; echo OK ;;
  down)
    stop_client; kill_ns
    iptables -D FORWARD -i $H -s $NIP -j ACCEPT 2>/dev/null
    iptables -D FORWARD -o $H -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
    WAN=$(ip route show default | awk '{print $5; exit}')
    [ -n "$WAN" ] && iptables -t nat -D POSTROUTING -s $NIP/32 -o $WAN -j MASQUERADE 2>/dev/null
    ip link del $H 2>/dev/null
    ip netns del $NS 2>/dev/null
    rm -rf /etc/netns/$NS $RUN
    echo OK ;;
  status)
    if is_nx; then
      if nx_up; then nxcli status -f 2>&1; nxcli status 2>&1; else echo "STATE:       DOWN"; fi
    elif daemon_up; then client --status 2>&1; else echo "STATE:       DOWN"; fi ;;
  *) echo "ERR: unknown action"; exit 2 ;;
esac
"""


def build_ctl_script() -> str:
    return (
        _CTL_SCRIPT
        .replace("__BIN__", SPLITVPN_BIN_DIR)
        .replace("__NXBIN__", SPLITVPN_NX_BIN_DIR)
        .replace("__DIR__", SPLITVPN_DIR)
        .replace("__TABLE_BASE_EXPR__", f"$(({SPLITVPN_TABLE_BASE}+$I))")
    )


def build_routing_commands(instances: list[dict]) -> list[str]:
    """Shell commands that (re)build all host-side split-VPN plumbing.

    Each instance dict: ``slot``, ``group_ipsets`` (MAC ipset names),
    ``src_macs`` (the groups' member devices, kept in the slot's own set so
    the VPN works while a group's tunnel is down), ``cidrs`` (destinations),
    ``dns_servers`` (VPN DNS, routed via the namespace). Idempotent: safe to
    run on every firewall reload.
    """
    cmds: list[str] = [
        f"iptables -t mangle -D ROUTE_POLICY -j {SPLITVPN_CHAIN} 2>/dev/null; true",
        f"iptables -t mangle -N {SPLITVPN_CHAIN} 2>/dev/null; true",
        f"iptables -t mangle -F {SPLITVPN_CHAIN}",
        f"iptables -D FORWARD -j {SPLITVPN_FWD_CHAIN} 2>/dev/null; true",
        f"iptables -N {SPLITVPN_FWD_CHAIN} 2>/dev/null; true",
        f"iptables -F {SPLITVPN_FWD_CHAIN}",
        f"iptables -t nat -D POSTROUTING -j {SPLITVPN_NAT_CHAIN} 2>/dev/null; true",
        f"iptables -t nat -N {SPLITVPN_NAT_CHAIN} 2>/dev/null; true",
        f"iptables -t nat -F {SPLITVPN_NAT_CHAIN}",
    ]
    for slot in range(SPLITVPN_MAX):
        mark, table = slot_mark(slot), slot_table(slot)
        cmds += [
            f"while ip rule del fwmark {mark}/{SPLITVPN_MASK} lookup {table} 2>/dev/null; do :; done",
            f"ip route flush table {table} 2>/dev/null; true",
            # unreferenced now that the chain is flushed; recreated per instance
            f"ipset destroy {slot_src_ipset(slot)} 2>/dev/null; true",
        ]

    for inst in instances:
        slot = _check_slot(inst["slot"])
        n = slot_names(slot)
        mark, table, ipset = slot_mark(slot), slot_table(slot), slot_ipset(slot)
        cmds += [
            f"ipset create {ipset} hash:net -exist",
            f"ipset flush {ipset}",
        ]
        # The VPN gateway itself must never be diverted into its own tunnel
        # (a device running its own client would break). hash:net "nomatch"
        # entries win over covering ranges, and dnsmasq can't re-add them.
        for ip in sorted({x for x in inst.get("exclude_ips", []) if _is_ipv4(x)}):
            cmds.append(f"ipset add {ipset} {ip}/32 nomatch -exist")
        for cidr in sorted({c for c in (normalize_cidr(x) for x in inst.get("cidrs", [])) if c}):
            cmds.append(f"ipset add {ipset} {cidr} -exist")
        src_set = slot_src_ipset(slot)
        cmds += [
            f"ipset create {src_set} hash:mac -exist",
            f"ipset flush {src_set}",
        ]
        for mac in sorted({m.lower() for m in inst.get("src_macs", []) if _MAC_RE.match(m.lower())}):
            cmds.append(f"ipset add {src_set} {mac} -exist")
        for gset in [*inst.get("group_ipsets", []), src_set]:
            if not _SAFE_IPSET_RE.match(gset):
                continue
            cmds.append(
                f"iptables -t mangle -A {SPLITVPN_CHAIN} -m set --match-set {gset} src "
                f"-m set --match-set {ipset} dst -j MARK --set-xmark {mark}/{SPLITVPN_MASK}"
            )
        cmds += [
            f"ip rule add fwmark {mark}/{SPLITVPN_MASK} lookup {table} priority {SPLITVPN_PRIORITY}",
            # fail closed: without the namespace the marked traffic is dropped,
            # never silently sent through the group's normal tunnel
            f"ip route add blackhole default metric 10000 table {table}",
            f"ip route replace default via {n['ns_ip']} dev {n['host_if']} table {table} 2>/dev/null; true",
            f"iptables -A {SPLITVPN_FWD_CHAIN} -o {n['host_if']} -m mark --mark {mark}/{SPLITVPN_MASK} -j ACCEPT",
            f"iptables -A {SPLITVPN_FWD_CHAIN} -i {n['host_if']} -s {n['ns_ip']} -j ACCEPT",
            f"iptables -A {SPLITVPN_FWD_CHAIN} -i {n['host_if']} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            # The router's own traffic into the namespace (dnsmasq → VPN DNS)
            # must come from the veth address: a WAN-sourced query is answered
            # into the tunnel when the VPN pushes a range covering the WAN
            # (e.g. pushed 10.0.0.0/22 vs WAN 10.0.1.0/24), so it times out.
            f"iptables -t nat -A {SPLITVPN_NAT_CHAIN} -o {n['host_if']} -m addrtype --src-type LOCAL "
            f"! -s {n['host_ip']} -j SNAT --to-source {n['host_ip']}",
        ]
        # The VPN's DNS servers are only reachable through the tunnel; dnsmasq
        # queries them from the router itself, so give them a host route.
        for dns in inst.get("dns_servers", []):
            if _is_ipv4(dns):
                cmds.append(
                    f"ip route replace {dns}/32 via {n['ns_ip']} dev {n['host_if']} 2>/dev/null; true"
                )

    if instances:
        cmds += [
            f"iptables -t mangle -I ROUTE_POLICY 1 -j {SPLITVPN_CHAIN}",
            f"iptables -I FORWARD 1 -j {SPLITVPN_FWD_CHAIN}",
            f"iptables -t nat -I POSTROUTING 1 -j {SPLITVPN_NAT_CHAIN}",
        ]
    else:
        cmds += [
            f"iptables -t mangle -X {SPLITVPN_CHAIN} 2>/dev/null; true",
            f"iptables -X {SPLITVPN_FWD_CHAIN} 2>/dev/null; true",
            f"iptables -t nat -X {SPLITVPN_NAT_CHAIN} 2>/dev/null; true",
        ]
    return cmds


def build_dnsmasq_snippet(entries: list[dict]) -> str:
    """dnsmasq lines for one dnsmasq instance.

    Each entry: ``slot``, ``domains``, ``dns_servers``, optional
    ``exclude_hosts``. Domains are resolved by the VPN's DNS (through the
    tunnel) and their answers are added to the slot's destination ipset so
    the traffic follows. An excluded host under one of the domains (the VPN
    gateway: split-horizon DNS gives it an internal address) keeps resolving
    through the normal upstream (``server=/host/#``).
    """
    lines = ["# Flint VPN Manager split VPNs - auto-generated"]
    for e in entries:
        domains = [d.strip(".").lower() for d in e.get("domains", []) if _SAFE_DOMAIN_RE.match(d.strip("."))]
        if not domains:
            continue
        path = "/".join(domains)
        for dns in e.get("dns_servers", []):
            if _is_ipv4(dns):
                lines.append(f"server=/{path}/{dns}")
        for host in e.get("exclude_hosts", []):
            host = str(host).strip(".").lower()
            if _SAFE_DOMAIN_RE.match(host) and any(host == d or host.endswith("." + d) for d in domains):
                lines.append(f"server=/{host}/#")
        lines.append(f"ipset=/{path}/{slot_ipset(_check_slot(e['slot']))}")
    return "\n".join(lines) + "\n"



def build_presence_command(gateway_ips: list[str]) -> str:
    """One SSH round trip: WiFi associations, live wired neighbours, DHCP
    leases and conntrack flows towards the VPN gateway(s)."""
    gws = [g for g in gateway_ips if _is_ipv4(g)]
    ct = (
        "grep -E ' dst=(" + "|".join(re.escape(g) for g in gws) + ") ' /proc/net/nf_conntrack 2>/dev/null"
        if gws else "true"
    )
    return (
        "echo @@ASSOC; for i in $(iwinfo 2>/dev/null | awk '/ESSID/{print $1}'); do "
        "iwinfo $i assoclist 2>/dev/null; done; "
        "echo @@NEIGH; ip -4 neigh show 2>/dev/null; "
        "echo @@LEASES; cat /tmp/dhcp.leases 2>/dev/null; "
        f"echo @@CT; {ct}; true"
    )


def parse_presence(raw: str, macs: list[str], gateway_ips: list[str]) -> dict:
    """→ {mac: {"online": bool, "ip": str|None, "own_tunnel": bool}}.

    online: associated to any of the router's WiFi interfaces, or a wired
    neighbour in a live ARP state (REACHABLE/DELAY/PROBE — STALE lingers
    for minutes after a device leaves). own_tunnel: a conntrack flow from
    the device's IP to the VPN gateway, i.e. the device runs its own client
    (the router's own client connects from 10.250.N.2, never a LAN IP).
    """
    want = [m.lower() for m in macs if _MAC_RE.match(m.lower())]
    section = None
    assoc: set[str] = set()
    live_neigh: dict[str, str] = {}
    leases: dict[str, str] = {}
    ct_srcs: set[str] = set()
    for line in (raw or "").splitlines():
        line = line.strip()
        if line.startswith("@@"):
            section = line[2:]
            continue
        if not line:
            continue
        if section == "ASSOC":
            m = re.match(r"^((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\b", line)
            if m:
                assoc.add(m.group(1).lower())
        elif section == "NEIGH":
            m = re.match(r"^(\S+) dev \S+ lladdr (\S+) (\S+)", line)
            if m and m.group(3) in ("REACHABLE", "DELAY", "PROBE"):
                live_neigh[m.group(2).lower()] = m.group(1)
            elif m:
                leases.setdefault(m.group(2).lower(), m.group(1))
        elif section == "LEASES":
            parts = line.split()
            if len(parts) >= 3:
                leases[parts[1].lower()] = parts[2]
        elif section == "CT":
            m = re.search(r"src=(\S+) dst=(\S+) ", line)
            if m and m.group(2) in gateway_ips:
                ct_srcs.add(m.group(1))
    result = {}
    for mac in want:
        ip = live_neigh.get(mac) or leases.get(mac)
        online = mac in assoc or mac in live_neigh
        result[mac] = {"online": online, "ip": ip, "own_tunnel": bool(ip and ip in ct_srcs)}
    return result


class RouterSplitVpn:
    """Router-side lifecycle for split VPNs (runtime, tunnels, routing, DNS)."""

    def __init__(self, uci: Uci, ssh: SshExecutor):
        self._uci = uci
        self._ssh = ssh

    # ── Runtime (emulator + client binaries) ──────────────────────────────

    def runtime_status(self, vpn_type: str = "barracuda") -> dict:
        bin_dir, names = _runtime(vpn_type)
        out = self._ssh.exec(
            f"cd {bin_dir} 2>/dev/null && sha256sum {' '.join(names)} 2>/dev/null; true"
        )
        hashes = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2:
                hashes[parts[1]] = parts[0]
        return hashes

    def install_runtime_file(self, name: str, data: bytes, vpn_type: str = "barracuda") -> None:
        bin_dir, names = _runtime(vpn_type)
        if name not in names:
            raise ValueError(f"Unknown runtime file: {name}")
        self._ssh.exec(f"mkdir -p {bin_dir}")
        tmp = f"{bin_dir}/{name}.part"
        self._ssh.write_bytes(tmp, data)
        self._ssh.exec(f"chmod 755 {tmp} && mv {tmp} {bin_dir}/{name}")

    # ── Per-slot client configuration ─────────────────────────────────────

    def write_client_config(self, slot: int, cfg: dict) -> None:
        """Write the slot's client config; its file name tells svctl.sh the type."""
        d = slot_names(_check_slot(slot))["dir"]
        if cfg.get("type") == "netextender":
            content = build_nx_conf(cfg)
            self._ssh.exec(f"mkdir -p {d} && chmod 700 {d} && rm -f {d}/barracudavpn.toml {d}/barracudavpn.conf")
            self._ssh.write_file(f"{d}/nx.conf", content)
            self._ssh.exec(f"chmod 600 {d}/nx.conf")
            return
        content = build_client_toml(cfg)
        self._ssh.exec(f"mkdir -p {d}/ca && chmod 700 {d} && rm -f {d}/barracudavpn.conf {d}/nx.conf")
        self._ssh.write_file(f"{d}/barracudavpn.toml", content)
        self._ssh.exec(f"chmod 600 {d}/barracudavpn.toml")

    def remove_slot_files(self, slot: int) -> None:
        d = slot_names(_check_slot(slot))["dir"]
        self._ssh.exec(f"rm -rf {d}")

    def _write_ctl(self) -> None:
        self._ssh.exec(f"mkdir -p {SPLITVPN_DIR}")
        self._ssh.write_file(SPLITVPN_CTL, build_ctl_script())
        self._ssh.exec(f"chmod 755 {SPLITVPN_CTL}")

    # ── Tunnel lifecycle ──────────────────────────────────────────────────

    def connect(self, slot: int, login: str, password: str, otp: str,
                vpn_type: str = "barracuda") -> dict:
        """Start daemon + client in the slot's namespace. The password and OTP
        reach svctl.sh through a 0600 tmpfs file on its stdin — never in an
        SSH command string or a log."""
        slot = _check_slot(slot)
        if not _SAFE_LOGIN_RE.match(login or ""):
            raise ValueError("Invalid login name")
        if "\n" in password or "\n" in otp:
            raise ValueError("Password/OTP must be a single line")
        self._write_ctl()
        secret = f"/tmp/fvsv{slot}.in"
        self._ssh.exec(f"umask 077; : > {secret}")
        self._ssh.write_file(secret, f"{password}\n{otp}\n")
        try:
            out = self._ssh.exec(
                f"{SPLITVPN_CTL} start {slot} {shlex.quote(login)} < {secret}; rm -f {secret}",
                timeout=180,
            )
        finally:
            self._ssh.exec(f"rm -f {secret}")
        status = self.status(slot, vpn_type)
        status["log"] = _scrub_log(self.connect_log(slot))
        status["rc"] = _parse_rc(out)
        m = re.search(r"^CERT:\s*([0-9a-f]{64})\s*$", out or "", re.M)
        status["cert_sha256"] = m.group(1) if m else None
        err = re.search(r"^ERR:\s*(.+)$", out or "", re.M)
        if err:
            status["error"] = err.group(1).strip()
        return status

    def disconnect(self, slot: int, teardown: bool = False) -> None:
        slot = _check_slot(slot)
        self._write_ctl()
        self._ssh.exec(f"{SPLITVPN_CTL} {'down' if teardown else 'stop'} {slot}", timeout=60)

    def status(self, slot: int, vpn_type: str = "barracuda") -> dict:
        slot = _check_slot(slot)
        raw = self._ssh.exec(
            f"[ -x {SPLITVPN_CTL} ] && {SPLITVPN_CTL} status {slot} || echo 'STATE: DOWN'",
            timeout=60,
        )
        return parse_status(raw) if vpn_type != "netextender" else parse_nx_status(raw)

    def connect_log(self, slot: int, lines: int = 60) -> str:
        d = slot_names(_check_slot(slot))["dir"]
        return self._ssh.exec(f"tail -n {int(lines)} {d}/connect.log 2>/dev/null; true")

    def presence(self, macs: list[str], gateway_ips: list[str]) -> dict:
        """Presence + own-tunnel state of the given devices (read-only)."""
        raw = self._ssh.exec(build_presence_command(gateway_ips), timeout=30)
        return parse_presence(raw, macs, gateway_ips)

    # ── Host routing / firewall / DNS ─────────────────────────────────────

    @uci_atomic
    def apply_routing(self, instances: list[dict]) -> None:
        """(Re)build marks, tables, forward rules and DNS for all instances.

        Each instance: ``slot``, ``group_ipsets``, ``cidrs``, ``dns_servers``,
        ``domains``, ``dnsmasq_ifaces`` (``main`` or tunnel iface names).
        """
        cmds = build_routing_commands(instances)
        self._ssh.exec("; ".join(cmds), timeout=60)
        ChainOrder(self._ssh, self._uci).apply()
        if instances:
            self._write_firewall_include(cmds)
            self._uci.ensure_firewall_include("fvpn_splitvpn", SPLITVPN_SCRIPT_PATH)
        else:
            self._ssh.exec(f"rm -f {SPLITVPN_SCRIPT_PATH}")
            self._uci.delete("firewall.fvpn_splitvpn")
            self._uci.commit("firewall")
        self._sync_dnsmasq(instances)

    def _write_firewall_include(self, cmds: list[str]) -> None:
        script = "\n".join([
            "#!/bin/sh",
            "# Flint VPN Manager split VPNs - auto-generated, re-applied on firewall reload",
            "",
            *cmds,
        ]) + "\n"
        self._ssh.exec("mkdir -p /etc/fvpn")
        self._ssh.write_file(SPLITVPN_SCRIPT_PATH, script)
        self._ssh.exec(f"chmod +x {SPLITVPN_SCRIPT_PATH}")

    def _sync_dnsmasq(self, instances: list[dict]) -> None:
        per_iface: dict[str, list[dict]] = {}
        for inst in instances:
            if not inst.get("domains"):
                continue
            for iface in inst.get("dnsmasq_ifaces", []):
                if iface == "main" or _SAFE_IFACE_RE.match(iface):
                    per_iface.setdefault(iface, []).append(inst)

        wanted = {
            ("/tmp/dnsmasq.d" if iface == "main" else f"/tmp/dnsmasq.d.{iface}")
            + f"/{SPLITVPN_DNSMASQ_SNIPPET}": build_dnsmasq_snippet(entries)
            for iface, entries in per_iface.items()
        }
        current = self._read_snippets()
        if current == wanted:
            return  # unchanged: skip the restart (it blips DNS for everyone)
        self._ssh.exec(
            f"rm -f /tmp/dnsmasq.d/{SPLITVPN_DNSMASQ_SNIPPET} /tmp/dnsmasq.d.*/{SPLITVPN_DNSMASQ_SNIPPET}"
        )
        for path, content in wanted.items():
            self._ssh.exec(f"mkdir -p {path.rsplit('/', 1)[0]}")
            self._ssh.write_file(path, content)
        # ipset= needs a full restart (HUP is not enough); ~12s, so background
        self._ssh.exec("/etc/init.d/dnsmasq restart >/dev/null 2>&1 &")

    def _read_snippets(self) -> dict[str, str]:
        raw = self._ssh.exec(
            f"for f in /tmp/dnsmasq.d/{SPLITVPN_DNSMASQ_SNIPPET} /tmp/dnsmasq.d.*/{SPLITVPN_DNSMASQ_SNIPPET}; do "
            f"[ -f \"$f\" ] && {{ echo \"@@FILE $f\"; cat \"$f\"; }}; done; true"
        )
        result: dict[str, str] = {}
        path = None
        for line in raw.splitlines():
            if line.startswith("@@FILE "):
                path = line[7:].strip()
                result[path] = ""
            elif path:
                result[path] += line + "\n"
        return result


def _runtime(vpn_type: str) -> tuple[str, tuple[str, ...]]:
    if vpn_type not in RUNTIME_FILES:
        raise ValueError(f"Unsupported VPN type: {vpn_type}")
    return RUNTIME_FILES[vpn_type]


def _scrub_log(text: str) -> str:
    """Drop terminal control sequences (nxcli runs on a pty) and CRs."""
    text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", text or "")
    return text.replace("\r", "")


def _parse_rc(out: str) -> int | None:
    m = re.search(r"RC:\s*(\d+)", out or "")
    return int(m.group(1)) if m else None
