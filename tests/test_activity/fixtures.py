"""Synthetic spool chunks (documentation IPs / example MACs only)."""

LAPTOP_MAC = "aa:bb:cc:dd:ee:01"
PHONE_MAC = "aa:bb:cc:dd:ee:02"
LAPTOP_IP = "192.168.8.10"
PHONE_IP = "192.168.8.11"
SITE_IP = "198.51.100.7"
SITE2_IP = "203.0.113.9"


def make_chunk(seq=1, boot="b00t", time=1796387400, tz="+0100", drops=0,
               dns=None, conn=None, complete=True, clients=None, addr=None,
               neigh_extra=()):
    dns = dns if dns is not None else {}
    lines = [
        "#FVPN-ACTIVITY 1",
        f"#boot={boot} seq={seq} time={time} tz={tz} drops={drops}",
        "#section neigh",
        f"{LAPTOP_IP} dev br-lan lladdr {LAPTOP_MAC} REACHABLE",
        f"2001:db8::10 dev br-lan lladdr {LAPTOP_MAC} STALE",
        "10.2.0.1 dev wgclient1  FAILED",
        *neigh_extra,
        "#section leases",
        f"1796390000 {PHONE_MAC} {PHONE_IP} phone-host 01:{PHONE_MAC}",
        "#section clients",
        clients if clients is not None else (
            '{"clients": {"AA:BB:CC:DD:EE:01": {"mac": "AA:BB:CC:DD:EE:01", "ip": "192.168.8.10",'
            ' "online": true, "iface": "5G", "total_rx": "1000", "total_tx": "200", "name": "Example-PC"}}}'),
    ]
    if addr is not None:
        lines.append("#section addr")
        lines.extend(addr)
    for inst, ls in dns.items():
        lines.append(f"#section dns {inst}")
        lines.extend(ls)
    lines.append("#section conn")
    lines.extend(conn or [])
    if complete:
        lines.append("#end")
    return "\n".join(lines) + "\n"


DNS_LINES = [
    # torn first line from the copytruncate rotation
    "4 13:30:18 dnsmasq[1]: 9 192.168.8.10/1 reply x.example is 192.0.2.1",
    f"Dec  4 13:30:19 dnsmasq[123]: 1 {LAPTOP_IP}/60130 query[A] www.example.com from {LAPTOP_IP}",
    f"Dec  4 13:30:19 dnsmasq[123]: 1 {LAPTOP_IP}/60130 forwarded www.example.com to 10.2.0.1",
    f"Dec  4 13:30:19 dnsmasq[123]: 1 {LAPTOP_IP}/60130 reply www.example.com is <CNAME>",
    f"Dec  4 13:30:19 dnsmasq[123]: 1 {LAPTOP_IP}/60130 reply example.com is {SITE_IP}",
    f"Dec  4 13:30:20 dnsmasq[123]: 2 {PHONE_IP}/47736 query[A] ads.example.net from {PHONE_IP}",
    f"Dec  4 13:30:20 dnsmasq[123]: 2 {PHONE_IP}/47736 /etc/fvpn/blocklist.hosts ads.example.net is 0.0.0.0",
    f"Dec  4 13:30:21 dnsmasq[123]: 3 {PHONE_IP}/1000 query[AAAA] nope.example from {PHONE_IP}",
    f"Dec  4 13:30:21 dnsmasq[123]: 3 {PHONE_IP}/1000 reply nope.example is NXDOMAIN",
    "Dec  4 13:30:22 dnsmasq[123]: 4 127.0.0.1/5000 query[A] router.example from 127.0.0.1",
    f"Dec  4 13:30:23 dnsmasq[123]: 5 {LAPTOP_IP}/2000 query[A] www.example.com from {LAPTOP_IP}",
    f"Dec  4 13:30:23 dnsmasq[123]: 5 {LAPTOP_IP}/2000 cached www.example.com is <CNAME>",
    f"Dec  4 13:30:23 dnsmasq[123]: 5 {LAPTOP_IP}/2000 cached example.com is {SITE_IP}",
]

# 1796387420 = Dec 4 12:30:20 UTC (13:30:20 at +0100)
CONN_LINES = [
    f"[1796387420.100000]\t    [NEW] tcp      6 120 SYN_SENT src={LAPTOP_IP} dst={SITE_IP} sport=50000 dport=443 [UNREPLIED] src={SITE_IP} dst=203.0.113.2 sport=443 dport=50000 id=111",
    f"[1796387425.000000]\t[DESTROY] tcp      6 src={LAPTOP_IP} dst={SITE_IP} sport=50000 dport=443 packets=10 bytes=1500 src={SITE_IP} dst=203.0.113.2 sport=443 dport=50000 packets=20 bytes=90000 [ASSURED] id=111",
    # DNS to the router: not internet traffic
    f"[1796387421.000000]\t    [NEW] udp      17 30 src={LAPTOP_IP} dst=192.168.8.1 sport=5353 dport=53 [UNREPLIED] src=192.168.8.1 dst={LAPTOP_IP} sport=53 dport=5353 id=222",
    # opened before capture started: DESTROY only
    f"[1796387426.000000]\t[DESTROY] udp      17 src={PHONE_IP} dst={SITE2_IP} sport=4000 dport=443 packets=3 bytes=300 src={SITE2_IP} dst=10.250.1.2 sport=443 dport=4000 packets=4 bytes=4000 id=333",
    # still open at chunk end
    f"[1796387427.000000]\t    [NEW] tcp      6 120 SYN_SENT src={LAPTOP_IP} dst={SITE2_IP} sport=50001 dport=443 [UNREPLIED] src={SITE2_IP} dst=203.0.113.2 sport=443 dport=50001 id=444",
    "garbage line",
]

ADDR_LINES = [
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever",
    "9: br-lan    inet 192.168.8.1/24 brd 192.168.8.255 scope global br-lan\\       valid_lft forever",
    "4: eth1    inet 203.0.113.2/24 brd 203.0.113.255 scope global eth1\\       valid_lft forever",
    "20: wgclient1    inet 10.2.0.2/32 scope global wgclient1\\       valid_lft forever",
    "21: protonwg0    inet 10.2.0.2/32 scope global protonwg0\\       valid_lft forever",
    "9: br-lan    inet6 2001:db8::1/64 scope global\\       valid_lft forever",
]
