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

# DNS ad blocking
ADBLOCK_HOSTS_PATH = "/etc/fvpn/blocklist.hosts"
ADBLOCK_RULES_SCRIPT = "/etc/fvpn/adblock_rules.sh"

BLOCKLIST_PRESETS = {
    "hagezi-light": {
        "name": "HaGeZi Light",
        "description": "Balanced — minimal false positives (~140K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/light.txt",
    },
    "hagezi-multi": {
        "name": "HaGeZi Multi",
        "description": "Recommended — ads, trackers, analytics (~320K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/multi.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/multi.txt",
    },
    "hagezi-pro": {
        "name": "HaGeZi Pro",
        "description": "Aggressive — comprehensive blocking (~420K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/pro.txt",
    },
    "hagezi-ultimate": {
        "name": "HaGeZi Ultimate",
        "description": "Maximum blocking — may have false positives (~580K domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/ultimate.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/ultimate.txt",
    },
    "hagezi-tif": {
        "name": "HaGeZi Threat Intelligence",
        "description": "Malware, cryptojacking, scam, phishing (~1.1M domains)",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/tif.txt",
        "info_url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/hosts/tif.txt",
    },
    "steven-black": {
        "name": "Steven Black Unified",
        "description": "Popular community list — ads + malware (~90K domains)",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "info_url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
}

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

# VPN Bypass Exceptions
BYPASS_MARK = "0x8000"
BYPASS_MASK = "0xf000"
BYPASS_TABLE = 1008
BYPASS_PRIORITY = 100
BYPASS_CHAIN = "FVPN_BYPASS"
BYPASS_IPSET_PREFIX = "fvpn_byp_"
BYPASS_SCRIPT_PATH = "/etc/fvpn/vpn_bypass.sh"
BYPASS_DNSMASQ_CONF = "/tmp/dnsmasq.d/fvpn_bypass.conf"

# Split VPNs — third-party VPNs (e.g. a work Barracuda VPN) that carry only
# selected destinations for selected groups, on top of the group's Proton
# tunnel. Each runs in its own network namespace on the router.
# Marks 0xa000..0xd000 are unused by vpn-client (0x1000-0x5000), proton-wg
# (0x6000/0x7000/0x9000/0xf000) and bypass (0x8000).
SPLITVPN_MAX = 4
SPLITVPN_MARK_BASE = 0xA000          # slot N → mark 0xA000 + N*0x1000
SPLITVPN_MASK = "0xf000"
SPLITVPN_TABLE_BASE = 1010           # slot N → table 1010 + N
SPLITVPN_PRIORITY = 90               # before bypass (100) and tunnels (6000)
SPLITVPN_CHAIN = "FVPN_SPLITVPN"
SPLITVPN_FWD_CHAIN = "FVPN_SPLITVPN_FWD"
SPLITVPN_NAT_CHAIN = "FVPN_SPLITVPN_NAT"
SPLITVPN_IPSET_PREFIX = "fvpn_sv"    # fvpn_sv{N}_dst
SPLITVPN_DIR = "/etc/fvpn/splitvpn"
SPLITVPN_BIN_DIR = "/etc/fvpn/splitvpn/bin"
SPLITVPN_CTL = "/etc/fvpn/splitvpn/svctl.sh"
SPLITVPN_SCRIPT_PATH = "/etc/fvpn/splitvpn_rules.sh"
SPLITVPN_DNSMASQ_SNIPPET = "fvpn-splitvpn.conf"
SPLITVPN_TYPES = ("barracuda", "netextender")
SPLITVPN_DEFAULT_PORTS = {"barracuda": 691, "netextender": 4433}

# Router-side runtime for SonicWall NetExtender (SSL VPN, e.g. SonicOS on
# TCP 4433). SonicWall ships a native ARM64 Linux build (Go binaries linked
# against glibc only); the router is musl, so Debian's arm64 glibc loader +
# the few libraries they need run alongside (``ld-linux-aarch64.so.1
# --library-path``). nxcli needs a TTY, so util-linux ``script`` (same glibc)
# gives it a pty. Everything is public and downloaded on install (sha256-
# pinned) into SPLITVPN_RUNTIME_DIR as a cache. ``fallback`` = Debian
# snapshot by file SHA-1, for when the point release leaves the pool.
SPLITVPN_NX_BIN_DIR = "/etc/fvpn/splitvpn/bin/nx"
SPLITVPN_NETEXTENDER = {
    "archives": {
        "netextender": {
            "file": "NetExtender-linux-arm64-10.3.6-39.tar.gz",
            "url": "https://software.sonicwall.com/NetExtender/NetExtender-linux-arm64-10.3.6-39.tar.gz",
            "sha256": "4e9d35d4b28cc175260689661f0ed25b8068bfda27563a2f0ce04c16d38ef5d9",
        },
        "libc6": {
            "file": "libc6_2.36-9+deb12u14_arm64.deb",
            "url": "https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.36-9+deb12u14_arm64.deb",
            "fallback": "https://snapshot.debian.org/file/85af57bf1f9fa075163e51c99d9536154c21ab7e",
            "sha256": "01f4330719fd4f65580e16ea5a0527f372fca750e8f588d26deaf09f2d3b1cf4",
        },
        "bsdutils": {
            "file": "bsdutils_2.38.1-5+deb12u3_arm64.deb",
            "url": "https://deb.debian.org/debian/pool/main/u/util-linux/bsdutils_2.38.1-5+deb12u3_arm64.deb",
            "fallback": "https://snapshot.debian.org/file/82348391996505929d0da0697de1ab2915352736",
            "sha256": "d3aef8318c0d72d06141968a764a544a4f41a7cc10e4a87fd2ef932d6557b5ef",
        },
    },
    # router file name -> (archive, member, sha256)
    "files": {
        "NEService": ("netextender", "netextender/NEService",
                      "ef764b99a79da18fb058cdab19d8e9555a950a71b040de9d76d21fd4b8646f7d"),
        "nxcli": ("netextender", "netextender/nxcli",
                  "5a012619447a135f251b75544e7623324f73b797546ed4dd2c5ede34bb4e07c4"),
        "script": ("bsdutils", "./usr/bin/script",
                   "77a3717414494616e6402d8c9b41ce36f8a3d383e40d33fec84d6260fb950e75"),
        "ld-linux-aarch64.so.1": ("libc6", "./lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
                                  "17538b8f9889a470c061f69a8fea8124da89627311cd16546c133a89f09056df"),
        "libc.so.6": ("libc6", "./lib/aarch64-linux-gnu/libc.so.6",
                      "e4ac8ae1d81e4865e3aadedb962879cf9415903b3f2ba81ec75e9962b86ab8b0"),
        "libresolv.so.2": ("libc6", "./lib/aarch64-linux-gnu/libresolv.so.2",
                           "5f3769c75e5eca6ff14f2c7a22bcc8cfeeef31da9545434a281a5fdd1f66d6f0"),
        "libpthread.so.0": ("libc6", "./lib/aarch64-linux-gnu/libpthread.so.0",
                            "434dcd27f22fc8bf236c0c00541a1e503d302aa796c333729a2cd15a4cfe4814"),
        "libdl.so.2": ("libc6", "./lib/aarch64-linux-gnu/libdl.so.2",
                       "e5e9474a683596d59cc9e13246bc83878433e53c3befbabd73e3da9ccb5fe174"),
        "libnss_dns.so.2": ("libc6", "./lib/aarch64-linux-gnu/libnss_dns.so.2",
                            "1f23a0638ddb93ea254f3344662962a33ef741dcf727295057e693067225de62"),
        "libnss_files.so.2": ("libc6", "./lib/aarch64-linux-gnu/libnss_files.so.2",
                              "9428264b6eacbb8467b51d1234ef669830ef85ca93dc8edba98d200d0d7c927f"),
    },
}

# Router-side runtime for the Barracuda (TINA) client, installed from local
# files in SPLITVPN_RUNTIME_DIR (gitignored) — the 5.3.x client isn't publicly
# downloadable and qemu needs a small patch, so neither can be fetched.
#  * Barracuda VPN Client 5.3.10 for Linux (dlportal.barracudanetworks.com,
#    account required); archive hash = the AUR barracudavpn-bin pin.
#    5.1.4 (the last public build) is refused by current gateways.
#  * qemu-x86_64 built by tools/qemu/build.sh: Debian's qemu 10.0.13 with the
#    rtnetlink pass-through patch (stock qemu rejects RTM_*RULE messages the
#    5.3 daemon sends, so the daemon aborts at startup).
SPLITVPN_RUNTIME_DIR = "runtime"
SPLITVPN_BARRACUDA = {
    "archive": "VPNClient_5.3.10_Linux.tar.gz",
    "sha256": "db493451d64dbade574040a26b4c7a826526aa6fdfa9f6b2e6f7d58f6697cd4c",
    "deb": "barracudavpn_5.3.10-1196.20260929_amd64.deb",
    "files": {
        "barracudavpn": ("./usr/local/bin/barracudavpn",
                         "5d2d27ba37ce73cca48ab60f01cbf167c0488cbf869c435b3dbf628e91a0711e"),
        "barracudavpn-daemon": ("./usr/local/bin/barracudavpn-daemon",
                                "d6c284cf61bb30724f4ab37571c858a402b2de327f92f5c4baf52a9b0f8e19fb"),
    },
}
SPLITVPN_QEMU_FILE = "qemu-x86_64-flint"   # + .sha256 written by the build script
# Riot Games AS6507 + AS62830 — all announced IPv4 prefixes (2026-04)
_RIOT_CIDRS = [
    # NA
    {"type": "cidr", "value": "104.160.128.0/19"},
    {"type": "cidr", "value": "162.249.72.0/21"},
    {"type": "cidr", "value": "192.64.168.0/21"},
    {"type": "cidr", "value": "192.207.0.0/24"},
    {"type": "cidr", "value": "192.91.144.0/24"},   # AS62830
    # EU
    {"type": "cidr", "value": "185.40.64.0/22"},
    {"type": "cidr", "value": "151.106.246.0/24"},
    {"type": "cidr", "value": "151.106.247.0/24"},
    {"type": "cidr", "value": "151.106.248.0/24"},
    {"type": "cidr", "value": "151.106.249.0/24"},
    {"type": "cidr", "value": "151.106.250.0/23"},
    {"type": "cidr", "value": "151.106.252.0/24"},
    {"type": "cidr", "value": "151.106.253.0/24"},
    {"type": "cidr", "value": "151.106.254.0/24"},
    # LATAM
    {"type": "cidr", "value": "45.7.36.0/22"},
    {"type": "cidr", "value": "138.0.12.0/23"},
    {"type": "cidr", "value": "138.0.14.0/24"},
    {"type": "cidr", "value": "138.0.15.0/24"},
    # APAC
    {"type": "cidr", "value": "43.229.64.0/22"},
    {"type": "cidr", "value": "45.250.208.0/22"},
    {"type": "cidr", "value": "103.219.128.0/22"},
    {"type": "cidr", "value": "103.240.224.0/22"},
]

VPN_BYPASS_PRESETS: dict[str, dict] = {
    "lol": {
        "name": "League of Legends",
        "rule_blocks": [
            {
                "label": "Riot IP ranges (AS6507 + AS62830)",
                "rules": list(_RIOT_CIDRS),
            },
            {
                "label": "Riot + LoL domains",
                "rules": [
                    {"type": "domain", "value": "riotgames.com"},
                    {"type": "domain", "value": "pvp.net"},
                    {"type": "domain", "value": "riotcdn.net"},
                    {"type": "domain", "value": "riotcdn.com"},
                    {"type": "domain", "value": "leagueoflegends.com"},
                    {"type": "domain", "value": "vivox.com"},
                    {"type": "domain", "value": "lolstatic.com"},
                    {"type": "domain", "value": "rgpub.io"},
                    {"type": "domain", "value": "lolesports.com"},
                    {"type": "domain", "value": "rdatasrv.net"},
                ],
            },
            {
                "label": "Chat + voice ports (Cloudflare-proxied)",
                "rules": [
                    {"type": "port", "value": "5222:5223", "protocol": "tcp"},
                ],
            },
        ],
    },
    # Miles & More / Lufthansa is fronted by Cloudflare Bot Management. The OAuth
    # login host (account.miles-and-more.com) serves a managed challenge that never
    # clears from a ProtonVPN exit IP, so the login page 403s with "Just a moment...".
    #
    # Domain rules only. Each zone gets its own Cloudflare anycast pair (account ->
    # 104.18.4.123/5.123, www -> 104.18.24.236/25.236, ...), so a domain rule puts
    # only that zone's IPs in the bypass ipset. A CIDR rule over 104.18.0.0/16 would
    # sweep in every unrelated zone in the same block.
    #
    # Deliberately NOT included: challenges.cloudflare.com. The cf_clearance cookie
    # that actually unblocks the site is issued same-origin, by
    # account.miles-and-more.com/cdn-cgi/challenge-platform/, which the domain rule
    # below already covers. challenges.cloudflare.com only serves the widget and its
    # own telemetry. Bypassing it would route Turnstile traffic for *every* site on
    # the network out the WAN while those sites stay on the tunnel.
    "milesandmore": {
        "name": "Lufthansa Miles & More",
        "rule_blocks": [
            {
                "label": "Miles & More (login, API, account, consent)",
                "rules": [
                    {"type": "domain", "value": "miles-and-more.com"},
                ],
            },
            {
                "label": "Lufthansa (design system assets, booking)",
                "rules": [
                    {"type": "domain", "value": "lufthansa.com"},
                ],
            },
        ],
    },
    "valorant": {
        "name": "Valorant",
        "rule_blocks": [
            {
                "label": "Riot IP ranges (AS6507 + AS62830)",
                "rules": list(_RIOT_CIDRS),
            },
            {
                "label": "Riot + Valorant domains",
                "rules": [
                    {"type": "domain", "value": "riotgames.com"},
                    {"type": "domain", "value": "pvp.net"},
                    {"type": "domain", "value": "playvalorant.com"},
                    {"type": "domain", "value": "riotcdn.net"},
                    {"type": "domain", "value": "riotcdn.com"},
                    {"type": "domain", "value": "vivox.com"},
                    {"type": "domain", "value": "rgpub.io"},
                    {"type": "domain", "value": "rdatasrv.net"},
                ],
            },
        ],
    },
}
