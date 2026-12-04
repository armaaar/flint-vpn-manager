"""Built-in VPN bypass presets (rule blocks for well-known services)."""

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
