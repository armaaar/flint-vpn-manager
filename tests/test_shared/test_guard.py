"""CommandGuard: forbidden router commands never leave the app."""

import pytest

from shared.router.guard import CommandGuard, ForbiddenCommandError


@pytest.fixture
def guard():
    return CommandGuard()


@pytest.mark.parametrize("cmd", [
    "/etc/init.d/network reload",
    "/etc/init.d/network restart",
    "uci commit network && /etc/init.d/network reload",
    "service network restart",
    "/etc/init.d/firewall restart",
    "fw3 restart",
    "sh /usr/bin/rtp2.sh",
    "rtp2.sh",
    "ifup wan",
    "foo; ifdown wgclient1",
    "conntrack -D -s 10.0.0.5",
    "conntrack --delete -p tcp",
    "conntrack -F",
])
def test_forbidden(guard, cmd):
    with pytest.raises(ForbiddenCommandError):
        guard.check(cmd)


@pytest.mark.parametrize("cmd", [
    "/etc/init.d/firewall reload",
    "/etc/init.d/vpn-client restart",
    "/etc/init.d/dnsmasq restart",
    "uci show network",
    "conntrack -L",
    "conntrack -E -e NEW,DESTROY -o timestamp,id",
    "conntrack -L | grep -F x",
    "iptables -F FVPN_CHAIN",
    "cat /tmp/notifup.log",
    "wg show",
])
def test_allowed(guard, cmd):
    guard.check(cmd)


def test_allow_unsafe_opts_out_of_one_rule(guard):
    guard.check("ifup fvpn_iot", allow_unsafe=("ifupdown",))
    with pytest.raises(ForbiddenCommandError):
        guard.check("ifup fvpn_iot; rtp2.sh", allow_unsafe=("ifupdown",))


def test_unknown_rule_name_rejected(guard):
    with pytest.raises(ValueError):
        guard.check("ls", allow_unsafe=("nope",))
