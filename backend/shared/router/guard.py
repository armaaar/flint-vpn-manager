"""CommandGuard — refuses router commands that can take the whole LAN down.

These rules used to live only in CLAUDE.md ("NEVER run these"). Every
command sent through ``RouterSsh.exec`` is checked here first and a
``ForbiddenCommandError`` is raised *before* anything reaches the router.

Each rule has a name so a caller with a documented, reviewed reason can
opt out of exactly one rule (``exec(..., allow_unsafe=("ifupdown",))``).
"""

import re
from dataclasses import dataclass


class ForbiddenCommandError(RuntimeError):
    """Raised when a command matches a forbidden router-command rule."""


@dataclass(frozen=True)
class GuardRule:
    name: str
    pattern: re.Pattern
    reason: str


# Word-ish boundary: start of string or a shell separator / whitespace.
_B = r"(?:^|[\s;&|`(])"

DEFAULT_RULES: tuple[GuardRule, ...] = (
    GuardRule(
        "network-restart",
        re.compile(_B + r"(?:/etc/init\.d/network|service\s+network)\s+(?:reload|restart)\b"),
        "network reload/restart bricks all routing",
    ),
    GuardRule(
        "firewall-restart",
        re.compile(_B + r"(?:/etc/init\.d/firewall|service\s+firewall|fw3)\s+restart\b"),
        "firewall restart re-runs rtp2.sh and corrupts route policy (use reload)",
    ),
    GuardRule(
        "rtp2",
        re.compile(r"rtp2\.sh"),
        "rtp2.sh takes locks, deletes our interfaces, corrupts route policy",
    ),
    GuardRule(
        "ifupdown",
        re.compile(_B + r"if(?:up|down)\s"),
        "ifup/ifdown bypass vpn-client and create catch-all routes",
    ),
    GuardRule(
        "conntrack-delete",
        re.compile(_B + r"conntrack\s+(?:[^;&|]*\s)?(?:-D|--delete|-F|--flush)\b"),
        "deleting conntrack entries breaks active connections",
    ),
)


class CommandGuard:
    """Checks commands against a fixed set of forbidden-command rules."""

    def __init__(self, rules: tuple[GuardRule, ...] = DEFAULT_RULES):
        self._rules = rules

    @property
    def rule_names(self) -> tuple[str, ...]:
        return tuple(r.name for r in self._rules)

    def check(self, command: str, allow_unsafe: tuple[str, ...] = ()) -> None:
        unknown = set(allow_unsafe) - set(self.rule_names)
        if unknown:
            raise ValueError(f"Unknown guard rule(s): {sorted(unknown)}")
        for rule in self._rules:
            if rule.name in allow_unsafe:
                continue
            if rule.pattern.search(command):
                raise ForbiddenCommandError(
                    f"Refusing router command ({rule.name}: {rule.reason}): {command[:200]}"
                )
