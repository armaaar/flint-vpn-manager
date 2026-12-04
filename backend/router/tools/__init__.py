"""Compatibility package — the CLI tool wrappers moved to ``shared.router.tools``.

Submodules here alias the moved modules (see each file). New code imports
from ``shared.router.tools`` directly.
"""

from shared.router.tools import (  # noqa: F401
    Ip6tables,
    Iproute,
    Ipset,
    Iptables,
    ServiceCtl,
    SshExecutor,
    Uci,
)

__all__ = ["SshExecutor", "Uci", "Ipset", "Iptables", "Ip6tables", "Iproute", "ServiceCtl"]
