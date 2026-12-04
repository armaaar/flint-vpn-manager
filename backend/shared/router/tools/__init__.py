"""Router Tools — low-level CLI tool wrappers for the GL.iNet Flint 2.

Provides typed, consistent interfaces for UCI, ipset, iptables, iproute2,
and service control. Each tool class takes an SSH executor (anything with
exec/write_file/read_file methods — typically RouterAPI) and produces
properly quoted, idempotent shell commands.

Usage from a facade::

    class RouterPolicy:
        def __init__(self, ssh):
            self._uci = ssh.uci        # Uci instance on RouterAPI
            ...

Or standalone::

    from shared.router.tools import Uci, Ipset
    uci = Uci(router)
    ipset = Ipset(router)
"""

from typing import Optional, Protocol, runtime_checkable


@runtime_checkable
class SshExecutor(Protocol):
    """Protocol matching RouterAPI's SSH primitives."""

    def exec(self, command: str, timeout: int = 30) -> str: ...

    def exec_bytes(self, command: str, timeout: int = 60) -> bytes: ...

    def write_file(self, remote_path: str, content: str) -> None: ...

    def write_bytes(self, remote_path: str, data: bytes) -> None: ...

    def read_file(self, remote_path: str) -> Optional[str]: ...


from shared.router.tools.uci import Uci
from shared.router.tools.ipset import Ipset
from shared.router.tools.iptables import Iptables, Ip6tables
from shared.router.tools.iproute import Iproute
from shared.router.tools.service_ctl import ServiceCtl
from shared.router.tools.files import Files
from shared.router.tools.procd import Procd

__all__ = [
    "SshExecutor",
    "Uci",
    "Ipset",
    "Iptables",
    "Ip6tables",
    "Iproute",
    "ServiceCtl",
    "Files",
    "Procd",
]
