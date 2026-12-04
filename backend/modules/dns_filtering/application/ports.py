"""Ports of the DNS filtering module."""

from __future__ import annotations

from typing import Callable, Protocol


class BlocklistRouter(Protocol):
    """The blocklist file + addn-hosts snippets in per-group dnsmasq conf-dirs."""

    def has_blocklist(self) -> bool: ...
    def upload_blocklist(self, content: str) -> None: ...
    def sync_adblock(self, ifaces: set) -> None: ...
    def search_domains(self, search: str, offset: int, limit: int) -> tuple[int, list[str]]: ...


class FilterStore(Protocol):
    """The ``adblock`` section of config.json."""

    def read(self) -> dict: ...
    def mutate(self, fn: Callable[[dict], object]) -> dict: ...


class BlocklistFetcher(Protocol):
    def __call__(self, url: str) -> str: ...


class FilterTargets(Protocol):
    """dnsmasq instances that serve groups with ad blocking on
    (``main`` for no-VPN groups, the tunnel interface for VPN groups)."""

    def __call__(self) -> set[str]: ...
