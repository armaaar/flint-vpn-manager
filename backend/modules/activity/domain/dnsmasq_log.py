"""Parser for dnsmasq ``log-queries=extra`` lines.

Real lines (dnsmasq 2.92)::

    Dec  4 13:30:19 dnsmasq[123]: 1 192.0.2.10/60130 query[A] example.com from 192.0.2.10
    Dec  4 13:30:19 dnsmasq[123]: 1 192.0.2.10/60130 forwarded example.com to 10.2.0.1
    Dec  4 13:30:19 dnsmasq[123]: 1 192.0.2.10/60130 reply example.com is 198.51.100.7
    Dec  4 13:30:19 dnsmasq[123]: 2 192.0.2.10/47736 cached example.com is 198.51.100.7
    Dec  4 13:30:19 dnsmasq[123]: 3 192.0.2.10/53119 config ads.example is 0.0.0.0
    Dec  4 13:30:19 dnsmasq[123]: 4 192.0.2.10/53120 /etc/fvpn/blocklist.hosts ads.example is 0.0.0.0
    Dec  4 13:30:19 dnsmasq[123]: 5 192.0.2.10/54320 reply nope.example is NXDOMAIN
    Dec  4 13:30:19 dnsmasq[123]: 6 192.0.2.10/47558 reply www.example.com is <CNAME>
    Dec  4 13:30:19 dnsmasq[123]: 6 192.0.2.10/47558 reply example.com is NODATA

Lines of one query share ``<serial> <client>/<port>``. Syslog timestamps
have no year and are router-local time: the chunk header supplies the year
and UTC offset. The first/last line of a chunk may be torn by the
copytruncate rotation — unparseable lines are skipped.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta
from typing import Optional

from modules.activity.domain.model import DnsOutcome, DnsQuery

_MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

_LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<hms>\d{2}:\d{2}:\d{2}) "
    r"dnsmasq\[\d+\]: (?P<serial>\d+) (?P<client>[0-9a-fA-F:.]+)/(?P<port>\d+) (?P<rest>.+)$"
)
_QUERY_RE = re.compile(r"^query\[(?P<qtype>[A-Z0-9]+)\] (?P<name>\S+) from \S+$")
_ANSWER_RE = re.compile(r"^(?P<src>reply|cached|config|/\S+) (?P<name>\S+) is (?P<value>.+)$")
_FORWARD_RE = re.compile(r"^forwarded (?P<name>\S+) to (?P<server>\S+)$")

_BLOCK_ADDRS = {"0.0.0.0", "::"}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def syslog_time_to_utc(mon: str, day: int, hms: str, ref_utc: datetime, tz_offset: timedelta) -> datetime:
    """Router-local syslog time → naive UTC, year taken from the reference time.

    A log line can't be from the future: if the result would be more than a
    day after the reference (Dec line read in a January chunk), use last year.
    """
    ref_local = ref_utc + tz_offset
    h, m, s = (int(x) for x in hms.split(":"))
    local = datetime(ref_local.year, _MONTHS[mon], day, h, m, s)
    if local - ref_local > timedelta(days=1):
        local = local.replace(year=local.year - 1)
    return local - tz_offset


def parse_dnsmasq_lines(
    lines: list[str], instance: str, ref_utc: datetime, tz_offset: timedelta
) -> list[DnsQuery]:
    queries: dict[tuple[str, str, str], DnsQuery] = {}
    order: list[tuple[str, str, str]] = []
    for line in lines:
        m = _LINE_RE.match(line)
        if not m or m.group("mon") not in _MONTHS:
            continue
        key = (m.group("serial"), m.group("client"), m.group("port"))
        rest = m.group("rest")
        qm = _QUERY_RE.match(rest)
        if qm:
            if key in queries:  # serial reused (dnsmasq restarted): new query
                key = key + (str(len(order)),)  # type: ignore[assignment]
            ts = syslog_time_to_utc(m.group("mon"), int(m.group("day")), m.group("hms"),
                                    ref_utc, tz_offset)
            queries[key] = DnsQuery(
                ts=ts, instance=instance, client_ip=m.group("client"),
                qname=qm.group("name").rstrip(".").lower(), qtype=qm.group("qtype"),
            )
            order.append(key)
            continue
        q = queries.get(key)
        if q is None:  # reply whose query line was in the previous chunk
            continue
        fm = _FORWARD_RE.match(rest)
        if fm:
            q.upstream = fm.group("server")
            continue
        am = _ANSWER_RE.match(rest)
        if not am:
            continue
        _apply_answer(q, am.group("src"), am.group("value").strip())
    return [queries[k] for k in order]


def _apply_answer(q: DnsQuery, src: str, value: str) -> None:
    is_ip = _is_ip(value)
    if src == "config" or src.startswith("/"):
        outcome = DnsOutcome.BLOCKED if value in _BLOCK_ADDRS else DnsOutcome.LOCAL
        _set_outcome(q, outcome)
        if is_ip and value not in _BLOCK_ADDRS:
            q.answers.append(value)
        return
    if value == "NXDOMAIN":
        _set_outcome(q, DnsOutcome.NXDOMAIN)
        return
    if value.startswith("NODATA"):
        if q.outcome is DnsOutcome.UNANSWERED or not q.answers:
            _set_outcome(q, DnsOutcome.NODATA)
        return
    outcome = DnsOutcome.CACHED if src == "cached" else DnsOutcome.FORWARDED
    # a cached partial chain followed by a forward → forwarded wins
    if q.outcome in (DnsOutcome.UNANSWERED, DnsOutcome.NODATA) or (
        q.outcome is DnsOutcome.CACHED and outcome is DnsOutcome.FORWARDED
    ):
        q.outcome = outcome
    if is_ip and value not in q.answers:
        q.answers.append(value)


def _set_outcome(q: DnsQuery, outcome: DnsOutcome) -> None:
    if q.outcome is DnsOutcome.UNANSWERED or outcome in (DnsOutcome.BLOCKED, DnsOutcome.NXDOMAIN):
        q.outcome = outcome


def is_router_query(q: DnsQuery) -> bool:
    """Queries the router itself made (loopback client)."""
    try:
        return ipaddress.ip_address(q.client_ip).is_loopback
    except ValueError:
        return True


def registrable_hint(name: str) -> Optional[str]:
    """Cheap fallback when no public-suffix list is available: last two labels."""
    parts = [p for p in name.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (name or None)
