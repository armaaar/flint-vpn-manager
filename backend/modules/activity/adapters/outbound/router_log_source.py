"""RouterActivityLogSource — the router side of activity capture.

Installs the ``fvpn-activity`` procd service (spool loop + conntrack event
stream), switches dnsmasq query logging on through ``DnsmasqInstances``
(the single owner of dnsmasq), and lists/fetches/deletes spool chunks.

Router artifacts (prefix ``fvpn-activity`` / ``fvpn_activity``):
  /etc/fvpn/activity/activity_spool.sh   spool loop (busybox)
  /etc/init.d/fvpn-activity              procd service
  /tmp/fvpn_activity/spool/*.gz          chunks waiting to be pulled
  /tmp/fvpn_activity/{conn.log,conn.err,seq,drops}
  /tmp/fvpn_dnslog_<instance>.log        dnsmasq query logs (coordinator-owned)
"""

from __future__ import annotations

import gzip
import io
import posixpath
import re
from datetime import datetime, timezone
from importlib import resources
from typing import Optional

from modules.activity.application.ports import SpoolStatus
from modules.activity.domain.model import ChunkId
from shared.router.coordination.dnsmasq import QUERY_LOG_FLAG, QUERY_LOG_GLOB, DnsmasqInstances
from shared.router.tools import Files, Procd, ServiceCtl

SERVICE = "fvpn-activity"
SCRIPT_DIR = "/etc/fvpn/activity"
SCRIPT_PATH = f"{SCRIPT_DIR}/activity_spool.sh"
BASE = "/tmp/fvpn_activity"
SPOOL = f"{BASE}/spool"

_CHUNK_RE = re.compile(r"^([0-9a-f-]+-\d+)\.gz$")


def _script(name: str) -> str:
    return resources.files("modules.activity.adapters.outbound").joinpath(
        "router_scripts", name).read_text()


class RouterActivityLogSource:
    def __init__(self, ssh, dnsmasq: DnsmasqInstances, files: Optional[Files] = None,
                 procd: Optional[Procd] = None):
        self._ssh = ssh
        self._dnsmasq = dnsmasq
        self._files = files or Files(ssh)
        self._procd = procd or Procd(ssh)
        self._svc = ServiceCtl(ssh)

    # ── lifecycle ────────────────────────────────────────────────────────

    def install(self) -> None:
        """Deploy + start the spool service, then turn dnsmasq logging on.

        Spool first: once dnsmasq logs, something must be draining the logs.
        """
        self._deploy_service()
        if not self._dnsmasq.query_logging_enabled():
            self._dnsmasq.set_query_logging(True)

    def uninstall(self) -> None:
        """Logging off first (stop producing), then the service, then files."""
        if self._dnsmasq.query_logging_enabled():
            self._dnsmasq.set_query_logging(False)
        self._procd.remove(SERVICE)
        self._ssh.exec(f"rm -rf {BASE} {SCRIPT_DIR} {QUERY_LOG_GLOB}")

    def repair(self) -> list[str]:
        """Re-apply drifted pieces while capture is on (GL may recreate a
        wgclientN section; the service may have been removed by a reset)."""
        if not self._dnsmasq.query_logging_enabled():
            return []
        fixed = self._deploy_service()
        bad = [n for n, ok in self._dnsmasq.query_logging_health().items() if not ok]
        if bad:
            self._dnsmasq.set_query_logging(True)
            fixed.append("dnsmasq logging: " + ", ".join(sorted(bad)))
        return fixed

    def _deploy_service(self) -> list[str]:
        """Deploy script + init script; returns what changed.

        The spool script is replaced atomically (new inode), so a running loop
        keeps executing the old file — restart the service when it changed.
        """
        changed = []
        script = self._files.deploy(SCRIPT_PATH, _script("activity_spool.sh"), mode="755")
        init = self._procd.install(SERVICE, _script("fvpn-activity.init"))  # restarts if init changed
        if script:
            changed.append("spool script")
            if not init:
                self._svc.restart(SERVICE)
        if init:
            changed.append("service")
        return changed

    # ── status ───────────────────────────────────────────────────────────

    def status(self) -> SpoolStatus:
        raw = self._ssh.exec(
            f"[ -f {QUERY_LOG_FLAG} ] && echo cap=1 || echo cap=0; "
            f"echo files=$(ls {SPOOL}/*.gz 2>/dev/null | wc -l); "
            f"echo spool=$(ls -l {SPOOL}/*.gz 2>/dev/null | awk '{{s+=$5}} END {{print s+0}}'); "
            f"echo live=$(ls -l {QUERY_LOG_GLOB} {BASE}/conn.log 2>/dev/null | awk '{{s+=$5}} END {{print s+0}}'); "
            f"echo drops=$(cat {BASE}/drops 2>/dev/null || echo 0); "
            f"echo time=$(date +%s)"
        )
        kv = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)

        def num(k: str) -> int:
            try:
                return int(kv.get(k, "0").strip() or 0)
            except ValueError:
                return 0

        running = self._procd.running_instances(SERVICE)
        t = num("time")
        return SpoolStatus(
            capture_enabled=kv.get("cap") == "1",
            service_running="spool" in running and "conntrack" in running,
            spool_files=num("files"),
            spool_bytes=num("spool"),
            live_log_bytes=num("live"),
            drops=num("drops"),
            router_time=datetime.fromtimestamp(t, timezone.utc).replace(tzinfo=None) if t else None,
        )

    # ── chunks ───────────────────────────────────────────────────────────

    def list_chunks(self) -> list[ChunkId]:
        raw = self._ssh.exec(f"ls -1 {SPOOL} 2>/dev/null || true")
        out = []
        for name in raw.split():
            m = _CHUNK_RE.match(posixpath.basename(name))
            if m:
                try:
                    out.append(ChunkId.parse(m.group(1)))
                except ValueError:
                    continue
        return sorted(out, key=lambda c: (c.boot, c.seq))

    def _path(self, cid: ChunkId) -> str:
        name = f"{cid}.gz"
        if not _CHUNK_RE.match(name):
            raise ValueError(f"Bad chunk id: {cid}")
        return f"{SPOOL}/{name}"

    def fetch(self, cid: ChunkId) -> str:
        data = self._ssh.exec_bytes(f"cat {self._path(cid)}", timeout=120)
        try:
            raw = gzip.decompress(data)
        except (OSError, EOFError):
            # truncated gzip: keep whatever decompresses
            d = gzip.GzipFile(fileobj=io.BytesIO(data))
            chunks = []
            try:
                while True:
                    b = d.read(65536)
                    if not b:
                        break
                    chunks.append(b)
            except (OSError, EOFError):
                pass
            raw = b"".join(chunks)
        return raw.decode("utf-8", errors="replace")

    def ack(self, cid: ChunkId) -> None:
        self._ssh.exec(f"rm -f {self._path(cid)}")
