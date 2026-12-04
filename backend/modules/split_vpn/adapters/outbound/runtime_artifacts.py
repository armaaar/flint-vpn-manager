"""Local runtime files for the VPN clients (``runtime/``, gitignored):
the Barracuda archive + patched qemu (local only), NetExtender + glibc
archives (sha256-pinned downloads, cached). Every byte handed to the
router is checksum-verified here."""

from __future__ import annotations

import hashlib
import io
import logging
import lzma
import tarfile
from pathlib import Path
from typing import Optional

from modules.split_vpn.domain.constants import (
    SPLITVPN_BARRACUDA, SPLITVPN_NETEXTENDER, SPLITVPN_QEMU_FILE, SPLITVPN_RUNTIME_DIR,
)

log = logging.getLogger("flintvpn")

PROJECT_ROOT = Path(__file__).resolve().parents[5]


class LocalRuntimeArtifacts:
    def __init__(self, runtime_dir: Optional[Path] = None):
        self._dir = runtime_dir or PROJECT_ROOT / SPLITVPN_RUNTIME_DIR

    # ── State ────────────────────────────────────────────────────────────

    def expected_hashes(self, vpn_type: str = "barracuda") -> dict:
        """file name → sha256 the router copy must have (None = any: local qemu build
        without a .sha256)."""
        if vpn_type == "netextender":
            return {n: h for n, (_, _, h) in SPLITVPN_NETEXTENDER["files"].items()}
        expected = {n: h for n, (_, h) in SPLITVPN_BARRACUDA["files"].items()}
        sha_file = self._dir / f"{SPLITVPN_QEMU_FILE}.sha256"
        expected["qemu-x86_64"] = sha_file.read_text().split()[0] if sha_file.is_file() else None
        return expected

    def local_state(self, vpn_type: str = "barracuda") -> dict:
        if vpn_type == "netextender":
            # downloaded on install when missing; True = cached locally
            return {k: (self._dir / a["file"]).is_file()
                    for k, a in SPLITVPN_NETEXTENDER["archives"].items()}
        return {
            "barracuda_archive": bool(self._find_barracuda_archive()),
            "qemu": (self._dir / SPLITVPN_QEMU_FILE).is_file(),
        }

    # ── Files to install ─────────────────────────────────────────────────

    def netextender_files(self) -> dict[str, bytes]:
        """NetExtender + Debian glibc + ``script``: every archive and every
        extracted file is pinned in ``SPLITVPN_NETEXTENDER``."""
        spec = SPLITVPN_NETEXTENDER
        archives = {key: self._fetch_pinned(a) for key, a in spec["archives"].items()}
        files = {}
        for name, (key, member, want) in spec["files"].items():
            data = extract_member(spec["archives"][key]["file"], archives[key], member)
            if hashlib.sha256(data).hexdigest() != want:
                raise ValueError(f"Checksum mismatch for extracted {name}")
            files[name] = data
        return files

    def barracuda_files(self) -> dict[str, bytes]:
        """The Barracuda 5.3.10 client (from the pinned archive) + the patched
        ``qemu-x86_64-flint`` from ``tools/qemu/build.sh``."""
        archive_path = self._find_barracuda_archive()
        if not archive_path:
            raise ValueError(
                f"{SPLITVPN_BARRACUDA['archive']} not found — download it from "
                "dlportal.barracudanetworks.com (NAC / VPN Client) into runtime/"
            )
        archive = archive_path.read_bytes()
        digest = hashlib.sha256(archive).hexdigest()
        if digest != SPLITVPN_BARRACUDA["sha256"]:
            raise ValueError(f"Checksum mismatch for {archive_path.name}: {digest}")
        deb = extract_member("archive.tar.gz", archive, SPLITVPN_BARRACUDA["deb"])
        binaries = {}
        for name, (member, want) in SPLITVPN_BARRACUDA["files"].items():
            data = extract_from_deb(deb, member)
            if hashlib.sha256(data).hexdigest() != want:
                raise ValueError(f"Checksum mismatch for extracted {name}")
            binaries[name] = data
        qemu_path = self._dir / SPLITVPN_QEMU_FILE
        if not qemu_path.is_file():
            raise ValueError(f"runtime/{SPLITVPN_QEMU_FILE} not found — build it with tools/qemu/build.sh")
        qemu = qemu_path.read_bytes()
        sha_file = qemu_path.with_name(qemu_path.name + ".sha256")
        if sha_file.is_file() and sha_file.read_text().split()[0] != hashlib.sha256(qemu).hexdigest():
            raise ValueError(f"{SPLITVPN_QEMU_FILE} does not match its .sha256")
        binaries["qemu-x86_64"] = qemu
        return binaries

    # ── Internal ─────────────────────────────────────────────────────────

    def _find_barracuda_archive(self) -> Optional[Path]:
        name = SPLITVPN_BARRACUDA["archive"]
        for d in (self._dir, self._dir.parent, Path.home() / "Downloads"):
            if (d / name).is_file():
                return d / name
        return None

    def _fetch_pinned(self, archive: dict) -> bytes:
        """Cached file in ``runtime/`` or a download, sha256-checked either
        way. Downloads are cached for the next install."""
        import urllib.request

        path = self._dir / archive["file"]
        if path.is_file():
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == archive["sha256"]:
                return data
            log.warning(f"Split VPN runtime: cached {path.name} has the wrong checksum, downloading again")
        last_err = None
        for url in [archive["url"], *([archive["fallback"]] if archive.get("fallback") else [])]:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "flint-vpn-manager"})
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = resp.read()
            except OSError as e:
                last_err = e
                log.warning(f"Split VPN runtime: download of {archive['file']} from {url} failed: {e}")
                continue
            if hashlib.sha256(data).hexdigest() != archive["sha256"]:
                last_err = ValueError(f"Checksum mismatch for downloaded {archive['file']}")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            return data
        raise ValueError(f"Could not get {archive['file']}: {last_err}")


def extract_member(url: str, data: bytes, member: str) -> bytes:
    if url.endswith(".deb"):
        return extract_from_deb(data, member)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        f = tf.extractfile(member)
        if f is None:
            raise ValueError(f"{member} not found in archive")
        return f.read()


def extract_from_deb(data: bytes, member: str) -> bytes:
    """Minimal ``ar`` reader → data.tar.* → member."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not a .deb archive")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58].decode().strip())
        body = data[pos + 60:pos + 60 + size]
        if name.startswith("data.tar"):
            raw = lzma.decompress(body) if name.endswith(".xz") else body
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                f = tf.extractfile(member)
                if f is None:
                    raise ValueError(f"{member} not found in package")
                return f.read()
        pos += 60 + size + (size % 2)
    raise ValueError("data.tar not found in .deb")
