"""LocalRuntimeArtifacts: pinned archives, extraction, local state."""

import hashlib
from unittest.mock import patch

import pytest

from modules.split_vpn.adapters.outbound import runtime_artifacts as ra
from modules.split_vpn.domain.constants import SPLITVPN_NETEXTENDER


@pytest.fixture
def art(tmp_path):
    return ra.LocalRuntimeArtifacts(tmp_path / "runtime")


def test_barracuda_needs_vendor_archive(art):
    with patch.object(ra.Path, "home", return_value=art._dir / "nohome"):
        with pytest.raises(ValueError, match="dlportal"):
            art.barracuda_files()


def test_barracuda_rejects_wrong_archive_hash(art):
    art._dir.mkdir()
    (art._dir / "VPNClient_5.3.10_Linux.tar.gz").write_bytes(b"not the real thing")
    with pytest.raises(ValueError, match="Checksum mismatch"):
        art.barracuda_files()


def test_netextender_verifies_extracted_files(art):
    with patch.object(art, "_fetch_pinned", return_value=b"x"), \
            patch.object(ra, "extract_member", return_value=b"tampered"):
        with pytest.raises(ValueError, match="Checksum mismatch"):
            art.netextender_files()


def test_netextender_returns_every_file(art):
    files = SPLITVPN_NETEXTENDER["files"]
    by_member = {member: name for name, (_, member, _) in files.items()}
    fake = {name: f"data-{name}".encode() for name in files}
    patched = {name: (a, m, hashlib.sha256(fake[name]).hexdigest()) for name, (a, m, _) in files.items()}
    with patch.dict(SPLITVPN_NETEXTENDER, {"files": patched}), \
            patch.object(art, "_fetch_pinned", return_value=b"archive"), \
            patch.object(ra, "extract_member", side_effect=lambda f, d, m: fake[by_member[m]]):
        out = art.netextender_files()
    assert out == fake


def test_fetch_pinned_uses_valid_cache(art):
    art._dir.mkdir()
    (art._dir / "a.tar").write_bytes(b"cached")
    spec = {"file": "a.tar", "sha256": hashlib.sha256(b"cached").hexdigest(), "url": "https://example.com/a"}
    assert art._fetch_pinned(spec) == b"cached"


def test_expected_hashes_and_local_state(art):
    art._dir.mkdir()
    (art._dir / "qemu-x86_64-flint.sha256").write_text("abc  qemu\n")
    assert art.expected_hashes()["qemu-x86_64"] == "abc"
    assert set(art.expected_hashes("netextender")) == set(SPLITVPN_NETEXTENDER["files"])
    assert art.local_state()["qemu"] is False
