# SPDX-License-Identifier: GPL-3.0-only
"""Authored default-source selection controls; no held firmware fixture reads.

Positive forwarding spies prove selection only. The real unmodified reader is
used for the wrong-SHA refusal; artifact authenticity remains its existing job.
"""
from pathlib import Path

import pytest

from dcent_toolbox.core import am2_xilinx_recovery as recovery
from dcent_toolbox.core import recovery_media

PROFILES = (("am2-xil-s19jpro", "am2-s19j"), ("am2-xil-s19pro", "am2-s19pro"))


def raw_fixture(root: Path, target: str) -> Path:
    path = root / recovery.AM2_XILINX_RECOVERY_PROFILES[target].default_raw_relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"authored source-selection fixture; not firmware\n")
    return path


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_raw_only_default_reaches_same_exact_authenticator(tmp_path, monkeypatch, target, registered):
    selected = raw_fixture(tmp_path, target)
    sentinel = object()
    seen = []

    def inspect(actual_target, source):
        seen.append((actual_target, source))
        return sentinel, b""

    monkeypatch.setattr(recovery, "_inspect", inspect)
    assert recovery.analyze_am2_xilinx_recovery(target, repo_root=tmp_path) is sentinel
    assert seen == [(target, selected)]
    assert not (tmp_path / "research/firmware-archive").exists()


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_both_sources_preserve_archive_preference(tmp_path, monkeypatch, target, registered):
    raw_fixture(tmp_path, target)
    profile = recovery.AM2_XILINX_RECOVERY_PROFILES[target]
    archive = tmp_path / "research/firmware-archive" / profile.archive_name
    archive.parent.mkdir(parents=True)
    archive.write_bytes(b"authored archive selection fixture\n")
    sentinel = object()
    seen = []

    def inspect(actual_target, source):
        seen.append((actual_target, source))
        return sentinel, b""

    monkeypatch.setattr(recovery, "_inspect", inspect)
    assert recovery.analyze_am2_xilinx_recovery(target, repo_root=tmp_path) is sentinel
    assert seen == [(target, archive)]


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_raw_default_still_requires_original_sha(tmp_path, target, registered):
    selected = raw_fixture(tmp_path, target)
    before = selected.read_bytes()
    with pytest.raises(recovery.Am2XilinxRecoveryError, match="source SHA256 does not match exact"):
        recovery.analyze_am2_xilinx_recovery(target, repo_root=tmp_path)
    assert selected.read_bytes() == before


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_raw_default_never_inherits_sibling_source(tmp_path, target, registered):
    sibling = next(name for name, _registered in PROFILES if name != target)
    raw_fixture(tmp_path, sibling)
    result = recovery.analyze_am2_xilinx_recovery(target, repo_root=tmp_path)
    assert result.state == "exact-source-missing"
    assert result.source_path == ""
    assert result.exact_vendor_recovery_verified is False


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_raw_default_refuses_symlink_source(tmp_path, target, registered):
    path = raw_fixture(tmp_path, target)
    path.unlink()
    outside = tmp_path / "outside.img"
    outside.write_bytes(b"authored outside data\n")
    path.symlink_to(outside)
    result = recovery.analyze_am2_xilinx_recovery(target, repo_root=tmp_path)
    assert result.state == "exact-source-missing"
    assert outside.read_bytes() == b"authored outside data\n"


@pytest.mark.parametrize(("target", "registered"), PROFILES)
def test_pro_fallback_is_same_existing_registered_artifact(target, registered):
    profile = recovery.AM2_XILINX_RECOVERY_PROFILES[target]
    spec = recovery_media.RECOVERY_MEDIA_SPECS[registered]
    assert profile.default_raw_relative == spec.repository_rel_path
    assert profile.image_sha256 == spec.image_sha256
    assert profile.image_name == Path(spec.repository_rel_path).name
    assert spec.image_size == recovery.IMAGE_BYTES
