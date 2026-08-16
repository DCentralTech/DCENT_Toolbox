# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the CV (Cvitek) stock userspace-overlay package
contract + desk builder (session 2026-08-15).

Pins the decode: volatile RAM rootfs (no boot hook exists), stage on
/nvdata + runtime re-apply + re-bootstrap, structural uninstall, and the
clean-room guard that rejects held-corpus content.
"""

from __future__ import annotations

import json
import tarfile

import pytest

from dcent_toolbox.core import cv_overlay_package as cop


def _make_payload(tmp_path, board_target: str = cop.BOARD_TARGET_CV):
    payload = tmp_path / "payload"
    (payload / "etc" / "dcentos").mkdir(parents=True)
    (payload / "etc" / "dcentos" / "board_target").write_text(
        board_target + "\n", encoding="utf-8"
    )
    (payload / "etc" / "init.d").mkdir(parents=True)
    (payload / "etc" / "init.d" / "S82dcentrald").write_text(
        "#!/bin/sh\n# DCENT service (fixture)\n", encoding="utf-8"
    )
    return payload


def _build(tmp_path, payload=None):
    out = tmp_path / "dcent-cv-overlay-0.1.0.tar.gz"
    pkg = cop.build_cv_overlay_package(
        payload or _make_payload(tmp_path), out, version="0.1.0"
    )
    return pkg, out


def _read_member(out, name: str) -> tuple[bytes, tarfile.TarInfo]:
    with tarfile.open(out, "r:gz") as tar:
        return tar.extractfile(name).read(), tar.getmember(name)


def test_build_produces_package_with_decoded_contract(tmp_path):
    pkg, out = _build(tmp_path)
    assert out.is_file()
    manifest = pkg.manifest
    assert manifest["persistence_model"] == (
        "volatile-rootfs-runtime-overlay"
    )
    assert manifest["stage_root"] == "/nvdata/dcentos"
    assert manifest["entry_script"] == "scripts/dcent_boot.sh"
    assert manifest["uninstall_script"] == "scripts/dcent_uninstall.sh"
    assert manifest["stock_partitions"]["rootfs_ramdisk_image"] == (
        "/dev/mmcblk0p3"
    )
    assert manifest["stock_partitions"]["nvdata_persistent"] == (
        "/dev/mmcblk0p7"
    )
    assert "power cycle" in manifest["rebootstrap"]
    assert "no boot hook" in manifest["rebootstrap"]
    assert "ecosystem-signed-bmu-only" in manifest[
        "entry_requirement"
    ].lower()
    # the inner payload blob is staged with the fixed overlay name
    blob, _ = _read_member(out, "overlay.tar.gz")
    assert len(blob) > 0
    assert pkg.payload_sha256 == manifest["payload_sha256"]


def test_manifest_is_fail_closed_until_the_dcentos_gate_clears(tmp_path):
    _, out = _build(tmp_path)
    blob, _ = _read_member(out, cop.MANIFEST_NAME)
    manifest = json.loads(blob.decode("utf-8"))
    assert manifest["authorizes_execution"] is False
    assert "evidence-only/fail-closed" in manifest["dcentos_payload_gate"]


def test_boot_script_pins_the_decode_and_stays_clean_room(tmp_path):
    _, out = _build(tmp_path)
    script, info = _read_member(out, cop.ENTRY_SCRIPT)
    assert info.mode == 0o755
    text = script.decode("utf-8")
    # runtime-only stop of the stock web + update rail (22322 deputy)
    assert "killall -9 daemons" in text
    assert "killall -9 lighttpd" in text
    # config redirect with the stock partition preserved
    assert "/dev/mmcblk0p5 /config-stock" in text
    assert 'mount --bind "$DCENT_ROOT/config" /config' in text
    # volatile-rootfs staging + re-apply shape
    assert "/nvdata/dcentos" in text
    assert "overlay.tar.gz" in text
    assert "NOT AUTHORIZED FOR" in text
    # clean-room: no held-corpus vocabulary in generated scripts
    for marker in ("anthill", "vnish", "bootos"):
        assert marker not in text.lower()


def test_uninstall_script_is_structural_clean(tmp_path):
    _, out = _build(tmp_path)
    script, info = _read_member(out, cop.UNINSTALL_SCRIPT)
    assert info.mode == 0o755
    text = script.decode("utf-8")
    assert "rm -rf /nvdata/dcentos" in text
    assert "reboot" in text
    assert "volatile" in text
    assert "NOT AUTHORIZED FOR" in text


@pytest.mark.parametrize("marker", [b"anthillos", b"AnthillOS", b"vnish"])
def test_foreign_corpus_markers_reject_the_payload(tmp_path, marker):
    payload = _make_payload(tmp_path)
    (payload / "etc" / "stray.txt").write_bytes(b"clean\n" + marker + b"\n")
    with pytest.raises(cop.ForeignPayloadError) as exc:
        cop.build_cv_overlay_package(
            payload, tmp_path / "x.tar.gz", version="0.1.0"
        )
    assert "Unlocker2 precedent" in str(exc.value)


def test_wrong_board_target_rejects_the_payload(tmp_path):
    payload = _make_payload(tmp_path, board_target="am3-s19jproplus")
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_overlay_package(
            payload, tmp_path / "x.tar.gz", version="0.1.0"
        )


def test_missing_board_target_rejects_the_payload(tmp_path):
    payload = _make_payload(tmp_path)
    (payload / "etc" / "dcentos" / "board_target").unlink()
    with pytest.raises(cop.PayloadContractError) as exc:
        cop.build_cv_overlay_package(
            payload, tmp_path / "x.tar.gz", version="0.1.0"
        )
    assert "board_target" in str(exc.value)
