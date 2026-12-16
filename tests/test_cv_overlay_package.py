# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the CV (Cvitek) stock userspace-overlay package
contract + desk builder (session 2026-08-15).

Pins this package's scope: volatile RAM rootfs, no installed boot hook, stage on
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
    assert "package installs no persistent boot hook" in manifest["rebootstrap"]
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


# Independent archive-format fixtures: genuine GNU cpio builds the input and
# lists/extracts our generated extension. No startup/applier script is executed.
import gzip
import hashlib
import io
import shutil
import stat
import subprocess


def _cpio_root(tmp_path, *, archive_format="newc"):
    if shutil.which("cpio") is None:
        pytest.skip("GNU cpio is required for independent archive-format fixtures")
    root = tmp_path / ("root-" + archive_format)
    (root / "etc/init.d").mkdir(parents=True)
    (root / "etc/init.d/S10fixture").write_bytes(b"#!/bin/sh\n# synthetic stock fixture\n")
    (root / "etc/identity").write_bytes(b"synthetic CV root\n")
    result = subprocess.run(
        ["cpio", "--create", "--format=" + archive_format, "--owner=0:0", "--reproducible", "--quiet"],
        input=b"etc\netc/init.d\netc/init.d/S10fixture\netc/identity\n", cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10,
    )
    return result.stdout


def _first_member(archive):
    output = io.BytesIO()
    # Optional filename, nonzero time and OS details must survive unchanged.
    with gzip.GzipFile(filename="factory-root.cpio", fileobj=output, mode="wb", mtime=1700000000) as stream:
        stream.write(archive)
    return output.getvalue()


def _startup(tmp_path, *, archive_format="newc", tail=b"", capacity=1024 * 1024):
    first = _first_member(_cpio_root(tmp_path, archive_format=archive_format))
    return first, cop.build_cv_minerfs_startup_payload(first + tail, capacity_bytes=capacity)


def test_minerfs_preserves_exact_first_gzip_and_alignment(tmp_path):
    first, candidate = _startup(tmp_path, tail=b"\0\xff" * 8)
    end = candidate.manifest["first_member_bytes"]
    start = candidate.manifest["append_offset"]
    assert end == len(first)
    assert candidate.image[:end] == first
    assert start % 4 == 0
    assert candidate.image[end:start] == b"\0" * (start - end)
    assert candidate.image[-1:] == b"\xff"
    assert candidate.manifest["first_member_sha256"] == hashlib.sha256(first).hexdigest()


def test_minerfs_startup_is_genuine_newc_with_original_dcent_handoff(tmp_path):
    _, candidate = _startup(tmp_path)
    archive = gzip.decompress(candidate.image[candidate.manifest["append_offset"]:-1])
    assert len(archive) % 512 == 0
    listed = subprocess.run(["cpio", "--list", "--quiet"], input=archive,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10)
    assert set(listed.stdout.decode().splitlines()) == {"etc", "etc/init.d", cop.MINERFS_STARTUP_ENTRY}
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    subprocess.run(["cpio", "--extract", "--make-directories", "--no-absolute-filenames", "--quiet"],
                   input=archive, cwd=extracted, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, check=True, timeout=10)
    hook = extracted / cop.MINERFS_STARTUP_ENTRY
    assert stat.S_IMODE(hook.stat().st_mode) == 0o755
    text = hook.read_text()
    assert text.startswith("#!/bin/sh\n")
    assert cop.STAGE_ROOT + "/" + cop.ENTRY_SCRIPT in text
    assert 'exec /bin/sh "$DCENT_BOOT"' in text
    assert '[ -f "$DCENT_BOOT" ] && [ -x "$DCENT_BOOT" ]' in text
    assert all(marker.decode() not in text.lower() for marker in cop.FOREIGN_PAYLOAD_MARKERS)


def test_minerfs_output_is_deterministic_and_fits_exact_capacity(tmp_path):
    first, initial = _startup(tmp_path)
    second = cop.build_cv_minerfs_startup_payload(first, capacity_bytes=len(initial.image))
    assert second.image == initial.image
    assert second.manifest["output_sha256"] == initial.manifest["output_sha256"]
    assert second.manifest["output_bytes"] == len(second.image)
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload(first, capacity_bytes=len(initial.image) - 1)


def test_minerfs_crc_newc_input_is_checked_with_real_archive(tmp_path):
    first, candidate = _startup(tmp_path, archive_format="crc")
    assert candidate.image[:len(first)] == first
    assert candidate.manifest["first_newc_structure"]["formats"] == ["070702"]
    damaged = _cpio_root(tmp_path / "damaged", archive_format="crc")
    damaged = damaged.replace(b"synthetic CV root", b"corrupted CV root", 1)
    assert b"corrupted CV root" in damaged
    with pytest.raises(cop.PayloadContractError, match="checksum"):
        cop.build_cv_minerfs_startup_payload(_first_member(damaged), capacity_bytes=1024 * 1024)


def test_minerfs_rejects_gzip_of_arbitrary_bytes():
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload(gzip.compress(b"arbitrary bytes", mtime=0), capacity_bytes=4096)


def test_minerfs_rejects_truncated_gzip_and_bad_outer_crc(tmp_path):
    first, _ = _startup(tmp_path)
    damaged = bytearray(first)
    damaged[-8] ^= 1
    for invalid in (first[:-5], bytes(damaged)):
        with pytest.raises(cop.PayloadContractError):
            cop.build_cv_minerfs_startup_payload(invalid, capacity_bytes=1024 * 1024)


def test_minerfs_rejects_archive_body_claim_outside_first_stream(tmp_path):
    archive = bytearray(_cpio_root(tmp_path))
    # c_filesize is the seventh eight-hex-digit newc field.
    archive[54:62] = b"7fffffff"
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload(_first_member(bytes(archive)), capacity_bytes=1024 * 1024)


def test_minerfs_existing_nonpadding_suffix_requires_explicit_replacement(tmp_path):
    first = _first_member(_cpio_root(tmp_path))
    old_tail = gzip.compress(b"existing extension fixture", mtime=0) + b"\xff"
    with pytest.raises(cop.PayloadContractError, match="replace_existing_tail"):
        cop.build_cv_minerfs_startup_payload(first + old_tail, capacity_bytes=1024 * 1024)
    candidate = cop.build_cv_minerfs_startup_payload(first + old_tail, capacity_bytes=1024 * 1024,
                                                    replace_existing_tail=True)
    assert candidate.image[:len(first)] == first
    assert candidate.manifest["nonpadding_suffix_replaced_explicitly"] is True
    assert candidate.manifest["discarded_input_suffix_sha256"] == hashlib.sha256(old_tail).hexdigest()
    assert candidate.manifest["discarded_input_suffix_bytes"] == len(old_tail)


def test_minerfs_accepts_multiple_real_newc_archives_inside_first_stream(tmp_path):
    first = _first_member(_cpio_root(tmp_path / "one") + _cpio_root(tmp_path / "two", archive_format="crc"))
    candidate = cop.build_cv_minerfs_startup_payload(first, capacity_bytes=1024 * 1024)
    assert candidate.image[:len(first)] == first
    assert candidate.manifest["first_newc_structure"]["formats"] == ["070701", "070702"]
    assert candidate.manifest["first_newc_structure"]["trailers"] == 2


def test_minerfs_accepts_a_real_newc_stream_without_optional_trailer(tmp_path):
    archive = _cpio_root(tmp_path)
    name_offset = archive.rfind(b"TRAILER!!!\0")
    assert name_offset >= 110
    header_offset = name_offset - 110
    assert archive[header_offset:header_offset + 6] == b"070701"
    first = _first_member(archive[:header_offset])
    candidate = cop.build_cv_minerfs_startup_payload(first, capacity_bytes=1024 * 1024)
    assert candidate.image[:len(first)] == first
    assert candidate.manifest["first_newc_structure"]["entries"] == 4
    assert candidate.manifest["first_newc_structure"]["trailers"] == 0


def test_minerfs_decoded_bound_precedes_startup_creation(tmp_path):
    first = _first_member(_cpio_root(tmp_path))
    with pytest.raises(cop.PayloadContractError, match="bound"):
        cop.build_cv_minerfs_startup_payload(first, capacity_bytes=1024 * 1024, max_unpacked_bytes=128)


def test_minerfs_candidate_reuses_runtime_package_paths_without_new_authority(tmp_path):
    package, _ = _build(tmp_path)
    _, candidate = _startup(tmp_path / "startup")
    manifest = candidate.manifest
    assert manifest["required_stage_root"] == package.manifest["stage_root"]
    assert manifest["required_staged_entry"] == package.manifest["entry_script"]
    assert manifest["required_staged_entry_sha256"] == package.manifest["boot_script_sha256"]
    for key in ("authorizes_execution", "authorizes_native_installation", "device_write_performed",
                "persistent_hook_installed_on_device", "stock_startup_unpacking_qualified",
                "hardware_boot_or_mining_qualified", "output_padded_to_capacity"):
        assert manifest[key] is False
