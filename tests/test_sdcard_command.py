"""Tests for `dcent sdcard` CLI structured output and proof scope.

Local-only command. Three core subcommands covered here:
- `sdcard build` — image_built / boot_dir_not_found / failed.
- `sdcard validate` — all_files_present / missing_files / boot_dir_not_found
  / failed (proof_scope local_artifact_only / local_artifact_unreadable).
- `sdcard guide` — guide_displayed / unknown_model (proof_scope
  local_reference_only / local_reference_missing).

Honest distinctions:
- `boot_dir_not_found` is DISTINCT from `failed` (build/validate raised).
- `missing_files` is DISTINCT from `all_files_present` AND from
  `boot_dir_not_found` (the dir IS readable, the files just aren't there).
- `unknown_model` reports a default-fallback guide but flags it via
  `local_reference_missing` so automation knows the data is generic.
"""

from __future__ import annotations

import argparse
import binascii
import csv
import gzip
import hashlib
import io
import json
import struct
import tarfile
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import sdcard


class _FakeImage:
    def __init__(
        self,
        filename: str = "dcentos-sd.img",
        size_bytes: int = 64 * 1024 * 1024,
        boot_files=None,
        target_model: str = "S9",
        firmware_type: str = "dcentos",
        notes=None,
    ):
        self.filename = filename
        self.size_bytes = size_bytes
        self.boot_files = boot_files or ["BOOT.bin", "image.ub"]
        self.target_model = target_model
        self.firmware_type = firmware_type
        self.notes = notes or ["dd if=img of=/dev/sdX"]

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "size_mb": self.size_bytes // (1024 * 1024),
            "boot_files": self.boot_files,
            "target_model": self.target_model,
            "firmware_type": self.firmware_type,
            "notes": self.notes,
        }


def _build_args(boot_dir: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="build",
        boot_dir=boot_dir,
        output="dcentos-sd.img",
        model="S9",
        size=64,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _validate_args(boot_dir: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="validate",
        boot_dir=boot_dir,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _guide_args(model: str = "S9", **overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="guide",
        model=model,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _matrix_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="matrix",
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _am3_bb_validate_args(payload_tar: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="am3-bb-validate",
        payload_tar=payload_tar,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _am3_bb_stage_args(payload_tar: str, output_dir: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        sdcard_action="am3-bb-stage",
        payload_tar=payload_tar,
        output_dir=output_dir,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _add_tar_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))


def _am3_bb_payload_tar(path: Path) -> None:
    prefix = "dcentos-am3-bb-s19jpro-sdcard"
    uramdisk = gzip.compress(b"070701fixture-cpio", mtime=0)
    name = b"DCENT_OS am3-bb-s19jpro initramfs"[:32].ljust(32, b"\x00")
    header = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        0,
        len(uramdisk),
        0,
        0,
        binascii.crc32(uramdisk) & 0xFFFFFFFF,
        5,
        2,
        3,
        1,
        name,
    )
    header = (
        header[:4]
        + struct.pack(">I", binascii.crc32(header) & 0xFFFFFFFF)
        + header[8:]
    )
    files = {
        "uramdisk.image.gz": uramdisk,
        "ramdisk.gz": header + uramdisk,
        "README.txt": b"AM3-BB S19j Pro SD payload\n",
    }
    payloads = {
        leaf: {
            "path": f"{prefix}/{leaf}",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        for leaf, data in files.items()
    }
    files["SHA256SUMS"] = "".join(
        f"{hashlib.sha256(files[leaf]).hexdigest()}  {leaf}\n"
        for leaf in ("uramdisk.image.gz", "ramdisk.gz", "README.txt")
    ).encode("ascii")
    files["MANIFEST.json"] = (
        json.dumps(
            {
                "schema": 1,
                "product": "DCENT_OS",
                "family": "antminer",
                "package_type": "sdcard_payload",
                "board_family": "am3-bb",
                "board": "am3-bb-s19jpro",
                "board_target": "am3-bb-s19jpro",
                "version": "0.test",
                "created_at_utc": "1970-01-01T00:00:00Z",
                "status": "lab_unsigned",
                "provenance": {
                    "source_commit": "unbound",
                    "source_tree_state": "unbound",
                    "source_date_epoch": 0,
                    "source_commit_epoch": 0,
                    "build_target": "am3-bb-s19jpro",
                    "build_arch": "armv7",
                    "toolchain_id": "fixture",
                },
                "nand_install": False,
                "payloads": payloads,
            },
            indent=2,
        )
        + "\n"
    ).encode("ascii")
    with tarfile.open(path, "w") as tar:
        root = tarfile.TarInfo(f"{prefix}/")
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        for leaf, data in files.items():
            _add_tar_bytes(tar, f"{prefix}/{leaf}", data)


# ---------------------------------------------------------------------------
# sdcard build
# ---------------------------------------------------------------------------


def test_run_build_boot_dir_not_found_emits_local_artifact_unreadable(capsys, tmp_path):
    sdcard.run_build(_build_args(str(tmp_path / "missing")))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["build_state"] == "boot_dir_not_found"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "Directory not found" in result["detail"]
    assert "image" not in result


def test_run_build_complete_emits_envelope_without_console_banner_leak(capsys, tmp_path, monkeypatch):
    """REGRESSION: the previous code printed "Building SD card image..."
    via console.print BEFORE the JSON output, corrupting any consumer
    redirecting stdout to a JSON parser. The fix keeps human banners
    table-mode only.
    """
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    monkeypatch.setattr(
        sdcard, "build_sd_image",
        lambda b, o, target_model, image_size_mb: _FakeImage(),
    )

    sdcard.run_build(_build_args(str(boot_dir)))

    out = capsys.readouterr().out
    payload = json.loads(out)
    result = payload["result"]
    assert result["success"] is True
    assert result["build_state"] == "image_built"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["model"] == "S9"
    assert result["size_mb"] == 64
    assert result["boot_files_count"] == 2
    assert "image" in result
    # No leading "Building SD card..." banner in JSON output.
    assert "Building SD card" not in out


def test_run_build_filenotfound_during_build_emits_failed(capsys, tmp_path, monkeypatch):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    def boom(b, o, target_model, image_size_mb):
        raise FileNotFoundError("BOOT.bin missing")

    monkeypatch.setattr(sdcard, "build_sd_image", boom)

    sdcard.run_build(_build_args(str(boot_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["build_state"] == "failed"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "BOOT.bin missing" in result["detail"]


def test_run_build_csv_mode(capsys, tmp_path, monkeypatch):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    monkeypatch.setattr(
        sdcard, "build_sd_image",
        lambda b, o, target_model, image_size_mb: _FakeImage(target_model="S9"),
    )

    sdcard.run_build(_build_args(str(boot_dir), model="S9", output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["build_state"] == "image_built"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["model"] == "S9"


# ---------------------------------------------------------------------------
# sdcard validate
# ---------------------------------------------------------------------------


def test_run_validate_boot_dir_not_found(capsys, tmp_path):
    sdcard.run_validate(_validate_args(str(tmp_path / "missing")))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["validate_state"] == "boot_dir_not_found"
    assert result["proof_scope"] == "local_artifact_unreadable"


def test_run_validate_all_files_present_distinct_from_missing(capsys, tmp_path, monkeypatch):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()
    (boot_dir / "BOOT.bin").write_bytes(b"\x00" * 1024)
    (boot_dir / "image.ub").write_bytes(b"\x00" * 1024)

    def fake_validate(d):
        return True, ["BOOT.bin", "image.ub"], []

    monkeypatch.setattr(sdcard, "validate_boot_files", fake_validate)

    sdcard.run_validate(_validate_args(str(boot_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["validate_state"] == "all_files_present"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["found_count"] == 2
    assert result["missing_count"] == 0
    assert result["found"] == ["BOOT.bin", "image.ub"]
    assert result["missing"] == []


def test_run_validate_missing_files_is_distinct_from_unreadable(capsys, tmp_path, monkeypatch):
    """Dir exists, but required boot files don't. DISTINCT from
    `boot_dir_not_found` (the dir doesn't exist) AND from `failed`
    (validator raised). All three must be separately observable.
    """
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    def fake_validate(d):
        return False, [], ["BOOT.bin", "image.ub"]

    monkeypatch.setattr(sdcard, "validate_boot_files", fake_validate)

    sdcard.run_validate(_validate_args(str(boot_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["validate_state"] == "missing_files"
    # Note: still local_artifact_only — the validator ran cleanly, the
    # files are just missing. local_artifact_unreadable is reserved for
    # cases where we couldn't read the dir at all.
    assert result["proof_scope"] == "local_artifact_only"
    assert result["missing_count"] == 2
    assert "missing: BOOT.bin, image.ub" in result["detail"]


def test_run_am3_bb_validate_json_is_local_only(capsys, tmp_path):
    payload_tar = tmp_path / "dcentos-am3-bb-sdcard.tar"
    _am3_bb_payload_tar(payload_tar)

    sdcard.run_am3_bb_validate(_am3_bb_validate_args(str(payload_tar)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["state"] == "payload_valid_boot_artifacts_pending"
    assert result["board_target"] == "am3-bb-s19jpro"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["device_contact"] == "none"
    assert "uramdisk.image.gz" in result["found"]
    assert "README.txt" in result["found"]
    assert "not a standalone bootable SD image" in result["detail"]


def test_run_am3_bb_stage_csv_extracts_without_block_device_writes(capsys, tmp_path):
    payload_tar = tmp_path / "dcentos-am3-bb-sdcard.tar"
    stage_dir = tmp_path / "stage"
    _am3_bb_payload_tar(payload_tar)

    sdcard.run_am3_bb_stage(_am3_bb_stage_args(str(payload_tar), str(stage_dir), output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["state"] == "payload_staged"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["device_contact"] == "none"
    staged_cpio = stage_dir / "dcentos-am3-bb-s19jpro-sdcard" / "uramdisk.image.gz"
    assert gzip.decompress(staged_cpio.read_bytes()).startswith(b"070701")
    assert (stage_dir / "dcentos-am3-bb-s19jpro-sdcard" / "README.txt").is_file()


def test_run_am3_bb_validate_rejects_legacy_manifestless_shape(capsys, tmp_path):
    payload_tar = tmp_path / "legacy-am3-bb.tar"
    with tarfile.open(payload_tar, "w") as tar:
        root = tarfile.TarInfo("dcentos-am3-bb-s19jpro-sdcard/")
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        _add_tar_bytes(
            tar,
            "dcentos-am3-bb-s19jpro-sdcard/uramdisk.image.gz",
            b"historical-unbound-payload",
        )
        _add_tar_bytes(
            tar,
            "dcentos-am3-bb-s19jpro-sdcard/README.txt",
            b"historical shape",
        )

    sdcard.run_am3_bb_validate(_am3_bb_validate_args(str(payload_tar)))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is False
    assert result["state"] == "payload_invalid"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "Exact AM3-BB package admission failed" in result["detail"]


def test_run_validate_validator_exception_emits_failed(capsys, tmp_path, monkeypatch):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    def boom(d):
        raise RuntimeError("permission denied")

    monkeypatch.setattr(sdcard, "validate_boot_files", boom)

    sdcard.run_validate(_validate_args(str(boot_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["validate_state"] == "failed"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "permission denied" in result["detail"]


def test_run_validate_csv_mode(capsys, tmp_path, monkeypatch):
    boot_dir = tmp_path / "boot"
    boot_dir.mkdir()

    monkeypatch.setattr(
        sdcard, "validate_boot_files",
        lambda d: (True, ["BOOT.bin"], []),
    )

    sdcard.run_validate(_validate_args(str(boot_dir), output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["validate_state"] == "all_files_present"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["found_count"] == "1"


# ---------------------------------------------------------------------------
# sdcard guide
# ---------------------------------------------------------------------------


def test_run_guide_known_model_emits_guide_displayed(capsys):
    sdcard.run_guide(_guide_args(model="am1-s9i"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["guide_state"] == "guide_displayed"
    assert result["proof_scope"] == "local_reference_only"
    # First-class fields surfaced.
    assert result["jumper"] == "JP4"
    assert "Zynq" in result["location"]
    # Full guide payload also under nested key.
    assert "guide" in payload["result"]


def test_run_guide_plain_s9_refuses_until_control_board_classified(capsys):
    """SD-ADV-H2: a bare S9 label must not green-light the Xilinx JP4 advice.

    The S9/T9 family ships on two control boards (Xilinx AM1 and C5/Cyclone V);
    the guide refuses with the named discriminator until the board is known.
    """
    sdcard.run_guide(_guide_args(model="S9"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["guide_state"] == "unsupported_model"
    assert result["proof_scope"] == "local_reference_only"
    assert result["guide"]["discriminator"] == "s9-board-class-required"
    assert result["jumper"] == ""
    assert "Cyclone" in result["notes"] and "controlboard-route" in result["notes"]


def test_run_guide_s9_c5_board_refuses_with_named_discriminator(capsys):
    sdcard.run_guide(_guide_args(model="S9 C5"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["guide_state"] == "unsupported_model"
    assert result["guide"]["discriminator"] == "s9-c5-cyclone-v"
    assert result["jumper"] == ""
    assert "f2472535d46f6f9e" in result["notes"]
    # No JP4 advice is handed out — only its explicit refutation.
    assert "JP4" not in result["sd_boot"] and result["jumper"] == ""


def test_run_guide_s19pro_uses_exact_lab_only_entry_not_generic_s19(capsys):
    sdcard.run_guide(_guide_args(model="S19 Pro"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["guide_state"] == "guide_displayed"
    assert result["guide"]["model"] == "S19 Pro"
    assert "lab-only" in result["notes"]


def test_run_guide_s21_reports_unsupported_instead_of_zynq_fallback(capsys):
    sdcard.run_guide(_guide_args(model="S21"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["guide_state"] == "unsupported_model"
    assert result["proof_scope"] == "local_reference_only"
    assert "Identify the exact control-board family" in result["location"]
    assert "No supported DCENT_OS SD-card image path" in result["sd_boot"]
    assert "JP4" not in result["jumper"]


def test_run_guide_s19jpro_reports_unsupported_until_control_board_known(capsys):
    sdcard.run_guide(_guide_args(model="S19j Pro BB"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["guide_state"] == "unsupported_model"
    assert "AM335x" in result["location"]
    assert "under investigation" in result["sd_boot"]


def test_run_guide_unknown_model_emits_local_reference_missing(capsys):
    """Unknown models get the classify-first refusal (the underlying
    `get_jumper_guide` no longer returns generic JP4 fallback content —
    SD-ADV-H2), and the proof scope must flag this as
    `local_reference_missing` so automation knows the model is unrecognized
    rather than deliberately unsupported.
    """
    sdcard.run_guide(_guide_args(model="ZebraMineX"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["guide_state"] == "unknown_model"
    assert result["proof_scope"] == "local_reference_missing"
    assert result["model"] == "ZebraMineX"
    # The default is now a classify-first refusal, not generic JP4 advice.
    assert result["jumper"] == ""
    assert result["guide"]["discriminator"] == "control-board-class-required"
    assert "classify-first refusal" in result["detail"].lower()


def test_run_guide_csv_mode(capsys):
    sdcard.run_guide(_guide_args(model="am1-s9i", output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["model"] == "am1-s9i"
    assert row["guide_state"] == "guide_displayed"
    assert row["proof_scope"] == "local_reference_only"
    assert row["jumper"] == "JP4"


# ---------------------------------------------------------------------------
# sdcard matrix
# ---------------------------------------------------------------------------


def test_run_matrix_json_surfaces_sdcard_variant_blockers(capsys):
    sdcard.run_matrix(_matrix_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "sdcard_matrix"
    assert payload["proof_scope"] == "local_reference_only"

    rows = payload["rows"]
    supported = [row["board_target"] for row in rows if row["sdcard_state"] == "supported"]
    assert supported == ["am1-s9"]

    bb = next(row for row in rows if row["board_target"] == "am3-bb-s19jpro")
    assert bb["sdcard_state"] == "experimental-builder-ready-cold-boot-pending"
    assert "not cold-booted" in bb["blockers"]
    assert "RSAVerify" in bb["blockers"]

    # Classic Amlogic stock has a structural limitation on this SD route.
    aml = next(row for row in rows if row["board_target"] == "amlogic-s19j")
    assert aml["sdcard_state"] == "structural-na"

    cv = next(row for row in rows if row["board_target"] == "cv1835-s19jpro")
    assert cv["sdcard_state"] == "board-sd-boot-unqualified"
    assert cv["sdcard_commands"] == ""
    assert "dcent sdcard boot-inputs inspect --board-target cv1835-s19jpro" in cv["source_inspection_commands"]
    assert "--device" not in cv["source_inspection_commands"]


def test_run_matrix_csv_mode(capsys):
    sdcard.run_matrix(_matrix_args(output_format="csv"))

    out = capsys.readouterr().out
    assert out.startswith("model,control_board,board_family,board_target,sdcard_state")
    assert "Antminer S9,Xilinx Zynq AM1,am1,am1-s9,supported" in out
    assert "am3-bb-s19jpro,experimental-builder-ready-cold-boot-pending" in out
    assert "cv1835-s19jpro,board-sd-boot-unqualified" in out
