# SPDX-License-Identifier: GPL-3.0-only
"""Offline LuxOS public-layout evidence, never current-unit or write authority.

An unsigned observation record supplies public inputs and provenance. This
inspector independently checks their shape and existing local capsule/backup
owners. It cannot authenticate a past capture or remote readback. The explicit
preparation API uses a supplied pinned transport and an existing backup only;
no planner gate, automatic capture or install executor is introduced here.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .am2_first_install_executor import (
    EXPECTED_PARTITIONS, executable_capsule_members, validate_partition_map,
    validate_fw_env_config, validate_recovery_inputs,
)
from .am2_install_capture import CONTROL_MODELS
from .am2_install_entry import backup_hardware_id
from .am2_xil_first_install import (
    MAX_CAPSULE_BYTES, SOURCE_LUXOS_DUAL_UBI, canonical_first_install_target,
)
from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST

SCHEMA = "dcent-toolbox.am2-unit-layout-evidence.v1"
_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
           "st_size", "st_mtime_ns", "st_ctime_ns")


class Am2UnitLayoutEvidenceError(ValueError):
    """A retained evidence input is inconsistent or cannot be verified."""


def _need(value, message):
    if not value:
        raise Am2UnitLayoutEvidenceError(message)


def _metadata(info):
    return tuple(getattr(info, field) for field in _FIELDS)


def _regular_metadata(path, maximum):
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
          and 0 < info.st_size <= maximum, "bounded single-link ordinary input required")
    return _metadata(info)


def _read_regular(path, maximum):
    before = _regular_metadata(path, maximum)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                 | getattr(os, "O_NONBLOCK", 0))
    primary, closes, pieces = None, [], []
    try:
        _need(_metadata(os.fstat(fd)) == before, "input changed while opening")
        remaining = before[6]
        while remaining:
            data = os.read(fd, min(1024 * 1024, remaining))
            _need(bool(data), "input truncated while reading")
            pieces.append(data)
            remaining -= len(data)
        _need(not os.read(fd, 1), "input grew while reading")
        _need(_metadata(os.fstat(fd)) == before == _metadata(path.lstat()),
              "input changed while reading")
    except BaseException as error:
        primary = error
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            closes.append(repr(error))
    if primary is not None or closes:
        raise Am2UnitLayoutEvidenceError(
            {"primary": repr(primary), "close_errors": closes}) from primary
    raw = b"".join(pieces)
    return raw, {"path": str(path), "metadata": list(before), "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest()}


def _object(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def invalid(value):
        raise Am2UnitLayoutEvidenceError("nonfinite JSON: " + value)

    value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    _need(type(value) is dict, "JSON object required")
    return value


def _keys(value, keys):
    _need(type(value) is dict and set(value) == set(keys), "exact evidence fields required")


def _digest(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "SHA256 required")
    return value


@dataclass(frozen=True)
class Am2UnitLayoutEvidenceReport:
    board_target: str
    source_layout: str
    mac: str
    boot_id: str
    capsule_sha256: str
    backup_manifest_sha256: str
    input_rows: tuple[dict, ...]
    verdict: str = field(default="retained_public_layout_and_local_artifacts_match", init=False)
    evidence_scope: str = field(default="unsigned_record_plus_independently_checked_local_artifacts", init=False)
    global_dialect_proven: bool = field(default=False, init=False)
    current_unit_verified: bool = field(default=False, init=False)
    remote_readback_authenticated: bool = field(default=False, init=False)
    authorizes_execution: bool = field(default=False, init=False)
    persistent_write_authorized: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    producer_capture_required_for_fresh_summary: bool = field(default=True, init=False)

    backup_verification_scope: str = field(default=(
        "Existing full-backup owner verified its files at its validation point; "
        "this inspector records evidence/manifest/mtd4 custody only, not all ten "
        "partition files held unchanged through final return."), init=False)
    capsule_verification_scope: str = field(default=(
        "Existing authenticated member owner returned the bound capsule digest; "
        "this inspector rejoins capsule metadata after that owner, not a separate "
        "held whole-capsule body hash."), init=False)
    environment_history_scope: str = field(default=(
        "Recorded environment digest is unsigned provenance; the existing backup "
        "parser verifies CRC/HWID, not historical fw_printenv serialization."), init=False)

    def to_dict(self):
        return asdict(self)


def _validate_evidence_record(record, expected_target, expected_source):
    """One pure schema/public-input validator shared by inspection and preparation."""
    target = canonical_first_install_target(expected_target)
    _need(expected_source == SOURCE_LUXOS_DUAL_UBI, "exact LuxOS source required")
    _keys(record, ("schema", "board_target", "source_layout", "observation", "public_inputs", "bindings"))
    _need(record["schema"] == SCHEMA and record["board_target"] == target
          and record["source_layout"] == expected_source, "record target/source differs")
    observation, public, bindings = (record[key] for key in ("observation", "public_inputs", "bindings"))
    _keys(observation, ("model", "compatible", "mac", "boot_id", "configured_sku_target",
                        "firmware_fingerprint", "miner_hwid", "firmware_selector",
                        "source_markers", "recorded_environment_sha256"))
    _keys(public, ("proc_mtd", "fw_env_config"))
    _keys(bindings, ("capsule_sha256", "backup_manifest_sha256"))
    _need(observation["model"] == CONTROL_MODELS[target]
          and observation["compatible"] == ["xlnx,zynq-7000"]
          and observation["configured_sku_target"] == target, "record controller/SKU differs")
    mac, boot = observation["mac"], observation["boot_id"]
    _need(type(mac) is str and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
          and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1, "record MAC differs")
    _need(type(boot) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot),
          "record boot UUID differs")
    _need(type(observation["firmware_fingerprint"]) is str
          and 0 < len(observation["firmware_fingerprint"].encode("utf-8")) <= 65536,
          "record firmware fingerprint required")
    _need(type(observation["miner_hwid"]) is str
          and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", observation["miner_hwid"]), "record hardware ID required")
    _need(observation["firmware_selector"] in ("1", "2"), "record firmware selector required")
    markers = observation["source_markers"]
    _keys(markers, ("braiins", "luxos"))
    _need(markers["braiins"] is False and markers["luxos"] is True, "record source markers conflict")
    _digest(observation["recorded_environment_sha256"])
    for key, maximum in (("proc_mtd", 16384), ("fw_env_config", 4096)):
        _need(type(public[key]) is str and 0 < len(public[key].encode("ascii")) <= maximum,
              "bounded public ASCII layout input required")
    validate_partition_map(public["proc_mtd"])
    validate_fw_env_config(public["fw_env_config"].encode("ascii"))
    capsule_digest, backup_digest = (_digest(bindings[key]) for key in ("capsule_sha256", "backup_manifest_sha256"))
    return target, observation, public, capsule_digest, backup_digest


def inspect_am2_unit_layout_evidence(evidence_path, *, artifact_dir, capsule_path,
                                    expected_target, expected_source):
    """Verify retained public Lux layout and local artifacts, without contact.

    Callers can inspect an explicitly prepared or retained record with actual
    raw public inputs, but no field or timestamp establishes
    live freshness. Existing execution still reobserves the unit independently.
    Capsule authentication and complete NAND file validation use their existing
    owners; a recorded `verified` boolean is never accepted in their place.
    """
    target = canonical_first_install_target(expected_target)
    _need(expected_source == SOURCE_LUXOS_DUAL_UBI, "exact LuxOS source required")
    evidence_path, artifact_dir, capsule_path = map(Path, (evidence_path, artifact_dir, capsule_path))
    directories = {path: _metadata(path.lstat()) for path in (artifact_dir, artifact_dir / "full_nand")}
    _need(all(stat.S_ISDIR(row[2]) for row in directories.values()),
          "ordinary backup directories required")
    raw, evidence_row = _read_regular(evidence_path, 65536)
    record = _object(raw)
    target, observation, public, capsule_digest, backup_digest = _validate_evidence_record(
        record, target, expected_source)
    mac, boot = observation["mac"], observation["boot_id"]
    capsule_metadata = _regular_metadata(capsule_path, MAX_CAPSULE_BYTES)
    manifest_path = artifact_dir / AM2_FULL_NAND_MANIFEST
    manifest_raw, manifest_row = _read_regular(manifest_path, 1024**2)
    _need(manifest_row["sha256"] == backup_digest, "backup manifest digest differs")
    manifest = _object(manifest_raw)
    unit, partitions = manifest.get("miner"), manifest.get("partitions")
    _need(type(unit) is dict and unit.get("board_target") == target
          and unit.get("mac") == mac and unit.get("firmware") == "luxos", "backup unit/source differs")
    _need(type(partitions) is list and len(partitions) == len(EXPECTED_PARTITIONS), "complete backup roster required")
    for index, (name, size) in enumerate(EXPECTED_PARTITIONS):
        row = partitions[index]
        _need(type(row) is dict and row.get("dev") == f"/dev/mtd{index}"
              and row.get("name") == name and row.get("path") == f"full_nand/mtd{index}.bin"
              and row.get("size_bytes") == row.get("declared_size") == size
              and row.get("erasesize") == 131072, "exact retained backup geometry/path required")
        _digest(row.get("sha256"))
    # These independent owners validate signatures/members and every NAND file.
    _, authenticated_digest = executable_capsule_members(capsule_path, target, expected_source)
    _need(authenticated_digest == capsule_digest, "authenticated capsule digest differs")
    _need(validate_recovery_inputs(artifact_dir, target, mac) == backup_digest,
          "independently validated backup manifest differs")
    env_raw, env_row = _read_regular(artifact_dir / "full_nand/mtd4.bin", 512 * 1024)
    _need(env_row["sha256"] == partitions[4]["sha256"]
          and backup_hardware_id(env_raw) == observation["miner_hwid"], "backup environment hardware-ID binding differs")
    # Remote observation/environment history remains unsigned provenance. The
    # HWID parser does not reconstruct a historical fw_printenv serialization.
    for path, row in ((evidence_path, evidence_row), (manifest_path, manifest_row)):
        _, final = _read_regular(path, 65536 if path == evidence_path else 1024**2)
        _need(final == row, "retained evidence changed during owner verification")
    _need(_metadata(capsule_path.lstat()) == capsule_metadata
          and _metadata((artifact_dir / "full_nand/mtd4.bin").lstat()) == tuple(env_row["metadata"])
          and all(_metadata(path.lstat()) == row for path, row in directories.items()),
          "local artifact identity changed during verification")
    return Am2UnitLayoutEvidenceReport(target, expected_source, mac, boot, capsule_digest,
                                       backup_digest, (evidence_row, manifest_row, env_row))


@dataclass(frozen=True)
class PreparedAm2UnitLayoutEvidence:
    evidence_path: str
    evidence_sha256: str
    retained_report: Am2UnitLayoutEvidenceReport
    observation_scope: str = field(default="observed_during_explicit_read_only_preparation", init=False)
    authority_scope: str = field(default="advisory_operation_summary_exported_record_is_unsigned_history", init=False)
    authorizes_execution: bool = field(default=False, init=False)
    persistent_write_authorized: bool = field(default=False, init=False)

    def to_dict(self):
        return asdict(self)


def _publish_public_evidence(path, raw):
    """Publish one bounded ordinary new record through a held parent directory."""
    _need(path.is_absolute() and ".." not in path.parts, "absolute direct evidence path required")
    _need(0 < len(raw) <= 65536, "bounded evidence record required")
    before = _metadata(path.parent.lstat())
    _need(stat.S_ISDIR(before[2]), "ordinary evidence parent directory required")
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    descriptor, primary, closes, row = None, None, [], None
    try:
        _need(_metadata(os.fstat(parent)) == before == _metadata(path.parent.lstat()),
              "evidence parent changed at admission")
        descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            _need(written > 0, "complete evidence write required")
            view = view[written:]
        os.fsync(descriptor)
        final = _metadata(os.fstat(descriptor))
        _need(stat.S_ISREG(final[2]) and final[5] == 1 and final[6] == len(raw)
              and final == _metadata(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
              == _metadata(path.lstat()), "published evidence identity differs")
        os.fsync(parent)
        parent_after = _metadata(os.fstat(parent))
        _need(parent_after == _metadata(path.parent.lstat())
              and parent_after[:6] == before[:6], "evidence parent identity changed")
        row = {"path": str(path), "bytes": len(raw), "metadata": list(final),
               "sha256": hashlib.sha256(raw).hexdigest()}
    except BaseException as error:
        primary = error
    finally:
        for fd in (descriptor, parent):
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as error:
                    closes.append(repr(error))
    if primary is not None or closes:
        raise Am2UnitLayoutEvidenceError({"primary": repr(primary), "close_errors": closes}) from primary
    back, back_row = _read_regular(path, 65536)
    _need(back == raw and back_row == row, "evidence readback differs")
    return row


def _require_publication_capabilities():
    """Refuse unsupported hosts before artifact owners, contact or output checks.

    This preparation API deliberately requires POSIX descriptor custody. It
    does not claim native Windows publication or use a weaker write fallback.
    """
    flags = ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")
    _need(os.name == "posix" and all(type(getattr(os, name, None)) is int
          and getattr(os, name) > 0 for name in flags),
          "POSIX descriptor publication capabilities required before contact")
    _need(os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
          and os.stat in os.supports_follow_symlinks and callable(os.fsync),
          "POSIX dir_fd/nofollow/fsync publication capabilities required before contact")


def prepare_am2_unit_layout_evidence(*, transport, target, capsule_path, artifact_dir,
                                     output_path, confirm_read_only_contact=False,
                                     confirm_non_fan_install=False):
    """Explicit read-only preparation using an EXISTING complete Lux backup.

    A supplied pinned transport retains its own authentication policy. No new
    NAND capture, remote stage/write/reboot, private host-key capture or install
    operation is called. The exported record is unsigned historical evidence.
    """
    _need(confirm_read_only_contact is True, "explicit read-only contact confirmation required")
    _require_publication_capabilities()
    target = canonical_first_install_target(target)
    capsule_path, artifact_dir, output_path = map(Path, (capsule_path, artifact_dir, output_path))
    _need(output_path.is_absolute() and ".." not in output_path.parts,
          "absolute direct evidence path required")
    _need(not os.path.lexists(output_path), "new evidence output required")
    directories = {p: _metadata(p.lstat()) for p in (artifact_dir, artifact_dir / "full_nand")}
    _need(all(stat.S_ISDIR(value[2]) for value in directories.values()),
          "existing ordinary backup directories required")
    capsule_metadata = _regular_metadata(capsule_path, MAX_CAPSULE_BYTES)
    _, capsule_digest = executable_capsule_members(capsule_path, target, SOURCE_LUXOS_DUAL_UBI)
    _digest(capsule_digest)
    manifest_path = artifact_dir / AM2_FULL_NAND_MANIFEST
    manifest_raw, manifest_row = _read_regular(manifest_path, 1024**2)
    manifest = _object(manifest_raw)
    from .am2_install_capture import _observe_install_source_details, verify_dual_ubi_backup
    primary, closes, record = None, [], None
    try:
        transport.open()
        details = _observe_install_source_details(transport, target,
            confirm_non_fan_install=confirm_non_fan_install)
        observation = details["observation"]
        _need(observation["source_layout"] == SOURCE_LUXOS_DUAL_UBI
              and observation["firmware"] == "luxos", "exact observed LuxOS source required")
        environment = observation["environment"]
        _need(type(environment) is dict and environment.get("firmware") in ("1", "2"),
              "observed firmware selector required")
        unit = manifest.get("miner")
        _need(type(unit) is dict and unit.get("board_target") == target
              and unit.get("mac") == observation["mac"] and unit.get("firmware") == "luxos",
              "backup unit/source differs from observation")
        _need(validate_recovery_inputs(artifact_dir, target, observation["mac"]) == manifest_row["sha256"],
              "independently validated backup manifest differs")
        final_details = verify_dual_ubi_backup(transport, artifact_dir, observation, manifest,
                                              return_public_observation=True)
        _need(final_details == details, "source/public layout changed during preparation")
        env_raw, env_row = _read_regular(artifact_dir / "full_nand/mtd4.bin", 512 * 1024)
        _need(env_row["sha256"] == manifest["partitions"][4]["sha256"]
              and backup_hardware_id(env_raw) == environment["miner_hwid"],
              "backup hardware ID differs from observed environment")
        record = {"schema": SCHEMA, "board_target": target, "source_layout": SOURCE_LUXOS_DUAL_UBI,
                  "observation": {key: observation[key] for key in
                      ("model", "compatible", "mac", "boot_id", "configured_sku_target", "firmware_fingerprint")},
                  "public_inputs": details["public_inputs"],
                  "bindings": {"capsule_sha256": capsule_digest,
                               "backup_manifest_sha256": manifest_row["sha256"]}}
        record["observation"].update(miner_hwid=environment["miner_hwid"],
            firmware_selector=environment["firmware"], source_markers=details["source_markers"],
            recorded_environment_sha256=hashlib.sha256(json.dumps(environment, sort_keys=True,
                separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")).hexdigest())
        _validate_evidence_record(record, target, SOURCE_LUXOS_DUAL_UBI)
    except BaseException as error:
        primary = error
    finally:
        try:
            transport.close()
        except BaseException as error:
            closes.append(repr(error))
    if primary is not None or closes:
        raise Am2UnitLayoutEvidenceError({"primary": repr(primary), "close_errors": closes}) from primary
    _, final_manifest = _read_regular(manifest_path, 1024**2)
    _need(final_manifest == manifest_row
          and _metadata(capsule_path.lstat()) == capsule_metadata
          and _metadata((artifact_dir / "full_nand/mtd4.bin").lstat()) == tuple(env_row["metadata"])
          and all(_metadata(p.lstat()) == value for p, value in directories.items()),
          "local preparation inputs changed during verification")
    raw = (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    published = _publish_public_evidence(output_path, raw)
    retained = Am2UnitLayoutEvidenceReport(target, SOURCE_LUXOS_DUAL_UBI,
        observation["mac"], observation["boot_id"], capsule_digest, manifest_row["sha256"],
        (published, manifest_row, env_row))
    return PreparedAm2UnitLayoutEvidence(str(output_path), published["sha256"], retained)
