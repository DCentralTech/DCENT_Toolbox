# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware backup — NAND dump and config export via SSH.

Creates full or partial backups of miner firmware and configuration.
Useful before flashing custom firmware to enable rollback.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import tempfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.amlogic_window_geometry import (
    NAND_PAGE_BYTES,
    amlogic_window_badblock_capacity_function,
    clean_amlogic_window_function,
    recovery_flag_eb_guard_function,
    seven_mtd_write_guard,
    six_mtd_write_guard,
)
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.staging_preflight import (
    build_df_probe,
    evaluate_remote_staging,
)
from dcent_toolbox.transport.http import http_get_json
from dcent_toolbox.transport.ssh import (
    find_node_tool,
    ssh_command,
    ssh_download,
    ssh_upload,
)
from dcent_toolbox.utils.logging import log
# NAND/MTD flash-layout constants come from the canonical core.nand_layout so
# the Amlogic rootfs window / AM2 full-NAND devices can't drift across the ~6
# files that reference them (re-exported here under their existing names).
from dcent_toolbox.core.nand_layout import (
    AMLOGIC_RECOVERY_FLAG_OFFSET_HEX,
    AMLOGIC_ROOTFS_ERASE_BLOCKS,
    AMLOGIC_ROOTFS_MTD,
    AMLOGIC_ROOTFS_OFFSET_HEX,
    AMLOGIC_ROOTFS_WINDOW_BYTES,
    AMLOGIC_ROOTFS_WINDOW_HEX,
    AM2_EXPECTED_FULL_NAND_DEVS,
    AM2_REQUIRED_FULL_NAND_DEVS,
)
from dcent_toolbox.core.verify_admission import looks_like_t21
# Fail-closed sentinel for the destructive Amlogic rootfs-window flash. `ssh_command`
# (-> _paramiko_exec) returns decoded stdout and does NOT inspect recv_exit_status(), so a
# non-zero remote exit on erase or program yields a string, not None — the bare
# `if result is None` guard would miss it. Chaining `&& echo <sentinel>` makes the writer
# announce success only when erase, write and staging cleanup returned 0; the caller requires the
# sentinel before treating the flash as attempted-successfully. Mirrors the
# DCENT_TARGET_SYSUPGRADE_FAIL / recv_exit_status discipline used elsewhere in this module.
_AMLOGIC_FLASH_OK_SENTINEL = "DCENT_AMLOGIC_FLASH_OK"
_AMLOGIC_ARM_OK_SENTINEL = "DCENT_AMLOGIC_RECOVERY_ARM_OK"
_AMLOGIC_RECOVERY_FLAG_INSTALLED = 0x01
AMLOGIC_WINDOW_PENDING = "amlogic-window-pending.json"
_AMLOGIC_INDETERMINATE = (
    "Amlogic window outcome is unknown. Keep power on and do not retry or reboot. "
    "Confirm the writer has stopped and obtain an independent window readback "
    "before resolving the pending transaction in this artifact directory."
)
_AMLOGIC_DUMP_OK_SENTINEL = "DCENT_AMLOGIC_DUMP_OK"
_AMLOGIC_PAGE_CHOICES = "|".join(map(str, NAND_PAGE_BYTES))
_AMLOGIC_WINDOW_PAGE_SIZE = (
    "page=$(cat /sys/class/mtd/mtd5/writesize) || exit 1; "
    f'case "$page" in {_AMLOGIC_PAGE_CHOICES}) ;; *) exit 1;; esac; '
)
AM2_FULL_NAND_MANIFEST = "am2_full_nand_backup_manifest.json"
_MTD_DEVICE_RE = re.compile(r"^/dev/mtd\d+$")
T21_AMLOGIC_POLICY_REFUSAL = (
    "T21 Amlogic rootfs-window access is policy-denied: its storage geometry, "
    "boot selection, writer, recovery, and rollback contracts are unproven"
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _crc32_file(path: Path) -> str:
    crc = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            crc = zlib.crc32(chunk, crc)
    return f"{crc & 0xFFFFFFFF:08x}"


def _validate_amlogic_image(image_path: Path) -> tuple[Path, int]:
    """Validate an Amlogic lab image against the fixed rootfs window."""
    image_path = Path(image_path)
    if not image_path.is_file():
        raise FileNotFoundError(image_path)
    image_size = image_path.stat().st_size
    if image_size <= 0:
        raise ValueError(f"Image is empty: {image_path}")
    if image_size > AMLOGIC_ROOTFS_WINDOW_BYTES:
        raise ValueError(f"Image exceeds rootfs window: {image_size} > {AMLOGIC_ROOTFS_WINDOW_BYTES}")
    return image_path, image_size


def _amlogic_identity(miner: Miner) -> dict:
    """Stable identity fields stored in Amlogic lab manifests."""
    model_lc = miner.model.lower()
    if _is_t21_identity(miner):
        board_target = "amlogic-t21"
    elif (
        "s19xp" in model_lc
        or "s19 xp" in model_lc
        or "s19jxp" in model_lc
        or "s19j xp" in model_lc
    ):
        board_target = "amlogic-s19xp"
    elif "s21" in model_lc:
        board_target = "amlogic-s21"
    elif "s19j" in model_lc:
        board_target = "amlogic-s19j"
    else:
        board_target = "amlogic"
    return {
        "miner_ip": miner.ip,
        "model": miner.model,
        "mac": miner.mac,
        "firmware": getattr(miner.firmware, "value", str(miner.firmware)),
        "firmware_version": miner.firmware_version,
        "board_target": board_target,
    }


def _is_t21_identity(miner: Miner) -> bool:
    """Return true for an explicit T21 family model or board-target signal."""

    board_target = (miner.platform.board_target or "").strip().lower()
    return looks_like_t21(miner.model, board_target)


def _refuse_t21_amlogic_window(miner: Miner) -> bool:
    if not _is_t21_identity(miner):
        return False
    log.warning(f"{miner.ip}: {T21_AMLOGIC_POLICY_REFUSAL}")
    return True


# Plausible on-disk board_target shape: short, lowercase alnum + dash.
# IDENTICAL to `preflight._DCENTOS_DISK_TARGET_RE` — the capture path
# records the SAME authoritative `/etc/dcentos/board_target` value the
# planner reads via GATHER_STATE, so it must apply the SAME shape gate
# (reject obviously-corrupt content before it stands in for the
# model/HWID classification). We never invent an identity; we only
# record what the device authoritatively reports.
_DCENTOS_DISK_TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")


def _validated_on_device_board_target(snapshot: str) -> str:
    """Extract a shape-validated `/etc/dcentos/board_target` value.

    The capture snapshot emits the AUTHORITATIVE on-device target as a
    ``DCENTOS_DISK_BOARD_TARGET=<value>`` line (mirroring
    ``preflight.GATHER_STATE_CMD``). Returns the lowercased value when
    it is present AND passes the same shape gate the planner applies
    (`preflight._DCENTOS_DISK_TARGET_RE`); ``""`` otherwise (absent,
    empty, or obviously-corrupt). This NEVER fabricates a value — an
    empty/garbage on-device file yields ``""`` and the caller keeps the
    honest family-level fallback.
    """
    m = re.search(r"(?m)^DCENTOS_DISK_BOARD_TARGET=(.*)$", snapshot)
    if not m:
        return ""
    value = m.group(1).strip().lower()
    return value if _DCENTOS_DISK_TARGET_RE.match(value) else ""


def _am2_board_target_for_miner(miner: Miner) -> str:
    """Return the am2-family sub-target for this miner.

    Tries miner.platform.board_target then miner.model, canonicalises each via
    _canonical_board_target, and accepts only an am2-family result.  Falls back
    to the honest family-level ``"am2"`` when no specific am2 sub-target can be
    resolved — never fabricates a foreign-family SKU.

    # Historical note: pre-2026-05-17 this hardcoded "am2-s17" for every am2
    # unit, which mislabelled XIL S19j Pro units (lab units) and made the
    # manifest board_target self-referential so the inspector could never catch
    # a real cross-target artifact. The bare miner.model path is intentionally
    # accepted only when it canonicalises to an am2-* target — a raw "Antminer
    # S19j Pro" string canonicalises to amlogic-s19j without SoC context, which
    # would be a different wrong-by-default error.  An SSH-only am2 capture
    # (empty miner.platform.board_target) therefore records "am2" rather than a
    # possibly-wrong specific SKU; the fail-closed MAC gate is the primary
    # identity guard, so this is fail-safe.
    """
    # Imported lazily to avoid a core.installer <-> unlocks import
    # cycle at module load (installer imports firmware_backup).
    from dcent_toolbox.core.installer import _canonical_board_target

    candidates = []
    platform = getattr(miner, "platform", None)
    if platform is not None:
        pbt = getattr(platform, "board_target", "") or ""
        if pbt and pbt.lower() not in ("unknown", "am2"):
            candidates.append(pbt)
    if miner.model:
        candidates.append(miner.model)

    for candidate in candidates:
        canon = _canonical_board_target(candidate)
        # Only accept an am2-family resolution; a foreign-family
        # canonicalisation of a bare model is NOT usable am2 evidence.
        if canon and canon != "unknown" and canon.startswith("am2-"):
            return canon
    # No usable per-miner am2 SKU evidence — honest family-level
    # target. NOT the old wrong-by-default "am2-s17" constant.
    return "am2"


def _am2_identity(miner: Miner) -> dict:
    """Stable identity fields stored in AM2 lab manifests."""
    return {
        "miner_ip": miner.ip,
        "model": miner.model,
        "mac": miner.mac,
        "firmware": getattr(miner.firmware, "value", str(miner.firmware)),
        "firmware_version": miner.firmware_version,
        "board_target": _am2_board_target_for_miner(miner),
    }


def _normalize_root_device(cmdline: str) -> str:
    match = re.search(r"\broot=([^\s]+)", cmdline)
    return match.group(1) if match else "unknown"


def _normalize_boot_medium(root_device: str) -> str:
    root = (root_device or "").lower()
    if root.startswith("/dev/mmc") or root.startswith("mmc"):
        return "removable"
    if root.startswith("ubi") or root.startswith("mtd") or root.startswith("/dev/mtd") or root.startswith("/dev/ubi"):
        return "nand"
    return "unknown"


def _hash_mtd_layout(mtd_text: str) -> str:
    normalized = "\n".join(line.strip() for line in mtd_text.splitlines() if line.strip())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _normalize_am2_snapshot(
    miner: Miner,
    state_text: str,
    api_status: dict | None,
    api_system_info: dict | None,
) -> dict:
    conf_miner_type = re.search(r"(?m)^CONF_MINER_TYPE=(.*)$", state_text)
    conf_hwid = re.search(r"(?m)^CONF_HARDWARE_ID=(.*)$", state_text)
    kernel = re.search(r"(?m)^KERNEL=(.*)$", state_text)
    fw_env = re.search(r"(?m)^FW_FIRMWARE=(.*)$", state_text)
    upgrade_env = re.search(r"(?m)^FW_UPGRADE_STAGE=(.*)$", state_text)
    cmdline = re.search(r"(?m)^CMDLINE=(.*)$", state_text)
    bos_version = re.search(r"(?m)^BOS_VERSION=(.*)$", state_text)
    dcentos_version = re.search(r"(?m)^DCENTOS_VERSION=(.*)$", state_text)
    mtd_match = re.search(r"(?ms)^MTD_BEGIN\n(.*?)\nMTD_END$", state_text)
    mtd_text = mtd_match.group(1).strip() if mtd_match else ""

    root_device = _normalize_root_device(cmdline.group(1) if cmdline else "")
    return {
        "identity": {
            **_am2_identity(miner),
            "miner_type": conf_miner_type.group(1).strip() if conf_miner_type else "",
            "hardware_id": conf_hwid.group(1).strip() if conf_hwid else "",
        },
        "boot": {
            "boot_medium": _normalize_boot_medium(root_device),
            "root_device": root_device,
            "firmware_env": fw_env.group(1).strip() if fw_env else "",
            "upgrade_stage_env": upgrade_env.group(1).strip() if upgrade_env else "",
        },
        "software": {
            "kernel_release": kernel.group(1).strip() if kernel else "",
            "bos_version": bos_version.group(1).strip() if bos_version else "",
            "dcentos_version": dcentos_version.group(1).strip() if dcentos_version else "",
            "mtd_layout_hash": _hash_mtd_layout(mtd_text),
        },
        "api_observed": {
            "status_present": api_status is not None,
            "system_info_present": api_system_info is not None,
            "system_info_model": (api_system_info or {}).get("model", ""),
            "system_info_fw_name": (api_system_info or {}).get("firmware_name", ""),
            "system_info_fw_version": (api_system_info or {}).get("firmware_version", ""),
        },
    }


def _compare_am2_snapshots(baseline: dict, rollback: dict) -> dict:
    checks = {
        "identity.mac": baseline["identity"].get("mac", "") == rollback["identity"].get("mac", ""),
        "identity.board_target": baseline["identity"].get("board_target", "") == rollback["identity"].get("board_target", ""),
        "identity.miner_type": baseline["identity"].get("miner_type", "") == rollback["identity"].get("miner_type", ""),
        "identity.hardware_id": baseline["identity"].get("hardware_id", "") == rollback["identity"].get("hardware_id", ""),
        "boot.root_device": baseline["boot"].get("root_device", "") == rollback["boot"].get("root_device", ""),
        "boot.firmware_env": baseline["boot"].get("firmware_env", "") == rollback["boot"].get("firmware_env", ""),
        "boot.upgrade_stage_env": baseline["boot"].get("upgrade_stage_env", "") == rollback["boot"].get("upgrade_stage_env", ""),
        "software.kernel_release": baseline["software"].get("kernel_release", "") == rollback["software"].get("kernel_release", ""),
        "software.bos_version": baseline["software"].get("bos_version", "") == rollback["software"].get("bos_version", ""),
        "software.dcentos_version": baseline["software"].get("dcentos_version", "") == rollback["software"].get("dcentos_version", ""),
        "software.mtd_layout_hash": baseline["software"].get("mtd_layout_hash", "") == rollback["software"].get("mtd_layout_hash", ""),
        "boot.boot_medium_is_nand": rollback["boot"].get("boot_medium", "") == "nand",
    }
    mismatches = [name for name, ok in checks.items() if not ok]
    return {
        "verified": not mismatches,
        "checked_fields": list(checks.keys()),
        "mismatches": mismatches,
    }


def inspect_amlogic_artifact_state(miner: Miner, artifact_dir: Path) -> tuple[str, str]:
    """Classify Amlogic artifact state for this miner and artifact directory."""
    if _refuse_t21_amlogic_window(miner):
        return "mismatch", T21_AMLOGIC_POLICY_REFUSAL
    artifact_dir = Path(artifact_dir)
    if os.path.lexists(artifact_dir / AMLOGIC_WINDOW_PENDING):
        return "mismatch", _AMLOGIC_INDETERMINATE
    backup_manifest = artifact_dir / "manifest.json"
    write_manifest = artifact_dir / "write_manifest.json"
    restore_manifest = artifact_dir / "restore_manifest.json"
    if not backup_manifest.is_file():
        return "none", "No Amlogic backup artifact is present for this miner."

    try:
        backup_data = json.loads(backup_manifest.read_text(encoding="utf-8"))
    except Exception:
        return "mismatch", "Artifact manifest is unreadable; ignoring it for safety."
    if not isinstance(backup_data, dict):
        return "mismatch", "Artifact manifest must be a JSON object."

    expected = _amlogic_identity(miner)
    if backup_data.get("miner_ip") and backup_data.get("miner_ip") != expected["miner_ip"]:
        return "mismatch", "Artifact directory belongs to a different miner IP."
    if backup_data.get("mac") and expected["mac"] and backup_data.get("mac") != expected["mac"]:
        return "mismatch", "Artifact directory belongs to a different MAC address."
    if backup_data.get("board_target") and backup_data.get("board_target") != expected["board_target"]:
        return "mismatch", "Artifact directory targets a different Amlogic board type."

    if restore_manifest.is_file():
        try:
            restore_data = json.loads(restore_manifest.read_text(encoding="utf-8"))
            if isinstance(restore_data, dict) and restore_data.get("match") is True:
                digest = backup_data.get("backup_sha256")
                backup, backup_size = _validate_amlogic_image(artifact_dir / "backup.uimage")
                readback, readback_size = _validate_amlogic_image(artifact_dir / "restore_readback.uimage")
                if (
                    restore_data.get("miner_ip") == backup_data.get("miner_ip") == expected["miner_ip"]
                    and restore_data.get("board_target") == backup_data.get("board_target") == expected["board_target"]
                    and _normalize_mac(restore_data.get("mac")) == _normalize_mac(backup_data.get("mac"))
                    and restore_data.get("expected_sha256") == restore_data.get("actual_sha256") == digest
                    and type(restore_data.get("size")) is int
                    and restore_data.get("size") == readback_size == backup_size
                    and _sha256_file(backup) == digest == _sha256_file(readback)
                ):
                    return "restore_verified", "The current backup matches the verified restore on this miner."
        except (OSError, ValueError):
            pass

    if write_manifest.is_file():
        try:
            write_data = json.loads(write_manifest.read_text(encoding="utf-8"))
            if write_data.get("match") is True:
                return "write_readback_verified", "Candidate write matched NAND readback, but restore is not yet proven."
        except Exception:
            pass

    return "backup_captured", "Backup exists for this miner, but restore has not yet been proven."


def _normalize_mac(value: str | None) -> str:
    """Canonicalize a MAC for case/separator-insensitive comparison.

    Lowercases and strips the colon/dash group separators so
    ``02:00:00:00:00:01`` == ``02-00-00-00-00-01`` == ``020000000001``.
    An empty / falsy input normalizes to ``""`` (treated as "no MAC").
    """
    if not value:
        return ""
    return re.sub(r"[:\-\.\s]", "", str(value)).strip().lower()


def _resolve_am2_chain_mac(
    baseline_manifest: Path,
    rollback_manifest: Path,
    restore_manifest: Path,
    target_sysupgrade_manifest: Path,
) -> str:
    """Resolve a trustworthy MAC for this artifact chain (read-only).

    This is a faithful read of the SAME-CHAIN evidence the original
    capture wrote — it does NOT touch any proof field and does NOT
    rewrite any artifact. Priority (first non-empty wins):

      (a) ``restore_manifest.json``  -> ``miner.mac``
      (b) ``target_sysupgrade_manifest.json`` -> top-level ``mac``
      (c) ``baseline_manifest.json`` -> ``miner.mac``
      (d) ``rollback_manifest.json`` -> ``miner.mac``

    Each manifest tolerates both the nested (`{"miner": {...}}`) and
    the flat (`{"miner_ip": ..., "mac": ...}`) schema via the same
    ``data.get("miner", data)`` fallback the identity loop uses.

    Returns the raw (un-normalized) MAC string, or ``""`` when NONE of
    the chain artifacts carry a MAC at all. ``""`` means "identity
    cannot be confirmed by MAC" -> the caller falls back to the
    conservative IP-based behavior (it never auto-passes).
    """
    for manifest_path in (
        restore_manifest,
        target_sysupgrade_manifest,
        baseline_manifest,
        rollback_manifest,
    ):
        if not manifest_path.is_file():
            continue
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            # An unreadable manifest contributes no MAC evidence; the
            # identity loop below independently fail-closes on a
            # manifest it must parse for IP/board_target.
            continue
        if not isinstance(data, dict):
            continue
        miner_data = data.get("miner", data)
        if not isinstance(miner_data, dict):
            continue
        mac = miner_data.get("mac")
        if mac:
            return str(mac)
    return ""


def _board_targets_conflict(manifest_target: str, expected_target: str) -> bool:
    """Defense-in-depth board_target compatibility rule (2026-05-18).

    The capture-side root fix (above) makes a GENUINE chain record the
    specific on-device sub-target, so capture and inspect now agree.
    This inspector-side helper additionally tolerates a *legitimate*
    family-vs-specific value pair (e.g. an older honest family-level
    ``"am2"`` capture inspected against a planner-resolved specific
    ``"am2-s19jpro-zynq"``) WITHOUT loosening into "any am2 matches any
    am2". The fail-closed MAC gate already positively gates HARDWARE
    identity (`fbe5bbdb`); this only governs whether the board_target
    *field* should hard-block, and an honest family value must never
    hard-block a MAC-confirmed unit.

    Conflict matrix (True == genuinely conflicting → caller returns
    "mismatch"; False == compatible / no usable signal → no block):

      * either side absent / empty / "unknown"  -> NOT a conflict
        (no usable board signal; MAC remains the gate).
      * canonicalised targets EQUAL              -> NOT a conflict.
      * one side is family-level for a family AND
        the other is a SPECIFIC target in the
        SAME family (e.g. "am2"  vs "am2-s19j")   -> NOT a conflict
        (the ONLY compatibility this adds — the lab unit usability defect).
      * two DIFFERENT specific targets, even in
        the same family ("am2-s17" vs "am2-s19j") -> CONFLICT.
      * different families ("amlogic-*"/"cv1835-*"/
        "am3-*" vs "am2-*", etc.)                 -> CONFLICT.

    Canonicalisation + family resolution reuse the SAME
    ``core.installer`` helpers the install fact-matcher uses, so
    spelling variants (``am2-s19j`` ⇄ ``am2-s19jpro-zynq``) reconcile
    identically to the planner — no new alias table, no widening.
    """
    a_raw = (manifest_target or "").strip().lower()
    b_raw = (expected_target or "").strip().lower()
    # No usable signal on at least one side → never block on board.
    if a_raw in ("", "unknown") or b_raw in ("", "unknown"):
        return False

    # Imported lazily to avoid a core.installer <-> unlocks import
    # cycle at module load (installer imports firmware_backup).
    from dcent_toolbox.core.installer import (
        _canonical_board_family,
        _canonical_board_target,
    )

    a_canon = _canonical_board_target(a_raw)
    b_canon = _canonical_board_target(b_raw)

    # A bare family token ("am2"/"am1"/"amlogic"/"am3-bb"/...) does not
    # canonicalise to a *specific* target — _canonical_board_target
    # returns "unknown" for it. Treat a value whose canonical form is
    # "unknown" but whose RAW form is a recognised family as
    # "family-level" rather than "garbage".
    _FAMILY_TOKENS = ("am1", "am2", "am3", "am3-aml", "am3-bb", "amlogic")

    def _is_family_level(raw: str, canon: str) -> bool:
        # A specific target canonicalises to a concrete SKU; a bare
        # family token canonicalises to "unknown" (no SKU).
        if canon != "unknown":
            return False
        if raw in _FAMILY_TOKENS:
            return True
        # _canonical_board_family echoes an unrecognised value back
        # (lowercased); a genuine family token resolves to a known
        # family that equals the raw token itself.
        fam = _canonical_board_family(raw)
        return fam not in ("", "unknown") and fam == raw

    a_family_level = _is_family_level(a_raw, a_canon)
    b_family_level = _is_family_level(b_raw, b_canon)

    fam_a = _canonical_board_family(a_canon if a_canon != "unknown" else a_raw)
    fam_b = _canonical_board_family(b_canon if b_canon != "unknown" else b_raw)

    # Family-level vs specific (or vice versa) within the SAME family is
    # the ONE compatible case this helper adds. e.g. "am2" vs
    # "am2-s19jpro-zynq" both resolve to family "am2" → compatible.
    if (a_family_level or b_family_level) and fam_a == fam_b and fam_a not in (
        "",
        "unknown",
    ):
        return False

    # Both specific (or both family-level): compatible IFF canonical
    # targets are identical. Different specific SKUs — even same family
    # — and ALL cross-family pairs are genuine conflicts.
    if a_canon != "unknown" and b_canon != "unknown":
        return a_canon != b_canon
    # At least one side did not canonicalise to a specific target and it
    # is NOT the same-family family-vs-specific case handled above →
    # treat as a conflict iff the families differ; same-family
    # unresolved-vs-unresolved keeps the strict "must be equal" posture.
    if fam_a != fam_b:
        return True
    # Two unresolvable same-family values (e.g. 'am2-foo' and 'am2-bar' —
    # neither known to _canonical_board_target) are treated as conflicting
    # because we cannot prove they describe the same board variant.  The
    # fail-closed MAC gate still positively guards hardware identity; this
    # only means the board_target field will also hard-block in that case.
    return a_raw != b_raw


def _inspect_am2_full_nand_backup(
    miner: Miner, artifact_dir: Path,
) -> tuple[bool, str]:
    """Verify the AM2 full-NAND safety artifact for persistent lab installs.

    The destructive AM2 target_sysupgrade route needs more than a
    baseline/rollback/restore identity chain: it also needs an exact-unit
    readback backup of the U-Boot env partition and both firmware slots.
    This verifier is intentionally narrow and fail-closed. It accepts only
    the manifest produced by :func:`capture_am2_full_nand_backup`, requires
    all required partitions to be present and OK, and checks identity when
    the manifest carries MAC/board data.
    """
    artifact_dir = Path(artifact_dir)
    full_nand_dir = (artifact_dir / "full_nand").resolve(strict=False)
    manifest_path = artifact_dir / AM2_FULL_NAND_MANIFEST
    if not manifest_path.is_file():
        return (
            False,
            "AM2 full-NAND backup evidence is missing. Run "
            "dcent backup prepare-am2-persistent-lab <ip> --artifact-dir <dir> "
            "before any persistent AM2 lab install.",
        )
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return False, "AM2 full-NAND backup manifest is unreadable."

    if data.get("schema_version") != 2:
        return False, "AM2 full-NAND backup manifest schema_version=2 is required."
    if data.get("kind") != "am2_full_nand_backup":
        return False, "AM2 full-NAND backup manifest has the wrong kind."
    if data.get("readback_verified") is not True:
        return False, "AM2 full-NAND backup readback verification is not true."
    if data.get("required_partitions_present") is not True:
        return (
            False,
            "AM2 full-NAND backup is missing mtd4/mtd7/mtd8 coverage.",
        )
    if data.get("full_inventory_present") is not True:
        return (
            False,
            "AM2 full-NAND backup is missing the expected mtd0-mtd9 inventory.",
        )
    if data.get("expected_partitions") != list(AM2_EXPECTED_FULL_NAND_DEVS):
        return False, "AM2 full-NAND backup expected_partitions mismatch."

    expected = _am2_identity(miner)
    miner_data = data.get("miner", data)
    if not isinstance(miner_data, dict):
        miner_data = {}
    manifest_mac = _normalize_mac(miner_data.get("mac"))
    expected_mac = _normalize_mac(expected.get("mac"))
    if not manifest_mac or not expected_mac or manifest_mac != expected_mac:
        return (
            False,
            "AM2 full-NAND backup identity is not positively confirmed by MAC.",
        )
    manifest_target = miner_data.get("board_target", "")
    if manifest_target and _board_targets_conflict(
        manifest_target, expected["board_target"]
    ):
        return (
            False,
            "AM2 full-NAND backup targets a different board type.",
        )

    partitions = data.get("partitions")
    if not isinstance(partitions, list):
        return False, "AM2 full-NAND backup manifest has no partition list."
    partition_devs = [
        str(part.get("dev", ""))
        for part in partitions
        if isinstance(part, dict)
    ]
    if len(partition_devs) != len(set(partition_devs)):
        return False, "AM2 full-NAND backup manifest has duplicate partition rows."
    by_dev = {
        str(p.get("dev", "")): p
        for p in partitions
        if isinstance(p, dict)
    }

    def _is_under(path: Path, root: Path) -> bool:
        try:
            path.relative_to(root)
            return True
        except ValueError:
            return False

    def _resolve_backup_file(part: dict) -> Path | None:
        raw_path = str(part.get("path", "")).strip()
        if not raw_path:
            return None
        raw = Path(raw_path)
        candidates = [raw] if raw.is_absolute() else [artifact_dir / raw, raw]
        for candidate in candidates:
            resolved = candidate.resolve(strict=False)
            if _is_under(resolved, full_nand_dir) and resolved.is_file():
                return resolved
        return None

    for dev in AM2_EXPECTED_FULL_NAND_DEVS:
        part = by_dev.get(dev)
        if not part:
            return False, f"AM2 full-NAND backup is missing {dev}."
        sha = str(part.get("sha256", ""))
        if part.get("ok") is not True or len(sha) != 64:
            return False, f"AM2 full-NAND backup partition {dev} is not verified."
        try:
            size_bytes = int(part.get("size_bytes", 0) or 0)
            declared_size = int(part.get("declared_size", 0) or 0)
            if size_bytes <= 0:
                return False, f"AM2 full-NAND backup partition {dev} is empty."
        except (TypeError, ValueError):
            return False, f"AM2 full-NAND backup partition {dev} has bad size."
        backup_file = _resolve_backup_file(part)
        if backup_file is None:
            return (
                False,
                f"AM2 full-NAND backup partition {dev} file is missing or "
                "outside full_nand.",
            )
        actual_size = backup_file.stat().st_size
        if actual_size != size_bytes:
            return (
                False,
                f"AM2 full-NAND backup partition {dev} size does not match "
                "the manifest.",
            )
        if declared_size > 0 and actual_size < declared_size:
            return (
                False,
                f"AM2 full-NAND backup partition {dev} is shorter than "
                "the declared MTD size.",
            )
        actual_sha = _sha256_file(backup_file)
        if actual_sha != sha:
            return (
                False,
                f"AM2 full-NAND backup partition {dev} SHA256 does not "
                "match the manifest.",
            )

    return (
        True,
        "Verified full-NAND backup covers the expected mtd0-mtd9 inventory, "
        "including U-Boot env (mtd4) and both firmware slots (mtd7/mtd8), "
        "for this exact miner.",
    )


def _inspect_am2_restore_action_proof(
    restore_data: dict,
    *,
    expected_package_sha256: str | None = None,
) -> tuple[bool, str]:
    """Require proof of a real AM2 write/restore action, not only snapshots."""

    proof = restore_data.get("restore_action_proof")
    if not isinstance(proof, dict):
        return (
            False,
            "AM2 restore manifest has no restore_action_proof; read-only "
            "snapshot comparison cannot unlock persistent NAND install.",
        )
    if proof.get("verified") is not True:
        reason = str(proof.get("reason", "")).strip()
        suffix = f" {reason}" if reason else ""
        return (
            False,
            "AM2 restore_action_proof is not verified; persistent NAND "
            f"install remains blocked.{suffix}",
        )
    if proof.get("action_class") != "am2_restore_round_trip":
        return (
            False,
            "AM2 restore_action_proof has the wrong action_class; expected "
            "am2_restore_round_trip.",
        )
    package_sha = str(proof.get("package_sha256", "")).strip().lower()
    if len(package_sha) != 64 or any(c not in "0123456789abcdef" for c in package_sha):
        return (
            False,
            "AM2 restore_action_proof is missing a valid package_sha256.",
        )
    expected_package_sha = (expected_package_sha256 or "").strip().lower()
    if expected_package_sha:
        if len(expected_package_sha) != 64 or any(
            c not in "0123456789abcdef" for c in expected_package_sha
        ):
            return (
                False,
                "AM2 restore_action_proof expected package SHA is invalid; "
                "persistent NAND install remains blocked.",
            )
        if package_sha != expected_package_sha:
            return (
                False,
                "AM2 restore_action_proof package_sha256 does not match "
                "the selected sysupgrade package; persistent NAND install "
                "remains blocked.",
            )
    if proof.get("readback_verified") is not True:
        return (
            False,
            "AM2 restore_action_proof did not verify written payload "
            "readback.",
        )
    if proof.get("env_restored") is not True:
        return (
            False,
            "AM2 restore_action_proof did not verify the boot selector was "
            "restored to baseline.",
        )
    post_action_restore = proof.get("post_action_restore_proof")
    if not isinstance(post_action_restore, dict):
        return (
            False,
            "AM2 restore_action_proof is missing a fresh post-action "
            "restore snapshot comparison.",
        )
    if post_action_restore.get("verified") is not True:
        mismatches = post_action_restore.get("mismatches")
        suffix = f" mismatches={mismatches!r}" if mismatches else ""
        return (
            False,
            "AM2 restore_action_proof did not verify the post-action "
            f"restore snapshot against baseline.{suffix}",
        )

    pre_action = proof.get("pre_action")
    post_restore = proof.get("post_restore")
    slot_transition = proof.get("slot_transition")
    if not isinstance(pre_action, dict) or not isinstance(post_restore, dict):
        return (
            False,
            "AM2 restore_action_proof is missing pre_action/post_restore "
            "state.",
        )
    if not isinstance(slot_transition, dict):
        return (
            False,
            "AM2 restore_action_proof is missing slot_transition state.",
        )

    pre_fw = str(pre_action.get("firmware", "")).strip()
    post_fw = str(post_restore.get("firmware", "")).strip()
    pre_first_boot = str(pre_action.get("first_boot", "")).strip()
    post_first_boot = str(post_restore.get("first_boot", "")).strip()
    from_fw = str(slot_transition.get("from_firmware", "")).strip()
    to_fw = str(slot_transition.get("to_firmware", "")).strip()
    if not pre_fw or not post_fw or not pre_first_boot or not post_first_boot or not from_fw or not to_fw:
        return (
            False,
            "AM2 restore_action_proof is missing required boot-selector fields.",
        )
    if from_fw == to_fw:
        return (
            False,
            "AM2 restore_action_proof does not show a slot transition.",
        )
    if pre_fw != from_fw or post_fw != pre_fw:
        return (
            False,
            "AM2 restore_action_proof does not prove restoration back to "
            "the baseline firmware slot.",
        )
    if post_first_boot != pre_first_boot:
        return (
            False,
            "AM2 restore_action_proof does not prove restoration back to "
            "the baseline first_boot value.",
        )

    return (
        True,
        "Verified AM2 restore action proof covers package SHA, slot "
        "transition, payload readback, boot-selector restoration, and a "
        "fresh post-action restore snapshot.",
    )


def inspect_am2_artifact_state(
    miner: Miner,
    artifact_dir: Path,
    *,
    expected_package_sha256: str | None = None,
) -> tuple[str, str]:
    """Classify AM2 evidence state for this miner and artifact directory."""
    artifact_dir = Path(artifact_dir)
    baseline_manifest = artifact_dir / "baseline_manifest.json"
    rollback_manifest = artifact_dir / "rollback_manifest.json"
    restore_manifest = artifact_dir / "restore_manifest.json"
    target_sysupgrade_manifest = artifact_dir / "target_sysupgrade_manifest.json"
    if not baseline_manifest.is_file() and not rollback_manifest.is_file():
        return "none", "No AM2 baseline or rollback evidence is present for this exact miner."

    expected = _am2_identity(miner)
    manifests = [
        p
        for p in (baseline_manifest, rollback_manifest, restore_manifest)
        if p.is_file()
    ]

    # ── MAC-primary identity match (Sweep-v3 follow-up, 2026-05-17) ──
    #
    # The MAC is the AUTHORITATIVE stable hardware identity; a DHCP
    # lease (miner_ip) is mutable and changes on a power outage. The
    # lab unit -> lab unit case is the SAME PHYSICAL UNIT (MAC
    # aa:bb:cc:dd:ee:ff) that DHCP re-leased — it must NOT be a
    # mismatch. We resolve a trustworthy chain MAC from the same-chain
    # evidence (read-only, no proof field touched, no artifact
    # rewrite) and compare it to the live unit's MAC.
    #
    #   * chain_mac resolvable AND == live mac (case/sep-insensitive):
    #       identity is POSITIVELY CONFIRMED. An IP difference is NO
    #       LONGER a mismatch (the physical unit is proven the same).
    #       board_target is still enforced. The restore_verified tier
    #       then proceeds exactly as if the IP had not changed.
    #   * chain_mac resolvable AND != live mac:
    #       a genuinely DIFFERENT physical unit -> hard "mismatch"
    #       (STRONGER than the old IP-only check).
    #   * chain_mac unresolvable (no chain artifact carries a MAC):
    #       identity cannot be confirmed by MAC -> CONSERVATIVE
    #       fallback to the EXISTING per-manifest IP/MAC/board_target
    #       loop, unchanged. Never auto-pass on unknown identity.
    #
    # This ONLY tolerates an IP change on a positively-MAC-confirmed
    # identical unit. It does not weaken rejection of a different unit
    # and changes nothing about the restore_proof / tier-ladder logic.
    chain_mac_raw = _resolve_am2_chain_mac(
        baseline_manifest,
        rollback_manifest,
        restore_manifest,
        target_sysupgrade_manifest,
    )
    chain_mac = _normalize_mac(chain_mac_raw)
    live_mac = _normalize_mac(expected.get("mac"))

    # ── Fail-CLOSED identity gate (2026-05-17 safety fix) ──────────────
    #
    # `identity_mac_confirmed` is the SINGLE authoritative predicate
    # that may UNLOCK a destructive persistent NAND flash. It is True
    # ONLY when a non-empty chain MAC equals a non-empty live MAC
    # (case/separator-insensitive via `_normalize_mac`). An empty,
    # unresolvable, or mismatched MAC on EITHER side leaves it False.
    #
    # Bug B (the lab unit fail-open): a hollow chain with `mac:""`,
    # `rollback_proof:null`/`match:true`, a trivially-matching DHCP IP
    # and the self-referential hardcoded `board_target` passed every
    # pre-existing check vacuously (`"" == ""`) and was promoted to
    # `restore_verified`. The two tiers below that unlock the flash now
    # HARD-REQUIRE `identity_mac_confirmed`; if it is False they cannot
    # be reached regardless of `match:true`/`rollback_proof.verified`,
    # and the unit falls through to the existing BLOCKED tiers with a
    # clear "identity not positively confirmed by MAC" reason. The
    # lower blocked tiers' existing semantics are unchanged — this only
    # adds a gate in front of the two UNLOCK tiers. Mirrors the
    # already-fail-closed `inspect_amlogic_artifact_state` posture.
    identity_mac_confirmed = bool(
        chain_mac and live_mac and chain_mac == live_mac
    )

    if chain_mac and live_mac:
        if chain_mac != live_mac:
            return (
                "mismatch",
                "AM2 artifact directory belongs to a different MAC address.",
            )
        # Identity POSITIVELY confirmed by MAC. The IP may legitimately
        # have changed (DHCP); tolerate it. Still reject a board_target
        # mismatch (different hardware class on the same chain would be
        # an artifact-integrity problem).
        for manifest_path in manifests:
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except Exception:
                return "mismatch", "AM2 artifact manifest is unreadable; ignoring it for safety."
            miner_data = data.get("miner", data)
            # Defense-in-depth (2026-05-18): a GENUINE older capture may
            # carry the honest family-level "am2" while the planner has
            # resolved the specific "am2-s19jpro-zynq" — that pair is
            # COMPATIBLE (MAC already positively gates identity here).
            # A genuinely conflicting target (different specific SKU, or
            # cross-family) is still a hard mismatch.
            if miner_data.get("board_target") and _board_targets_conflict(
                miner_data.get("board_target"), expected["board_target"]
            ):
                return "mismatch", "AM2 artifact directory targets a different board type."
        # fall through to the tier ladder (identity confirmed)
    else:
        # CONSERVATIVE fallback: MAC unresolvable on at least one side
        # → identity NOT positively confirmed by MAC. Apply the
        # original, unchanged per-manifest IP/MAC/board_target loop. A
        # diff-IP unit is still rejected here exactly as before, so the
        # restore_verified tier stays unreachable for an unconfirmed
        # unit whose IP differs.
        for manifest_path in manifests:
            try:
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except Exception:
                return "mismatch", "AM2 artifact manifest is unreadable; ignoring it for safety."
            miner_data = data.get("miner", data)
            if miner_data.get("miner_ip") and miner_data.get("miner_ip") != expected["miner_ip"]:
                return "mismatch", "AM2 artifact directory belongs to a different miner IP."
            if miner_data.get("mac") and expected["mac"] and miner_data.get("mac") != expected["mac"]:
                return "mismatch", "AM2 artifact directory belongs to a different MAC address."
            # Defense-in-depth (2026-05-18): same family-vs-specific
            # compatibility as the MAC-confirmed branch. This path is
            # ALREADY the conservative one (a diff-IP / diff-MAC unit is
            # rejected above), so tolerating an honest family-level
            # board value here does NOT weaken identity rejection — a
            # genuinely conflicting specific/cross-family target is
            # still a hard mismatch.
            if miner_data.get("board_target") and _board_targets_conflict(
                miner_data.get("board_target"), expected["board_target"]
            ):
                return "mismatch", "AM2 artifact directory targets a different board type."

    # F-1 (Sweep-v3 PR-078): genuine am2 `restore_verified` terminal state.
    # Mirrors `inspect_amlogic_artifact_state`'s `restore_manifest.json` +
    # `match: true` convention exactly, so the same restore tooling that
    # emits the Amlogic restore proof can emit the am2 one. STRICTLY the
    # strongest tier: requires the full round-trip chain — baseline AND
    # rollback BOTH present (already identity-matched in the loop above) AND
    # an identity-matched `restore_manifest.json` with `match: true`. If any
    # element is absent it falls through to the existing
    # persistent-install-blocked tiers (fail-closed; NO existing return value
    # changes). The restore_manifest is the operator/hardware-gated artifact
    # produced by a verified sysupgrade round-trip, exactly as in the Amlogic
    # precedent — only this promotion *logic* is code-closable here.
    # Reason fragment appended to a degraded tier when the full
    # round-trip / rollback proof IS present but identity could not be
    # positively confirmed by MAC — so an operator reading the state
    # understands WHY the flash did not unlock (it is the gate, not the
    # proof, that is missing).
    _ident_block_reason = (
        " Persistent install remains BLOCKED: artifact-chain identity "
        "is not positively confirmed by MAC (a non-empty chain MAC must "
        "equal the non-empty live MAC). The destructive persistent NAND "
        "flash cannot be unlocked on unconfirmable hardware identity."
    )

    if (
        baseline_manifest.is_file()
        and rollback_manifest.is_file()
        and restore_manifest.is_file()
    ):
        try:
            restore_data = json.loads(restore_manifest.read_text(encoding="utf-8"))
        except Exception:
            return "mismatch", "AM2 restore manifest is unreadable; ignoring it for safety."
        if restore_data.get("match") is True:
            action_ok, action_reason = _inspect_am2_restore_action_proof(
                restore_data,
                expected_package_sha256=expected_package_sha256,
            )
            if not action_ok:
                return (
                    "baseline_and_rollback_unverified",
                    "Baseline, rollback and restore manifests are present "
                    "and the restore snapshot matches baseline, but the "
                    "persistent lab restore-action gate is not closed. "
                    f"{action_reason}",
                )
            # UNLOCK TIER — gated fail-closed on positively-confirmed
            # MAC identity. `match:true` alone is NOT sufficient (Bug B).
            if identity_mac_confirmed:
                backup_ok, backup_reason = _inspect_am2_full_nand_backup(
                    miner, artifact_dir
                )
                if not backup_ok:
                    return (
                        "baseline_and_rollback_unverified",
                        "Baseline, rollback and restore manifests are "
                        "present and identity is MAC-confirmed, but the "
                        "persistent lab full-NAND backup gate is not "
                        f"closed. {backup_reason}",
                    )
                return (
                    "restore_verified",
                    "A verified am2 sysupgrade round-trip restore path exists "
                    "for this exact miner (identity positively confirmed by "
                    "MAC), and the full-NAND backup/readback manifest covers "
                    "mtd4 plus both firmware slots. Persistent "
                    "(target_sysupgrade) dual-slot persistent lab install is unlocked.",
                )
            # Restore proof present but identity unconfirmable → degrade
            # to the strongest BLOCKED tier the lower evidence supports,
            # with an explicit identity reason. Never restore_verified.
            try:
                rollback_data = json.loads(rollback_manifest.read_text(encoding="utf-8"))
                rollback_proof = rollback_data.get("rollback_proof") or {}
            except Exception:
                return "mismatch", "AM2 rollback manifest is unreadable; ignoring it for safety."
            if rollback_proof.get("verified") is True:
                return (
                    "baseline_and_rollback_unverified",
                    "Baseline, rollback and restore manifests are present and "
                    "the restore proof matches, but the unit was NOT promoted."
                    + _ident_block_reason,
                )
            return (
                "baseline_and_rollback_unverified",
                "Baseline and restore manifests are present but rollback "
                "proof is missing or failed verification, and identity is "
                "not positively confirmed by MAC."
                + _ident_block_reason,
            )

    if baseline_manifest.is_file() and rollback_manifest.is_file():
        try:
            rollback_data = json.loads(rollback_manifest.read_text(encoding="utf-8"))
            rollback_proof = rollback_data.get("rollback_proof") or {}
            if rollback_proof.get("verified") is True:
                # UNLOCK TIER — gated fail-closed on confirmed MAC.
                if identity_mac_confirmed:
                    return "baseline_and_rollback_verified", "Baseline and rollback evidence are present and rollback proof is verified for this exact miner (identity positively confirmed by MAC). This unlocks the next SD/recovery lab pass only."
                return (
                    "baseline_and_rollback_unverified",
                    "Baseline and rollback manifests are present and the "
                    "rollback proof is verified, but the unit was NOT "
                    "promoted." + _ident_block_reason,
                )
            return "baseline_and_rollback_unverified", "Baseline and rollback manifests are present, but rollback proof is missing or failed verification. Persistent install remains blocked."
        except Exception:
            return "mismatch", "AM2 rollback manifest is unreadable; ignoring it for safety."
    if baseline_manifest.is_file():
        return "baseline_only", "Baseline evidence exists for this exact miner. Rollback evidence is not present here. Persistent install remains blocked."
    return "rollback_only", "Rollback evidence exists for this exact miner. Baseline evidence is not present here. Persistent install remains blocked."


def _parse_am2_fw_env(output: str | None) -> dict | None:
    """Parse a CRC-valid fw_printenv boot-selector snapshot."""

    if not output:
        return None
    for sig in _FW_PRINTENV_BAD_ENV_SIGNATURES:
        if sig in output:
            return None
    fw_m = re.search(r"^firmware=([0-9]+)\s*$", output, re.MULTILINE)
    stage_m = re.search(r"^upgrade_stage=([0-9]+)\s*$", output, re.MULTILINE)
    first_boot_m = re.search(r"^first_boot=([^\s]+)\s*$", output, re.MULTILINE)
    if fw_m is None or stage_m is None or first_boot_m is None:
        return None
    return {
        "firmware": fw_m.group(1),
        "upgrade_stage": stage_m.group(1),
        "first_boot": first_boot_m.group(1),
        "raw": output,
    }


async def _read_am2_fw_env(txp: "_ResolvedWriteTransport") -> dict | None:
    return _parse_am2_fw_env(
        await txp.command("fw_printenv firmware upgrade_stage first_boot 2>&1", 30.0)
    )


async def _restore_am2_fw_env(
    txp: "_ResolvedWriteTransport", pre_action: dict,
) -> dict | None:
    firmware = str(pre_action.get("firmware", "")).strip()
    upgrade_stage = str(pre_action.get("upgrade_stage", "")).strip()
    first_boot = str(pre_action.get("first_boot", "")).strip()
    if (
        not firmware.isdigit()
        or not upgrade_stage.isdigit()
        or not first_boot
        or any(ch.isspace() for ch in first_boot)
    ):
        return None
    out = await txp.command(
        "fw_setenv firmware {fw} && "
        "fw_setenv upgrade_stage {stage} && "
        "fw_setenv first_boot {first_boot} && "
        "fw_printenv firmware upgrade_stage first_boot 2>&1".format(
            fw=firmware,
            stage=upgrade_stage,
            first_boot=first_boot,
        ),
        45.0,
    )
    return _parse_am2_fw_env(out)


def _write_am2_restore_action_proof(
    artifact_dir: Path,
    proof: dict,
) -> Path:
    artifact_dir = Path(artifact_dir)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    restore_manifest = artifact_dir / "restore_manifest.json"
    data: dict = {}
    if restore_manifest.is_file():
        try:
            loaded = json.loads(restore_manifest.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
    data["restore_action_proof"] = proof
    restore_manifest.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return restore_manifest


def _apply_am2_snapshot_identity_to_miner(miner: Miner, snapshot: str) -> None:
    mac_match = re.search(r"(?m)^MAC=([0-9A-Fa-f:.\-]+)\s*$", snapshot)
    if mac_match and not (miner.mac or "").strip():
        candidate = mac_match.group(1).strip()
        if candidate and _normalize_mac(candidate) not in ("", "000000000000"):
            miner.mac = candidate

    board_target = _validated_on_device_board_target(snapshot)
    if board_target:
        platform = getattr(miner, "platform", None)
        if platform is not None:
            existing = (getattr(platform, "board_target", "") or "").lower()
            if existing in ("", "unknown"):
                platform.board_target = board_target


def _am2_lab_snapshot_cmd() -> str:
    return (
        "echo '=== identity ==='; "
        "uname -a; "
        "echo MAC=$(cat /sys/class/net/eth0/address 2>/dev/null || true); "
        "echo DCENTOS_DISK_BOARD_TARGET=$(cat /etc/dcentos/board_target 2>/dev/null | head -1 | tr -d '[:space:]'); "
        "echo '=== boot ==='; "
        "fw_printenv firmware 2>/dev/null | sed 's/^/FW_FIRMWARE=/' || true; "
        "fw_printenv upgrade_stage 2>/dev/null | sed 's/^/FW_UPGRADE_STAGE=/' || true; "
        "fw_printenv first_boot 2>/dev/null | sed 's/^/FW_FIRST_BOOT=/' || true; "
        "echo CMDLINE=$(cat /proc/cmdline); "
        "echo '=== storage ==='; "
        "echo MTD_BEGIN; cat /proc/mtd; echo MTD_END; "
        "echo '=== versions ==='; "
        "echo KERNEL=$(uname -r); "
        "echo BOS_VERSION=$(cat /etc/bos_version 2>/dev/null || true); "
        "echo DCENTOS_VERSION=$(cat /etc/dcentos-version 2>/dev/null || true); "
        "echo CONF_MINER_TYPE=$(cat /config/CONF_MINER_TYPE 2>/dev/null || true); "
        "echo CONF_HARDWARE_ID=$(cat /config/CONF_HARDWARE_ID 2>/dev/null || true); "
        "echo '=== logs ==='; "
        "grep -E 'dsPIC|temperature|Share ACCEPTED|ERROR|WARN' /tmp/dcentrald.log 2>/dev/null | tail -100 || true"
    )


async def _capture_am2_post_action_restore_proof(
    miner: Miner,
    artifact_dir: Path,
    txp: "_ResolvedWriteTransport",
) -> dict:
    baseline_manifest_path = Path(artifact_dir) / "baseline_manifest.json"
    if not baseline_manifest_path.is_file():
        return {
            "baseline_manifest": str(baseline_manifest_path),
            "verified": False,
            "checked_fields": [],
            "mismatches": ["baseline_manifest_missing"],
        }
    try:
        baseline_manifest = json.loads(
            baseline_manifest_path.read_text(encoding="utf-8")
        )
        baseline_normalized = baseline_manifest.get("normalized", {})
        if not isinstance(baseline_normalized, dict) or not baseline_normalized:
            return {
                "baseline_manifest": str(baseline_manifest_path),
                "verified": False,
                "checked_fields": [],
                "mismatches": ["baseline_normalized_missing"],
            }
    except Exception:
        return {
            "baseline_manifest": str(baseline_manifest_path),
            "verified": False,
            "checked_fields": [],
            "mismatches": ["baseline_manifest_unreadable"],
        }

    snapshot = await txp.command(_am2_lab_snapshot_cmd(), 30.0)
    if not snapshot:
        return {
            "baseline_manifest": str(baseline_manifest_path),
            "verified": False,
            "checked_fields": [],
            "mismatches": ["post_action_snapshot_missing"],
        }

    artifact_dir = Path(artifact_dir)
    snapshot_path = artifact_dir / "post_action_restore_ssh_snapshot.txt"
    snapshot_path.write_text(snapshot, encoding="utf-8")
    _apply_am2_snapshot_identity_to_miner(miner, snapshot)

    api_status = await http_get_json(f"http://{miner.ip}:8080/api/status", timeout=5.0)
    api_system_info = await http_get_json(
        f"http://{miner.ip}:8080/api/system/info", timeout=5.0
    )
    api_status_path = None
    api_system_info_path = None
    if api_status is not None:
        api_status_path = artifact_dir / "post_action_restore_api_status.json"
        api_status_path.write_text(json.dumps(api_status, indent=2), encoding="utf-8")
    if api_system_info is not None:
        api_system_info_path = artifact_dir / "post_action_restore_api_system_info.json"
        api_system_info_path.write_text(
            json.dumps(api_system_info, indent=2), encoding="utf-8"
        )

    normalized = _normalize_am2_snapshot(miner, snapshot, api_status, api_system_info)
    proof = {
        "baseline_manifest": str(baseline_manifest_path),
        **_compare_am2_snapshots(baseline_normalized, normalized),
        "ssh_snapshot_path": str(snapshot_path),
        "api_status_path": str(api_status_path) if api_status_path else None,
        "api_system_info_path": (
            str(api_system_info_path) if api_system_info_path else None
        ),
    }
    normalized_path = artifact_dir / "post_action_restore_normalized.json"
    normalized_path.write_text(json.dumps(normalized, indent=2), encoding="utf-8")
    proof["normalized_path"] = str(normalized_path)
    return proof


async def _resolve_restore_action_transport(
    miner: Miner,
    password: str | None,
) -> "_ResolvedWriteTransport" | None:
    txp = _ResolvedWriteTransport(miner, "root", password or "", password)
    await txp.resolve()
    if txp.mode is None:
        auth = await _resolve_ssh_auth(miner, password)
        if not auth:
            txp.close()
            return None
        txp.user, txp.pwd = auth
    return txp


def am2_target_sysupgrade_miner_error(miner: Miner) -> str:
    source = getattr(
        miner.firmware,
        "value",
        str(miner.firmware),
    ).strip().lower()
    if source != "dcentos":
        return (
            "AM2 restore-action requires source_firmware=dcentos; "
            "vendor-source first install remains an evidence gap."
        )

    platform = getattr(miner, "platform", None)
    family = str(
        getattr(platform, "board_family", "") or ""
    ).strip().lower()
    target = _am2_board_target_for_miner(miner)
    target_allowed = (
        target == "am2-s19pro"
        or target.startswith("am2-s19j")
    )
    if family != "am2" or not target_allowed:
        return (
            "AM2 restore-action requires a positively identified AM2 "
            "S19 Pro/S19j Pro Xilinx target; "
            f"observed board_family={family or 'unknown'} "
            f"board_target={target or 'unknown'}."
        )
    return ""


async def capture_am2_restore_action_proof(
    miner: Miner,
    artifact_dir: Path,
    image_path: Path,
    password: str | None = None,
    *,
    allow_unsigned_lab: bool = False,
) -> dict | None:
    """Produce the AM2 restore-action proof consumed by restore_verified.

    This is a guarded live-action producer: it runs the existing target
    sysupgrade writer, requires that writer's success sentinel/readback gate,
    then restores the boot selector to the pre-action state and writes the
    proof into ``restore_manifest.json``. It does not reboot or claim
    post-boot health; the witnessed capstone remains separate.
    """

    artifact_dir = Path(artifact_dir)
    image_path = Path(image_path)
    if not image_path.is_file():
        raise FileNotFoundError(image_path)
    package_sha = hashlib.sha256(image_path.read_bytes()).hexdigest()

    restore_manifest = artifact_dir / "restore_manifest.json"
    if not restore_manifest.is_file():
        proof = {
            "verified": False,
            "reason": "restore_manifest.json is missing; capture restore-verify first.",
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }
    try:
        restore_data = json.loads(restore_manifest.read_text(encoding="utf-8"))
    except Exception:
        proof = {
            "verified": False,
            "reason": "restore_manifest.json is unreadable; refusing action proof.",
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }
    if not isinstance(restore_data, dict) or restore_data.get("match") is not True:
        proof = {
            "verified": False,
            "reason": "restore snapshot is not match:true; refusing action proof.",
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }

    target_error = am2_target_sysupgrade_miner_error(miner)
    if target_error:
        proof = {
            "verified": False,
            "reason": target_error,
            "package_sha256": package_sha,
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }

    backup_ok, backup_reason = _inspect_am2_full_nand_backup(
        miner, artifact_dir
    )
    if not backup_ok:
        proof = {
            "verified": False,
            "reason": (
                "full-NAND backup gate is not closed; "
                f"{backup_reason}"
            ),
            "package_sha256": package_sha,
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }

    txp = await _resolve_restore_action_transport(miner, password)
    if txp is None:
        proof = {
            "verified": False,
            "reason": "could not resolve SSH transport for AM2 restore-action proof.",
            "package_sha256": package_sha,
        }
        _write_am2_restore_action_proof(artifact_dir, proof)
        return {
            "artifact_dir": str(artifact_dir),
            "manifest_path": str(restore_manifest),
            "restore_action_proof": proof,
            "verified": False,
        }

    writer_result: dict | None = None
    pre_action: dict | None = None
    post_write: dict | None = None
    post_restore: dict | None = None
    post_action_restore_proof: dict | None = None
    reason = ""
    try:
        pre_action = await _read_am2_fw_env(txp)
        if pre_action is None:
            reason = "could not read CRC-valid pre-action firmware/upgrade_stage/first_boot."
        else:
            writer_result = await write_target_sysupgrade(
                miner,
                image_path,
                artifact_dir,
                password=password,
                reboot_wait_s=0.0,
                verify_polls=1,
                verify_poll_interval_s=0.0,
                allow_unsigned_lab=allow_unsigned_lab,
            )
            if not writer_result or writer_result.get("nohup_kicked") is not True:
                reason = (
                    "target sysupgrade writer did not prove a successful "
                    "inactive-slot write/readback/env flip."
                )
            else:
                post_write = await _read_am2_fw_env(txp)
                if post_write is None:
                    reason = "could not read post-write firmware/upgrade_stage/first_boot."
                else:
                    post_restore = await _restore_am2_fw_env(txp, pre_action)
                    if post_restore is None:
                        reason = "could not restore or verify pre-action firmware/upgrade_stage/first_boot."
                    else:
                        post_action_restore_proof = (
                            await _capture_am2_post_action_restore_proof(
                                miner, artifact_dir, txp,
                            )
                        )
                        if post_action_restore_proof.get("verified") is not True:
                            reason = (
                                "post-action restore snapshot did not match "
                                "the baseline manifest."
                            )
    finally:
        txp.close()

    if (
        pre_action
        and post_write
        and post_restore
        and post_action_restore_proof
        and writer_result
    ):
        from_fw = str(pre_action.get("firmware", "")).strip()
        to_fw = str(post_write.get("firmware", "")).strip()
        restored_fw = str(post_restore.get("firmware", "")).strip()
        restored_stage = str(post_restore.get("upgrade_stage", "")).strip()
        restored_first_boot = str(post_restore.get("first_boot", "")).strip()
        pre_stage = str(pre_action.get("upgrade_stage", "")).strip()
        pre_first_boot = str(pre_action.get("first_boot", "")).strip()
        verified = (
            bool(writer_result.get("nohup_kicked"))
            and from_fw
            and to_fw
            and from_fw != to_fw
            and restored_fw == from_fw
            and restored_stage == pre_stage
            and restored_first_boot == pre_first_boot
            and post_action_restore_proof.get("verified") is True
        )
        if not verified and not reason:
            reason = (
                "restore-action proof did not show a slot transition "
                "and restoration to the pre-action boot selector."
            )
    else:
        verified = False
        if not reason:
            reason = "restore-action proof did not satisfy required fields."

    proof = {
        "verified": bool(verified),
        "action_class": "am2_restore_round_trip",
        "package_sha256": package_sha,
        "readback_verified": bool(writer_result and writer_result.get("nohup_kicked")),
        "env_restored": bool(
            pre_action
            and post_restore
            and str(post_restore.get("firmware", "")).strip()
            == str(pre_action.get("firmware", "")).strip()
            and str(post_restore.get("upgrade_stage", "")).strip()
            == str(pre_action.get("upgrade_stage", "")).strip()
            and str(post_restore.get("first_boot", "")).strip()
            == str(pre_action.get("first_boot", "")).strip()
        ),
        "pre_action": {
            "firmware": str((pre_action or {}).get("firmware", "")),
            "upgrade_stage": str((pre_action or {}).get("upgrade_stage", "")),
            "first_boot": str((pre_action or {}).get("first_boot", "")),
        },
        "slot_transition": {
            "from_firmware": str((pre_action or {}).get("firmware", "")),
            "to_firmware": str((post_write or {}).get("firmware", "")),
            "upgrade_stage_after_write": str((post_write or {}).get("upgrade_stage", "")),
            "first_boot_after_write": str((post_write or {}).get("first_boot", "")),
        },
        "post_restore": {
            "firmware": str((post_restore or {}).get("firmware", "")),
            "upgrade_stage": str((post_restore or {}).get("upgrade_stage", "")),
            "first_boot": str((post_restore or {}).get("first_boot", "")),
        },
        "post_action_restore_proof": post_action_restore_proof or {
            "verified": False,
            "checked_fields": [],
            "mismatches": ["post_action_restore_proof_missing"],
        },
        "target_sysupgrade_manifest": (
            str(writer_result.get("manifest_path", ""))
            if isinstance(writer_result, dict)
            else ""
        ),
        "reason": "" if verified else reason,
        "captured_at": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = _write_am2_restore_action_proof(artifact_dir, proof)
    return {
        "artifact_dir": str(artifact_dir),
        "manifest_path": str(manifest_path),
        "target_sysupgrade_manifest": proof["target_sysupgrade_manifest"],
        "restore_action_proof": proof,
        "verified": bool(proof["verified"]),
    }


async def _resolve_ssh_auth(
    miner: Miner,
    password: str | None = None,
) -> tuple[str, str] | None:
    """Resolve working SSH credentials for a miner."""
    if not miner.has_ssh:
        return None

    creds = get_credentials(miner.firmware, password=password)
    for user, pwd in creds:
        result = await ssh_command(miner.ip, user, pwd, "echo OK", timeout=5.0)
        if result and "OK" in result:
            return user, pwd
    return None


async def backup_nand_partition(
    miner: Miner,
    mtd_device: str,
    output_path: Path,
    password: str | None = None,
) -> bool:
    """Dump a single MTD partition from a miner via SSH.

    Streams a read-only MTD dump directly over SSH as base64. This avoids
    staging large partitions in the miner's often-small /tmp tmpfs.

    Args:
        miner: Target miner
        mtd_device: MTD device path (e.g., "/dev/mtd0", "/dev/mtd1")
        output_path: Local path to save the dump
        password: SSH password override
    """
    if not miner.has_ssh:
        return False

    if not _MTD_DEVICE_RE.match(mtd_device):
        log.warning(f"{miner.ip}: Refusing unsafe MTD device path: {mtd_device}")
        return False

    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        log.warning(f"{miner.ip}: SSH auth failed")
        return False
    user, pwd = auth

    mtd_name = mtd_device.rsplit("/", 1)[-1]
    remote_err = f"/tmp/dcent_backup_{mtd_name}.err"
    dump_cmd = (
        f"dd if={mtd_device} bs=131072 2>{remote_err} | base64"
    )
    log.info(f"{miner.ip}: Streaming {mtd_device}...")
    b64_data = await ssh_command(miner.ip, user, pwd, dump_cmd, timeout=300.0)
    if not b64_data:
        log.warning(f"{miner.ip}: Failed to read dump")
        await ssh_command(miner.ip, user, pwd, f"rm -f {remote_err}")
        return False

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = re.sub(r"\s+", "", b64_data)
        raw = base64.b64decode(encoded, validate=True)
        output_path.write_bytes(raw)
        log.info(f"{miner.ip}: Saved {len(raw)} bytes to {output_path}")
    except Exception as e:
        log.warning(f"{miner.ip}: Base64 decode failed: {e}")
        await ssh_command(miner.ip, user, pwd, f"rm -f {remote_err}")
        return False

    dd_status = await ssh_command(
        miner.ip,
        user,
        pwd,
        f"cat {remote_err} 2>/dev/null; rm -f {remote_err}",
        timeout=5.0,
    )
    if dd_status:
        log.debug(f"{miner.ip}: {mtd_device} dd status: {dd_status.strip()}")
    return True


async def list_mtd_partitions(
    miner: Miner,
    password: str | None = None,
) -> list[dict]:
    """List MTD partitions on a miner.

    Returns list of dicts with: dev, name, size, erasesize
    """
    if not miner.has_ssh:
        return []

    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return []
    user, pwd = auth

    output = await ssh_command(miner.ip, user, pwd, "cat /proc/mtd", timeout=5.0)
    if not output:
        return []

    partitions = []
    for line in output.strip().split("\n"):
        if line.startswith("mtd"):
            # Format: mtd0: 02000000 00020000 "BOOT.bin-env-dts-kernel"
            parts = line.split(":")
            dev = parts[0].strip()
            rest = parts[1].strip().split()
            if len(rest) >= 3:
                size_hex = rest[0]
                erase_hex = rest[1]
                name = " ".join(rest[2:]).strip('"')
                partitions.append({
                    "dev": f"/dev/{dev}",
                    "name": name,
                    "size": int(size_hex, 16),
                    "erasesize": int(erase_hex, 16),
                })

    return partitions


async def capture_am2_full_nand_backup(
    miner: Miner,
    artifact_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Capture and verify the AM2 full-NAND persistent-lab recovery artifact.

    This is read-only on the miner: it enumerates ``/proc/mtd`` and dumps
    each MTD partition to local disk via :func:`backup_nand_partition`. The
    manifest is the persistent-install gate consumed by
    :func:`inspect_am2_artifact_state`; it must cover the expected mtd0-mtd9
    inventory, including mtd4 (U-Boot env) plus mtd7/mtd8 (dual firmware
    slots).
    """
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    artifact_dir = Path(artifact_dir)
    backup_dir = artifact_dir / "full_nand"
    backup_dir.mkdir(parents=True, exist_ok=True)

    identity_cmd = (
        "echo MAC=$(cat /sys/class/net/eth0/address 2>/dev/null || true); "
        "echo DCENTOS_DISK_BOARD_TARGET=$(cat /etc/dcentos/board_target "
        "2>/dev/null | head -1 | tr -d '[:space:]'); "
        "cat /proc/mtd"
    )
    identity_snapshot = await ssh_command(
        miner.ip, user, pwd, identity_cmd, timeout=30.0
    )
    if identity_snapshot:
        (artifact_dir / "am2_full_nand_identity.txt").write_text(
            identity_snapshot, encoding="utf-8"
        )
        snap_mac = re.search(
            r"(?m)^MAC=([0-9A-Fa-f:.\-]+)\s*$", identity_snapshot
        )
        if snap_mac and not (miner.mac or "").strip():
            candidate = snap_mac.group(1).strip()
            if candidate and _normalize_mac(candidate) not in (
                "",
                "000000000000",
            ):
                miner.mac = candidate
        snap_target = _validated_on_device_board_target(identity_snapshot)
        if snap_target:
            platform = getattr(miner, "platform", None)
            if platform is not None:
                current = (getattr(platform, "board_target", "") or "").lower()
                if current in ("", "unknown"):
                    platform.board_target = snap_target

    mtds = await list_mtd_partitions(miner, password=password)
    if not mtds:
        return None

    partitions: list[dict] = []
    for entry in mtds:
        dev = str(entry.get("dev", ""))
        name = str(entry.get("name", dev.rsplit("/", 1)[-1] or "mtd"))
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")
        if not safe_name:
            safe_name = dev.rsplit("/", 1)[-1]
        out_path = backup_dir / f"{safe_name}.bin"
        ok = await backup_nand_partition(
            miner, dev, out_path, password=password
        )
        exists = out_path.is_file()
        size = out_path.stat().st_size if exists else 0
        sha = _sha256_file(out_path) if exists else ""
        declared_size = int(entry.get("size", 0) or 0)
        size_ok = size > 0 and (declared_size <= 0 or size >= declared_size)
        shortfall = max(0, declared_size - size) if declared_size > 0 else 0
        partitions.append({
            "dev": dev,
            "name": name,
            "path": str(out_path),
            "declared_size": declared_size,
            "erasesize": int(entry.get("erasesize", 0) or 0),
            "size_bytes": size,
            "read_method": "ssh_dd_stream_base64",
            "size_policy": "size_must_match_or_exceed_proc_mtd_declared_size",
            "shortfall_bytes": shortfall,
            "sha256": sha,
            "ok": bool(ok and exists and size_ok and len(sha) == 64),
        })

    by_dev = {p["dev"]: p for p in partitions}
    required_present = all(
        by_dev.get(dev, {}).get("ok") is True
        for dev in AM2_REQUIRED_FULL_NAND_DEVS
    )
    full_inventory_present = all(
        by_dev.get(dev, {}).get("ok") is True
        for dev in AM2_EXPECTED_FULL_NAND_DEVS
    )
    all_ok = bool(partitions) and all(p.get("ok") is True for p in partitions)
    aggregate = hashlib.sha256()
    for part in sorted(partitions, key=lambda p: str(p.get("dev", ""))):
        aggregate.update(str(part.get("dev", "")).encode("utf-8"))
        aggregate.update(b":")
        aggregate.update(str(part.get("sha256", "")).encode("ascii", "ignore"))
        aggregate.update(b"\n")

    manifest = {
        "schema_version": 2,
        "kind": "am2_full_nand_backup",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "miner": _am2_identity(miner),
        "required_partitions": list(AM2_REQUIRED_FULL_NAND_DEVS),
        "required_partitions_present": required_present,
        "expected_partitions": list(AM2_EXPECTED_FULL_NAND_DEVS),
        "full_inventory_present": full_inventory_present,
        "readback_verified": bool(
            all_ok and required_present and full_inventory_present
        ),
        "partitions": partitions,
        "total_size_bytes": sum(int(p.get("size_bytes", 0) or 0) for p in partitions),
        "total_sha256": aggregate.hexdigest(),
    }
    manifest_path = artifact_dir / AM2_FULL_NAND_MANIFEST
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "artifact_dir": str(artifact_dir),
        "backup_dir": str(backup_dir),
        "manifest_path": str(manifest_path),
        "readback_verified": manifest["readback_verified"],
        "required_partitions_present": required_present,
        "full_inventory_present": full_inventory_present,
        "partitions": partitions,
    }


async def backup_full_config(
    miner: Miner,
    output_dir: Path,
    password: str | None = None,
) -> bool:
    """Create a full config backup as a tar.gz archive on the miner, then download."""
    if not miner.has_ssh:
        return False

    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return False
    user, pwd = auth

    # Create tar of effective config directories (including DCENT_OS /data and /etc paths)
    tar_cmd = (
        "tar czf /tmp/dcent_config_backup.tar.gz "
        "/data/dcentrald.toml /data/network/ /etc/dcentrald.toml /etc/dcentos/ "
        "/config/ /etc/hostname /etc/network/ "
        "/etc/bosminer.toml /etc/dcentos-version "
        "/etc/bos_version /etc/default/dropbear "
        "2>/dev/null; echo DONE"
    )
    result = await ssh_command(miner.ip, user, pwd, tar_cmd, timeout=30.0)
    if not result or "DONE" not in result:
        return False

    # Download via base64
    b64_data = await ssh_command(
        miner.ip, user, pwd,
        "cat /tmp/dcent_config_backup.tar.gz | base64",
        timeout=30.0,
    )
    if not b64_data:
        return False

    import base64
    import io
    import tarfile
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        raw = base64.b64decode(b64_data.strip())
        member_hashes: dict[str, str] = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                body = extracted.read()
                if body:
                    norm_name = member.name.lstrip("./")
                    member_hashes[norm_name] = hashlib.sha256(body).hexdigest()
        if not member_hashes:
            log.warning(f"{miner.ip}: Downloaded config backup archive contained no regular files")
            return False
        if miner.firmware == FirmwareType.DCENTOS and not (
            "data/dcentrald.toml" in member_hashes or "etc/dcentrald.toml" in member_hashes
        ):
            log.warning(f"{miner.ip}: DCENT_OS config backup archive missing effective dcentrald.toml")
            return False
        out_file = output_dir / f"config_backup_{miner.ip.replace('.', '_')}.tar.gz"
        out_file.write_bytes(raw)
        receipt = {
            "ip": miner.ip,
            "firmware": miner.firmware.value,
            "archive_path": str(out_file),
            "archive_sha256": hashlib.sha256(raw).hexdigest(),
            "size_bytes": len(raw),
            "member_sha256": member_hashes,
            "verified": True,
        }
        Path(str(out_file) + ".receipt.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        log.info(f"{miner.ip}: Config backup saved to {out_file} ({len(raw)} bytes, {len(member_hashes)} files)")
    except Exception as e:
        log.warning(f"{miner.ip}: Backup download failed: {e}")
        return False

    # Clean up
    await ssh_command(miner.ip, user, pwd, "rm -f /tmp/dcent_config_backup.tar.gz")
    return True


async def probe_amlogic_rootfs_window(
    miner: Miner,
    output_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Capture basic Amlogic rootfs-window probe information."""
    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    probe_cmd = (
        "echo '=== identity ==='; "
        "uname -a; "
        "cat /proc/device-tree/model 2>/dev/null || true; "
        "cat /etc/bos_version 2>/dev/null || true; "
        "echo '=== storage ==='; "
        "cat /proc/mtd; "
        "for d in /sys/class/mtd/mtd[0-9]*; do "
        "[ -d \"$d\" ] || continue; "
        "dcent_mtd_index=${d##*/}; dcent_mtd_index=${dcent_mtd_index#mtd}; "
        "case \"$dcent_mtd_index\" in ''|*[!0-9]*) continue;; esac; "
        "for f in \"$d\"/name \"$d\"/type \"$d\"/size \"$d\"/erasesize "
        "\"$d\"/writesize \"$d\"/oobsize \"$d\"/offset "
        "\"$d\"/ecc_strength \"$d\"/ecc_step_size "
        "\"$d\"/device/name \"$d\"/device/manufacturer \"$d\"/device/model "
        "\"$d\"/device/id \"$d\"/device/modalias; do "
        "[ -r \"$f\" ] || continue; "
        "dcent_mtd_value=$(cat \"$f\" 2>/dev/null) || continue; "
        "printf '%s=%s\\n' \"$f\" \"$dcent_mtd_value\"; done; done; "
        "echo '=== nand identification ==='; "
        "dmesg 2>/dev/null | grep -Ei 'nand|mtd|winbond|W29N01HV|ecc' | tail -100 || true; "
        "echo '=== runtime ==='; "
        "grep -E 'PSU|temperature|Share ACCEPTED|ERROR|WARN' /tmp/dcentrald.log 2>/dev/null | tail -100 || true"
    )
    probe_text = await ssh_command(miner.ip, user, pwd, probe_cmd, timeout=30.0)
    if not probe_text:
        return None

    output_dir.mkdir(parents=True, exist_ok=True)
    probe_path = output_dir / "probe.txt"
    probe_path.write_text(probe_text, encoding="utf-8")
    return {"probe_path": str(probe_path)}


async def capture_am2_lab_evidence(
    miner: Miner,
    artifact_dir: Path,
    password: str | None = None,
    phase: str = "baseline",
) -> dict | None:
    """Capture AM2 lab evidence natively via toolbox transports."""
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    artifact_dir.mkdir(parents=True, exist_ok=True)
    snapshot_cmd = (
        "echo '=== identity ==='; "
        "uname -a; "
        "cat /config/CONF_MINER_TYPE 2>/dev/null || true; "
        "cat /config/CONF_HARDWARE_ID 2>/dev/null || true; "
        # Capture-side identity fix (2026-05-17): record the REAL
        # hardware MAC so a GENUINE identity-matched chain is actually
        # producible. Without this the fail-closed inspector gate could
        # NEVER legitimately pass (miner.mac is empty after
        # detect_firmware) — making the safety fix correct but
        # un-usable (no am2 flash ever possible). Mirrors the canonical
        # `preflight.GATHER_STATE_CMD` MAC read.
        "echo MAC=$(cat /sys/class/net/eth0/address 2>/dev/null || true); "
        # Capture-side identity fix (2026-05-18, fbe5bbdb follow-up):
        # record the AUTHORITATIVE on-device DCENT_OS board target so a
        # GENUINE chain records the SAME specific sub-target the
        # `dcent install` planner resolves (the planner reads exactly
        # this file via `preflight.GATHER_STATE_CMD` →
        # `state.dcentos_disk_board_target` → `detect_board_target`,
        # yielding e.g. `am2-s19j` for the AM2 XIL S19j Pro).
        # Without this the capture path could only fall back to the
        # honest family-level `"am2"` (miner.platform/model are empty on
        # an SSH-fingerprinted DCENT_OS unit), and the inspector's
        # STRICT `manifest_board_target != expected_board_target` check
        # rejected a real MAC-matched baseline as a board "mismatch" —
        # making the legitimate flash path impossible. cat-only, no
        # exec / no write; mirrors the canonical preflight line shape.
        "echo DCENTOS_DISK_BOARD_TARGET=$(cat /etc/dcentos/board_target 2>/dev/null | head -1 | tr -d '[:space:]'); "
        "echo '=== boot ==='; "
        "fw_printenv firmware 2>/dev/null | sed 's/^/FW_FIRMWARE=/' || true; "
        "fw_printenv upgrade_stage 2>/dev/null | sed 's/^/FW_UPGRADE_STAGE=/' || true; "
        "echo CMDLINE=$(cat /proc/cmdline); "
        "echo '=== storage ==='; "
        "echo MTD_BEGIN; cat /proc/mtd; echo MTD_END; "
        "echo '=== versions ==='; "
        "echo KERNEL=$(uname -r); "
        "echo BOS_VERSION=$(cat /etc/bos_version 2>/dev/null || true); "
        "echo DCENTOS_VERSION=$(cat /etc/dcentos-version 2>/dev/null || true); "
        "echo CONF_MINER_TYPE=$(cat /config/CONF_MINER_TYPE 2>/dev/null || true); "
        "echo CONF_HARDWARE_ID=$(cat /config/CONF_HARDWARE_ID 2>/dev/null || true); "
        "echo '=== logs ==='; "
        "grep -E 'dsPIC|temperature|Share ACCEPTED|ERROR|WARN' /tmp/dcentrald.log 2>/dev/null | tail -100 || true"
    )
    snapshot = await ssh_command(miner.ip, user, pwd, snapshot_cmd, timeout=30.0)
    if not snapshot:
        return None

    ssh_snapshot_path = artifact_dir / f"{phase}_ssh_snapshot.txt"
    ssh_snapshot_path.write_text(snapshot, encoding="utf-8")

    # Capture-side identity fix (2026-05-17): populate miner.mac from
    # the on-device MAC the snapshot just read, ONLY when it is not
    # already known (detect_firmware does NOT set miner.mac for
    # BraiinsOS/DCENT_OS am2 units — the SSH-fingerprinted path leaves
    # it empty). This is what writes a REAL `mac` into _am2_identity()
    # so the now-fail-closed inspector gate is reachable on genuine
    # evidence. A pre-populated miner.mac (e.g. an HTTP backend already
    # learned it) is left untouched.
    _snap_mac = re.search(r"(?m)^MAC=([0-9A-Fa-f:.\-]+)\s*$", snapshot)
    if _snap_mac and not (miner.mac or "").strip():
        candidate = _snap_mac.group(1).strip()
        # Reject the all-zero / obviously-bogus placeholder so we never
        # fabricate a "confirmed" identity from a non-identity.
        if candidate and _normalize_mac(candidate) not in ("", "000000000000"):
            miner.mac = candidate

    # Capture-side board-target fix (2026-05-18, fbe5bbdb follow-up):
    # stamp the AUTHORITATIVE on-device `/etc/dcentos/board_target` onto
    # `miner.platform.board_target` when it is not already resolved, so
    # `_am2_identity()` records the SAME specific sub-target the
    # `dcent install` planner resolves (installer.py:3172 stamps the
    # SAME field from the SAME on-disk file via `detect_board_target`).
    #
    # WHY this is the root fix: an SSH-fingerprinted DCENT_OS am2 unit
    # has empty `miner.platform.board_target` / `miner.model`, so
    # `_am2_board_target_for_miner` could only record the honest
    # family-level `"am2"`. At `dcent install` plan/inspect time the
    # planner DOES resolve the specific `am2-s19j(pro-zynq)` (from this
    # exact file) and stamps it onto `miner.platform.board_target`, so
    # the inspector's `expected["board_target"]` became specific while
    # the genuine baseline's recorded `board_target` stayed `"am2"` —
    # the strict `!=` rejected a real MAC-matched baseline as a board
    # "mismatch". Recording the same authoritative value at capture
    # closes that gap at the source. NOT a fabrication: the value comes
    # verbatim from the device's own `/etc/dcentos/board_target` and is
    # shape-validated identically to the planner; an empty/garbage file
    # yields "" and the honest `"am2"` family fallback still stands. A
    # pre-resolved `miner.platform.board_target` (HTTP backend / planner
    # already learned it) is left untouched.
    _snap_board_target = _validated_on_device_board_target(snapshot)
    if _snap_board_target:
        _platform = getattr(miner, "platform", None)
        if _platform is not None:
            _existing_bt = (getattr(_platform, "board_target", "") or "").lower()
            if _existing_bt in ("", "unknown"):
                _platform.board_target = _snap_board_target

    api_status = await http_get_json(f"http://{miner.ip}:8080/api/status", timeout=5.0)
    api_system_info = await http_get_json(f"http://{miner.ip}:8080/api/system/info", timeout=5.0)

    api_status_path = None
    api_system_info_path = None
    if api_status is not None:
        api_status_path = artifact_dir / f"{phase}_api_status.json"
        api_status_path.write_text(json.dumps(api_status, indent=2), encoding="utf-8")
    if api_system_info is not None:
        api_system_info_path = artifact_dir / f"{phase}_api_system_info.json"
        api_system_info_path.write_text(json.dumps(api_system_info, indent=2), encoding="utf-8")

    normalized = _normalize_am2_snapshot(miner, snapshot, api_status, api_system_info)
    rollback_proof = None
    if phase == "rollback":
        baseline_manifest_path = artifact_dir / "baseline_manifest.json"
        if baseline_manifest_path.is_file():
            try:
                baseline_manifest = json.loads(baseline_manifest_path.read_text(encoding="utf-8"))
                baseline_normalized = baseline_manifest.get("normalized", {})
                if baseline_normalized:
                    rollback_proof = {
                        "baseline_manifest": str(baseline_manifest_path),
                        **_compare_am2_snapshots(baseline_normalized, normalized),
                    }
            except Exception:
                rollback_proof = {
                    "baseline_manifest": str(baseline_manifest_path),
                    "verified": False,
                    "checked_fields": [],
                    "mismatches": ["baseline_manifest_unreadable"],
                }

    # Sweep-v3 G4->G8: the am2 restore SNAPSHOT producer.
    # Mirrors the rollback_proof block above (left byte-untouched) but for
    # phase=="restore": after the operator's reversible DCENT_OS round-trip
    # and a restore-to-stock, this captures the post-restore state and
    # proves the unit is verifiably BACK to its known-good baseline (the
    # same `_compare_am2_snapshots` machinery). The top-level `match`
    # proves only the read-only snapshot; it intentionally cannot unlock
    # `restore_verified` unless a later `backup am2-restore-action` proof
    # adds a verified write/readback/slot-transition/post-action snapshot.
    # Read-only snapshot + local manifest write, identical risk profile to
    # baseline/rollback.
    restore_proof = None
    if phase == "restore":
        baseline_manifest_path = artifact_dir / "baseline_manifest.json"
        if baseline_manifest_path.is_file():
            try:
                baseline_manifest = json.loads(baseline_manifest_path.read_text(encoding="utf-8"))
                baseline_normalized = baseline_manifest.get("normalized", {})
                if baseline_normalized:
                    restore_proof = {
                        "baseline_manifest": str(baseline_manifest_path),
                        **_compare_am2_snapshots(baseline_normalized, normalized),
                    }
            except Exception:
                restore_proof = {
                    "baseline_manifest": str(baseline_manifest_path),
                    "verified": False,
                    "checked_fields": [],
                    "mismatches": ["baseline_manifest_unreadable"],
                }

    manifest = {
        "schema_version": 1,
        "kind": "am2_lab_evidence",
        "phase": phase,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "miner": _am2_identity(miner),
        "ssh_ok": True,
        "api_status_ok": api_status is not None,
        "api_system_info_ok": api_system_info is not None,
        "ssh_snapshot_path": str(ssh_snapshot_path),
        "api_status_path": str(api_status_path) if api_status_path else None,
        "api_system_info_path": str(api_system_info_path) if api_system_info_path else None,
        "normalized": normalized,
        "rollback_proof": rollback_proof,
        "restore_proof": restore_proof,
        "restore_action_proof": (
            {
                "verified": False,
                "reason": (
                    "capture_am2_lab_evidence phase=restore is read-only "
                    "snapshot evidence; it does not perform or prove an "
                    "AM2 write/restore round-trip action."
                ),
            }
            if phase == "restore"
            else None
        ),
        # F-1 `inspect_am2_artifact_state` restore_verified tier gates on
        # `restore_data.get("match") is True`. Only set (bool) for the
        # restore phase; None for baseline/rollback so their manifests'
        # contract is byte-unchanged.
        "match": (
            bool(restore_proof.get("verified"))
            if (phase == "restore" and restore_proof is not None)
            else None
        ),
    }
    manifest_path = artifact_dir / f"{phase}_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "artifact_dir": str(artifact_dir),
        "manifest_path": str(manifest_path),
        "ssh_ok": True,
        "api_status_ok": api_status is not None,
        "api_system_info_ok": api_system_info is not None,
    }


async def capture_runtime_deploy_evidence(
    miner: Miner,
    artifact_dir: Path,
    deploy_meta: dict,
    runtime_log_tail: str,
    password: str | None = None,
) -> dict:
    """Best-effort structured evidence capture for runtime-only deploys."""
    artifact_dir.mkdir(parents=True, exist_ok=True)
    runtime_log_path = artifact_dir / "runtime_log_tail.txt"
    runtime_log_path.write_text(runtime_log_tail or "", encoding="utf-8")

    ssh_ok = False
    ssh_snapshot_path = None
    api_auth_status_path = None
    api_status_path = None
    api_system_info_path = None

    auth = await _resolve_ssh_auth(miner, password)
    if auth:
        user, pwd = auth
        ssh_ok = True
        snapshot_cmd = (
            "echo '=== identity ==='; "
            "uname -a; "
            "cat /config/CONF_MINER_TYPE 2>/dev/null || true; "
            "cat /config/CONF_HARDWARE_ID 2>/dev/null || true; "
            "echo '=== boot ==='; "
            "fw_printenv firmware upgrade_stage first_boot 2>/dev/null || true; "
            "cat /proc/cmdline 2>/dev/null || true; "
            "echo '=== processes ==='; "
            "pidof dcentrald bosminer bos-tools boser 2>/dev/null || true"
        )
        snapshot = await ssh_command(miner.ip, user, pwd, snapshot_cmd, timeout=20.0)
        if snapshot:
            ssh_snapshot_path = artifact_dir / "runtime_ssh_snapshot.txt"
            ssh_snapshot_path.write_text(snapshot, encoding="utf-8")

    api_port = int(deploy_meta.get("api_port", 80) or 80)
    api_auth = await http_get_json(f"http://{miner.ip}:{api_port}/api/auth/status", timeout=5.0)
    api_status = await http_get_json(f"http://{miner.ip}:{api_port}/api/status", timeout=5.0)
    api_system_info = await http_get_json(f"http://{miner.ip}:{api_port}/api/system/info", timeout=5.0)

    if api_auth is not None:
        api_auth_status_path = artifact_dir / "runtime_api_auth_status.json"
        api_auth_status_path.write_text(json.dumps(api_auth, indent=2), encoding="utf-8")
    if api_status is not None:
        api_status_path = artifact_dir / "runtime_api_status.json"
        api_status_path.write_text(json.dumps(api_status, indent=2), encoding="utf-8")
    if api_system_info is not None:
        api_system_info_path = artifact_dir / "runtime_api_system_info.json"
        api_system_info_path.write_text(json.dumps(api_system_info, indent=2), encoding="utf-8")

    manifest = {
        "schema_version": 1,
        "kind": "runtime_deploy_evidence",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "miner": {
            "ip": miner.ip,
            "model": miner.model,
            "mac": miner.mac,
            "firmware": getattr(miner.firmware, "value", str(miner.firmware)),
            "firmware_version": miner.firmware_version,
        },
        "deploy_meta": deploy_meta,
        "ssh_ok": ssh_ok,
        "api_auth_status_ok": api_auth is not None,
        "api_status_ok": api_status is not None,
        "api_system_info_ok": api_system_info is not None,
        "artifacts": {
            "runtime_log_tail_path": str(runtime_log_path),
            "ssh_snapshot_path": str(ssh_snapshot_path) if ssh_snapshot_path else None,
            "api_auth_status_path": str(api_auth_status_path) if api_auth_status_path else None,
            "api_status_path": str(api_status_path) if api_status_path else None,
            "api_system_info_path": str(api_system_info_path) if api_system_info_path else None,
        },
    }
    manifest_path = artifact_dir / "runtime_deploy.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "artifact_dir": str(artifact_dir),
        "manifest_path": str(manifest_path),
    }


def _amlogic_remote_image_path() -> str:
    return f"/tmp/dcentos-amlogic-{uuid4().hex}.uimage"


def _amlogic_command_completed(output: str | None, sentinel: str) -> bool:
    return (output or "").strip().splitlines()[-1:] == [sentinel]


async def _remove_amlogic_staging(miner: Miner, user: str, pwd: str, remote: str) -> None:
    try:
        removed = await ssh_command(miner.ip, user, pwd, f"rm -f {remote}", timeout=30.0)
    except Exception:
        removed = None
    if removed is None:
        log.warning(f"{miner.ip}: could not confirm removal of Amlogic temporary file {remote}")


async def _capture_amlogic_window(
    miner: Miner, user: str, pwd: str, length: str | int, destination: Path,
    *, verify_erased_padding: bool = False,
) -> tuple[str, int] | None:
    """Read a fixed flash extent using bad-block-skipping nanddump and verify page rounding."""
    requested = int(length, 0) if isinstance(length, str) else length
    if not 0 < requested <= AMLOGIC_ROOTFS_WINDOW_BYTES:
        return None
    remote = _amlogic_remote_image_path()
    command = (
        f"{amlogic_window_badblock_capacity_function(requested)}"
        f"{six_mtd_write_guard()} && dcent_amlogic_window_capacity || exit 1; "
        f"{_AMLOGIC_WINDOW_PAGE_SIZE}"
        f'bytes=$(( ({requested} + page - 1) / page * page )); '
        f'[ "$bytes" -le {AMLOGIC_ROOTFS_WINDOW_BYTES} ] && '
        f"nanddump --bb=skipbad --omitoob -s {AMLOGIC_ROOTFS_OFFSET_HEX} -l \"$bytes\" "
        f"-q -f {remote} {AMLOGIC_ROOTFS_MTD} && dcent_amlogic_window_capacity && "
        f"printf '{_AMLOGIC_DUMP_OK_SENTINEL} %s\\n' \"$page\""
    )
    try:
        result = await ssh_command(miner.ip, user, pwd, command, timeout=300.0)
        last_line = (result or "").strip().splitlines()[-1:]
        reported = (
            re.fullmatch(f"{_AMLOGIC_DUMP_OK_SENTINEL} ({_AMLOGIC_PAGE_CHOICES})", last_line[0])
            if last_line else None
        )
        if reported is None:
            return None
        page = int(reported[1])
        rounded = (requested + page - 1) // page * page
        with tempfile.TemporaryDirectory(prefix=".amlogic-dump-", dir=destination.parent) as stage:
            partial = Path(stage) / "capture.uimage"
            if not await ssh_download(miner.ip, user, pwd, remote, partial, timeout=300.0):
                return None
            if partial.is_symlink() or not partial.is_file():
                return None
            if partial.stat().st_size != rounded:
                return None
            if rounded != requested:
                with partial.open("r+b") as capture:
                    if verify_erased_padding:
                        capture.seek(requested)
                        if capture.read() != b"\xff" * (rounded - requested):
                            return None
                    capture.truncate(requested)
            digest = _sha256_file(partial)
            partial.replace(destination)
            return digest, requested
    finally:
        await _remove_amlogic_staging(miner, user, pwd, remote)


async def backup_amlogic_rootfs_window(
    miner: Miner,
    output_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Backup the Amlogic rootfs window for lab restore work."""
    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    if os.path.lexists(output_dir / AMLOGIC_WINDOW_PENDING):
        log.error(_AMLOGIC_INDETERMINATE)
        return None
    output_dir.mkdir(parents=True, exist_ok=True)
    await probe_amlogic_rootfs_window(miner, output_dir, password=password)

    backup_path = output_dir / "backup.uimage"
    captured = await _capture_amlogic_window(miner, user, pwd, AMLOGIC_ROOTFS_WINDOW_HEX, backup_path)
    if captured is None:
        return None
    backup_sha, backup_size = captured
    manifest = {
        **_amlogic_identity(miner),
        "mtd": AMLOGIC_ROOTFS_MTD,
        "offset": AMLOGIC_ROOTFS_OFFSET_HEX,
        "window": AMLOGIC_ROOTFS_WINDOW_HEX,
        "erase_blocks": AMLOGIC_ROOTFS_ERASE_BLOCKS,
        "backup_sha256": backup_sha,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "backup_path": str(backup_path),
        "manifest_path": str(manifest_path),
        "sha256": backup_sha,
        "size": backup_size,
    }


async def readback_amlogic_rootfs_window(
    miner: Miner,
    image_path: Path,
    output_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Read back the currently flashed Amlogic rootfs window and compare to a candidate image."""
    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    image_path, image_size = _validate_amlogic_image(image_path)
    expected_sha = _sha256_file(image_path)
    expected_crc32 = _crc32_file(image_path)

    output_dir.mkdir(parents=True, exist_ok=True)
    readback_path = output_dir / "readback.uimage"
    captured = await _capture_amlogic_window(miner, user, pwd, image_size, readback_path)
    if captured is None:
        return None
    actual_sha, actual_size = captured
    actual_crc32 = _crc32_file(readback_path)
    return {
        "readback_path": str(readback_path),
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "expected_crc32": expected_crc32,
        "actual_crc32": actual_crc32,
        "match": (
            expected_sha == actual_sha
            and expected_crc32 == actual_crc32
            and image_size == actual_size
        ),
        "size": actual_size,
    }


async def _refuse_amlogic_tmp_staging(
    miner: Miner,
    user: str,
    pwd: str,
    required_bytes: int,
) -> bool:
    """F-05 staging preflight for the Amlogic /tmp rootfs-window routes.

    Reserve space for both the staged image and its readback before upload.
    An unreadable probe or insufficient free space stops the operation.
    """
    probe = await ssh_command(
        miner.ip, user, pwd, build_df_probe("/tmp"), timeout=30.0,
    )
    refusal = evaluate_remote_staging(probe, "/tmp", required_bytes)
    if refusal is not None:
        log.error(f"{miner.ip}: {refusal}")
        return True
    return False


async def _flash_amlogic_window(
    miner: Miner, user: str, pwd: str, source: Path, size: int, expected_sha: str,
    pending: Path,
) -> bool:
    if os.path.lexists(pending):
        log.error(_AMLOGIC_INDETERMINATE)
        return False
    max_page = max(NAND_PAGE_BYTES)
    staging_bytes = (size + max_page - 1) // max_page * max_page
    if not 0 < size <= AMLOGIC_ROOTFS_WINDOW_BYTES:
        return False
    if await _refuse_amlogic_tmp_staging(miner, user, pwd, 2 * staging_bytes):
        return False
    remote = _amlogic_remote_image_path()
    uploaded = False
    try:
        uploaded = await ssh_upload(miner.ip, user, pwd, source, remote, timeout=300.0)
    finally:
        if not uploaded:
            await _remove_amlogic_staging(miner, user, pwd, remote)
    if not uploaded:
        return False

    # Let the executing shell own cleanup after the destructive command begins.
    # An SSH timeout alone cannot establish that the writer has exited.
    # Use bad-block-safe `nandwrite -p` (auto-pads partial pages with 0xFF and
    # skips factory bad blocks) behind the 6-MTD geometry guard and bad-block
    # capacity preflight — NEVER raw `dd` directly onto `/dev/mtd5`.
    flash_cmd = (
        f"trap 'rm -f {remote}' 0; "
        f"{amlogic_window_badblock_capacity_function(size)}"
        f"{six_mtd_write_guard()} || exit 1; "
        f"{_AMLOGIC_WINDOW_PAGE_SIZE}"
        f'pages=$(( ({size} + page - 1) / page )); '
        'bytes=$(( pages * page )); '
        f'[ "$bytes" -le {AMLOGIC_ROOTFS_WINDOW_BYTES} ] || exit 1; '
        f"[ -f {remote} ] && [ ! -L {remote} ] && "
        f"staged_size=$(wc -c < {remote}) && [ \"$staged_size\" -eq {size} ] && "
        f"staged_sha=$(sha256sum < {remote}) && [ \"$staged_sha\" = '{expected_sha}  -' ] || exit 1; "
        "dcent_amlogic_window_capacity && "
        f"flash_erase {AMLOGIC_ROOTFS_MTD} {AMLOGIC_ROOTFS_OFFSET_HEX} {AMLOGIC_ROOTFS_ERASE_BLOCKS} && "
        f"nandwrite -p -s {AMLOGIC_ROOTFS_OFFSET_HEX} {AMLOGIC_ROOTFS_MTD} {remote} && "
        "dcent_amlogic_window_capacity && "
        f"rm -f {remote} && "
        f"echo {_AMLOGIC_FLASH_OK_SENTINEL}"
    )
    try:
        with pending.open("x", encoding="utf-8") as journal:
            json.dump({**_amlogic_identity(miner), "expected_sha256": expected_sha,
                       "size": size, "outcome": "indeterminate"}, journal)
            journal.flush()
            os.fsync(journal.fileno())
        if hasattr(os, "O_DIRECTORY"):
            parent_fd = os.open(pending.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
    except OSError:
        await _remove_amlogic_staging(miner, user, pwd, remote)
        log.error(_AMLOGIC_INDETERMINATE)
        return False
    try:
        result = await ssh_command(miner.ip, user, pwd, flash_cmd, timeout=300.0)
    except (TimeoutError, OSError):
        result = None
    if not _amlogic_command_completed(result, _AMLOGIC_FLASH_OK_SENTINEL):
        log.error(_AMLOGIC_INDETERMINATE)
        return False
    return True


async def _arm_amlogic_recovery_flag(
    miner: Miner,
    user: str,
    pwd: str,
    *,
    flag_byte: int = _AMLOGIC_RECOVERY_FLAG_INSTALLED,
    set_firstboot: bool = True,
) -> dict | None:
    """Atomically arm the Amlogic recovery flag (0x01 at mtd5+0x04D00000) and firstboot=1.

    Must be called ONLY after the rootfs window write and SHA-256 + CRC32 readback
    have succeeded (commit-last law). Fails closed on any erase/write/readback or
    fw_setenv error.
    """
    if not 0 <= flag_byte <= 0xFF:
        raise ValueError(f"invalid recovery flag byte: {flag_byte!r}")
    flag_octal = f"\\{flag_byte:03o}"
    flag_hex2 = f"{flag_byte:02x}"
    flag_tmp = f"/tmp/dcentos-amlogic-flag-{uuid4().hex}.bin"
    rb_tmp = f"/tmp/dcentos-amlogic-flag-rb-{uuid4().hex}.bin"
    firstboot_step = (
        "fw_setenv firstboot 1 && "
        'fb_val=$(fw_printenv -n firstboot 2>/dev/null || '
        'fw_printenv firstboot 2>/dev/null | sed "s/^firstboot=//") && '
        '[ "$fb_val" = "1" ] && '
        if set_firstboot
        else ""
    )
    arm_cmd = (
        f"trap 'rm -f {flag_tmp} {rb_tmp}' 0; "
        f"{recovery_flag_eb_guard_function()}"
        f"{six_mtd_write_guard()} && dcent_recovery_flag_eb_clean || exit 1; "
        f"{_AMLOGIC_WINDOW_PAGE_SIZE}"
        f"printf '{flag_octal}' > {flag_tmp} && "
        f"flash_erase {AMLOGIC_ROOTFS_MTD} {AMLOGIC_RECOVERY_FLAG_OFFSET_HEX} 1 && "
        f"nandwrite -p -s {AMLOGIC_RECOVERY_FLAG_OFFSET_HEX} {AMLOGIC_ROOTFS_MTD} {flag_tmp} && "
        f"nanddump --bb=skipbad --omitoob -s {AMLOGIC_RECOVERY_FLAG_OFFSET_HEX} -l \"$page\" "
        f"-q -f {rb_tmp} {AMLOGIC_ROOTFS_MTD} && "
        f'rb_byte=$(LC_ALL=C od -An -tx1 -N1 {rb_tmp} | tr -d " \\t\\n\\r") && '
        f'[ "$rb_byte" = "{flag_hex2}" ] && '
        f"{firstboot_step}"
        f"rm -f {flag_tmp} {rb_tmp} && "
        f"echo {_AMLOGIC_ARM_OK_SENTINEL}"
    )
    try:
        result = await ssh_command(miner.ip, user, pwd, arm_cmd, timeout=120.0)
    except (TimeoutError, OSError):
        result = None
    if not _amlogic_command_completed(result, _AMLOGIC_ARM_OK_SENTINEL):
        log.error(
            f"{miner.ip}: failed to arm Amlogic recovery flag 0x{flag_hex2} at "
            f"{AMLOGIC_RECOVERY_FLAG_OFFSET_HEX} + firstboot=1; do not reboot."
        )
        return None
    return {
        "recovery_flag_armed": True,
        "recovery_flag_offset": AMLOGIC_RECOVERY_FLAG_OFFSET_HEX,
        "recovery_flag_value": f"0x{flag_hex2}",
        "firstboot_armed": bool(set_firstboot),
    }


async def restore_amlogic_rootfs_window(
    miner: Miner,
    artifact_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Restore a previously captured Amlogic rootfs backup and verify readback."""
    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    artifact_dir = Path(artifact_dir)
    backup_path = artifact_dir / "backup.uimage"
    backup_path, backup_size = _validate_amlogic_image(backup_path)
    expected_sha = _sha256_file(backup_path)
    expected_crc32 = _crc32_file(backup_path)
    pending = artifact_dir / AMLOGIC_WINDOW_PENDING
    if not await _flash_amlogic_window(miner, user, pwd, backup_path, backup_size, expected_sha, pending):
        return None

    readback_path = artifact_dir / "restore_readback.uimage"
    captured = await _capture_amlogic_window(
        miner, user, pwd, backup_size, readback_path, verify_erased_padding=True,
    )
    if captured is None:
        return None
    actual_sha, actual_size = captured
    actual_crc32 = _crc32_file(readback_path)
    restore_manifest = {
        **_amlogic_identity(miner),
        "artifact_dir": str(artifact_dir),
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "expected_crc32": expected_crc32,
        "actual_crc32": actual_crc32,
        "match": (
            expected_sha == actual_sha
            and expected_crc32 == actual_crc32
            and backup_size == actual_size
        ),
        "size": actual_size,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    restore_manifest_path = artifact_dir / "restore_manifest.json"
    restore_manifest_path.write_text(json.dumps(restore_manifest, indent=2), encoding="utf-8")
    if restore_manifest["match"]:
        pending.unlink()
    return {
        "readback_path": str(readback_path),
        "manifest_path": str(restore_manifest_path),
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "expected_crc32": expected_crc32,
        "actual_crc32": actual_crc32,
        "match": restore_manifest["match"],
        "size": actual_size,
    }


async def write_amlogic_rootfs_window(
    miner: Miner,
    image_path: Path,
    artifact_dir: Path,
    password: str | None = None,
    *,
    arm_recovery_flag: bool = True,
) -> dict | None:
    """Write a candidate image into the Amlogic rootfs window via nandwrite -p,
    verify SHA-256 + CRC32 readback, and atomically arm recovery flag 0x01 at
    0x04D00000 + firstboot=1 before reboot.
    """
    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    image_path, image_size = _validate_amlogic_image(image_path)
    expected_sha = _sha256_file(image_path)
    expected_crc32 = _crc32_file(image_path)
    artifact_dir = Path(artifact_dir)
    backup_path = artifact_dir / "backup.uimage"
    manifest_path = artifact_dir / "manifest.json"
    if not backup_path.is_file() or not manifest_path.is_file():
        raise FileNotFoundError("artifact_dir must contain backup.uimage and manifest.json")

    pending = artifact_dir / AMLOGIC_WINDOW_PENDING
    if not await _flash_amlogic_window(miner, user, pwd, image_path, image_size, expected_sha, pending):
        return None

    readback_path = artifact_dir / "write_readback.uimage"
    captured = await _capture_amlogic_window(
        miner, user, pwd, image_size, readback_path, verify_erased_padding=True,
    )
    if captured is None:
        return None
    actual_sha, actual_size = captured
    actual_crc32 = _crc32_file(readback_path)
    matched = (
        expected_sha == actual_sha
        and expected_crc32 == actual_crc32
        and image_size == actual_size
    )

    arm_info: dict = {
        "recovery_flag_armed": False,
        "recovery_flag_offset": AMLOGIC_RECOVERY_FLAG_OFFSET_HEX,
        "recovery_flag_value": f"0x{_AMLOGIC_RECOVERY_FLAG_INSTALLED:02x}",
        "firstboot_armed": False,
    }
    if matched and arm_recovery_flag:
        armed = await _arm_amlogic_recovery_flag(
            miner,
            user,
            pwd,
            flag_byte=_AMLOGIC_RECOVERY_FLAG_INSTALLED,
            set_firstboot=True,
        )
        if armed is None:
            return None
        arm_info = armed

    write_manifest = {
        **_amlogic_identity(miner),
        "image_path": str(image_path),
        "artifact_dir": str(artifact_dir),
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "expected_crc32": expected_crc32,
        "actual_crc32": actual_crc32,
        "match": matched,
        "expected_size": image_size,
        "size": actual_size,
        **arm_info,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    write_manifest_path = artifact_dir / "write_manifest.json"
    write_manifest_path.write_text(json.dumps(write_manifest, indent=2), encoding="utf-8")
    if write_manifest["match"]:
        pending.unlink()
    return {
        "readback_path": str(readback_path),
        "manifest_path": str(write_manifest_path),
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "expected_crc32": expected_crc32,
        "actual_crc32": actual_crc32,
        "match": write_manifest["match"],
        "size": actual_size,
        **arm_info,
    }


# ── Phase 1A (2026-05-15) — am2 persistent-lab executor ─────────────────────
#
# The experimental `braiinsos-am2-s19jpro-zynq-persistent-lab` route
# (installer.py:488-516) declares `install_method="target_sysupgrade"`. Its
# transport design is:
#   1. SFTP-upload the sysupgrade tarball to `/tmp/dcentos-sysupgrade.tar`
#      + SHA-verify it on-target.
#   2. Upload the canonical repo NAND writer (the BraiinsOS source does not
#      have it) + a thin runner, then invoke the writer synchronously over
#      `/bin/sh`. The known source lacks Python/helper dependency closure, so
#      the current route refuses pre-write rather than completing a flash. See
#      the F-1 root-cause block + the
#      `_build_target_sysupgrade_runner` docstring below for the full
#      canonical sequence + the no-brick reasoning. This route is
#      NO-auto-reboot, so the unit stays up through the write and the
#      SSH channel is not killed mid-flash — running it in-band lets us
#      capture the REAL exit code (the strongest fail-closed signal for
#      a NAND write) and needs no `nohup`/`setsid`/`start-stop-daemon`,
#      none of which exist on the live lab unit BusyBox.
#   3. A short settle window for the on-target verifier to publish output.
#   4. Reconnect SSH (credential cycling), poll `/tmp/s99verify.json` for
#      the V1-V14 cold-boot proof produced by the on-miner verifier
#      (rootfs-overlay `etc/init.d/S99verify`).
#   5. Parse the JSON, return a dict consumable by the installer.
#
# The canonical writer targets only the computed inactive mtd7/mtd8 slot and
# gates its boot-selector transaction on payload readback. After the writer
# starts, however, a nonzero result can occur before, during, or after
# `fw_setenv`; the caller must preserve an indeterminate boot-environment state
# and prohibit reboot/power-cycle until authoritative readback. No auto-reboot
# is issued by this path.
#
# History (the bugs this superseded):
#   * An earlier version backgrounded Step 2 with `nohup`; lab unit`
#     (`dropbear_2020.81` + minimal BusyBox) has no `nohup`/`setsid`.
#   * It then ran `dcent_sysupgrade <tar>` synchronously — but that
#     helper DOES NOT EXIST on a BraiinsOS source (the verified root
#     cause: lab unit log `sh: dcent_sysupgrade: not found`). Step 2 now
#     uploads + runs the PROVEN repo writer instead — see the F-1
#     root-cause block immediately below.
TARGET_SYSUPGRADE_REMOTE = "/tmp/dcentos-sysupgrade.tar"
TARGET_SYSUPGRADE_VERIFY_REMOTE = "/tmp/s99verify.json"
TARGET_SYSUPGRADE_REBOOT_WAIT_S = 120.0
TARGET_SYSUPGRADE_VERIFY_POLLS = 20
TARGET_SYSUPGRADE_VERIFY_POLL_INTERVAL_S = 6.0
# Synchronous-write timeout: the full inactive-slot erase + write +
# on-target readback for a ~21 MB sysupgrade tarball, with generous
# headroom for a slow legacy unit. No auto-reboot truncates this call,
# so it must be long enough to cover the entire dual-slot write.
TARGET_SYSUPGRADE_WRITE_TIMEOUT_S = 900.0


# ── F-1 root-cause fix (2026-05-16) — the on-target writer ──────────────────
#
# VERIFIED ROOT CAUSE: the kick ran `dcent_sysupgrade <tar>`. That helper
# does NOT exist on a BraiinsOS source unit (the lab unit log:
# `sh: dcent_sysupgrade: not found`). It was never a real binary — the
# PROVEN DCENT_OS am2 A/B NAND writer is the repo script
#   dcentos/br2_external_dcentos/board/zynq/am2-s19jpro/
#       rootfs-overlay/usr/sbin/sysupgrade        (the "am2-s19j" variant)
# The writer is the sole deployed boot-environment authority. Its live
# selector update uses libubootenv's redundant-copy-aware ``fw_setenv``;
# raw file-to-file environment transformers are host-only research tools.
#
# The S19j ambiguous-AM2 override is identity authorization plumbing only. It
# does not supply the missing runtime dependencies or establish a deployable
# BraiinsOS first-flash path. The target-side script refuses bare
# `/etc/bos_platform=zynq-bm3-am2` because that marker is shared across
# multiple AM2 Zynq board classes. Its proven
# inactive-slot write sequence (TESTED round-trip v0.2.4→v0.2.5 per the
# root the project docs "Critical Design Decision #5"):
#
#   1. CURRENT_MTD from /proc/cmdline `ubi.mtd=`; mtd7↔fw1 / mtd8↔fw2;
#      INACTIVE_MTD/INACTIVE_FW = the OTHER slot (sysupgrade L166-187).
#      The active slot is NEVER written — INACTIVE is computed, not
#      hardcoded.
#   2. extract+verify the tar (board-prefix brick gate "wrong prefix =
#      brick", MANIFEST sha, optional ed25519 sig)  (L214-356).
#   3. ubiattach -m $INACTIVE_MTD -d 1; create/validate the
#      kernel/rootfs/rootfs_data UBI volumes; REFUSE on layout mismatch
#      — the documented brick-prevention gate                (L400-559).
#   4. ubiupdatevol /dev/ubi1_0 <kernel>; ubiupdatevol /dev/ubi1_1
#      <rootfs> — writes ONLY the unmounted inactive slot   (L570-604).
#   5. ubidetach; atomically apply firmware=$INACTIVE_FW and
#      upgrade_stage=0 with ``fw_setenv --script``; verify the live values
#      with ``fw_printenv`` and refuse on bad-CRC/default-environment
#      signatures. The selector flip is structurally AFTER the inactive-slot
#      writes and is itself readback-verified.
#   6. reboot                                                (L700-708).
#
# We do NOT reimplement any of that. The experimental route transports the
# canonical writer verbatim to the lab unit BraiinsOS source (which lacks it) plus
# a thin POSIX wrapper. The known source also lacks the writer's Python/helper
# closure, so dependency preflight currently refuses before mutation. The
# wrapper otherwise:
#   * stages it to /usr/sbin/sysupgrade,
#   * shadows `reboot` with a no-op on PATH so the proven script's
#     final step 6 cannot reboot — this route is NO-auto-reboot by
#     contract. No automatic rollback is claimed for the field-disproven
#     AM2 bootloader path; serial/SD recovery must already be staged before
#     the operator power-cycles), and
#   * runs `DCENT_ALLOW_AM2_S19J_AMBIGUOUS_BOS_PLATFORM=1` plus, when the
#     package is unsigned lab material, `DCENT_PACKAGE_STATUS=
#     unvalidated_target_sysupgrade DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1
#     sysupgrade -f <tar>` — BOTH lab keys the proven writer's raw-squashfs
#     lab path requires
#     (the package is `status=unvalidated_target_sysupgrade` — a
#     non-release lab status — and unsigned; key 1 ALONE makes the
#     proven writer `exit 1` with "requires DCENT_PACKAGE_STATUS to be
#     a non-release lab value"). Both keys are gated together by the
#     operator's explicit --accept-unsigned-package-lab-only (threaded
#     via `allow_unsigned_lab` from the installer Gate-8a) on top of
#     --accept-am2-persistent-lab + --i-have-recovery + restore_verified,
#     so the proven
#     script's own unsigned-lab gate is satisfied exactly as designed,
#   * echoes the success sentinel ONLY if `sysupgrade` exited 0.
#
# The canonical writer is preserved byte-for-byte. A nonzero exit never counts
# as success, but it is not proof that the boot selector remained unchanged:
# failures before `fw_setenv`, during its redundant-copy transaction, or during
# post-write readback collapse to the same transport result. The caller must
# therefore classify the durable boot-environment state as indeterminate and
# prohibit reboot/power-cycle until an authoritative readback resolves it.
#
# This mirrors `core/stage1_builder.py` (upload proven on-target
# scripts, run synchronously, gate on a sentinel) — the established
# pattern in this codebase. No nohup/setsid (absent on lab unit).
TARGET_SYSUPGRADE_RUNNER_REMOTE = "/tmp/dcent_target_sysupgrade_run.sh"
TARGET_SYSUPGRADE_SCRIPT_REMOTE = "/tmp/dcent_am2_sysupgrade"
TARGET_SYSUPGRADE_RUNTIME_MATURITY = "experimental"
TARGET_SYSUPGRADE_RUNTIME_DEPENDENCY_STATUS = (
    "unresolved_on_known_braiinsos_source"
)
TARGET_SYSUPGRADE_S19J_AMBIGUOUS_BOS_OVERRIDE = (
    "DCENT_ALLOW_AM2_S19J_AMBIGUOUS_BOS_PLATFORM=1"
)
TARGET_SYSUPGRADE_SENTINEL = "DCENT_TARGET_SYSUPGRADE_OK"
# F-1 ROOT fix (2026-05-16): the COMBINED transport wrapper is uploaded ONCE,
# base64-self-extracts the canonical repo writer verbatim to /usr/sbin/,
# sha-verifies the already-uploaded tarball, then invokes the writer behind a
# sentinel gate. It deliberately does not embed the writer's Python/helper
# dependency closure, so this experimental route refuses pre-write on the
# known BraiinsOS source until that closure is supplied.
TARGET_SYSUPGRADE_COMBINED_REMOTE = "/tmp/dcent_target_sysupgrade_combined.sh"
TARGET_SYSUPGRADE_SHA_MISMATCH = "DCENT_TARGET_SYSUPGRADE_SHA_MISMATCH"
# F-1 legacy-dropbear FALSE-NEGATIVE fix (2026-05-17): the runner
# redirects its full stdout/stderr into this on-target log
# (`sh <combined> >THIS 2>&1` — see `sysupgrade_cmd` below; this
# constant MUST stay byte-identical to the literal there). On a legacy
# `dropbear_2020.81` unit the runner genuinely completes on-target —
# it writes the inactive slot, the canonical writer prints `[5/5]
# Update complete`, the U-Boot `firmware=` env is durably flipped via
# `fw_setenv`, and the runner echoes `DCENT_TARGET_SYSUPGRADE_OK` INTO
# this log — but that stdout/sentinel is NOT reliably returned through
# the persistent install SSH stream, so the in-stream
# `nohup_kicked` check false-NEGATIVES a genuinely successful flash.
# When (and ONLY when) the in-stream sentinel is absent, an ADDITIVE
# bounded ON-TARGET corroboration probe over the SAME resolved
# transport reads this log + the live `fw_printenv` to determine
# whether the flash genuinely committed. It returns SUCCESS strictly
# IFF the full (a)∧(b)∧(c) conjunction holds (see
# `_corroborate_target_sysupgrade_on_target`); any missing/ambiguous/
# errored element keeps the existing FAILED outcome. Strictly a
# false-NEGATIVE fix — never converts a genuine failure to success.
TARGET_SYSUPGRADE_LOG_REMOTE = "/tmp/dcent_target_sysupgrade.log"
# The canonical am2 A/B NAND writer's "reached the end" marker (its
# `# --- Step 5: Reboot ---` line: `echo "[5/5] Update complete!
# Rebooting..."`). A genuine completion always logs this.
TARGET_SYSUPGRADE_COMPLETE_MARKER = "[5/5] Update complete"
# The canonical writer's own [4/5] success line records the slot it
# flipped the U-Boot `firmware=` env TO (its computed-on-target
# INACTIVE_FW; the executor cannot know it a priori — the active slot
# is read from /proc/cmdline ON THE MINER). Exact form:
# `  U-Boot env updated: firmware=<N>` (writer line 858). The
# corroboration probe parses <N> from THIS log line, then
# INDEPENDENTLY confirms the live durable env actually committed it.
_TARGET_SYSUPGRADE_FWFLIP_RE = re.compile(
    r"U-Boot env updated:\s*firmware=([0-9]+)"
)
# fw_printenv's own "this env is not trustworthy" signatures — the
# SAME criterion U-Boot itself uses and the SAME phrases the canonical
# writer's [4/5] pre-flight/verify gate keys on. Any of these in the
# live `fw_printenv` output ⇒ the durable flip is NOT genuinely
# committed ⇒ corroboration FAILS (fail-closed).
_FW_PRINTENV_BAD_ENV_SIGNATURES = (
    "Bad CRC",
    "using default environment",
)

# Repo-relative location of the PROVEN canonical writer. Same
# `parents[4]` == projects/ resolution the installer uses
# (installer.py:438 / :1702). This is the ground-truth transaction owner;
# the toolbox ships it to the BraiinsOS source which does not have it.
_REPO_PROJECTS = Path(__file__).resolve().parents[4]
_CANON_AM2_SYSUPGRADE = (
    _REPO_PROJECTS
    / "dcentos" / "br2_external_dcentos" / "board" / "zynq"
    / "am2-s19jpro" / "rootfs-overlay" / "usr" / "sbin" / "sysupgrade"
)


def _load_canonical_writer_script() -> str:
    """Read the sole deployed AM2 NAND writer verbatim.

    A missing canonical writer is a hard failure: the Toolbox must never
    invent or partially reproduce a NAND transaction. Raw U-Boot environment
    transformers remain host-only research tools and are deliberately not a
    runtime dependency of this loader. This does *not* make the writer a
    self-contained deployment bundle: it requires Python 3 and its canonical
    ``/usr/libexec/dcentos`` helpers, which the known BraiinsOS source lacks.
    The writer owns that dependency preflight and refuses before mutation.
    """
    if not _CANON_AM2_SYSUPGRADE.is_file():
        raise FileNotFoundError(
            f"Canonical am2 sysupgrade writer not found: "
            f"{_CANON_AM2_SYSUPGRADE}"
        )
    return _CANON_AM2_SYSUPGRADE.read_text(encoding="utf-8")


def _build_target_sysupgrade_runner(
    tar_remote: str, *, allow_unsigned_lab: bool = False,
) -> str:
    """Build the thin POSIX on-target runner for the proven writer.

    The runner is uploaded + executed synchronously. It stages the proven
    writer at ``/usr/sbin/sysupgrade``, shadows `reboot` so step 6 cannot
    reboot (NO-auto-reboot route contract), runs the proven writer
    `-f` (force; no interactive prompt over SSH) with the unsigned-lab
    env-gate, and echoes the success sentinel ONLY on `sysupgrade`
    exit 0.

    NO `nohup`/`setsid` (absent on the live lab unit BusyBox). The proven
    writer gates the boot-selector transaction on payload readback. A nonzero
    writer exit suppresses the success sentinel, but does not prove whether an
    attempted `fw_setenv` transaction committed; callers must preserve that
    indeterminate outcome.

    ``allow_unsigned_lab`` carries the operator's explicit unsigned-lab
    authorization (`--accept-unsigned-package-lab-only`, threaded from
    `write_target_sysupgrade` ← installer Gate-8a). When True the env
    prefix exports BOTH lab keys the PROVEN writer's raw-squashfs lab
    path requires — `DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade`
    (key 2, the non-release lab status the package's MANIFEST.json
    actually carries, which `is_release_status()` in the proven writer
    must see as non-release) AND `DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1`
    (key 1). Key 1 ALONE is not enough — the proven writer
    `exit 1`s on the raw-squashfs path if DCENT_PACKAGE_STATUS is unset/
    release. When False NEITHER key is emitted and the proven writer
    default-refuses (gate intact — never a standalone bypass).
    """
    sentinel = TARGET_SYSUPGRADE_SENTINEL
    # Both lab keys are gated by the SAME operator authorization. The
    # PROVEN writer's raw-squashfs path needs BOTH (key 1 alone → it
    # `exit 1`s with "requires DCENT_PACKAGE_STATUS to be a non-release
    # lab value"). `unvalidated_target_sysupgrade` is the exact non-
    # release status `sysupgrade_package_common.sh` bakes into the
    # package MANIFEST.json for target_sysupgrade lab packages.
    _lab_env_prefix = (
        "DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade "
        "DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 "
        if allow_unsigned_lab
        else ""
    )
    _identity_env_prefix = f"{TARGET_SYSUPGRADE_S19J_AMBIGUOUS_BOS_OVERRIDE} "
    return (
        "#!/bin/sh\n"
        "# DCENT_OS am2 persistent-lab on-target runner (F-1, 2026-05-16).\n"
        "# Stages the canonical repo am2 A/B NAND writer verbatim.\n"
        "# Transport only: known BraiinsOS lacks its Python/helper closure.\n"
        "# NO-auto-reboot route: reboot is shadowed.\n"
        "set -e\n"
        "export PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH\n"
        # Stage only the canonical transaction owner. Raw env transformers
        # are host-only and must never be installed on a miner target.
        f"cp {TARGET_SYSUPGRADE_SCRIPT_REMOTE} /usr/sbin/sysupgrade\n"
        "chmod 0755 /usr/sbin/sysupgrade\n"
        # Shadow `reboot` with a no-op FIRST on PATH so the proven
        # script's final `reboot` (step 6) is inert. This route is
        # NO-auto-reboot by contract; the operator power-cycles and
        # No automatic rollback is claimed; serial/SD recovery must be staged.
        "mkdir -p /tmp/dcent_norun\n"
        "printf '#!/bin/sh\\nexit 0\\n' > /tmp/dcent_norun/reboot\n"
        "chmod 0755 /tmp/dcent_norun/reboot\n"
        "export PATH=/tmp/dcent_norun:$PATH\n"
        # Run the PROVEN writer. -f = force (no interactive [y/N] over
        # SSH). The unsigned-lab env prefix exports BOTH keys the proven
        # writer's raw-squashfs lab path requires:
        #   DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade (key 2 —
        #     the non-release lab status the package MANIFEST.json
        #     carries; the proven writer `exit 1`s if this is unset/
        #     release, even with key 1 set), AND
        #   DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 (key 1 — the package is
        #     unsigned).
        # Both are gated together by `allow_unsigned_lab` (the operator's
        # explicit --accept-unsigned-package-lab-only authorization,
        # threaded from the installer Gate-8a). This lab route is also
        # gated by --accept-am2-persistent-lab + --i-have-recovery
        # + restore_verified;
        # propagating the operator's existing authorization to the
        # canonical writer's unsigned-lab authorization gate. This supplies
        # policy inputs only, not the missing runtime dependency closure.
        # allow_unsigned_lab False → neither key → writer default-refuses.
        f"{_identity_env_prefix}{_lab_env_prefix}"
        f"/usr/sbin/sysupgrade -f {tar_remote}\n"
        "rc=$?\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        f"  echo {sentinel}\n"
        "else\n"
        # A nonzero writer exit is never success. It may occur before, during,
        # or after the boot-selector transaction, so the caller must treat the
        # durable environment as indeterminate rather than claiming no flip.
        "  echo DCENT_TARGET_SYSUPGRADE_FAIL rc=$rc 1>&2\n"
        "  exit \"$rc\"\n"
        "fi\n"
    )


def _build_combined_target_sysupgrade_runner(
    tar_remote: str, expected_sha: str, *, allow_unsigned_lab: bool = False,
) -> str:
    """Build the SINGLE combined on-target runner (F-1 ROOT fix half 2).

    This is the op-count-reduction half of the root fix. Instead of separate
    writer/runner uploads + a separate ``sha256sum`` command + a run command,
    this builds one transport wrapper that:

      1. base64-self-extracts the PROVEN repo writer VERBATIM to
         ``/usr/sbin/sysupgrade`` (byte-identical to what
         `_build_target_sysupgrade_runner` stages),
      2. re-verifies the already-uploaded tarball's SHA256 on-target
         (folded in from the prior separate command; a mismatch echoes
         a distinct sentinel + `exit 1` BEFORE staging/running the
         writer — fail-closed, NO NAND write),
      3. PATH-shadows `reboot` FIRST with a no-op (NO-auto-reboot route
         contract — byte-identical to the thin runner),
      4. runs the PROVEN writer with BOTH unsigned-lab env keys the
         proven writer's raw-squashfs lab path requires —
         `DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade
         DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 /usr/sbin/sysupgrade -f
         <tar>` (key 1 ALONE is not enough — the proven writer `exit
         1`s on the raw-squashfs path if DCENT_PACKAGE_STATUS is unset/
         release),
      5. echoes the success sentinel `DCENT_TARGET_SYSUPGRADE_OK` ONLY
         on `sysupgrade` exit 0; otherwise `exit $rc` (no sentinel).

    This wrapper is not a self-contained deployment bundle. The embedded
    writer still requires Python 3 and its canonical ``/usr/libexec/dcentos``
    helper closure, which the known BraiinsOS source lacks. The writer's own
    dependency preflight therefore refuses before mutation.

    ``allow_unsigned_lab`` carries the operator's explicit unsigned-lab
    authorization (`--accept-unsigned-package-lab-only`, threaded from
    `write_target_sysupgrade` ← installer Gate-8a). When True BOTH lab
    keys are emitted together; when False NEITHER is and the proven
    writer default-refuses (the gate is intact — never a standalone
    bypass; this only propagates the operator's existing explicit
    authorization to the proven writer's SECOND required key).

    The proven writer's atomicity is preserved BYTE-FOR-BYTE: the
    embedded writer is `_load_canonical_writer_script()` output
    verbatim (base64, no transformation); the invocation flags
    (`-f`, and the gated `DCENT_PACKAGE_STATUS=...
    DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1` lab env prefix), the
    reboot-shadow, and the exit-0-only sentinel are identical to the
    thin runner. SHA/extract failures occur before invoking the writer. Once
    the writer starts, however, a nonzero exit may occur before, during, or
    after `fw_setenv`; no sentinel means failed/unknown, not proof that the old
    slot remains selected.

    No `nohup`/`setsid` (absent on lab unit BusyBox). `base64 -d` is the
    same applet `transport/ssh_session.py` already relies on for
    BraiinsOS, so it is known-present on this exact target class.
    """
    import base64 as _b64

    am2_sysupgrade_src = _load_canonical_writer_script()
    su_b64 = _b64.b64encode(
        am2_sysupgrade_src.encode("utf-8")
    ).decode("ascii")
    sentinel = TARGET_SYSUPGRADE_SENTINEL
    sha_mismatch = TARGET_SYSUPGRADE_SHA_MISMATCH
    # Both lab keys are gated by the SAME operator authorization
    # (`allow_unsigned_lab`). The PROVEN writer's raw-squashfs path
    # needs BOTH (key 1 alone → it `exit 1`s with "requires
    # DCENT_PACKAGE_STATUS to be a non-release lab value").
    # `unvalidated_target_sysupgrade` is the exact non-release status
    # `sysupgrade_package_common.sh` bakes into the package
    # MANIFEST.json for target_sysupgrade lab packages.
    _lab_env_prefix = (
        "DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade "
        "DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 "
        if allow_unsigned_lab
        else ""
    )
    _identity_env_prefix = f"{TARGET_SYSUPGRADE_S19J_AMBIGUOUS_BOS_OVERRIDE} "
    # Heredoc bodies are pure base64 (A-Za-z0-9+/=) + newlines — no shell
    # metacharacters — and the heredoc delimiters are quoted so the shell
    # performs zero expansion on the payload. Reconstruction is verbatim.
    return (
        "#!/bin/sh\n"
        "# DCENT_OS am2 persistent-lab COMBINED on-target runner "
        "(F-1 ROOT, 2026-05-16).\n"
        "# Self-extracts the PROVEN repo am2 A/B NAND writer verbatim,\n"
        "# sha-verifies the staged tarball, runs the writer. ONE upload\n"
        "# + ONE run (bounded legacy-dropbear connection budget).\n"
        "# Transport bundle only: the writer's Python/helper dependency\n"
        "# closure is NOT embedded and missing dependencies refuse pre-write.\n"
        "# NO-auto-reboot route: reboot is PATH-shadowed FIRST.\n"
        "set -e\n"
        "export PATH=/usr/sbin:/sbin:/usr/bin:/bin:$PATH\n"
        # 1. Re-verify the already-uploaded tarball BEFORE any write.
        #    Folded in from the prior separate sha command. BusyBox
        #    `sha256sum` is present on this target class (same applet
        #    the prior separate step used).
        f"_want={expected_sha}\n"
        f"_got=$(sha256sum {tar_remote} 2>/dev/null | cut -d' ' -f1)\n"
        "if [ \"$_got\" != \"$_want\" ]; then\n"
        f"  echo {sha_mismatch} want=$_want got=$_got 1>&2\n"
        "  exit 1\n"
        "fi\n"
        # 2. Self-extract the PROVEN writer VERBATIM (base64, quoted
        #    heredoc = zero shell expansion).
        f"base64 -d > {TARGET_SYSUPGRADE_SCRIPT_REMOTE} <<'DCENT_SU_B64'\n"
        f"{su_b64}\n"
        "DCENT_SU_B64\n"
        f"cp {TARGET_SYSUPGRADE_SCRIPT_REMOTE} /usr/sbin/sysupgrade\n"
        "chmod 0755 /usr/sbin/sysupgrade\n"
        # 3. Shadow `reboot` FIRST (NO-auto-reboot contract) — identical
        #    to the thin runner.
        "mkdir -p /tmp/dcent_norun\n"
        "printf '#!/bin/sh\\nexit 0\\n' > /tmp/dcent_norun/reboot\n"
        "chmod 0755 /tmp/dcent_norun/reboot\n"
        "export PATH=/tmp/dcent_norun:$PATH\n"
        # 4. Run the PROVEN writer — byte-identical invocation to the
        #    thin runner (-f, gated unsigned-lab env prefix). The prefix
        #    exports BOTH keys the proven writer's raw-squashfs lab path
        #    requires: DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade
        #    (key 2 — the non-release lab status the package
        #    MANIFEST.json carries; the proven writer `exit 1`s if this
        #    is unset/release even with key 1 set) AND
        #    DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 (key 1). Both gated
        #    together by `allow_unsigned_lab` (operator
        #    --accept-unsigned-package-lab-only). False → neither →
        #    proven writer default-refuses (no standalone bypass).
        f"{_identity_env_prefix}{_lab_env_prefix}"
        f"/usr/sbin/sysupgrade -f {tar_remote}\n"
        "rc=$?\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        # 5. Sentinel ONLY on proven-writer exit 0 (full inactive-slot
        #    write + boot-environment readback-verify + firmware= env flip).
        f"  echo {sentinel}\n"
        "else\n"
        "  echo DCENT_TARGET_SYSUPGRADE_FAIL rc=$rc 1>&2\n"
        "  exit \"$rc\"\n"
        "fi\n"
    )


# ── F-1 transport fix (2026-05-16) ─────────────────────────────────────────
#
# ROOT CAUSE of the lab unit `[10%] Uploading target sysupgrade tarball` →
# `Authentication (password) failed` x3 → `FAILED` (0/1):
# `write_target_sysupgrade` performs the upload + on-target commands via the
# *stateless per-call* transport `ssh_upload` / `ssh_command`
# (transport/ssh.py). `ssh_upload` has NO Node fallback (only paramiko-SFTP
# → sshpass-scp → paramiko-base64-exec); on lab unit (`dropbear_2020.81`,
# paramiko password-auth fails; no sshpass on the Windows host) all three
# fail → `ssh_upload` returns False → the writer returns None → the
# installer reports `Target sysupgrade write failed (transport/auth)`.
#
# The planner SSH (`installer._try_ssh_connect`) was already fixed this
# campaign to fall back to the proven, exit-code-fidelity-preserving
# `NodeSSHSession` for ancient dropbear paramiko cannot authenticate. This
# routes the EXECUTOR's write/upload/exec path through that SAME resolved
# session, identically to the planner.
#
# Contained-change contract:
#   * Legacy stateless transport is STILL tried first (zero behavior change
#     for paramiko-capable targets; all existing writer tests that mock
#     `ssh_upload`/`ssh_command` to succeed never reach the fallback).
#   * Only on a legacy-transport FAILURE do we escalate to the Node-capable
#     session, exactly as the planner does.
#   * Exit-code fidelity is PRESERVED: a session that raises (transport/auth
#     failure, missing sentinel) or returns a non-zero rc MUST surface as a
#     hard failure here — NEVER as silent success. A failed remote
#     write/sha/nohup step aborts the install.


async def _resolve_write_session(miner: Miner, password: str | None):
    """Resolve a working SSH session for the executor write path.

    Delegates to `installer._try_ssh_connect` — the SAME credential-cycling
    + paramiko→NodeSSHSession fallback the planner uses (returns a working
    `NodeSSHSession` on legacy dropbear like lab unit). Deferred import: the
    `installer` module imports this module at top level, so a top-level
    import here would be circular.

    Returns the duck-typed session (SSHSession | NodeSSHSession) or None.
    """
    try:
        from dcent_toolbox.core.installer import _try_ssh_connect
    except Exception as exc:  # pragma: no cover - defensive
        log.debug(f"_resolve_write_session: installer import failed: {exc}")
        return None
    try:
        return await _try_ssh_connect(miner.ip, password or "")
    except Exception as exc:
        log.debug(f"_resolve_write_session: _try_ssh_connect failed: {exc}")
        return None


# ── F-1 ROOT fix (2026-05-16) — bounded executor connection budget ──────────
#
# COORDINATOR-CONFIRMED ROOT CAUSE (across 5 fail-safe lab unit attempts):
# lab unit's `dropbear_2020.81` connection-throttles after ~6 rapid SSH/SFTP
# handshakes and stays locked 30 s+. The planner SSH was already capped
# (`installer._try_ssh_connect` + `_MAX_PARAMIKO_DEAD_END_ATTEMPTS` +
# `_looks_like_pre_handshake_throttle` + `_NODE_THROTTLE_SETTLE_S`). The
# EXECUTOR write path had NO equivalent: it opened a FRESH transport per
# operation. Each `_upload_with_session_fallback`/`_command_with_session_
# fallback` tried the stateless `ssh_upload`/`ssh_command` (3 dead paramiko
# sub-attempts on lab unit) THEN `_resolve_write_session`→`_try_ssh_connect`
# (≤3 paramiko + 1 Node). ~7 ops × ~4 connections ≈ ~28 handshakes ⇒ the
# dropbear locked out by the first small writer-script upload.
#
# ROOT FIX = (1) resolve the transport ONCE for the whole write sequence
# (kills the per-op paramiko storm — the dominant ~3-4× multiplier) +
# (2) collapse the 3 writer-script uploads + the sha-verify into ONE
# combined base64-embedded runner (one upload + one run instead of
# 4 uploads + sha-cmd + a run) + (3) a throttle-aware settle/retry on
# each resolved-context op. Net executor handshakes on lab unit:
#   resolve(≈1) + tarball upload(1) + combined-runner upload(1) +
#   combined-runner run(1) ≈ 4, well under the ~6 lockout threshold.
#
# CONTAINED-CHANGE / ZERO-REGRESSION CONTRACT:
#   * `_ResolvedWriteTransport.resolve()` tries the legacy stateless
#     transport FIRST exactly as before (a paramiko-capable target
#     resolves stateless on the first op and reuses it — the Node path
#     is never built, every existing writer test that mocks
#     `ssh_upload`/`ssh_command` to succeed is byte-for-byte unchanged).
#   * Only once the first resolution proves the stateless transport
#     non-viable do we pin a single resolved `NodeSSHSession` for the
#     REST of this one sequence (the legacy lab unit shape).
#   * Exit-code fidelity is PRESERVED end to end: the resolved session
#     is `NodeSSHSession` whose `exec_command` RAISES on transport/auth
#     failure or a missing exit-code sentinel and returns `(rc, body)`
#     with the REAL remote `$?`. A raised error or `rc != 0` for ANY
#     write step surfaces here as a hard failure (None / match=False),
#     NEVER silent success — identical to the prior per-op helpers.
#   * The proven on-target writer + its invocation semantics
#     (PATH-shadow `reboot` FIRST, `DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1`,
#     inactive-slot-only, env-flip-after-payload-readback, sentinel ONLY
#     on `sysupgrade` exit 0) are byte-identical — see
#     `_build_combined_target_sysupgrade_runner`.
#
# Settle window mirrors the planner's `_NODE_THROTTLE_SETTLE_S`; we
# import the planner's constant + signature detector so the two stay in
# lockstep (one source of truth for "what does a throttle look like").
_EXECUTOR_OP_SETTLE_S = 2.0
# Small inter-operation delay so even the reduced (~4) op set never
# bursts back-to-back into the dropbear's rate window. Cheap insurance
# on top of the count reduction (the count reduction is the real fix).
_EXECUTOR_INTER_OP_DELAY_S = 0.6


# ── F-1 chunked-transfer resilience (2026-05-16) ───────────────────────────
#
# GROUNDED ROOT CAUSE (read-only lab unit inspection, NOT speculative):
# the 26,439,680-byte `dcentos-sysupgrade-am2-s19jpro.tar` is ALWAYS
# truncated on-target to EXACTLY 21,405,696 bytes (a clean 4096
# multiple) — byte-identical across BOTH `tools/sftp_put.js` transfer
# mechanisms (SFTP `fastPut` AND the chunked-exec-stdin fallback). The
# target `/tmp` tmpfs has 78.9 MB free + 140 MB RAM free, so it is NOT
# a disk/RAM constraint: lab unit's `dropbear_2020.81` deterministically
# truncates ANY SINGLE large transfer at ~20.4 MiB. The existing
# on-target SHA gate inside `_build_combined_target_sysupgrade_runner`
# CORRECTLY catches the short reassembled file today and fail-closes
# (no proven-writer run, no NAND write, U-Boot env NOT flipped). That
# fail-closed behaviour is PRESERVED — this layer does not weaken it.
#
# RESILIENCE LAYER: a package larger than a conservative single-transfer
# ceiling is split into ordered ≤8 MiB chunks, EACH transferred in its
# OWN dropbear session (its own size-verified `upload_file`), then
# reassembled on-target with `cat` in numeric order + the parts `rm`'d.
# The EXISTING combined-runner SHA gate then verifies the reassembled
# `tar_remote` against `expected_sha` UNCHANGED — reassembled-file
# integrity is proven by that one existing gate (no second sha gate is
# added). Every failure mode (chunk transfer fail, chunk size mismatch,
# reassembly failure) aborts fail-closed: NO proven-writer run, U-Boot
# env NOT flipped, sentinel NOT emitted, installer result FAILED.
#
# The ceiling (16 MiB) is well under the OBSERVED 21,405,696-byte hard
# truncation limit so every individual chunk transfer stays safely in
# the dropbear's reliable single-transfer window. Chunk size (8 MiB)
# bounds a 26 MB package to 4 chunks → ~4 extra sequential dropbear
# handshakes for the tarball step (was 1). That is a handful of
# SEQUENTIAL transfers (each reuses the resolved node_direct transport,
# never a per-byte reconnect storm) and stays comfortably within the
# legacy-dropbear connection-budget discipline the root fix established.
_SINGLE_TRANSFER_CEILING_BYTES = 16 * 1024 * 1024
_CHUNK_TRANSFER_BYTES = 8 * 1024 * 1024
# On-target part path stem. Parts are `<stem><zero-padded-index>` so a
# lexical `cat <stem>*` is also numeric order (fixed-width index).
_CHUNK_REMOTE_STEM = "/tmp/dcent_su_part_"
_CHUNK_INDEX_WIDTH = 4


def _looks_like_executor_throttle(exc_or_text) -> bool:
    """True when a failure looks like an ancient dropbear refusing the
    connection *before* the SSH handshake (the throttle signature).

    Reuses the planner's `_looks_like_pre_handshake_throttle` markers so
    the executor and planner share ONE definition of the throttle
    signature. Accepts either an exception or a string (some failure
    surfaces here are a `False`/`None` return, not a raise). NEVER
    downgrades a failure into success — only decides whether to settle +
    retry once before failing closed.
    """
    try:
        from dcent_toolbox.core.installer import (
            _looks_like_pre_handshake_throttle,
        )
    except Exception:  # pragma: no cover - defensive
        return False
    if isinstance(exc_or_text, BaseException):
        return _looks_like_pre_handshake_throttle(exc_or_text)
    return _looks_like_pre_handshake_throttle(
        RuntimeError(str(exc_or_text or ""))
    )


# ── F-1 ROOT-MODE fix (2026-05-16) — legacy-dropbear Node-direct mode ───────
#
# COORDINATOR-CONFIRMED, UNAMBIGUOUS ROOT CAUSE (7/7 fail-safe lab unit`
# attempts): lab unit's `dropbear_2020.81` forcibly resets / fails ANY
# paramiko connection (`ConnectionResetError [WinError 10054]` at
# `_check_banner`; `Authentication (password) failed`). It works ~100%
# reliably with the repo Node helpers (`tools/ssh_cmd.js` /
# `tools/sftp_put.js`) using `root`/`root`. Every paramiko socket opened
# against lab unit is POISON — it re-resets/re-throttles the dropbear so
# the subsequent resolution dies BEFORE cleanly landing on the
# known-good Node path. The prior F-1 fix still PROBED paramiko first
# (stateless `ssh_upload`/`ssh_command` → paramiko; `_resolve_ssh_auth`
# → paramiko; `_try_ssh_connect` Phase-1 → ≤3 paramiko dead-ends), so it
# still poisoned lab unit.
#
# ROOT-MODE FIX: a third transport mode — ``node_direct`` — that opens
# ZERO paramiko sockets. The transport resolves with ONE Node-only probe
# FIRST (tools/ssh_cmd.js, a tiny fixed credential list, STOP at first
# success). On success it PINS a single `NodeSSHSession` constructed
# DIRECTLY with the working credential and routes the ENTIRE write
# sequence (auth resolve + tarball upload + combined-runner upload + run
# + verify polls) through `ssh_cmd.js` / `sftp_put.js` only — paramiko
# is never imported, constructed, or connected for this target.
#
# CONTAINED-CHANGE / ZERO-REGRESSION CONTRACT (paramiko-capable units):
#   * `ssh_cmd.js` itself handles modern crypto too, so a Node-direct
#     probe also succeeds on a normal unit — Node-first-for-all is
#     acceptable here and is the cleanest minimal change. The legacy
#     `stateless` / planner-`_try_ssh_connect` paths are PRESERVED as
#     the fallback for the case where the Node helper is unavailable
#     (no `node` on PATH / `tools/ssh_cmd.js` missing), so a
#     paramiko-only environment is byte-for-byte the prior behaviour.
#   * Exit-code fidelity is PRESERVED end-to-end: `node_direct` ops go
#     through the SAME `NodeSSHSession.upload_file` / `exec_command`
#     (raise-on-transport-failure, real remote `$?`, raise-on-missing-
#     sentinel) the legacy session mode used. A raised error or rc!=0
#     for ANY write step → False/None → install FAILED, env NOT
#     flipped. The fail-closed contract is UNCHANGED.
#
# The pinned-credential probe order is the small fixed BraiinsOS-legacy
# set proven on lab unit (`root:root`), then `root:''`, then `root:admin`
# — Node `ssh_cmd.js` probe == ONE connection each, STOP at first
# success; never a big-list cycle, never paramiko. A working cred is
# cached on the transport and reused for ALL subsequent ops.
_NODE_DIRECT_PROBE_CREDS: tuple[tuple[str, str], ...] = (
    ("root", "root"),
    ("root", ""),
    ("root", "admin"),
)
_NODE_DIRECT_PROBE_CMD = "echo __DCENT_NODE_DIRECT_PROBE__"
_NODE_DIRECT_PROBE_TOKEN = "__DCENT_NODE_DIRECT_PROBE__"
_NODE_DIRECT_PROBE_TIMEOUT_S = 12.0


async def _probe_node_direct_cred(
    ip: str, password: str | None,
) -> tuple[str, str] | None:
    """Resolve a working credential over the NODE transport ONLY.

    Runs `tools/ssh_cmd.js` (NEVER paramiko) once per candidate in a
    small fixed order, stopping at the first success. Returns the
    working ``(user, pwd)`` or ``None``. If the Node helper itself is
    unavailable (no `node` / `tools/ssh_cmd.js`) every probe returns
    ``None`` here without raising → the caller falls back to the legacy
    paramiko-capable resolution (zero behaviour change off lab unit-class
    targets in a paramiko-only environment).

    ONE `node` subprocess == ONE dropbear handshake. The candidate list
    is tiny (≤3) and we STOP at the first success, so the worst case is
    3 Node handshakes (typically 1: lab unit answers `root:root`
    immediately) — well under the ~6 lockout threshold and ZERO
    paramiko.
    """
    from dcent_toolbox.transport.ssh import _node_ssh_exec

    # The operator-supplied password (if any) is tried FIRST so an
    # explicit credential always wins, then the fixed legacy set.
    ordered: list[tuple[str, str]] = []
    if password:
        ordered.append(("root", password))
    for cand in _NODE_DIRECT_PROBE_CREDS:
        if cand not in ordered:
            ordered.append(cand)

    for user, pwd in ordered:
        try:
            out = await _node_ssh_exec(
                ip, user, pwd, _NODE_DIRECT_PROBE_CMD,
                _NODE_DIRECT_PROBE_TIMEOUT_S,
            )
        except Exception as exc:  # pragma: no cover - defensive
            log.debug(
                f"{ip}: node-direct probe raised for {user!r}: {exc}"
            )
            out = None
        if out is not None and _NODE_DIRECT_PROBE_TOKEN in out:
            log.debug(
                f"{ip}: node-direct transport resolved on cred "
                f"{user!r} (zero paramiko; pinning for the whole "
                f"write sequence)"
            )
            return (user, pwd)
    return None


# ── PERSISTENT-FLASH stateless-upload truncation fix (2026-05-18) ───────────
#
# THE BLOCKER (proven live on the home XIL S19j Pro lab unit, am2 Zynq,
# DCENT_OS, `dropbear_2025.88`): the operator-authorized persistent NAND
# flash reached `[10%] Uploading target sysupgrade tarball` then the
# on-target `/tmp/dcentos-sysupgrade.tar` was TRUNCATED to 22,097,920 B
# vs the correct 27,125,760 B (~81%). The on-target `[4/5]` SHA gate
# (`_build_combined_target_sysupgrade_runner`) correctly rejected it →
# fail-closed, NO NAND write, U-Boot `firmware=` env NOT flipped, unit
# SAFE — but the flash is BLOCKED purely by this truncated upload.
#
# ROOT CAUSE: commit `007730d6` made the RUNTIME-only upload robust by
# routing `transport/ssh_session.py::SSHSession.upload_bytes/upload_file`'s
# no-sftp fallback through the proven `tools/sftp_put.js` chunked-
# backpressure transport + a fail-closed remote `wc -c`. But the
# PERSISTENT-flash executor (`write_target_sysupgrade` →
# `_ResolvedWriteTransport.upload_resilient` → `upload()` →
# `_upload_once()`) uploads through a SEPARATE path: its `stateless`
# and Unresolved branches call the OLD `transport/ssh.py::ssh_upload`,
# which on lab unit (paramiko CAN auth `dropbear_2025.88`, but DCENT_OS
# dropbear ships NO sftp-server) falls to `_paramiko_upload_via_exec`
# (base64-over-exec). `base64 -d` exits 0 on a TRUNCATED input stream
# and `ssh_upload` has NO post-upload integrity check, so a short upload
# is reported as SUCCESS — the transport layer never fails closed; only
# the on-target `[4/5]` SHA gate caught it. `007730d6`'s
# `test_ssh_session_large_upload.py` never exercised this code path
# (different module, different function) so it stayed fragile.
#
# THE FIX (transport/upload only — mirrors `007730d6` exactly): the
# `stateless`/Unresolved upload now routes through the SAME proven,
# fail-closed mechanism `007730d6` established:
#   * `tools/sftp_put.js` via the shared `_node_sftp_put` (the IDENTICAL
#     chunked-backpressure Node transport `SSHSession._robust_upload_
#     no_sftp` and `NodeSSHSession.upload_file` use — it does correct
#     backpressure + EOF ordering + an internal remote `wc -c` and exits
#     NON-ZERO on a short write), with the MSYS-safe subprocess env
#     (`MSYS_NO_PATHCONV=1` / `MSYS2_ARG_CONV_EXCL=*`) so Git-bash on the
#     Windows host passes the remote POSIX path to `node sftp_put.js`
#     verbatim — byte-for-byte the `007730d6` Windows hardening.
#   * an INDEPENDENT, fail-closed remote `wc -c` readback through the
#     stateless `ssh_command` (the same defense-in-depth as
#     `SSHSession._verify_remote_size`): a short / truncated / unreadable
#     remote RAISES → False here, NEVER downgraded to success.
# If the proven Node helper is unavailable in this environment (no
# `node` / `tools/sftp_put.js`), the legacy `ssh_upload` is still tried
# as a last resort BUT it is now ALSO gated by the fail-closed `wc -c`
# readback, so a truncated legacy-transport upload can no longer be
# observed as success on the persistent path either. The on-target
# `[4/5]` SHA gate, Gate-8a, the 4 corruption-prevention guarantees, the
# proven writer, the reboot-shadow, the sentinel and the
# unsigned-gate are ALL byte-untouched by this layer — it only makes a
# flaky upload fail closed instead of silently truncating.


async def _stateless_remote_size(
    ip: str, user: str, pwd: str, remote_path: str,
) -> int:
    """Read the remote byte count over the stateless `ssh_command`.

    Returns the integer size, or -1 if it cannot be read (unreadable /
    transport failure). Never raises — the caller decides fail-closed.
    """
    out = await ssh_command(
        ip, user, pwd,
        f"wc -c < {remote_path} 2>/dev/null || echo -1",
        timeout=30.0,
    )
    if out is None:
        return -1
    tok = out.strip().split()[:1]
    if not tok:
        return -1
    try:
        return int(tok[0])
    except ValueError:
        return -1


async def _robust_stateless_upload(
    ip: str, user: str, pwd: str, local_path: Path, remote_path: str,
    timeout: float, expected_size: int,
) -> bool:
    """Fail-closed stateless upload for the persistent-flash path.

    Mirrors `007730d6`'s `SSHSession._robust_upload_no_sftp` +
    `_verify_remote_size` for the SEPARATE `_ResolvedWriteTransport`
    stateless path that `007730d6` did not touch. Route order:

      1. The PROVEN `tools/sftp_put.js` chunked-backpressure transport
         (the SAME `_node_sftp_put` `007730d6`/`NodeSSHSession` use,
         MSYS-safe env) — it exits NON-ZERO on a short/truncated write.
      2. Only if the Node helper is UNAVAILABLE (no `node` /
         `tools/sftp_put.js`), the legacy `ssh_upload` as a last resort.

    In BOTH cases an INDEPENDENT, fail-closed remote `wc -c` readback
    MUST equal `expected_size` or this returns False. A short /
    truncated / unreadable remote is NEVER reported as success — the
    transport layer fails closed, defense-in-depth on top of the
    on-target `[4/5]` SHA gate (which stays the backstop). Returns True
    only on a byte-count-verified upload.
    """
    from dcent_toolbox.transport.ssh_session import _node_sftp_put

    transferred = False
    if find_node_tool("sftp_put.js") is not None:
        # Proven chunked-backpressure Node transport (007730d6 path).
        if await _node_sftp_put(
            ip, user, pwd, str(local_path), remote_path,
            max(timeout, 120.0),
        ):
            transferred = True
        else:
            log.debug(
                f"{ip}: robust stateless upload — sftp_put.js returned "
                f"non-zero (fail-closed; treated as a failed transfer) "
                f"for {remote_path}"
            )
    else:
        # No `node`/`tools/sftp_put.js` in this environment → legacy
        # `ssh_upload` as a LAST resort, but now gated by the
        # fail-closed `wc -c` readback below (a truncated legacy upload
        # can no longer be observed as success on the persistent path).
        log.debug(
            f"{ip}: robust stateless upload — proven Node helper "
            f"unavailable; legacy ssh_upload last-resort + fail-closed "
            f"size verify for {remote_path}"
        )
        transferred = await ssh_upload(
            ip, user, pwd, local_path, remote_path, timeout=timeout,
        )

    if not transferred:
        return False

    # Defense in depth: independently confirm the byte count before
    # anyone treats the file as flashable (mirrors `007730d6`'s
    # `_verify_remote_size`). A short/truncated/unreadable remote → the
    # transport fails closed here, NEVER reported as success.
    remote = await _stateless_remote_size(ip, user, pwd, remote_path)
    if remote != expected_size:
        log.debug(
            f"{ip}: robust stateless upload size mismatch on "
            f"{remote_path} (remote={remote} expected={expected_size}) — "
            f"refusing to report a truncated upload as success "
            f"(fail-closed)"
        )
        return False
    return True


class _ResolvedWriteTransport:
    """Single resolved SSH transport reused for the whole write sequence.

    Resolved ONCE at the top of `write_target_sysupgrade`. Three modes:

    * ``node_direct`` — the F-1 ROOT-MODE legacy-dropbear path. ONE
      Node-only probe (`tools/ssh_cmd.js`, ZERO paramiko) resolved a
      working credential, so a single `NodeSSHSession` is constructed
      DIRECTLY with that pinned credential and EVERY op (upload via
      `tools/sftp_put.js`, command via `tools/ssh_cmd.js`) goes through
      it. **No paramiko socket is ever opened against this target** —
      paramiko is the poison on lab unit's `dropbear_2020.81`. This is the
      first mode attempted; it succeeds for lab unit AND for normal units
      (Node handles modern crypto too).
    * ``stateless`` — legacy `transport/ssh.py` per-call helpers (the
      pre-F1-ROOT-MODE behaviour). Only reached when the Node helper is
      unavailable (no `node` / `tools/ssh_cmd.js`). Byte-for-byte the
      prior path; the Node session is never built.
    * ``session`` — the stateless transport is non-viable AND Node-direct
      was not pinned: resolve ONE `NodeSSHSession` via the planner's
      `_try_ssh_connect` (paramiko-storm-capped + throttle-settle-aware)
      and reuse it. Preserved fallback only.

    Every op goes through `upload()` / `command()` which add a
    throttle-aware settle+single-retry and a small inter-op delay. The
    fail-closed contract is unchanged: a failed upload → `upload()`
    returns False; a failed/raised/`rc!=0` command → `command()` returns
    None. The caller maps either to a `*_failed` stage → install FAILED.
    """

    def __init__(self, miner: Miner, user: str, pwd: str,
                 password: str | None):
        self.miner = miner
        self.user = user
        self.pwd = pwd
        self.password = password
        # None until resolved; then "node_direct", "stateless" or
        # "session".
        self.mode: str | None = None
        self._session = None  # the single pinned NodeSSHSession
        # node_direct mode: the pinned (user, pwd) the Node-only probe
        # proved, reused for every op without re-probing.
        self._node_direct_cred: tuple[str, str] | None = None
        self._first_op = True

    async def resolve(self) -> None:
        """Resolve the transport mode ONCE, paramiko-free if possible.

        ROOT-MODE: try a Node-only credential probe FIRST (ZERO
        paramiko). On success pin ``node_direct`` + the working
        credential and construct the single `NodeSSHSession` DIRECTLY —
        the rest of the write sequence never touches paramiko or the
        legacy `_try_ssh_connect` cred-cycle. Only if the Node helper is
        UNAVAILABLE (probe returns None for every candidate — no `node`
        / `tools/ssh_cmd.js`) is the mode left unresolved so the legacy
        stateless/session fallback handles a paramiko-only environment
        exactly as before (zero behaviour change there).

        Idempotent and fail-soft: never raises (a failed resolve just
        leaves `mode=None` and the op path's existing fallback runs,
        which fails closed on its own if nothing works).
        """
        if self.mode is not None:
            return
        try:
            cred = await _probe_node_direct_cred(
                self.miner.ip, self.password,
            )
        except Exception as exc:  # pragma: no cover - defensive
            log.debug(
                f"{self.miner.ip}: node-direct resolve raised "
                f"({exc}); falling back to legacy transport resolution"
            )
            cred = None
        if cred is None:
            # Node helper unavailable for this host/env. Leave mode
            # unresolved → the op path's stateless/session probe runs
            # (the paramiko-capable / paramiko-only legacy behaviour,
            # byte-for-byte unchanged).
            log.debug(
                f"{self.miner.ip}: node-direct probe did not resolve a "
                f"credential; using the legacy stateless/session path"
            )
            return
        nuser, npwd = cred
        from dcent_toolbox.transport.ssh_session import NodeSSHSession

        session = NodeSSHSession(
            self.miner.ip, user=nuser, password=npwd,
        )
        try:
            await session.connect()
        except Exception as exc:
            # The probe answered but the duck-typed session's own
            # rc-fidelity connect check failed. Do NOT silently degrade
            # to paramiko (that is the poison). Leave node_direct
            # un-pinned; the op-path stateless/session fallback decides
            # (and will itself fail closed if nothing works).
            log.debug(
                f"{self.miner.ip}: node-direct session connect failed "
                f"after a successful probe ({exc}); not pinning "
                f"node_direct"
            )
            return
        self._session = session
        self._node_direct_cred = (nuser, npwd)
        # Pin the working Node cred as THE transport credential so any
        # incidental legacy-path read uses it too (defensive; the op
        # path never leaves node_direct once pinned).
        self.user, self.pwd = nuser, npwd
        self.mode = "node_direct"
        log.debug(
            f"{self.miner.ip}: transport pinned node_direct (cred "
            f"{nuser!r}); ZERO paramiko for the whole write sequence"
        )

    async def _interop_pause(self) -> None:
        if not self._first_op:
            await asyncio.sleep(_EXECUTOR_INTER_OP_DELAY_S)
        self._first_op = False

    async def _ensure_node_direct_session(self):
        """Return the pinned node_direct `NodeSSHSession` (or None).

        Reconstructs (still Node-only, same pinned cred — ZERO paramiko)
        if the duck-typed session dropped its connected flag. Never
        touches paramiko or `_try_ssh_connect`.
        """
        if self._session is not None and getattr(
            self._session, "is_connected", True
        ):
            return self._session
        if self._node_direct_cred is None:  # pragma: no cover - defensive
            return None
        from dcent_toolbox.transport.ssh_session import NodeSSHSession

        nuser, npwd = self._node_direct_cred
        session = NodeSSHSession(self.miner.ip, user=nuser, password=npwd)
        try:
            await session.connect()
        except Exception as exc:
            log.debug(
                f"{self.miner.ip}: node_direct session re-connect "
                f"failed ({exc})"
            )
            return None
        self._session = session
        return session

    async def _ensure_session(self):
        """Resolve (once) and cache the single Node-capable session.

        Returns the session or None. After the first call the SAME object
        is returned without re-resolving — this is the whole point: one
        `_try_ssh_connect` for the entire executor sequence instead of one
        per op (the ~3-4× connection multiplier the root cause hinges on).
        """
        if self._session is not None and getattr(
            self._session, "is_connected", True
        ):
            return self._session
        session = await _resolve_write_session(self.miner, self.password)
        if session is None:
            return None
        self._session = session
        return session

    async def _upload_once(self, local_path: Path, remote_path: str,
                           timeout: float) -> bool:
        """One upload attempt honouring the resolved mode (no retry)."""
        if self.mode == "node_direct":
            # ROOT-MODE: pinned `NodeSSHSession` (Node-only, ZERO
            # paramiko). `upload_file` uses `tools/sftp_put.js` and
            # RAISES on transport/auth failure or a remote-size
            # mismatch — caught here as a hard False (never a silent
            # success). No stateless/`_try_ssh_connect` paramiko path.
            session = await self._ensure_node_direct_session()
            if session is None:
                return False
            try:
                await session.upload_file(str(local_path), remote_path)
                return True
            except Exception as exc:
                log.debug(
                    f"{self.miner.ip}: node_direct upload_file failed "
                    f"for {remote_path}: {exc}"
                )
                self._last_failure = exc
                return False
        if self.mode == "stateless":
            # PERSISTENT-FLASH truncation fix (2026-05-18): the bare
            # `ssh_upload` here had NO post-upload integrity check — on
            # lab unit (`dropbear_2025.88`, paramiko-auth OK, NO sftp-
            # server) it falls to base64-over-exec which `base64 -d`
            # exits 0 on a TRUNCATED stream, so a short upload of the
            # 27 MB sysupgrade tarball was reported as success (the
            # blocker; only the on-target `[4/5]` SHA gate caught it).
            # Route through the SAME proven `007730d6` mechanism
            # (`tools/sftp_put.js` chunked-backpressure + a fail-closed
            # remote `wc -c`) so a truncated upload fails CLOSED at the
            # transport layer, never reported as success.
            return await _robust_stateless_upload(
                self.miner.ip, self.user, self.pwd, local_path,
                remote_path, timeout, local_path.stat().st_size,
            )
        if self.mode == "session":
            session = await self._ensure_session()
            if session is None:
                return False
            try:
                await session.upload_file(str(local_path), remote_path)
                return True
            except Exception as exc:
                log.debug(
                    f"{self.miner.ip}: resolved session upload_file "
                    f"failed for {remote_path}: {exc}"
                )
                # Surface the throttle signature to the retry layer.
                self._last_failure = exc
                return False
        # Unresolved: probe stateless first (paramiko-capable units
        # resolve here on op 1 and stay stateless), else pin the Node
        # session for the rest of THIS sequence.
        #
        # PERSISTENT-FLASH truncation fix (2026-05-18): the probe now
        # goes through the fail-closed `_robust_stateless_upload`
        # (proven `tools/sftp_put.js` + an independent remote `wc -c`)
        # instead of the bare `ssh_upload`. A truncated upload (the
        # lab unit blocker — base64-over-exec reporting a short tarball as
        # success) returns False here, so it can never pin `stateless`
        # / return True with a short file; it correctly escalates to
        # the pinned Node session (also robust + fail-closed) exactly
        # as a hard transport failure already did.
        if await _robust_stateless_upload(
            self.miner.ip, self.user, self.pwd, local_path,
            remote_path, timeout, local_path.stat().st_size,
        ):
            self.mode = "stateless"
            return True
        log.debug(
            f"{self.miner.ip}: robust stateless upload non-viable for "
            f"{remote_path}; pinning the Node session for the rest of "
            f"this write sequence (legacy-dropbear connection budget)"
        )
        session = await self._ensure_session()
        if session is None:
            return False
        self.mode = "session"
        try:
            await session.upload_file(str(local_path), remote_path)
            return True
        except Exception as exc:
            log.debug(
                f"{self.miner.ip}: pinned session upload_file failed: {exc}"
            )
            self._last_failure = exc
            return False

    async def upload(self, local_path: Path, remote_path: str,
                     timeout: float) -> bool:
        """Upload `local_path` → `remote_path`, throttle-aware.

        Returns True only on a verified upload (NodeSSHSession.upload_file
        raises on a remote-size mismatch, caught as False here). On a
        pre-handshake-throttle signature, settle once and retry exactly
        once before failing closed.
        """
        await self._interop_pause()
        self._last_failure = None
        if await self._upload_once(local_path, remote_path, timeout):
            return True
        if _looks_like_executor_throttle(getattr(self, "_last_failure", None)):
            log.debug(
                f"{self.miner.ip}: executor upload hit a pre-handshake "
                f"throttle; settling {_EXECUTOR_OP_SETTLE_S}s and "
                f"retrying once"
            )
            await asyncio.sleep(_EXECUTOR_OP_SETTLE_S)
            self._last_failure = None
            if await self._upload_once(local_path, remote_path, timeout):
                return True
        return False

    async def upload_resilient(
        self, local_path: Path, remote_path: str, timeout: float,
    ) -> bool:
        """Upload `local_path` → `remote_path`, defeating the legacy-

        dropbear single-transfer truncation.

        Packages at or below `_SINGLE_TRANSFER_CEILING_BYTES` take the
        EXISTING single `upload()` path UNCHANGED (zero behaviour change
        for small files / other platforms / every existing test that
        mocks an upload to succeed — none exceed the ceiling).

        Larger packages are split into ordered ≤`_CHUNK_TRANSFER_BYTES`
        chunks. EACH chunk is uploaded with the SAME size-verified
        `upload()` (its OWN dropbear session via the resolved transport;
        `NodeSSHSession.upload_file` does its own remote `wc -c` so a
        truncated chunk already raises → `upload()` returns False), then
        an independent `wc -c` re-confirms the chunk landed at its EXACT
        expected byte count. Any chunk transfer failure or chunk-size
        mismatch aborts fail-closed (parts cleaned up, return False) →
        the caller does NO proven-writer run, NO env flip.

        On all chunks verified, the parts are `cat`'d in numeric order
        into `remote_path` (fixed-width zero-padded index ⇒ lexical
        glob == numeric order) and `rm`'d. NO sha gate is added here —
        the EXISTING `_build_combined_target_sysupgrade_runner` SHA gate
        verifies the reassembled `remote_path` against `expected_sha`
        exactly as it does today; reassembled-file integrity is proven
        by that one existing gate. A `cat`/`rm` failure (rc!=0 → command
        returns None) or a post-reassembly size mismatch aborts
        fail-closed too.
        """
        local_path = Path(local_path)
        size = local_path.stat().st_size
        if size <= _SINGLE_TRANSFER_CEILING_BYTES:
            # Backward-compatible: the existing single-transfer path,
            # byte-for-byte unchanged for everything at/under the ceiling.
            return await self.upload(local_path, remote_path, timeout)

        nchunks = (size + _CHUNK_TRANSFER_BYTES - 1) // _CHUNK_TRANSFER_BYTES
        log.debug(
            f"{self.miner.ip}: {local_path.name} is {size} B > "
            f"{_SINGLE_TRANSFER_CEILING_BYTES} B single-transfer ceiling; "
            f"splitting into {nchunks} ≤{_CHUNK_TRANSFER_BYTES} B chunks "
            f"(legacy-dropbear single-transfer truncation defeat)"
        )

        part_paths: list[str] = []
        # Per-chunk timeout: a fraction of the whole-file budget with a
        # sane floor — a single ≤8 MiB chunk transfers fast even on a
        # slow legacy unit; keep generous headroom.
        per_chunk_timeout = max(timeout / max(nchunks, 1), 120.0)

        try:
            with open(local_path, "rb") as fh:
                for idx in range(nchunks):
                    blob = fh.read(_CHUNK_TRANSFER_BYTES)
                    if not blob:  # pragma: no cover - size math guard
                        break
                    expected_chunk_len = len(blob)
                    part_remote = (
                        f"{_CHUNK_REMOTE_STEM}"
                        f"{idx:0{_CHUNK_INDEX_WIDTH}d}"
                    )
                    with tempfile.NamedTemporaryFile(
                        delete=False, prefix="dcent-su-part-",
                        suffix=".bin",
                    ) as _pf:
                        _pf.write(blob)
                        part_local = Path(_pf.name)
                    try:
                        ok = await self.upload(
                            part_local, part_remote, per_chunk_timeout,
                        )
                    finally:
                        part_local.unlink(missing_ok=True)
                    if not ok:
                        log.debug(
                            f"{self.miner.ip}: chunk {idx + 1}/{nchunks} "
                            f"upload FAILED ({part_remote}); aborting "
                            f"fail-closed (no reassembly, no write)"
                        )
                        return False
                    part_paths.append(part_remote)
                    # Independent size re-confirmation of THIS chunk
                    # (defense-in-depth on top of upload_file's own
                    # remote wc -c). A short/garbled chunk → abort.
                    sz_out = await self.command(
                        f"wc -c < {part_remote} 2>/dev/null || echo -1",
                        30.0,
                    )
                    landed = (sz_out or "").strip().split()[:1]
                    if landed != [str(expected_chunk_len)]:
                        log.debug(
                            f"{self.miner.ip}: chunk {idx + 1}/{nchunks} "
                            f"size mismatch on {part_remote} "
                            f"(remote={landed!r} "
                            f"expected={expected_chunk_len}); aborting "
                            f"fail-closed"
                        )
                        return False

            # All chunks verified on-target. Reassemble in numeric order
            # (fixed-width index ⇒ glob is numeric) then drop the parts.
            # A non-zero rc → command() returns None → fail-closed.
            reasm = await self.command(
                f"cat {_CHUNK_REMOTE_STEM}* > {remote_path} && "
                f"rm -f {_CHUNK_REMOTE_STEM}* && "
                f"wc -c < {remote_path} 2>/dev/null || echo -1",
                120.0,
            )
            reasm_sz = (reasm or "").strip().split()[-1:]
            if reasm_sz != [str(size)]:
                log.debug(
                    f"{self.miner.ip}: reassembled {remote_path} size "
                    f"mismatch (remote={reasm_sz!r} expected={size}); "
                    f"aborting fail-closed (the existing combined-runner "
                    f"SHA gate would also reject this — belt + braces)"
                )
                return False
            log.debug(
                f"{self.miner.ip}: {nchunks} chunks reassembled into "
                f"{remote_path} ({size} B); the EXISTING on-target SHA "
                f"gate now verifies it unchanged"
            )
            return True
        finally:
            # Best-effort cleanup of any parts left by a mid-sequence
            # abort (the success path already rm'd them). Never masks a
            # failure: a leftover part on a fail-closed return is inert
            # (no reassembly happened) and /tmp is tmpfs.
            if part_paths:
                try:
                    await self.command(
                        f"rm -f {_CHUNK_REMOTE_STEM}*", 30.0,
                    )
                except Exception:  # pragma: no cover - defensive
                    pass

    async def _command_once(self, cmd: str, timeout: float) -> str | None:
        """One command attempt honouring the resolved mode (no retry).

        Preserves exit-code fidelity: in session / node_direct mode a
        raised transport/auth/sentinel error OR a non-zero rc → None
        (never the body, so a substring-checking caller cannot
        false-pass).
        """
        if self.mode == "node_direct":
            # ROOT-MODE: pinned `NodeSSHSession.exec_command`
            # (`tools/ssh_cmd.js`, ZERO paramiko). It RAISES on
            # transport/auth failure or a missing exit-code sentinel,
            # and returns the REAL remote `$?` — a raised error or
            # rc!=0 → None here (exit-code fidelity; a substring-
            # checking caller can never false-pass on a failed step).
            session = await self._ensure_node_direct_session()
            if session is None:
                return None
            try:
                rc, body = await session.exec_command(cmd, timeout=timeout)
            except Exception as exc:
                log.debug(
                    f"{self.miner.ip}: node_direct exec_command "
                    f"raised: {exc}"
                )
                self._last_failure = exc
                return None
            if rc != 0:
                log.debug(
                    f"{self.miner.ip}: node_direct rc={rc} for: {cmd!r}"
                )
                return None
            return body
        if self.mode == "stateless":
            return await ssh_command(
                self.miner.ip, self.user, self.pwd, cmd, timeout=timeout,
            )
        if self.mode == "session":
            session = await self._ensure_session()
            if session is None:
                return None
            try:
                rc, body = await session.exec_command(cmd, timeout=timeout)
            except Exception as exc:
                log.debug(
                    f"{self.miner.ip}: resolved session exec_command "
                    f"raised: {exc}"
                )
                self._last_failure = exc
                return None
            if rc != 0:
                log.debug(
                    f"{self.miner.ip}: resolved session rc={rc} for: "
                    f"{cmd!r}"
                )
                return None
            return body
        # Unresolved: stateless probe first, else pin the Node session.
        out = await ssh_command(
            self.miner.ip, self.user, self.pwd, cmd, timeout=timeout,
        )
        if out is not None:
            self.mode = "stateless"
            return out
        log.debug(
            f"{self.miner.ip}: stateless ssh_command non-viable; pinning "
            f"the Node session for the rest of this write sequence"
        )
        session = await self._ensure_session()
        if session is None:
            return None
        self.mode = "session"
        try:
            rc, body = await session.exec_command(cmd, timeout=timeout)
        except Exception as exc:
            log.debug(
                f"{self.miner.ip}: pinned session exec_command raised: {exc}"
            )
            self._last_failure = exc
            return None
        if rc != 0:
            log.debug(
                f"{self.miner.ip}: pinned session rc={rc} for: {cmd!r}"
            )
            return None
        return body

    async def command(self, cmd: str, timeout: float) -> str | None:
        """Run `cmd`, throttle-aware. None on any failure (fail-closed)."""
        await self._interop_pause()
        self._last_failure = None
        out = await self._command_once(cmd, timeout)
        if out is not None:
            return out
        if _looks_like_executor_throttle(getattr(self, "_last_failure", None)):
            log.debug(
                f"{self.miner.ip}: executor command hit a pre-handshake "
                f"throttle; settling {_EXECUTOR_OP_SETTLE_S}s and "
                f"retrying once"
            )
            await asyncio.sleep(_EXECUTOR_OP_SETTLE_S)
            self._last_failure = None
            out = await self._command_once(cmd, timeout)
            if out is not None:
                return out
        return None

    def close(self) -> None:
        if self._session is not None:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None


async def _upload_with_session_fallback(
    miner: Miner,
    user: str,
    pwd: str,
    local_path: Path,
    remote_path: str,
    password: str | None,
    timeout: float,
) -> bool:
    """Upload via the legacy stateless transport, else a Node-capable session.

    Returns True only on a verified upload. The session path uses
    `upload_file` (NodeSSHSession verifies the remote byte count + raises on
    mismatch) — a transport/auth failure RAISES inside the session and is
    caught here as a hard False, never a silent success.
    """
    if await ssh_upload(miner.ip, user, pwd, local_path, remote_path, timeout=timeout):
        return True
    log.debug(
        f"{miner.ip}: stateless ssh_upload failed for {remote_path}; "
        f"escalating to the Node-capable session fallback (planner path)"
    )
    session = await _resolve_write_session(miner, password)
    if session is None:
        return False
    try:
        await session.upload_file(str(local_path), remote_path)
        return True
    except Exception as exc:
        log.debug(f"{miner.ip}: session upload_file failed: {exc}")
        return False
    finally:
        try:
            session.close()
        except Exception:
            pass


async def _command_with_session_fallback(
    miner: Miner,
    user: str,
    pwd: str,
    cmd: str,
    password: str | None,
    timeout: float,
) -> str | None:
    """Run `cmd` via the legacy stateless transport, else a Node session.

    The stateless `ssh_command` returns stdout-or-None (no exit-code
    fidelity). When it returns None we escalate to the resolved session and
    run the command with REAL exit-code recovery: a non-zero rc or a raised
    transport/auth/sentinel error returns None here so the caller's
    sha-mismatch / nohup-not-kicked / verify-absent guards fail the install
    closed — a failed remote step is NEVER reported as success.
    """
    out = await ssh_command(miner.ip, user, pwd, cmd, timeout=timeout)
    if out is not None:
        return out
    log.debug(
        f"{miner.ip}: stateless ssh_command returned None; escalating to "
        f"the Node-capable session fallback (planner path)"
    )
    session = await _resolve_write_session(miner, password)
    if session is None:
        return None
    try:
        rc, body = await session.exec_command(cmd, timeout=timeout)
    except Exception as exc:
        # Transport/auth failure or missing exit-code sentinel — the
        # NodeSSHSession contract RAISES rather than assume rc=0. Treat as
        # a hard failure (None), never success.
        log.debug(f"{miner.ip}: session exec_command raised: {exc}")
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass
    if rc != 0:
        # Real remote non-zero exit. Surfacing the body would let a caller
        # that only checks substring membership (e.g. "NOHUP_OK") wrongly
        # pass on a failed step, so fail closed.
        log.debug(f"{miner.ip}: session exec_command rc={rc} for: {cmd!r}")
        return None
    return body


async def _corroborate_target_sysupgrade_on_target(
    txp: "_ResolvedWriteTransport", ip: str,
) -> tuple[bool, str]:
    """ON-TARGET corroboration of a genuine persistent flash (F-1).

    Runs ONLY when the in-stream `DCENT_TARGET_SYSUPGRADE_OK` sentinel
    was NOT returned through the install SSH stream (the legacy
    `dropbear_2020.81` artifact: the runner genuinely produced the
    sentinel + completed on-target, but its stdout was not reliably
    relayed back). It re-reads the runner's OWN on-target evidence over
    the SAME already-resolved transport (`txp` — the node_direct/Node
    path that worked for the flash on the AM2 XIL unit; NO paramiko, NO new
    credential probe, a couple of bounded read-only commands).

    Returns ``(True, reason)`` STRICTLY IFF the full conjunction holds:

      (a) the on-target runner log ``/tmp/dcent_target_sysupgrade.log``
          exists AND contains the literal ``DCENT_TARGET_SYSUPGRADE_OK``
          sentinel (the runner's OWN on-target success record), AND
      (b) that same log contains ``[5/5] Update complete`` (the
          canonical writer reached its final step), AND
      (c) the live durable U-Boot env genuinely committed the flip:
          ``fw_printenv firmware`` == the slot the runner's [4/5] log
          line records it flipped TO (the on-target-computed
          INACTIVE_FW, parsed from the SAME log — the executor cannot
          know it a priori) AND ``fw_printenv upgrade_stage`` == ``0``
          AND ``fw_printenv first_boot`` == ``yes`` AND ``fw_printenv``
          emits NEITHER ``Bad CRC`` NOR ``using
          default environment`` (U-Boot's own env-validity criterion —
          the same full tuple the canonical writer's [4/5] verify gate
          uses).

    ANY missing / unreadable / mismatched / ambiguous element, OR the
    probe transport itself failing/erroring/timing out (``txp.command``
    returns ``None`` on rc!=0 / raise / timeout — fail-closed by
    construction), returns ``(False, reason)``. Unknown == FAILED. This
    is a STRICT false-NEGATIVE fix: it can ONLY upgrade a
    genuinely-completed-but-unreported flash to success; it can NEVER
    convert a genuine failure (no sentinel in log / log absent / wrong
    slot / Bad CRC / stage!=0 / first_boot!=yes / probe failure) into a
    reported success.
    """
    # (a)+(b): one bounded read of the runner's own on-target log. The
    # runner redirected its FULL stdout/stderr here (`sh <combined>
    # >LOG 2>&1`). `txp.command` returns None on ANY failure (rc!=0 /
    # raise / timeout) → fail-closed.
    log_out = await txp.command(
        f"cat {TARGET_SYSUPGRADE_LOG_REMOTE} 2>/dev/null", 30.0,
    )
    if log_out is None:
        return (
            False,
            "on-target corroboration: could not read "
            f"{TARGET_SYSUPGRADE_LOG_REMOTE} (probe transport failure or "
            "log absent) — fail-closed",
        )
    if TARGET_SYSUPGRADE_SENTINEL not in log_out:
        return (
            False,
            "on-target corroboration: runner success sentinel "
            f"{TARGET_SYSUPGRADE_SENTINEL!r} NOT present in "
            f"{TARGET_SYSUPGRADE_LOG_REMOTE} — the runner did NOT record "
            "a successful proven-writer exit; fail-closed",
        )
    if TARGET_SYSUPGRADE_COMPLETE_MARKER not in log_out:
        return (
            False,
            "on-target corroboration: "
            f"{TARGET_SYSUPGRADE_COMPLETE_MARKER!r} NOT present in "
            f"{TARGET_SYSUPGRADE_LOG_REMOTE} — the canonical writer did "
            "NOT reach its final step; fail-closed",
        )
    # The runner's OWN [4/5] line records the slot the canonical writer
    # flipped the U-Boot `firmware=` env TO (its on-target-computed
    # INACTIVE_FW — the active slot is read from /proc/cmdline on the
    # miner, so the executor cannot know it a priori). Parse it; if the
    # log claims success but lacks this line the evidence is internally
    # inconsistent → fail-closed.
    _m = _TARGET_SYSUPGRADE_FWFLIP_RE.search(log_out)
    if _m is None:
        return (
            False,
            "on-target corroboration: the runner log records success "
            "but is missing the '[4/5] U-Boot env updated: "
            "firmware=<N>' slot line — internally inconsistent "
            "evidence; fail-closed",
        )
    intended_inactive_fw = _m.group(1)

    # (c): INDEPENDENTLY confirm the live durable env genuinely
    # committed the flip — U-Boot's OWN criterion, the same full tuple the
    # canonical writer's [4/5] verify gate uses. One bounded
    # `fw_printenv` read of all keys. rc!=0 / raise / timeout →
    # txp.command None → fail-closed.
    fwp_out = await txp.command(
        "fw_printenv firmware upgrade_stage first_boot 2>&1", 30.0,
    )
    if fwp_out is None:
        return (
            False,
            "on-target corroboration: live `fw_printenv firmware "
            "upgrade_stage first_boot` could not be read (probe transport failure "
            "or fw_printenv errored) — fail-closed",
        )
    for _sig in _FW_PRINTENV_BAD_ENV_SIGNATURES:
        if _sig in fwp_out:
            return (
                False,
                "on-target corroboration: live `fw_printenv` reports "
                f"{_sig!r} — the durable U-Boot env is NOT CRC-valid; "
                "the flip is NOT genuinely committed; fail-closed",
            )
    # Count every occurrence before validating values. Parsing only valid
    # values would let a valid line hide a second malformed/attacker-controlled
    # duplicate (for example ``firmware=2`` plus ``firmware=garbage``).
    _fw_values = re.findall(r"^firmware=([^\r\n]*)", fwp_out, re.MULTILINE)
    _stage_values = re.findall(
        r"^upgrade_stage=([^\r\n]*)", fwp_out, re.MULTILINE,
    )
    _first_boot_values = re.findall(
        r"^first_boot=([^\r\n]*)", fwp_out, re.MULTILINE,
    )
    if not all(
        len(values) == 1
        for values in (_fw_values, _stage_values, _first_boot_values)
    ):
        return (
            False,
            "on-target corroboration: live `fw_printenv` did not yield exactly "
            "one firmware=, upgrade_stage=, and first_boot= field — missing or "
            "ambiguous durable env state; fail-closed",
        )
    if (
        re.fullmatch(r"[0-9]+", _fw_values[0]) is None
        or re.fullmatch(r"[0-9]+", _stage_values[0]) is None
        or re.fullmatch(r"[^\s]+", _first_boot_values[0]) is None
    ):
        return (
            False,
            "on-target corroboration: live `fw_printenv` yielded a malformed "
            "firmware=, upgrade_stage=, or first_boot= value; fail-closed",
        )
    live_fw = _fw_values[0]
    live_stage = _stage_values[0]
    live_first_boot = _first_boot_values[0]
    if live_fw != intended_inactive_fw:
        return (
            False,
            "on-target corroboration: live durable `fw_printenv "
            f"firmware`={live_fw} does NOT match the slot the runner "
            f"flipped TO (firmware={intended_inactive_fw}) — the env "
            "still points at the OLD slot; the flip did NOT commit; "
            "fail-closed",
        )
    if live_stage != "0":
        return (
            False,
            "on-target corroboration: live durable `fw_printenv "
            f"upgrade_stage`={live_stage} != 0 — the transaction stage "
            "was not set as required; the flip is NOT cleanly committed; "
            "fail-closed",
        )
    if live_first_boot != "yes":
        return (
            False,
            "on-target corroboration: live durable `fw_printenv "
            f"first_boot`={live_first_boot!r} != 'yes' — the complete "
            "boot-selector tuple is not committed; fail-closed",
        )
    return (
        True,
        "in-stream sentinel not returned (legacy dropbear); ON-TARGET "
        f"corroboration PASSED: {TARGET_SYSUPGRADE_SENTINEL} + "
        f"'{TARGET_SYSUPGRADE_COMPLETE_MARKER}' in "
        f"{TARGET_SYSUPGRADE_LOG_REMOTE} AND live fw_printenv confirms "
        f"durable firmware={intended_inactive_fw} upgrade_stage=0 first_boot=yes "
        "(no Bad CRC / default env)",
    )


async def write_target_sysupgrade(
    miner: Miner,
    image_path: Path,
    artifact_dir: Path,
    password: str | None = None,
    reboot_wait_s: float = TARGET_SYSUPGRADE_REBOOT_WAIT_S,
    verify_polls: int = TARGET_SYSUPGRADE_VERIFY_POLLS,
    verify_poll_interval_s: float = TARGET_SYSUPGRADE_VERIFY_POLL_INTERVAL_S,
    allow_unsigned_lab: bool = False,
) -> dict | None:
    """Upload + execute a DCENT_OS sysupgrade tarball on an am2 S19j Pro Zynq.

    Used by the `braiinsos-am2-s19jpro-zynq-persistent-lab` install route.
    This executor is EXPERIMENTAL: the canonical writer is the sole mutation
    authority but not a self-contained runtime bundle. It requires Python 3
    and canonical ``/usr/libexec/dcentos`` helpers that the known BraiinsOS
    source does not provide. Missing dependencies fail closed before NAND
    mutation; this route is not evidence of a deployable first-flash closure.
    Returns a dict shaped like `write_amlogic_rootfs_window`'s return value
    so the installer dispatch in `installer.py` can treat both writers
    uniformly. Returns ``None`` on transport / auth failure.

    ``allow_unsigned_lab`` carries the operator's explicit unsigned-lab
    authorization (the installer passes `--accept-unsigned-package-lab-only`
    OR a verified release signature — the SAME predicate Gate-8a uses to
    permit reaching this writer). It is threaded UNCHANGED into the
    combined on-target runner, which emits the two lab env keys
    (`DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade` +
    `DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1`) the PROVEN am2 A/B NAND writer's
    raw-squashfs lab path requires — TOGETHER and ONLY when this is True.
    False ⇒ neither key ⇒ the proven writer default-refuses (gate
    intact; never a standalone bypass). Default False keeps direct callers on
    the signed/release path unless they explicitly opt into the lab gate.
    """
    image_path = Path(image_path)
    if not image_path.is_file():
        raise FileNotFoundError(image_path)
    image_size = image_path.stat().st_size
    if image_size <= 0:
        raise ValueError(f"Sysupgrade image is empty: {image_path}")

    artifact_dir = Path(artifact_dir)
    artifact_dir.mkdir(parents=True, exist_ok=True)

    expected_sha = hashlib.sha256(image_path.read_bytes()).hexdigest()

    # F-1 ROOT-MODE fix (2026-05-16): resolve the transport ONCE, BEFORE
    # any credential probe, and PARAMIKO-FREE if at all possible.
    #
    # `txp.resolve()` does ONE Node-only credential probe FIRST
    # (`tools/ssh_cmd.js`, ZERO paramiko). On lab unit (`dropbear_2020.81`
    # — every paramiko socket is poison) it pins `mode="node_direct"` +
    # the working cred (`root:root`) and the ENTIRE write sequence
    # (auth + tarball upload + combined-runner upload + run + verify
    # polls) goes through `ssh_cmd.js` / `sftp_put.js` only — paramiko
    # is never imported/constructed/connected for this target.
    #
    # The legacy up-front `_resolve_ssh_auth` (which calls `ssh_command`
    # → `_paramiko_exec` first, a paramiko storm on lab unit) is ONLY run
    # when Node-direct could NOT be pinned (no `node` /
    # `tools/ssh_cmd.js` — a paramiko-only environment), preserving
    # byte-for-byte the prior behaviour there. In `node_direct` the
    # pinned probe IS the auth, so the paramiko storm is eliminated
    # entirely. Every op is throttle-aware (settle + 1 retry); the
    # combined runner still collapses the op count (1 upload + 1 run).
    txp = _ResolvedWriteTransport(miner, "root", password or "", password)
    await txp.resolve()
    if txp.mode == "node_direct":
        # The Node-only probe already proved a working credential with
        # ZERO paramiko. Skip `_resolve_ssh_auth` entirely (it would
        # open poison paramiko sockets against lab unit).
        user, pwd = txp.user, txp.pwd
    else:
        # Node helper unavailable for this host/env → legacy paramiko-
        # capable resolution, unchanged. Fail-closed if it can't auth.
        auth = await _resolve_ssh_auth(miner, password)
        if not auth:
            return None
        user, pwd = auth
        txp.user, txp.pwd = user, pwd
    try:
        # Step 0 — Staging preflight (adversarial campaign F-05). The
        # tarball lands at /tmp/dcentos-sysupgrade.tar; packages over the
        # single-transfer ceiling reassemble from chunks that COEXIST with
        # the reassembled file, and the on-target sysupgrade workspace
        # (SYSUPGRADE_WORKSPACE_ROOT="/tmp") extracts the package members
        # while the tarball is still present — so the honest requirement
        # is 2x the package plus headroom for the runner + verify JSON.
        # Refuses with exact numbers BEFORE any upload; fails closed when
        # the probe is unreadable.
        _staging_probe = await txp.command(build_df_probe("/tmp"), 60.0)
        _staging_refusal = evaluate_remote_staging(
            _staging_probe, "/tmp", 2 * image_size + 16 * 1024 * 1024,
        )
        if _staging_refusal is not None:
            log.error(f"{miner.ip}: {_staging_refusal}")
            return None

        # Step 1 — Upload the sysupgrade tarball through the resolved
        # transport. First op: probes stateless, else pins the Node
        # session for the rest of THIS sequence.
        #
        # `upload_resilient` is the legacy-dropbear single-transfer
        # truncation defeat: a package at/under
        # `_SINGLE_TRANSFER_CEILING_BYTES` takes the EXISTING single
        # `upload()` path UNCHANGED (the 600 s budget, byte-for-byte
        # the prior behaviour — small files / other platforms / every
        # existing writer test that mocks the upload are untouched). A
        # larger package (the real 26,439,680-byte am2 tarball, which
        # lab unit's `dropbear_2020.81` deterministically truncates to
        # 21,405,696 B on ANY single transfer) is split into ordered
        # ≤8 MiB chunks, each in its OWN size-verified dropbear
        # transfer, then `cat`-reassembled on-target into
        # `TARGET_SYSUPGRADE_REMOTE`. The EXISTING combined-runner SHA
        # gate (`_build_combined_target_sysupgrade_runner`,
        # byte-unchanged) then verifies the reassembled file against
        # `expected_sha` exactly as today — no second sha gate is
        # added; reassembled-file integrity is proven by that one
        # existing gate. Any chunk failure / size mismatch / reassembly
        # failure returns False here → install FAILED, NO proven-writer
        # run, U-Boot env NOT flipped (fail-closed, identical outcome
        # to the single-transfer truncation the SHA gate catches today).
        if not await txp.upload_resilient(
            image_path, TARGET_SYSUPGRADE_REMOTE, timeout=600.0,
        ):
            return None

        # Step 2 — Stage the PROVEN repo writer + run it
        # SYNCHRONOUSLY, collapsed into ONE combined upload + ONE run.
        #
        # VERIFIED ROOT CAUSE (2026-05-16): the previous kick ran
        # `dcent_sysupgrade <tar>` — a helper that DOES NOT EXIST on a
        # BraiinsOS source unit (lab unit log: `sh: dcent_sysupgrade: not
        # found`). The real PROVEN DCENT_OS am2 A/B NAND writer is the
        # repo script `board/zynq/am2-s19jpro/.../usr/sbin/sysupgrade`,
        # which is not present on BraiinsOS. The experimental transport
        # wrapper embeds that writer VERBATIM (base64, zero transformation)
        # but does not embed its unresolved Python/helper dependency closure.
        # It also folds in the
        # tarball sha-verify, so the executor does ONE upload + ONE run
        # instead of the prior 3 helper uploads + a separate sha command
        # + a run (the op-count half of the connection-budget root fix).
        # See `_build_combined_target_sysupgrade_runner` for the full
        # canonical sequence + the byte-preserved no-brick reasoning.
        #
        # The transport wrapper itself uses only `/bin/sh` + `base64 -d`
        # (BusyBox-safe), but the embedded writer has a separate unresolved
        # Python/helper dependency closure;
        # lab unit has NO `nohup`/`setsid` and `base64` is the same applet
        # `ssh_session.py` already relies on for BraiinsOS). NO-auto-
        # reboot by contract: the proven writer flips the U-Boot
        # `firmware=` env ONLY after payload readback, then verifies the live
        # boot-environment tuple before it would `reboot` — the runner shadows it
        # FIRST with a no-op so the unit stays up (operator power-cycles;
        # no automatic rollback is claimed; staged serial/SD recovery remains
        # mandatory before power-cycle). Synchronous run =
        # the resolved transport captures the REAL `sysupgrade` exit
        # code. A SHA failure is pre-write; a nonzero writer exit may occur
        # before, during, or after the boot-selector transaction. No sentinel
        # is fail-closed for success classification, but boot state remains
        # indeterminate until authoritative readback.
        #
        # `NOHUP_OK`/`nohup_kicked` names are kept verbatim ONLY for
        # return/manifest schema stability (the installer + every
        # existing test branch on them); the value now means "the
        # synchronous proven writer exited 0 (full inactive-slot write +
        # verified readback + firmware= env flip)". NO nohup/setsid.
        try:
            combined_src = _build_combined_target_sysupgrade_runner(
                TARGET_SYSUPGRADE_REMOTE, expected_sha,
                allow_unsigned_lab=allow_unsigned_lab,
            )
        except FileNotFoundError as exc:
            # Never improvise a NAND writer — a missing proven script is
            # a hard fail-closed failure, not a silent reimplementation.
            # (`_build_combined_target_sysupgrade_runner` calls
            # `_load_canonical_writer_script()`, which raises here.)
            manifest = {
                **_am2_identity(miner),
                "implementation_maturity": TARGET_SYSUPGRADE_RUNTIME_MATURITY,
                "runtime_dependency_status": (
                    TARGET_SYSUPGRADE_RUNTIME_DEPENDENCY_STATUS
                ),
                "image_path": str(image_path),
                "artifact_dir": str(artifact_dir),
                "expected_sha256": expected_sha,
                "uploaded_sha256": expected_sha,
                "size": image_size,
                "nohup_kicked": False,
                "reboot_wait_s": reboot_wait_s,
                "verify_json": None,
                "verify_match": False,
                "verify_error": (
                    f"Canonical proven am2 NAND writer missing: {exc}. "
                    "Refusing to improvise a NAND write. The U-Boot "
                    "firmware= env was NOT flipped."
                ),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            manifest_path = (
                artifact_dir / "target_sysupgrade_manifest.json"
            )
            manifest_path.write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
            return {
                "readback_path": "",
                "manifest_path": str(manifest_path),
                "expected_sha256": expected_sha,
                "actual_sha256": expected_sha,
                "match": False,
                "size": image_size,
                "verify_json": None,
                "stage": "canonical_writer_missing",
                "verify_error": manifest["verify_error"],
                "error": manifest["verify_error"],
                "nohup_kicked": False,
            }

        # Upload the ONE combined runner (NOT the tarball — already
        # staged above). A failed upload aborts fail-closed (the proven
        # writer never runs → env never flipped). One op, not three.
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", newline="\n",
            prefix="dcent-am2-combined-", suffix=".sh", delete=False,
        ) as _tf:
            _tf.write(combined_src)
            _combined_local = Path(_tf.name)
        try:
            combined_ok = await txp.upload(
                _combined_local, TARGET_SYSUPGRADE_COMBINED_REMOTE,
                timeout=120.0,
            )
        finally:
            _combined_local.unlink(missing_ok=True)

        if not combined_ok:
            manifest = {
                **_am2_identity(miner),
                "implementation_maturity": TARGET_SYSUPGRADE_RUNTIME_MATURITY,
                "runtime_dependency_status": (
                    TARGET_SYSUPGRADE_RUNTIME_DEPENDENCY_STATUS
                ),
                "image_path": str(image_path),
                "artifact_dir": str(artifact_dir),
                "expected_sha256": expected_sha,
                "uploaded_sha256": expected_sha,
                "size": image_size,
                "nohup_kicked": False,
                "reboot_wait_s": reboot_wait_s,
                "verify_json": None,
                "verify_match": False,
                "verify_error": (
                    "Failed to upload the proven on-target writer. "
                    "Inactive-slot NAND write NOT attempted; "
                    "the U-Boot firmware= env was NOT flipped (no slot "
                    "pointer change)."
                ),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            manifest_path = (
                artifact_dir / "target_sysupgrade_manifest.json"
            )
            manifest_path.write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
            return {
                "readback_path": "",
                "manifest_path": str(manifest_path),
                "expected_sha256": expected_sha,
                "actual_sha256": expected_sha,
                "match": False,
                "size": image_size,
                "verify_json": None,
                "stage": "writer_upload_failed",
                "verify_error": manifest["verify_error"],
                "error": manifest["verify_error"],
                "nohup_kicked": False,
            }

        # Run the PROVEN writer synchronously via the combined runner.
        # The runner sha-verifies the staged tarball FIRST (folded in
        # from the prior separate command) — a mismatch echoes
        # `DCENT_TARGET_SYSUPGRADE_SHA_MISMATCH` + `exit 1` BEFORE any
        # write — then self-extracts the proven writer verbatim and
        # echoes the success sentinel ONLY when `sysupgrade` exits 0
        # (full inactive-slot write + boot-environment readback-verify +
        # firmware= env flip). A non-zero exit propagates through
        # `sh ... ; exit $rc` so the resolved transport sees rc!=0 →
        # returns None → no sentinel → fail-closed.
        sysupgrade_cmd = (
            f"sh {TARGET_SYSUPGRADE_COMBINED_REMOTE} "
            f">/tmp/dcent_target_sysupgrade.log 2>&1; "
            f"rc=$?; cat /tmp/dcent_target_sysupgrade.log; exit $rc"
        )
        nohup_out = await txp.command(
            sysupgrade_cmd, timeout=TARGET_SYSUPGRADE_WRITE_TIMEOUT_S,
        )
        nohup_kicked = bool(
            nohup_out and TARGET_SYSUPGRADE_SENTINEL in nohup_out
        )
        corroboration_reason = ""
        # F-1 legacy-dropbear FALSE-NEGATIVE fix (2026-05-17). ADDITIVE,
        # and runs ONLY when the in-stream sentinel was NOT returned.
        # Zero behaviour change for the in-stream-sentinel fast path
        # (other transports / platforms / every existing test that
        # returns the sentinel in-stream are byte-for-byte unaffected:
        # `nohup_kicked` is already True so this whole block is
        # skipped). On a legacy `dropbear_2020.81` unit the runner
        # genuinely completes on-target — inactive slot written,
        # canonical writer prints `[5/5] Update complete`, U-Boot
        # `firmware=` env durably flipped via `fw_setenv`, sentinel
        # echoed INTO the on-target log — but that stdout is not
        # reliably relayed back through the persistent install stream,
        # so `nohup_kicked` false-NEGATIVES a real success. Re-read the
        # runner's OWN on-target evidence over the SAME resolved
        # transport (no paramiko, no new cred probe, bounded read-only
        # commands). It returns True STRICTLY IFF the full (a)∧(b)∧(c)
        # conjunction holds (sentinel + `[5/5] Update complete` in the
        # runner log AND live `fw_printenv` confirms a CRC-valid
        # durable env at the flipped slot with upgrade_stage=0). ANY
        # missing / mismatched / ambiguous element, OR the probe
        # transport itself failing/erroring/timing out, leaves
        # `nohup_kicked` False → the existing FAILED path below runs
        # unchanged. Unknown == FAILED. This can ONLY upgrade a
        # genuinely-completed-but-unreported flash; it can NEVER turn a
        # real failure (no sentinel in log / log absent / wrong slot /
        # Bad CRC / stage!=0 / probe failure) into a reported success.
        if not nohup_kicked:
            try:
                _corr_ok, corroboration_reason = (
                    await _corroborate_target_sysupgrade_on_target(
                        txp, miner.ip,
                    )
                )
            except Exception as exc:  # pragma: no cover - defensive
                # A raised probe is itself ambiguous → fail-closed
                # (NEVER assume success on an errored corroboration).
                _corr_ok = False
                corroboration_reason = (
                    f"on-target corroboration probe raised ({exc}) — "
                    "fail-closed (unknown == FAILED)"
                )
            if _corr_ok:
                log.info(
                    f"{miner.ip}: {corroboration_reason}"
                )
                # Treat exactly like an in-stream sentinel success: the
                # flash genuinely committed on-target; the missing
                # in-stream sentinel was a legacy-dropbear transport
                # artifact. The existing settle + V1-V14 verify-poll
                # path below now runs unchanged.
                nohup_kicked = True
            else:
                log.debug(
                    f"{miner.ip}: {corroboration_reason}"
                )
        # The combined runner emits a DISTINCT sha-mismatch sentinel +
        # `exit 1` BEFORE any extract/write. Surface that as the
        # explicit `upload_sha_mismatch` stage (schema-stable with the
        # prior separate-command path) rather than the generic
        # write-failed stage, so the operator sees the precise cause.
        # Fail-closed on a failed/refused write. A missing success
        # sentinel is an authoritative NOT-SUCCESS signal: either the
        # transport failed, the on-target sha mismatched (the combined
        # runner sha-verifies the staged tarball FIRST and `exit 1`s
        # BEFORE any extract/write on a mismatch), or the resolved
        # transport saw a non-zero proven-writer exit. That exit may occur
        # before, during, or after `fw_setenv`; redundant-copy atomicity does
        # not let the caller infer which valid copy U-Boot will select. All of
        # these collapse to a failed install with an INDETERMINATE durable
        # boot-selector state. We do NOT try to sub-
        # classify a non-zero exit by inspecting its body — the resolved
        # transport intentionally discards the body on rc!=0 (exit-code
        # fidelity; a substring-checking caller must never false-pass).
        # The installer maps `match=False` → FAILED. A failed write is NEVER
        # success, but it is also not evidence that the miner is "unflashed" or
        # that the old slot remains selected. A
        # half-written/undetected NAND can never be reached because the
        # env flip is gated on the on-target readback inside the
        # (byte-preserved) proven writer. The runner's own on-target log
        # (`/tmp/dcent_target_sysupgrade.log`) records the precise cause
        # incl. `DCENT_TARGET_SYSUPGRADE_SHA_MISMATCH` for forensic
        # inspection without re-contacting the miner.
        if not nohup_kicked:
            stage = "sysupgrade_write_failed"
            verify_error = (
                "canonical sysupgrade writer did not complete successfully "
                "on-target (no success sentinel / on-target SHA "
                "mismatch / non-zero proven-writer exit / transport "
                "failure). Inactive-slot NAND write NOT confirmed and "
                "durable U-Boot boot-selector state is INDETERMINATE. "
                "Do not promote, reboot, or power-cycle this miner; perform "
                "an authoritative fw_printenv tuple readback first."
            )
            manifest = {
                **_am2_identity(miner),
                "implementation_maturity": TARGET_SYSUPGRADE_RUNTIME_MATURITY,
                "runtime_dependency_status": (
                    TARGET_SYSUPGRADE_RUNTIME_DEPENDENCY_STATUS
                ),
                "image_path": str(image_path),
                "artifact_dir": str(artifact_dir),
                "expected_sha256": expected_sha,
                "uploaded_sha256": expected_sha,
                "size": image_size,
                "nohup_kicked": False,
                "reboot_wait_s": reboot_wait_s,
                "verify_json": None,
                "verify_match": False,
                "boot_environment_state": "indeterminate",
                "verify_error": verify_error,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            manifest_path = (
                artifact_dir / "target_sysupgrade_manifest.json"
            )
            manifest_path.write_text(
                json.dumps(manifest, indent=2), encoding="utf-8"
            )
            return {
                "readback_path": "",
                "manifest_path": str(manifest_path),
                "expected_sha256": expected_sha,
                "actual_sha256": expected_sha,
                "match": False,
                "size": image_size,
                "verify_json": None,
                "stage": stage,
                "boot_environment_state": "indeterminate",
                "verify_error": verify_error,
                "error": verify_error,
                "nohup_kicked": False,
            }

        # Step 3 — Settle window. The dual-slot write already completed
        # synchronously above (no auto-reboot on this route); this is
        # just a short grace period for the on-target verifier to
        # publish s99verify.json before the poll loop below.
        await asyncio.sleep(reboot_wait_s)

        # Step 4 — Poll the verifier output through the SAME resolved
        # transport (no per-poll `_resolve_ssh_auth` cred-storm — the
        # write already committed durably; reuse the one resolved
        # session/stateless mode). The unit may take a few seconds to
        # publish s99verify.json; poll on an interval so a slow first
        # boot still resolves.
        verify_payload: dict | None = None
        last_error: str = ""
        for _ in range(max(verify_polls, 1)):
            cat_out = await txp.command(
                f"cat {TARGET_SYSUPGRADE_VERIFY_REMOTE} 2>/dev/null",
                timeout=30.0,
            )
            if cat_out and cat_out.strip().startswith("{"):
                try:
                    verify_payload = json.loads(cat_out)
                    last_error = ""
                    break
                except json.JSONDecodeError as e:
                    last_error = f"verify JSON parse failed: {e}"
            elif cat_out is None:
                last_error = "SSH unreachable after sysupgrade write"
            else:
                last_error = "verify JSON not yet present on miner"
            await asyncio.sleep(verify_poll_interval_s)

        verify_match = False
        if verify_payload is not None:
            # V1-V14 contract: every entry must be a dict with
            # `passed: true`, OR a top-level `all_passed: true`. Mirror
            # the on-miner verifier output shape published by
            # `etc/init.d/S99verify`.
            if isinstance(verify_payload.get("all_passed"), bool):
                verify_match = bool(verify_payload["all_passed"])
            else:
                checks = verify_payload.get("checks", {})
                if isinstance(checks, dict) and checks:
                    verify_match = all(
                        isinstance(v, dict)
                        and bool(v.get("passed", False))
                        for v in checks.values()
                    )

        manifest = {
            **_am2_identity(miner),
            "implementation_maturity": TARGET_SYSUPGRADE_RUNTIME_MATURITY,
            "runtime_dependency_status": (
                TARGET_SYSUPGRADE_RUNTIME_DEPENDENCY_STATUS
            ),
            "image_path": str(image_path),
            "artifact_dir": str(artifact_dir),
            "expected_sha256": expected_sha,
            "uploaded_sha256": expected_sha,
            "size": image_size,
            "nohup_kicked": nohup_kicked,
            "reboot_wait_s": reboot_wait_s,
            "verify_json": verify_payload,
            "verify_match": verify_match,
            "verify_error": last_error,
            # ADDITIVE forensic field (F-1 2026-05-17). Empty unless the
            # in-stream sentinel was absent AND the bounded on-target
            # corroboration PASSED (legacy-dropbear false-negative
            # recovery). Does NOT influence match/verify_match — purely
            # records WHY `nohup_kicked` is True without an in-stream
            # sentinel, so a post-flash audit can see the path taken.
            "corroboration": corroboration_reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        manifest_path = artifact_dir / "target_sysupgrade_manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )

        # Persist the raw verify JSON next to the manifest so post-flash
        # audit tooling can replay it without re-contacting the miner.
        verify_path = artifact_dir / "s99verify.json"
        if verify_payload is not None:
            verify_path.write_text(
                json.dumps(verify_payload, indent=2), encoding="utf-8"
            )

        return {
            # Shape parity with `write_amlogic_rootfs_window` so the
            # installer dispatcher can branch uniformly on
            # `result.get("match")`.
            "readback_path": (
                str(verify_path) if verify_payload is not None else ""
            ),
            "manifest_path": str(manifest_path),
            "expected_sha256": expected_sha,
            "actual_sha256": expected_sha,
            "match": verify_match,
            "size": image_size,
            "verify_json": verify_payload,
            "verify_error": last_error,
            # ADDITIVE forensic field (F-1 2026-05-17). Empty unless
            # the in-stream sentinel was absent AND the bounded
            # on-target corroboration PASSED. Does NOT influence
            # `match` (that stays the V1-V14 verify_match exactly as
            # before) — it only records WHY this run reached the
            # success path without an in-stream sentinel, so a
            # post-flash audit / the installer can see the legacy-
            # dropbear corroboration path was taken.
            "corroboration": corroboration_reason,
            "nohup_kicked": nohup_kicked,
        }
    finally:
        # Always release the single resolved Node session (if any). A
        # no-op for stateless mode (no session was ever built).
        txp.close()


# =============================================================================
# 7-MTD Amlogic A113D Pre-Install Backup (mtd0..mtd5 + /dev/nand_env + UBIFS)
# and Deterministic Stock Revert (ZERO raw writes to mtd0..mtd5!)
# =============================================================================


async def backup_amlogic_7mtd_pre_install(
    miner: Miner,
    output_dir: Path,
    password: str | None = None,
) -> dict | None:
    """Back up `mtd0..mtd5`, 64 KiB CRC32 `/dev/nand_env`, and `mtd6` UBIFS metadata
    from a live 7-MTD Amlogic A113D miner before any staging into `ubi0:nvdada_log`.

    Strict mutual-exclusion invariant: refuses 6-MTD Braiins units (`mtd5=system`)
    via `seven_mtd_write_guard()`. Never writes to `mtd0..mtd5` or reformats `mtd6`.
    """
    from dcent_toolbox.core.amlogic_7mtd_install import (
        AML_7MTD_BACKUP_KIND,
        AML_7MTD_BACKUP_MANIFEST_NAME,
        AML_7MTD_BACKUP_SCHEMA_VERSION,
        AML_7MTD_NAND_ENV_DEV,
        AML_7MTD_NAND_ENV_LEN,
        AML_7MTD_UBI_LEB_SIZE,
        AML_7MTD_UBI_MIN_IO_SIZE,
        AML_7MTD_UBI_MTD_NUM,
        AML_7MTD_UBI_VOLUME_NAME,
        Aml7MtdError,
        inspect_7mtd_backup_artifact,
        parse_nand_env_blob,
    )
    from dcent_toolbox.core.amlogic_window_geometry import SEVEN_MTD_ROWS

    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth

    output_dir = Path(output_dir)
    mtd_dir = output_dir / "mtd_backup"
    mtd_dir.mkdir(parents=True, exist_ok=True)

    # Step 1: Strictly verify live 7-MTD /proc/mtd layout (refuses 6-MTD!).
    guard_out = await ssh_command(
        miner.ip,
        user,
        pwd,
        f"{seven_mtd_write_guard()} && cat /proc/mtd && echo DCENT_7MTD_GUARD_OK",
        timeout=30.0,
    )
    if not _amlogic_command_completed(guard_out, "DCENT_7MTD_GUARD_OK"):
        log.error(
            f"{miner.ip}: live /proc/mtd failed 7-MTD guard (refusing 6-MTD or unknown layout)"
        )
        return None
    proc_mtd_lines = (guard_out or "").strip().splitlines()[:-1]
    proc_mtd_path = output_dir / "proc_mtd.txt"
    proc_mtd_path.write_text("\n".join(proc_mtd_lines) + "\n", encoding="utf-8")

    # Step 2: Capture read-only NAND dumps of protected partitions mtd0..mtd5.
    partition_rows: list[dict] = []
    for idx, (part_name, declared_size) in enumerate(SEVEN_MTD_ROWS[:6]):
        dev = f"/dev/mtd{idx}"
        remote_tmp = f"/tmp/dcent-7mtd-mtd{idx}-{uuid4().hex}.bin"
        local_name = f"mtd{idx}_{part_name}.padbad.bin"
        local_path = mtd_dir / local_name
        dump_cmd = (
            f"{seven_mtd_write_guard()} && "
            f"nanddump --bb=padbad --omitoob -q -f {remote_tmp} {dev} && "
            f"echo {_AMLOGIC_DUMP_OK_SENTINEL}"
        )
        try:
            dump_out = await ssh_command(miner.ip, user, pwd, dump_cmd, timeout=300.0)
            if not _amlogic_command_completed(dump_out, _AMLOGIC_DUMP_OK_SENTINEL):
                log.error(f"{miner.ip}: nanddump failed for {dev} ({part_name})")
                return None
            if not await ssh_download(miner.ip, user, pwd, remote_tmp, local_path, timeout=300.0):
                log.error(f"{miner.ip}: download failed for {dev} ({part_name})")
                return None
        finally:
            await _remove_amlogic_staging(miner, user, pwd, remote_tmp)

        if not local_path.is_file() or local_path.is_symlink():
            return None
        actual_size = local_path.stat().st_size
        if actual_size != declared_size:
            log.error(
                f"{miner.ip}: {dev} backup size {actual_size} != declared {declared_size}"
            )
            return None
        partition_rows.append(
            {
                "dev": dev,
                "name": part_name,
                "path": f"mtd_backup/{local_name}",
                "declared_size": declared_size,
                "size_bytes": actual_size,
                "sha256": _sha256_file(local_path),
                "ok": True,
            }
        )

    # Step 3: Capture 64 KiB /dev/nand_env and verify ISO-HDLC CRC32 + fw_printenv text.
    env_remote = f"/tmp/dcent-7mtd-env-{uuid4().hex}.bak"
    env_local = output_dir / "nand_env.bak"
    env_cmd = (
        f"{seven_mtd_write_guard()} && "
        f"dd if={AML_7MTD_NAND_ENV_DEV} of={env_remote} bs={AML_7MTD_NAND_ENV_LEN} count=1 2>/dev/null && "
        f"echo {_AMLOGIC_DUMP_OK_SENTINEL}"
    )
    try:
        env_out = await ssh_command(miner.ip, user, pwd, env_cmd, timeout=60.0)
        if not _amlogic_command_completed(env_out, _AMLOGIC_DUMP_OK_SENTINEL):
            log.error(f"{miner.ip}: failed to dump {AML_7MTD_NAND_ENV_DEV}")
            return None
        if not await ssh_download(miner.ip, user, pwd, env_remote, env_local, timeout=60.0):
            return None
    finally:
        await _remove_amlogic_staging(miner, user, pwd, env_remote)

    if not env_local.is_file() or env_local.stat().st_size != AML_7MTD_NAND_ENV_LEN:
        log.error(f"{miner.ip}: nand_env.bak size mismatch")
        return None
    env_bytes = env_local.read_bytes()
    try:
        parsed_env = parse_nand_env_blob(env_bytes)
    except Aml7MtdError as exc:
        log.error(f"{miner.ip}: nand_env.bak CRC32/parse verification failed: {exc}")
        return None
    env_sha = hashlib.sha256(env_bytes).hexdigest()

    fw_text = await ssh_command(miner.ip, user, pwd, "fw_printenv 2>/dev/null || true", timeout=30.0)
    (output_dir / "fw_printenv.txt").write_text(fw_text or "", encoding="utf-8")

    # Step 4: Capture and validate mtd6 UBI0 / ubi0:nvdada_log metadata via pure POSIX sh
    # (stock/VNish A113D is BusyBox Linux without python3).
    ubifs_probe_cmd = (
        'if [ ! -d /sys/class/ubi/ubi0 ]; then '
        'command -v ubiattach >/dev/null 2>&1 && ubiattach -m 6 -d 0 >/dev/null || exit 1; '
        'fi; '
        'for kv in '
        'mtd_num:/sys/class/ubi/ubi0/mtd_num '
        'volumes_count:/sys/class/ubi/ubi0/volumes_count '
        'ro_mode:/sys/class/ubi/ubi0/ro_mode '
        'min_io_size:/sys/class/ubi/ubi0/min_io_size '
        'leb_size:/sys/class/ubi/ubi0/eraseblock_size '
        'volume_name:/sys/class/ubi/ubi0_0/name '
        'volume_type:/sys/class/ubi/ubi0_0/type '
        'corrupted:/sys/class/ubi/ubi0_0/corrupted '
        'reserved_ebs:/sys/class/ubi/ubi0_0/reserved_ebs; do '
        'k=${kv%%:*}; p=${kv#*:}; '
        'v=$(cat "$p" 2>/dev/null | tr -d "\\r\\n" || true); '
        'printf "%s=%s\\n" "$k" "$v"; '
        'done'
    )
    ubifs_raw = await ssh_command(miner.ip, user, pwd, ubifs_probe_cmd, timeout=30.0)
    parsed_kv: dict[str, str] = {}
    for line in (ubifs_raw or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed_kv[k.strip()] = v.strip()
    try:
        ubifs_meta = {
            "mtd_num": parsed_kv.get("mtd_num", ""),
            "volumes_count": parsed_kv.get("volumes_count", ""),
            "ro_mode": parsed_kv.get("ro_mode", ""),
            "min_io_size": int(parsed_kv.get("min_io_size") or 0),
            "leb_size": int(parsed_kv.get("leb_size") or 0),
            "volume_name": parsed_kv.get("volume_name", ""),
            "volume_type": parsed_kv.get("volume_type", ""),
            "corrupted": int(parsed_kv.get("corrupted") if parsed_kv.get("corrupted", "") != "" else 1),
            "reserved_ebs": int(parsed_kv.get("reserved_ebs") or 0),
        }
    except ValueError:
        log.error(f"{miner.ip}: unreadable UBI0/UBIFS metadata")
        return None
    if (
        str(ubifs_meta.get("mtd_num", "")) != str(AML_7MTD_UBI_MTD_NUM)
        or ubifs_meta.get("volume_name") != AML_7MTD_UBI_VOLUME_NAME
        or int(ubifs_meta.get("leb_size", 0)) != AML_7MTD_UBI_LEB_SIZE
        or int(ubifs_meta.get("min_io_size", 0)) != AML_7MTD_UBI_MIN_IO_SIZE
        or int(ubifs_meta.get("corrupted", 1)) != 0
        or str(ubifs_meta.get("ro_mode", "1")) != "0"
    ):
        log.error(f"{miner.ip}: UBI0 metadata failed 7-MTD mtd6 ubi0:nvdada_log verification")
        return None

    ubifs_meta_path = output_dir / "ubifs_metadata.json"
    ubifs_meta_path.write_text(json.dumps(ubifs_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    board_target = (getattr(miner.platform, "board_target", "") or "").strip() or _amlogic_identity(miner)["board_target"]
    manifest = {
        "schema_version": AML_7MTD_BACKUP_SCHEMA_VERSION,
        "kind": AML_7MTD_BACKUP_KIND,
        "layout": "7mtd",
        "readback_verified": True,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "miner": {
            "miner_ip": miner.ip,
            "model": miner.model,
            "mac": miner.mac,
            "firmware": getattr(miner.firmware, "value", str(miner.firmware)),
            "firmware_version": miner.firmware_version,
            "board_target": board_target,
        },
        "partitions": partition_rows,
        "nand_env": {
            "dev": AML_7MTD_NAND_ENV_DEV,
            "path": "nand_env.bak",
            "size_bytes": AML_7MTD_NAND_ENV_LEN,
            "crc32_ok": True,
            "sha256": env_sha,
            "stock_bootcmd": parsed_env.get("dcent_stock_bootcmd") or parsed_env.get("bootcmd", ""),
        },
        "ubifs_metadata": ubifs_meta,
    }
    manifest_path = output_dir / AML_7MTD_BACKUP_MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ok, reason = inspect_7mtd_backup_artifact(
        output_dir,
        expected_mac=miner.mac or None,
        expected_board_target=board_target,
    )
    if not ok:
        log.error(f"{miner.ip}: self-check of 7-MTD backup artifact failed: {reason}")
        return None

    return {
        "artifact_dir": str(output_dir),
        "manifest_path": str(manifest_path),
        "nand_env_path": str(env_local),
        "ubifs_metadata_path": str(ubifs_meta_path),
        "partitions_backed_up": [row["dev"] for row in partition_rows],
        "layout": "7mtd",
        "readback_verified": True,
    }


def inspect_amlogic_7mtd_backup_state(miner: Miner, artifact_dir: Path) -> tuple[str, str]:
    """Inspect a 7-MTD pre-install backup artifact directory for this miner."""
    from dcent_toolbox.core.amlogic_7mtd_install import (
        AML_7MTD_BACKUP_MANIFEST_NAME,
        inspect_7mtd_backup_artifact,
    )

    artifact_dir = Path(artifact_dir)
    if not (artifact_dir / AML_7MTD_BACKUP_MANIFEST_NAME).is_file():
        return "none", "No 7-MTD Amlogic pre-install backup artifact is present."
    board_target = (getattr(miner.platform, "board_target", "") or "").strip() or None
    ok, msg = inspect_7mtd_backup_artifact(
        artifact_dir,
        expected_mac=miner.mac or None,
        expected_board_target=board_target,
    )
    return ("backup_verified", msg) if ok else ("mismatch", msg)


async def revert_amlogic_7mtd_to_stock(
    miner: Miner,
    artifact_dir: Path | None = None,
    password: str | None = None,
    *,
    clean_slots: bool = True,
) -> dict | None:
    """Deterministically revert a 7-MTD Amlogic miner to stock (`fw_setenv bootcmd \"$dcent_stock_bootcmd\"`)
    and clean staged UBIFS slots under `/mnt/dcentos-nvdata/dcentos/native-boot/`.
    """
    from dcent_toolbox.core.amlogic_7mtd_install import (
        Aml7MtdError,
        revert_7mtd_nvdata_to_stock,
    )

    if _refuse_t21_amlogic_window(miner):
        return None
    auth = await _resolve_ssh_auth(miner, password)
    if not auth:
        return None
    user, pwd = auth
    try:
        return await revert_7mtd_nvdata_to_stock(
            miner,
            user=user,
            password=pwd,
            artifact_dir=artifact_dir,
            clean_slots=clean_slots,
        )
    except Aml7MtdError as exc:
        log.error(f"{miner.ip}: 7-MTD stock revert failed: {exc}")
        return None
