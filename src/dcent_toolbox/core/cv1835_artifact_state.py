# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 artifact-state classifier (read-only).

Phase 1C of the 2026-05-15 Preparedness Sweep.

CV1835 is a single-slot eMMC platform — no A/B fallback, no
``switch_firmware.py`` + ``upgrade_stage`` pattern (see memory rule
). Recovery is U-Boot
``bootcount``-driven: on bootcount > 3 the bootloader DDs
``/config/factory_kernel.bin`` over the active kernel/rootfs partitions.

This module mirrors the ``inspect_am2_artifact_state`` /
``inspect_amlogic_artifact_state`` helpers in
``exploits/firmware_backup.py`` so the planner can classify CV1835
evidence the same way it classifies am2 / amlogic evidence. The
classifier is **read-only**: it never contacts the miner and never
mutates the artifact directory.

States returned:

* ``none``                 — no evidence at all for this exact miner.
* ``mismatch``             — manifest belongs to a different unit / bad shape.
* ``baseline_only``        — eMMC dump exists, no `factory_kernel.bin` recovery proof.
* ``recovery_captured``    — both baseline and ``factory_kernel.bin`` SHA captured.
* ``recovery_verified``    — recovery proof (bootcount > 3 → factory dd) is verified.
* ``restore_verified``     — full round-trip proof exists: restore-to-stock validated.

Promotion criteria for ``restore_verified`` mirror the README in
dcentos/br2_external_dcentos/board/cvitek/cv1835-s19jpro:
3 successful sysupgrade round-trips on a bench unit + bootcount > 3
auto-recovery exercised + ``factory_kernel.bin`` SHA recorded.
"""

from __future__ import annotations

import json
from pathlib import Path

from dcent_toolbox.core.miner import Miner


def _cv1835_identity(miner: Miner) -> dict:
    """Stable identity fields stored in CV1835 lab manifests.

    Mirrors ``_am2_identity`` / ``_amlogic_identity`` in
    ``firmware_backup.py`` — used to verify a manifest belongs to the
    same miner before trusting its classification.
    """
    model_lc = (miner.model or "").lower()
    if "s19j" in model_lc:
        board_target = "cv1835-s19jpro"
    elif "s19i" in model_lc:
        board_target = "cv1835-s19i"
    elif "s19 xp" in model_lc or "s19xp" in model_lc:
        board_target = "cv1835-s19xp"
    elif "s21" in model_lc:
        board_target = "cv1835-s21"
    elif "t21" in model_lc:
        board_target = "cv1835-t21"
    elif "t19" in model_lc:
        board_target = "cv1835-t19"
    elif "s19" in model_lc:
        board_target = "cv1835-s19"
    else:
        board_target = "cv1835"
    return {
        "miner_ip": miner.ip,
        "model": miner.model,
        "mac": miner.mac,
        "firmware": getattr(miner.firmware, "value", str(miner.firmware)),
        "firmware_version": miner.firmware_version,
        "board_target": board_target,
    }


def inspect_cv1835_artifact_state(
    miner: Miner, artifact_dir: Path
) -> tuple[str, str]:
    """Classify CV1835 evidence state for this miner and artifact directory.

    Returns ``(state, guidance)``. ``state`` is one of:
    ``none``, ``mismatch``, ``baseline_only``, ``recovery_captured``,
    ``recovery_verified``, ``restore_verified``.

    The classifier is intentionally fail-closed: unreadable manifests
    are reported as ``mismatch`` (NOT ignored) so the planner doesn't
    trust them.
    """
    artifact_dir = Path(artifact_dir)
    baseline_manifest = artifact_dir / "cv1835_baseline_manifest.json"
    recovery_manifest = artifact_dir / "cv1835_recovery_manifest.json"
    restore_manifest = artifact_dir / "cv1835_restore_manifest.json"

    have_baseline = baseline_manifest.is_file()
    have_recovery = recovery_manifest.is_file()
    have_restore = restore_manifest.is_file()

    if not any((have_baseline, have_recovery, have_restore)):
        return (
            "none",
            "No CV1835 baseline, recovery, or restore evidence is present for "
            "this exact miner. Capture `cv1835_baseline_manifest.json` "
            "(eMMC sector dump + SHA) first.",
        )

    expected = _cv1835_identity(miner)

    # Validate identity on every present manifest. Any mismatch fails
    # closed for safety.
    for manifest_path in (baseline_manifest, recovery_manifest, restore_manifest):
        if not manifest_path.is_file():
            continue
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return (
                "mismatch",
                f"CV1835 artifact manifest {manifest_path.name} is unreadable; "
                "ignoring it for safety.",
            )
        miner_data = data.get("miner", data)
        if (
            miner_data.get("miner_ip")
            and miner_data.get("miner_ip") != expected["miner_ip"]
        ):
            return (
                "mismatch",
                "CV1835 artifact directory belongs to a different miner IP.",
            )
        if (
            miner_data.get("mac")
            and expected["mac"]
            and miner_data.get("mac") != expected["mac"]
        ):
            return (
                "mismatch",
                "CV1835 artifact directory belongs to a different MAC address.",
            )
        if (
            miner_data.get("board_target")
            and miner_data.get("board_target") != expected["board_target"]
        ):
            return (
                "mismatch",
                "CV1835 artifact directory targets a different board type.",
            )

    # Identity passed everywhere; classify by what's present.
    if have_restore:
        try:
            restore_data = json.loads(restore_manifest.read_text(encoding="utf-8"))
            if (
                restore_data.get("restore_proof", {}).get("verified") is True
                and restore_data.get("round_trips", 0) >= 3
            ):
                return (
                    "restore_verified",
                    "CV1835 restore proof verified for this exact miner "
                    "(≥3 successful sysupgrade round-trips + bootcount > 3 "
                    "factory_kernel.bin recovery exercised). Persistent "
                    "install is unlocked for this exact target.",
                )
        except Exception:
            return (
                "mismatch",
                "CV1835 restore manifest is unreadable; ignoring it for safety.",
            )

    if have_recovery:
        try:
            recovery_data = json.loads(recovery_manifest.read_text(encoding="utf-8"))
            if recovery_data.get("recovery_proof", {}).get("verified") is True:
                return (
                    "recovery_verified",
                    "CV1835 bootcount-driven factory_kernel.bin recovery proof "
                    "is verified for this exact miner. Capture a third "
                    "successful sysupgrade round-trip to unlock restore_verified.",
                )
            return (
                "recovery_captured",
                "CV1835 recovery manifest exists (factory_kernel.bin SHA "
                "captured) but auto-recovery via bootcount > 3 has not been "
                "exercised on this exact miner. Persistent install remains "
                "blocked.",
            )
        except Exception:
            return (
                "mismatch",
                "CV1835 recovery manifest is unreadable; ignoring it for safety.",
            )

    return (
        "baseline_only",
        "CV1835 baseline eMMC dump exists for this exact miner. Recovery "
        "proof (bootcount > 3 → factory_kernel.bin auto-dd) has not been "
        "captured. Persistent install remains blocked.",
    )
