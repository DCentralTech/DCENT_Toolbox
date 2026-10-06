# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""am1-s9 beta-journey leg — the campaign's one public-beta first-install row.

Campaign lane C2 follow-up (internal development notes
E2 Drop-1/S9 gap): ``am1-s9`` is the ONLY ``first_install_supported=true`` row
(``board_desc.rs:1150``) and a Drop-1 model whose network route is
PUBLIC_BETA_SUPPORTED (``core/install_methods.py``). Until now
``dcent firstlight`` refused it with ``unknown_model`` (AM2-only catalog).

This module gives the am1-s9 leg the SAME journey contract as the AM2 leg in
:mod:`dcent_toolbox.core.beta_journey` — one enrollment, ordered fail-closed
steps, one exact remedy per failure mode, a retained record
(``beta-journey.json``, same schema) — while REUSING the standing am1-s9
install backend instead of building a second writer:

* detect reuses the stock installer's own identity facts (ctrl_bd/model/
  MAC/stock 3-partition map — the backend re-validates all of them for real
  before any write);
* fetch is the standing package admission: ``InstallPackage.load`` runs the
  ``dcentos.sysupgrade-authority/v1`` archive contract + Ed25519 release-key
  signature verification, and the leg additionally requires a *signed*
  package (the ``--accept-unsigned-package-lab-only`` lab override is
  deliberately NOT carried onto the beta journey);
* install drives ``stock_installer.install_stock_to_dcentos`` — the proven
  two-reboot stock->DCENT_OS transaction (phase 1 boot-chain flash, phase 2
  UBI + DCENT_OS rootfs, readback-verified, auto-recovery armed).

Honest differences from the AM2 leg, recorded — never hidden:

* the standing stock installer REBOOTS the unit itself (twice) as an
  integral part of its proven transaction, so this leg records
  ``reboot_performed: true``; the toolbox-initiated reboot belongs to the
  standing backend the leg composes, not to the journey;
* there is NO full-NAND backup stage on this leg (the standing route's
  rollback net is the armed auto-recovery + readback-verified writes);
  stock restore for an am1-s9 is the standing ``dcent recovery stock``
  transaction, not the AM2 journey restore;
* host-key pinning is the standing backend's posture (verified identity is
  the MAC, re-checked at reconnect and observe — the RedInstall F3 rule).

No step here owns transport, writer or validator logic: everything device
touching goes through the injected adapter (:class:`Am1S9Transport`), so a
desk run passes a simulated adapter and a live run the real one.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import re
import uuid

from dcent_toolbox.core import beta_journey
from dcent_toolbox.core.beta_journey import (
    NATIVE_VERSION_PATH,
    S99VERIFY_JSON_PATH,
    STATE_JSON_PATH,
    BetaJourneyError,
    _expect,
    _now,
)
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.verifier import verify_mining_proof

#: The single admitted target on this leg: the campaign's sole
# ``first_install_supported=true`` row. No aliases — exact key only.
AM1_S9_TARGET = "am1-s9"
AM1_S9_MODEL_DISPLAY = "Antminer S9"

#: Journey record family marker (AM2 records predate the key and default to
#: ``"am2"``; loaders treat a missing family as AM2).
FAMILY = "am1"

#: Stages this leg composes, in journey order. There is deliberately NO
#: ``backup`` stage (see module docstring: the standing route's rollback net
#: is readback-verified writes + armed auto-recovery, not a full-NAND copy).
STAGES = ("detect", "fetch", "install", "reconnect", "observe")

#: Stages that reach the miner over SSH through the standing backend.
CONTACT_STAGES = frozenset({"detect", "install", "reconnect", "observe"})

#: Identity facts detect reads (mirrors the standing installer's validation
#: probe; the installer re-runs the full validation before any write).
_CTRL_BOARD_PATH = "/usr/bin/ctrl_bd"
_COMPILE_TIME_PATH = "/usr/bin/compile_time"
_MAC_PATH = "/sys/class/net/eth0/address"
_MTD_PATH = "/proc/mtd"

STOCK_MTD_PARTITION_COUNT = 3


def family_of(record: dict) -> str:
    """Record family: ``'am1'`` for this leg, ``'am2'`` for the XIL capsule leg."""
    return record.get("family", "am2")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ── The journey-facing adapter over the standing backend ─────────────────────


class Am1S9Transport:
    """Injected device access for the am1-s9 leg (the AM2 leg's counterpart).

    Owns no logic of its own: reads go through the standing backend's SSH
    credential cycling, and the install stage calls the standing
    ``install_stock_to_dcentos`` transaction. ``opens`` counts every contact
    so tests (and the CLI's consent-before-contact proof) can assert zero
    contact before the gate.
    """

    def __init__(self, host: str, password: str = ""):
        self.host = str(host)
        self.password = str(password or "")
        self.opens = 0
        self.read_calls: list[tuple[str, ...]] = []
        self.install_calls: list = []

    def _passwords(self) -> list[str]:
        # Same candidate ladder as the standing stock installer.
        return list(dict.fromkeys([self.password, "admin", "root", ""]))

    def read_files(self, paths: tuple[str, ...] | list[str]) -> dict[str, bytes | None]:
        """Read the exact paths over ONE SSH session; missing paths map to None."""
        self.opens += 1
        self.read_calls.append(tuple(paths))
        return asyncio.run(self._read_files(tuple(paths)))

    async def _read_files(self, paths: tuple[str, ...]) -> dict[str, bytes | None]:
        from dcent_toolbox.core.stock_installer import _connect_with_creds

        session = await _connect_with_creds(self.host, self._passwords())
        if session is None:
            raise OSError(f"SSH connection to {self.host} failed")
        try:
            contents: dict[str, bytes | None] = {}
            for path in paths:
                quoted = "'" + path.replace("'", "'\\''") + "'"
                code, output = await session.exec_command(f"cat {quoted}")
                contents[path] = None if code != 0 else output.encode("utf-8", "replace")
            return contents
        finally:
            session.close()

    def run_install(self, package: InstallPackage, braiins_package_path=None, on_progress=None):
        """Drive the standing two-reboot stock->DCENT_OS transaction."""
        from dcent_toolbox.core.stock_installer import install_stock_to_dcentos

        self.opens += 1
        self.install_calls.append(package)
        return asyncio.run(
            install_stock_to_dcentos(
                ip=self.host,
                password=self.password,
                dcentos_package=package,
                braiins_package_path=braiins_package_path,
                install_origin="stock",
                on_progress=on_progress,
            )
        )


# ── 1. enroll ────────────────────────────────────────────────────────────────


def step_enroll_am1(*, workspace, target, firmware) -> dict:
    """Record the operator's exact choices; no contact, no hashing yet."""
    workspace = Path(workspace).absolute()
    if beta_journey._record_path(workspace).is_file():
        raise BetaJourneyError("journey_exists", str(beta_journey._record_path(workspace)))
    key = str(target or "").strip().lower()
    if key != AM1_S9_TARGET:
        raise BetaJourneyError(
            "unknown_model",
            f"{target!r}: this leg serves exactly {AM1_S9_TARGET!r} (the sole "
            "first_install_supported row); AM2 targets use the XIL capsule leg",
        )
    firmware_path = Path(firmware).absolute() if firmware else None
    if firmware_path is None or firmware_path.is_symlink() or not firmware_path.is_file():
        raise BetaJourneyError(
            "missing_input", f"--firmware {firmware_path or '<absent>'}"
        )
    record = {
        "schema": beta_journey.SCHEMA,
        "journey_id": uuid.uuid4().hex,
        "created_utc": _now(),
        "family": FAMILY,
        "target": AM1_S9_TARGET,
        "model_display": AM1_S9_MODEL_DISPLAY,
        "paths": {
            "workspace": str(workspace),
            "firmware": str(firmware_path),
        },
        "steps": {"enroll": {"state": "ok", "at_utc": _now()}},
        "remedy_log": [],
    }
    beta_journey.save_journey(record)
    return record


# ── 2. detect (read-only identity binding over the standing SSH stack) ───────


def _parse_mtd_count(mtd_text: str | None) -> int:
    if not mtd_text:
        return 0
    return sum(1 for line in mtd_text.splitlines() if line.startswith("mtd"))


def step_detect_am1(record: dict, transport: Am1S9Transport) -> dict:
    """Bind the exact stock unit: ctrl board, model, MAC and stock 3-part map.

    The standing installer re-validates every one of these facts for real
    before it writes anything; this stage binds them into the journey record
    so reconnect/observe can MAC-check the same unit (RedInstall F3).
    """
    _expect(record, "enroll")
    try:
        files = transport.read_files(
            (_CTRL_BOARD_PATH, _COMPILE_TIME_PATH, _MAC_PATH, _MTD_PATH)
        )
    except OSError as error:
        raise BetaJourneyError("detect_unreachable", str(error)) from error
    ctrl_board = (files.get(_CTRL_BOARD_PATH) or b"").decode("utf-8", "replace").strip()
    compile_time = (files.get(_COMPILE_TIME_PATH) or b"").decode("utf-8", "replace")
    model = compile_time.splitlines()[1].strip() if len(compile_time.splitlines()) > 1 else ""
    mac = (files.get(_MAC_PATH) or b"").decode("utf-8", "replace").strip().lower()
    mtd_count = _parse_mtd_count((files.get(_MTD_PATH) or b"").decode("utf-8", "replace"))
    if ctrl_board != "XILINX":
        raise BetaJourneyError(
            "detect_identity_mismatch", f"ctrl_bd={ctrl_board!r} (expected XILINX)"
        )
    if "S9" not in model:
        raise BetaJourneyError("detect_identity_mismatch", f"model {model!r} is not an S9")
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise BetaJourneyError("detect_identity_mismatch", f"MAC {mac!r}")
    if mtd_count != STOCK_MTD_PARTITION_COUNT:
        raise BetaJourneyError(
            "detect_map_mismatch",
            f"{mtd_count} MTD partitions (the two-reboot stock first install "
            "requires the exact stock 3-partition map; already-migrated "
            "10-partition layouts use the normal update path)",
        )
    record["steps"]["detect"] = {
        "state": "ok",
        "at_utc": _now(),
        "mac": mac,
        "model": model,
        "ctrl_board": ctrl_board,
        "mtd_count": mtd_count,
    }
    beta_journey.save_journey(record)
    return record


# ── 3. fetch (standing package admission: archive contract + signature) ──────


def _load_admitted_package(record: dict) -> InstallPackage:
    """Load + admit the enrolled firmware package through the standing gates.

    Runs ``InstallPackage.load`` (the ``dcentos.sysupgrade-authority/v1``
    archive-contract admission) and ``validate()``; refuses unsigned packages
    (the lab override is not carried onto the beta journey) and packages
    bound to another board. Drift is re-checked against the recorded digest.

    AM1-A Drop-1 route scoping (owner adjudication Option A, 2026-09-15):
    this leg IS the first-install route, so a package carrying the typed
    ``toolbox.install_mode=first_install_only`` contract (self-update
    explicitly denied — an am1-s9 rootfs over the live-sysupgrade window)
    is ACCEPTED here. Only self-update/update consumers refuse that
    contract (core/installer.py's already-DCENT_OS sysupgrade branch); this
    leg requires the stock 3-partition map, so it can never serve one.
    """
    path = Path(record["paths"]["firmware"])
    if path.is_symlink() or not path.is_file():
        raise BetaJourneyError("capsule_missing", str(path))
    fresh = _file_sha256(path)
    prior = (record.get("steps", {}).get("fetch") or {}).get("firmware_sha256")
    if prior and prior != fresh:
        raise BetaJourneyError(
            "capsule_pin_mismatch",
            f"firmware package changed after the recorded fetch "
            f"({prior[:16]}… -> {fresh[:16]}…); this is not the reviewed image",
        )
    try:
        package = InstallPackage.load(path)
    except (ValueError, OSError) as error:
        raise BetaJourneyError(
            "capsule_stage_refused", f"package admission refused: {error}"
        ) from error
    errors = package.validate()
    if errors:
        raise BetaJourneyError(
            "capsule_stage_refused", "; ".join(errors[:3])
        )
    if package.signature_status != "signed":
        raise BetaJourneyError(
            "capsule_stage_refused",
            f"signature_status={package.signature_status!r}: the beta journey "
            "installs only packages signed by the pinned D-Central release key "
            "(the --accept-unsigned-package-lab-only route belongs to "
            "`dcent install`)",
        )
    board = package.manifest.board_target or ""
    if board != AM1_S9_TARGET:
        raise BetaJourneyError(
            "capsule_foreign_board", f"package pins board {board!r}"
        )
    return package


def step_fetch_am1(record: dict) -> dict:
    """Bind the local signed firmware package; no contact."""
    _expect(record, "detect")
    package = _load_admitted_package(record)
    record["steps"]["fetch"] = {
        "state": "ok",
        "at_utc": _now(),
        "firmware_sha256": _file_sha256(Path(record["paths"]["firmware"])),
        "signature_status": package.signature_status,
        "package_version": package.manifest.version,
        "board_target": package.manifest.board_target or "",
        # Route contract evidence (AM1-A Drop-1): "first_install_only" is the
        # typed self-update denial; "absent"/"target_sysupgrade" are the
        # historical dual-route packages.
        "toolbox_install_mode": package.manifest.toolbox_install_mode or "absent",
    }
    beta_journey.save_journey(record)
    return record


# ── 4. install (offline preflight plan, then the confirmed standing txn) ─────


def step_install_am1(
    record: dict,
    transport: Am1S9Transport | None = None,
    *,
    confirm: bool = False,
    braiins_package_path=None,
) -> dict:
    """Plan-only without confirmation; the confirmed run drives the real backend.

    The plan is the automatic offline preflight: the enrolled package is
    re-loaded through the full admission (archive contract, signature, board
    binding) and drift-checked against the recorded fetch digest. The
    confirmed run re-runs every one of those checks and then executes the
    standing two-reboot transaction, which re-validates the live unit
    (ctrl_bd/model/MAC/stock map) before any write.
    """
    _expect(record, "fetch")
    package = _load_admitted_package(record)
    if not confirm:
        record["steps"]["install"] = {
            "state": "plan_ready",
            "at_utc": _now(),
            "firmware_sha256": _file_sha256(Path(record["paths"]["firmware"])),
            "package_version": package.manifest.version,
            "detail": (
                "Automatic preflight passed: signed DCENT_OS package for "
                "am1-s9 admitted offline; nothing contacted the miner."
            ),
        }
        beta_journey.save_journey(record)
        raise BetaJourneyError(
            "confirmation_required",
            f"plan ready for am1-s9 package {package.manifest.version}",
        )
    if (record.get("steps", {}).get("install") or {}).get("state") != "plan_ready":
        raise BetaJourneyError(
            "confirmation_required",
            "no recorded preflight plan; run the install step once without confirmation",
        )
    if transport is None:  # a confirmed run always has a transport
        raise BetaJourneyError("confirmation_required", "no transport provided")
    result = transport.run_install(
        package, braiins_package_path=braiins_package_path
    )
    if not getattr(result, "success", False):
        raise BetaJourneyError(
            "install_failed",
            f"phase1_complete={getattr(result, 'phase1_complete', False)} "
            f"phase2_complete={getattr(result, 'phase2_complete', False)}: "
            f"{getattr(result, 'error', '') or 'no error reported'}",
        )
    record["steps"]["install"] = {
        "state": "ok",
        "at_utc": _now(),
        "transaction": "stock_two_reboot_flow",
        "phase1_complete": bool(getattr(result, "phase1_complete", False)),
        "phase2_complete": bool(getattr(result, "phase2_complete", False)),
        "mac": getattr(result, "mac", "") or record["steps"]["detect"]["mac"],
        "post_verify": getattr(result, "post_verify", ""),
        "firmware_sha256": _file_sha256(Path(record["paths"]["firmware"])),
        # Honest difference from the AM2 leg: the standing stock installer
        # reboots the unit itself (twice) as part of its proven transaction.
        "reboot_performed": True,
        "reboot_performed_by": "standing-stock-installer",
    }
    beta_journey.save_journey(record)
    return record


# ── 5. reconnect (after the reboot: same-unit check + native proof) ──────────


def _live_mac(files: dict[str, bytes | None]) -> str:
    return (files.get(_MAC_PATH) or b"").decode("utf-8", "replace").strip().lower()


def step_reconnect_am1(
    record: dict, transport: Am1S9Transport, *, confirm: bool = False
) -> dict:
    """Re-verify the rebooted unit: same MAC, native DCENT_OS boot proof.

    The reboot itself belongs to the standing transaction; this step is the
    post-reboot custody check — the live MAC must equal the detected MAC
    (RedInstall F3) and the unit must report a native DCENT_OS version.
    """
    _expect(record, "install")
    if not confirm:
        raise BetaJourneyError(
            "confirmation_required", "reconnect re-verifies the rebooted unit"
        )
    try:
        files = transport.read_files((_MAC_PATH, NATIVE_VERSION_PATH))
    except OSError as error:
        raise BetaJourneyError("observe_not_native", str(error)) from error
    enrolled_mac = str(record["steps"]["detect"].get("mac", "")).lower()
    live_mac = _live_mac(files)
    if enrolled_mac and live_mac != enrolled_mac:
        raise BetaJourneyError(
            "mac_mismatch", f"live MAC {live_mac!r} != enrolled {enrolled_mac!r}"
        )
    version = (files.get(NATIVE_VERSION_PATH) or b"").decode("utf-8", "replace").strip()
    if not version:
        raise BetaJourneyError(
            "observe_not_native", f"{NATIVE_VERSION_PATH} absent or empty"
        )
    record["steps"]["reconnect"] = {
        "state": "ok",
        "at_utc": _now(),
        "mac": live_mac,
        "native_version_proof": version,
    }
    beta_journey.save_journey(record)
    return record


# ── 6. observe (native identity, hashboard population, accepted shares) ──────


def step_observe_am1(record: dict, transport: Am1S9Transport) -> dict:
    """Observe the native runtime; same-unit MAC check, then facts verbatim."""
    _expect(record, "reconnect")
    try:
        files = transport.read_files(
            (_MAC_PATH, NATIVE_VERSION_PATH, STATE_JSON_PATH, S99VERIFY_JSON_PATH)
        )
    except OSError as error:
        raise BetaJourneyError("observe_not_native", str(error)) from error
    enrolled_mac = str(record["steps"]["detect"].get("mac", "")).lower()
    live_mac = _live_mac(files)
    if enrolled_mac and live_mac != enrolled_mac:
        raise BetaJourneyError(
            "mac_mismatch", f"live MAC {live_mac!r} != enrolled {enrolled_mac!r}"
        )
    version = (files.get(NATIVE_VERSION_PATH) or b"").decode("utf-8", "replace").strip()
    if not version:
        raise BetaJourneyError("observe_not_native", f"{NATIVE_VERSION_PATH} absent or empty")
    state_text = (files.get(STATE_JSON_PATH) or b"").decode("utf-8", "replace")
    s99_text = (files.get(S99VERIFY_JSON_PATH) or b"").decode("utf-8", "replace") or None
    verification = verify_mining_proof(
        state_text,
        s99_text,
        state_json_path=STATE_JSON_PATH,
        s99verify_json_path=S99VERIFY_JSON_PATH,
    )
    population: dict = {}
    try:
        state = json.loads(state_text)
        if isinstance(state, dict):
            population = {
                "chains_active": state.get("chains_active"),
                "unique_chip_replies": state.get("unique_chip_replies", state.get("chips_active")),
            }
    except json.JSONDecodeError:
        pass
    shares = next((check for check in verification.checks if check.name == "first_share"), None)
    record["steps"]["observe"] = {
        "state": "ok",
        "at_utc": _now(),
        "native_version": version,
        "population": population,
        "shares_check": shares.outcome.value if shares is not None else "unverifiable",
        "mining_proof_status": verification.status.value,
        "mining_proof_checks": {check.name: check.outcome.value for check in verification.checks},
    }
    beta_journey.save_journey(record)
    return record
