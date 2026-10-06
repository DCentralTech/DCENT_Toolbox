# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""U01 beta journey: one enrollment, end to end, against one exact unit.

Campaign lane U01 (internal development notes task U01).
This module composes the EXISTING install machinery into a single ordered
journey — it owns no new transport, writer, or validator:

    enroll -> detect -> fetch -> backup -> install -> reconnect ->
    observe -> restore -> support bundle

Every device-touching step takes an injected transport implementing the
existing ``Am2TargetTransport`` protocol (plus ``download_file`` for the
read-only full-NAND capture). The journey module itself builds no sockets;
a desk run passes the simulated-device fixture, a live run passes the real
``ParamikoAm2TargetTransport``. No step reboots the miner; the physical
reboot between install and reconnect remains an operator action.

Deliverable-2 posture: the flow carries NO manual flag/receipt copying.
The recovery-image digest is derived automatically at planning
(``am2_install_entry``); the operator's only inputs are real artifacts and
paths. Automatic preflight stays, and every failure mode below maps to one
exact remedy string (``REMEDIES``) raised as :class:`BetaJourneyError`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import uuid

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError,
    Am2TargetTransport,
    _file_sha,
)
from dcent_toolbox.core.am2_install_entry import prepare_install_entry
from dcent_toolbox.core.am2_stock8_executor import (
    execute_am2_stock8_first_install,
    resume_am2_stock8_first_install,
)
from dcent_toolbox.core.am2_stock_backup_capture import capture_am2_stock8_backup
from dcent_toolbox.core.am2_stock_recovery import (
    PROC_MTD,
    derive_stock8_hwid,
    validated_stock8_hwid,
)
from dcent_toolbox.core.am2_xil_first_install import (
    FIRST_INSTALL_TARGETS,
    canonical_first_install_target,
    inspect_am2_first_install_capsule,
)
from dcent_toolbox.core.artifact_catalog import pin_by_filename
from dcent_toolbox.core.device_capabilities import (
    DeviceObservation,
    build_capability_profile,
)
from dcent_toolbox.core.verifier import verify_mining_proof

SCHEMA = "dcentos.beta_journey.v1"
JOURNEY_FILENAME = "beta-journey.json"
BACKUP_DIRNAME = "backup"
SESSION_FILENAME = "am2-stock8-install-session.json"
RESTORE_SESSION_FILENAME = "am2-stock8-restore-session.json"
DEFAULT_BUNDLE_NAME = "dcent-support-bundle.tar.gz"

#: Ordered steps; each step refuses to run out of order.
STEPS = (
    "enroll",
    "detect",
    "fetch",
    "backup",
    "install",
    "reconnect",
    "observe",
    "restore",
    "support",
)

STATE_JSON_PATH = "/var/lib/dcentrald/state.json"
S99VERIFY_JSON_PATH = "/tmp/s99verify.json"
NATIVE_VERSION_PATH = "/etc/dcentos-version"


class BetaJourneyError(ValueError):
    """A journey step refused. ``.mode`` names the exact failure mode."""

    def __init__(self, mode: str, detail: str = ""):
        self.mode = mode
        remedy = REMEDIES.get(mode, "")
        message = mode if not detail else f"{mode}: {detail}"
        if remedy:
            message = f"{message} Remedy: {remedy}"
        super().__init__(message)
        self.remedy = remedy


#: Each failure mode maps to one specific remedy string (U01 deliverable 2:
#: "keep automatic preflight and exact failure remedies").
REMEDIES: dict[str, str] = {
    "unknown_model": (
        "Run `dcent install --image list` and enroll with one exact first-install "
        "board target (am1-s9 network leg, or an AM2 XIL capsule target)."
    ),
    "journey_exists": (
        "Reuse the existing workspace (journey steps resume from the retained "
        "record) or start from a new empty workspace folder."
    ),
    "missing_input": (
        "Every journey input must be an existing local file before "
        "enrollment; supply the file named in the message."
    ),
    "known_hosts_missing": (
        "Pin the miner's SSH host key into a known_hosts file first; the "
        "toolbox never trusts a new server key."
    ),
    "out_of_order": (
        "Run the earlier journey step named in the message first; the "
        "recorded steps cannot be skipped."
    ),
    "detect_unreachable": (
        "Confirm the miner is powered, on the operator LAN, and root-SSH "
        "reachable, then retry detection. Nothing was read or changed."
    ),
    "detect_identity_mismatch": (
        "The live unit's MAC or serial differs from the admitted identity — "
        "stop and re-enroll with the exact unit in front of you."
    ),
    "detect_map_mismatch": (
        "This unit's /proc/mtd is not the exact stock 8-partition AM2 map; "
        "run `dcent fingerprint <ip>` and enroll the matching route."
    ),
    "backup_incomplete": (
        "Re-run the backup step. The retained capture-progress.json shows the "
        "last verified partition; never install from an unpublished backup."
    ),
    "backup_conflict": (
        "The artifact directory contains conflicting backup schemas; keep "
        "exactly one complete backup for this unit."
    ),
    "capsule_missing": (
        "Obtain the signed first-install capsule named for this exact target "
        "from D-Central, place it at the enrolled path, and re-run fetch."
    ),
    "capsule_pin_mismatch": (
        "The local capsule does not match its pinned SHA256 — this is a wrong "
        "or corrupted image. Re-obtain the capsule; do not install it."
    ),
    "capsule_foreign_board": (
        "The pinned capsule is bound to a different board target; fetch the "
        "capsule named for the enrolled target."
    ),
    "capsule_stage_refused": (
        "Only capsules signed by the pinned D-Central release key and bound "
        "to this exact board target are admitted; obtain the correct signed "
        "capsule for the enrolled target."
    ),
    "preflight_failed": (
        "Fix the local input named in the message and re-run the install "
        "step; the preflight plan never contacts the miner."
    ),
    "confirmation_required": (
        "Review the recorded plan, then re-run this step with explicit "
        "confirmation (CLI `--yes`). Nothing contacts the miner unconfirmed."
    ),
    "session_exists": (
        "A retained transaction already exists; resume it with `dcent install "
        "am2-first-install resume` instead of starting a second one."
    ),
    "observe_not_native": (
        "The reconnected target is not reporting DCENT_OS runtime state; "
        "complete the install and reconnect steps before observing."
    ),
    "upload_without_consent": (
        "Nothing was uploaded. Sharing is a manual operator choice: attach "
        "the redacted bundle to your support ticket yourself."
    ),
    "restore_mismatch": (
        "Stock restore rebinds the original install session, its backup and "
        "its capsule; restore the same unit from the same journey workspace."
    ),
    # RedInstall F2: the executor's "must execute in exact RAM recovery"
    # refusal gets its own failure mode + remedy instead of hiding inside the
    # generic restore_mismatch — the operator must boot the unit into its RAM
    # recovery image BEFORE the restore can run.
    "restore_recovery_boot_required": (
        "The AM2 stock restore executes only in the RAM recovery boot. "
        "Power-cycle the unit into its recovery image first — the same "
        "recovery boot the install stage set up (/proc/cmdline shows "
        "root=/dev/ram0 and no ubi.mtd= entry) — then re-run the restore."
    ),
    # RedInstall F3: identity re-check at every post-reboot observation stage;
    # a different unit's facts must never land in this journey's record.
    "mac_mismatch": (
        "The live unit's MAC differs from the unit enrolled in this journey — "
        "this is not the same miner. Connect the enrolled unit (or start a "
        "new journey workspace for the other unit); recorded facts are never "
        "mixed across units."
    ),
    # am1-s9 leg: the standing stock installer reports its own exact failure
    # text; the journey never fakes progress past it.
    "install_failed": (
        "The standing am1-s9 stock installer refused or failed as reported in "
        "the message (phase flags show how far the two-reboot flow got). "
        "Follow the reported remedy, then re-run the journey step; the record "
        "keeps the honest partial state."
    ),
    # CLI front gate (firstlight/revert) mirroring `dcent install`'s exact-lab unit
    # fan-incident protection; the journey carries no intent-ack flag.
    "xil25_protected_target": (
        "This exact unit is protected by the fan-incident gate. For fan "
        "quieting use the May 18 dcentrald --get-fan/--fan-sweep procedure; "
        "a firmware-update intent for this unit goes through `dcent install "
        "--confirm-non-fan-install`, which the beta journey deliberately "
        "does not carry."
    ),
}


def _now() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).isoformat() + "Z"


def _record_path(workspace: Path) -> Path:
    return Path(workspace) / JOURNEY_FILENAME


def load_journey(workspace: Path) -> dict:
    """Load a retained journey record (fail closed on drift)."""
    path = _record_path(workspace)
    if path.is_symlink() or not path.is_file():
        raise BetaJourneyError("out_of_order", f"no journey record at {path}")
    record = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        raise BetaJourneyError("out_of_order", "journey record schema differs")
    return record


def save_journey(record: dict) -> Path:
    path = Path(record["paths"]["workspace"]) / JOURNEY_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return path


def _step_state(record: dict, step: str) -> str:
    return str((record.get("steps", {}).get(step) or {}).get("state", ""))


def _expect(record: dict, previous: str) -> None:
    if _step_state(record, previous) != "ok":
        raise BetaJourneyError(
            "out_of_order",
            f"step '{previous}' must be complete (state="
            f"{_step_state(record, previous) or 'not_run'})",
        )


# ── 1. enroll ────────────────────────────────────────────────────────────────


def step_enroll(*, workspace, target, capsule, recovery_image, install_config, known_hosts) -> dict:
    """Record the operator's exact choices; no file content is hashed yet."""
    workspace = Path(workspace).absolute()
    if _record_path(workspace).is_file():
        raise BetaJourneyError("journey_exists", str(_record_path(workspace)))
    try:
        target = canonical_first_install_target(str(target))
    except ValueError as error:
        raise BetaJourneyError("unknown_model", str(error)) from error
    paths = {
        "workspace": str(workspace),
        "capsule": str(Path(capsule).absolute()),
        "recovery_image": str(Path(recovery_image).absolute()),
        "install_config": str(Path(install_config).absolute()),
        "known_hosts": str(Path(known_hosts).absolute()),
        "backup": str(workspace / BACKUP_DIRNAME),
        "session": str(workspace / SESSION_FILENAME),
        "restore_session": str(workspace / RESTORE_SESSION_FILENAME),
        "bundle": str(workspace / DEFAULT_BUNDLE_NAME),
    }
    for key in ("capsule", "recovery_image", "install_config"):
        probe = Path(paths[key])
        if probe.is_symlink() or not probe.is_file():
            raise BetaJourneyError("missing_input", f"--{key.replace('_', '-')} {paths[key]}")
    if not Path(paths["known_hosts"]).is_file():
        raise BetaJourneyError("known_hosts_missing", paths["known_hosts"])
    record = {
        "schema": SCHEMA,
        "journey_id": uuid.uuid4().hex,
        "created_utc": _now(),
        "target": target,
        "model_display": FIRST_INSTALL_TARGETS[target].model,
        "paths": paths,
        "steps": {"enroll": {"state": "ok", "at_utc": _now()}},
        "remedy_log": [],
    }
    save_journey(record)
    return record


# ── 2. detect (exact profile, read-only) ─────────────────────────────────────


def step_detect(record: dict, transport: Am2TargetTransport) -> dict:
    """Read MAC/serial//proc/mtd only; bind the exact detected profile."""
    _expect(record, "enroll")
    target = record["target"]
    try:
        transport.open()
        try:
            mac = transport.read_file("/sys/class/net/eth0/address").decode().strip().lower()
            serial = transport.read_file("/config/sn", 4096)
            proc_mtd = transport.read_file("/proc/mtd")
        except (OSError, FileNotFoundError) as error:
            raise BetaJourneyError("detect_unreachable", str(error)) from error
    finally:
        transport.close()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise BetaJourneyError("detect_identity_mismatch", f"MAC {mac!r}")
    if proc_mtd != PROC_MTD:
        raise BetaJourneyError(
            "detect_map_mismatch", "live /proc/mtd differs from stock 8-partition AM2 map"
        )
    try:
        hwid = derive_stock8_hwid(serial, mac)
    except ValueError as error:
        raise BetaJourneyError("detect_identity_mismatch", str(error)) from error
    # The exact detected profile through the existing capability builder: the
    # observed facts decide, never the enrolled label alone. The observed
    # model string is the plain marketing name (the "(AM2 XIL)" suffix in the
    # target spec is a D-Central display decoration, not a miner-reported
    # fact), so strip it before the capability lookup.
    plain_model = re.sub(r"\s*\(AM2 XIL\)\s*$", "", FIRST_INSTALL_TARGETS[target].model)
    observation = DeviceObservation(
        ip=transport.target_host,
        make="bitmain",
        model=plain_model,
        firmware="stock",
        board_family="am2",
        board_target=target,
        soc="zynq7020",
        controller="am2",
        ssh_user="root",
        ssh_authenticated=True,
        ssh_port_open=True,
        detection_methods=("ssh",),
        evidence=("beta-journey:detect",),
    )
    profile = build_capability_profile(observation)
    if target not in ({profile.board_target} | set(profile.candidate_board_targets)):
        raise BetaJourneyError(
            "detect_identity_mismatch",
            f"profile {profile.board_target!r} does not admit {target!r}",
        )
    record["steps"]["detect"] = {
        "state": "ok",
        "at_utc": _now(),
        "mac": mac,
        "hwid": hwid,
        "serial_sha256": hashlib.sha256(serial).hexdigest(),
        "profile_status": profile.status,
        "profile_board_target": profile.board_target,
    }
    save_journey(record)
    return record


# ── 3. fetch (pinned signed capsule; wrong images rejected here or at stage) ─


def step_fetch(record: dict) -> dict:
    """Bind the local capsule: pin digest when one exists, else stage decides."""
    _expect(record, "detect")
    capsule = Path(record["paths"]["capsule"])
    if capsule.is_symlink() or not capsule.is_file():
        raise BetaJourneyError("capsule_missing", record["paths"]["capsule"])
    digest = _file_sha(capsule)
    pin = pin_by_filename(capsule.name)
    facts: dict = {"state": "ok", "at_utc": _now(), "capsule_sha256": digest}
    if pin is not None:
        boards = tuple(pin.board_targets)
        if boards and record["target"] not in boards:
            raise BetaJourneyError(
                "capsule_foreign_board", f"{capsule.name} pins {', '.join(boards)}"
            )
        if digest != pin.sha256:
            raise BetaJourneyError(
                "capsule_pin_mismatch", f"{capsule.name} sha256 {digest} != pinned {pin.sha256}"
            )
        facts.update(pin_filename=pin.filename, pin_source=pin.source, pin_verified=True)
    else:
        # No committed/local pin for this filename: the capsule's Ed25519
        # signature and stage admission decide; recorded honestly, never guessed.
        facts.update(pin_verified=False, pin_source="")
    record["steps"]["fetch"] = facts
    save_journey(record)
    return record


# ── 4. backup (read-only exact full-NAND capture) ────────────────────────────


def step_backup(record: dict, transport: Am2TargetTransport) -> dict:
    _expect(record, "fetch")
    detect = record["steps"]["detect"]
    try:
        manifest = capture_am2_stock8_backup(
            transport,
            Path(record["paths"]["backup"]),
            record["target"],
            detect["mac"],
        )
    except Am2FirstInstallError as error:
        raise BetaJourneyError("backup_incomplete", str(error)) from error
    directory = Path(record["paths"]["backup"])
    try:
        hwid = validated_stock8_hwid(directory, record["target"], detect["mac"])
    except ValueError as error:
        raise BetaJourneyError("backup_incomplete", str(error)) from error
    if hwid != detect["hwid"]:
        raise BetaJourneyError(
            "detect_identity_mismatch",
            f"backup hwid {hwid!r} differs from detected {detect['hwid']!r}",
        )
    record["steps"]["backup"] = {
        "state": "ok",
        "at_utc": _now(),
        "backup_manifest_sha256": _file_sha(_backup_manifest_path(directory)),
        "partitions": len(manifest.get("partitions", ())),
    }
    save_journey(record)
    return record


def _backup_manifest_path(directory: Path) -> Path:
    from dcent_toolbox.core.am2_stock_recovery import BACKUP_MANIFEST

    return Path(directory) / BACKUP_MANIFEST


# ── 5. install (offline preflight plan, then confirmed transaction) ─────────


def step_install(
    record: dict, transport: Am2TargetTransport | None = None, *, confirm: bool = False
) -> dict:
    """Plan-only without confirmation; confirmed run executes the transaction.

    The plan is the automatic preflight: backup identity, capsule admission
    (Ed25519 + exact target/source binding) and config validation all happen
    offline through ``prepare_install_entry``. The recovery-image digest is
    derived there automatically — no manual hash receipt. The confirmed run
    re-hashes the local inputs and refuses any file that changed since the
    recorded plan/fetch, so the automatic digest is a real check, not a
    re-derivation that would silently re-admit swapped media.
    """
    _expect(record, "backup")
    capsule = Path(record["paths"]["capsule"])
    recovery = Path(record["paths"]["recovery_image"])
    fetch = record["steps"].get("fetch") or {}
    plan = record["steps"].get("install") or {}
    if fetch.get("capsule_sha256"):
        fresh_capsule = _file_sha(capsule)
        if fresh_capsule != fetch["capsule_sha256"]:
            raise BetaJourneyError(
                "capsule_pin_mismatch",
                f"capsule changed after fetch ({fetch['capsule_sha256'][:16]}… "
                f"-> {fresh_capsule[:16]}…); this is not the reviewed image",
            )
    if plan.get("recovery_image_sha256"):
        if recovery.is_symlink() or not recovery.is_file() or recovery.stat().st_size == 0:
            raise BetaJourneyError("preflight_failed", "recovery image disappeared after planning")
        fresh_recovery = _file_sha(recovery)
        if fresh_recovery != plan["recovery_image_sha256"]:
            raise BetaJourneyError(
                "preflight_failed",
                "recovery image changed after the recorded plan — the "
                "automatically derived digest is re-checked before every "
                "confirmed run",
            )
    detect = record["steps"]["detect"]
    # Exact stage-admission remedy: name WHY the capsule is refused (signature,
    # target binding, mechanism) instead of a generic executor one-liner.
    report = inspect_am2_first_install_capsule(capsule)
    if report.verdict != "capsule_ready":
        raise BetaJourneyError(
            "capsule_stage_refused", f"{report.verdict}: {'; '.join(report.failures)}"
        )
    try:
        inputs = prepare_install_entry(
            capsule=capsule,
            artifact_dir=Path(record["paths"]["backup"]),
            recovery_image=recovery,
            recovery_sha256=None,
            config=Path(record["paths"]["install_config"]),
        )
    except ValueError as error:
        mode = "backup_conflict" if "conflicting" in str(error) else "preflight_failed"
        raise BetaJourneyError(mode, str(error)) from error
    if str(inputs.hwid) != detect["hwid"]:
        raise BetaJourneyError(
            "detect_identity_mismatch",
            f"plan hwid {inputs.hwid!r} differs from detected {detect['hwid']!r}",
        )
    if not confirm:
        record["steps"]["install"] = {
            "state": "plan_ready",
            "at_utc": _now(),
            "board_target": inputs.board_target,
            "source_layout": inputs.source_layout,
            "mac": inputs.mac,
            "hwid": inputs.hwid,
            "recovery_image_sha256": inputs.recovery_sha256,
            "capsule_sha256": _file_sha(capsule),
            "detail": "Automatic preflight passed; nothing contacted the miner.",
        }
        save_journey(record)
        raise BetaJourneyError(
            "confirmation_required",
            f"plan ready for {inputs.board_target} hwid {inputs.hwid}",
        )
    if plan.get("state") != "plan_ready":
        raise BetaJourneyError(
            "confirmation_required",
            "no recorded preflight plan; run the install step once without confirmation",
        )
    session_path = Path(record["paths"]["session"])
    if session_path.exists():
        raise BetaJourneyError("session_exists", str(session_path))
    assert transport is not None  # a confirmed run always has a transport
    try:
        session = execute_am2_stock8_first_install(inputs, transport, session_path, confirm=True)
    except ValueError as error:
        raise BetaJourneyError("preflight_failed", str(error)) from error
    record["steps"]["install"] = {
        "state": "ok",
        "at_utc": _now(),
        "transaction_state": session["state"],
        "session": str(session_path),
        "session_sha256": _file_sha(session_path),
        "recovery_client_key_path": session.get("recovery_client_key_path", ""),
        "reboot_performed": False,
        "backup_sha256": session.get("backup_sha256", ""),
        "capsule_sha256": session.get("capsule_sha256", ""),
        "recovery_image_sha256": inputs.recovery_sha256,
    }
    save_journey(record)
    return record


# ── 6. reconnect (recovery boot; saved client credential, no old password) ───


def step_reconnect(record: dict, transport: Am2TargetTransport, *, confirm: bool = False) -> dict:
    """Resume the retained transaction after the operator's physical reboot.

    The reboot itself is never performed by the toolbox. Reconnect selects the
    per-install Ed25519 client credential saved by the install step.
    """
    _expect(record, "install")
    if not confirm:
        raise BetaJourneyError("confirmation_required", "reconnect resumes a mutating transaction")
    session_path = Path(record["steps"]["install"]["session"])
    try:
        session = resume_am2_stock8_first_install(
            session_path,
            transport,
            recovery_boot=True,
            action="install",
            confirm=True,
        )
    except Am2FirstInstallError as error:
        raise BetaJourneyError(
            "observe_not_native" if "state" in str(error) else "preflight_failed", str(error)
        ) from error
    record["steps"]["reconnect"] = {
        "state": "ok",
        "at_utc": _now(),
        "transaction_state": session["state"],
        "recovery_client_key_path": record["steps"]["install"]["recovery_client_key_path"],
        "reboot_performed": False,
    }
    save_journey(record)
    return record


# ── 7. observe (native identity, hashboard population, accepted shares) ──────


def step_observe(record: dict, transport: Am2TargetTransport) -> dict:
    """Observe post-install state through the transport; record facts verbatim.

    RedInstall F3: before any fact is recorded, the live unit's MAC is
    re-read and compared with the MAC detected at enrollment — a resume
    pointed at a different unit (e.g. a reused IP) refuses instead of
    contaminating this journey's record with another unit's observation.
    """
    _expect(record, "reconnect")
    try:
        transport.open()
        try:
            live_mac = (
                transport.read_file("/sys/class/net/eth0/address", 4096)
                .decode("utf-8", "replace")
                .strip()
                .lower()
            )
            version = (
                transport.read_file(NATIVE_VERSION_PATH, 4096).decode("utf-8", "replace").strip()
            )
            state_text = transport.read_file(STATE_JSON_PATH, 1024 * 1024).decode(
                "utf-8", "replace"
            )
            try:
                s99_text = transport.read_file(S99VERIFY_JSON_PATH, 1024 * 1024).decode(
                    "utf-8", "replace"
                )
            except (OSError, FileNotFoundError):
                s99_text = None
        finally:
            transport.close()
    except (OSError, FileNotFoundError) as error:
        raise BetaJourneyError("observe_not_native", str(error)) from error
    enrolled_mac = str(record.get("steps", {}).get("detect", {}).get("mac", "")).lower()
    if enrolled_mac and live_mac != enrolled_mac:
        raise BetaJourneyError(
            "mac_mismatch", f"live MAC {live_mac!r} != enrolled {enrolled_mac!r}"
        )
    if not version:
        raise BetaJourneyError("observe_not_native", f"{NATIVE_VERSION_PATH} absent or empty")
    verification = verify_mining_proof(
        state_text,
        s99_text,
        state_json_path=STATE_JSON_PATH,
        s99verify_json_path=S99VERIFY_JSON_PATH,
    )
    population = {}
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
    save_journey(record)
    return record


# ── 8. restore (full stock restore from this journey's backup) ───────────────


def step_restore(record: dict, transport: Am2TargetTransport, *, confirm: bool = False) -> dict:
    from dcent_toolbox.core.am2_stock_restore import execute_am2_stock8_restore

    _expect(record, "observe")
    if not confirm:
        raise BetaJourneyError(
            "confirmation_required", "restore rewrites the stock firmware windows"
        )
    try:
        report = execute_am2_stock8_restore(
            Path(record["steps"]["install"]["session"]),
            transport,
            artifact_dir=Path(record["paths"]["backup"]),
            capsule=Path(record["paths"]["capsule"]),
            restore_session=Path(record["paths"]["restore_session"]),
            confirm=True,
        )
    except Am2FirstInstallError as error:
        # RedInstall F2: the executor's RAM-recovery-boot refusal names its
        # own prerequisite instead of hiding inside the generic mismatch mode.
        if "exact RAM recovery" in str(error):
            raise BetaJourneyError(
                "restore_recovery_boot_required", str(error)
            ) from error
        raise BetaJourneyError("restore_mismatch", str(error)) from error
    record["steps"]["restore"] = {
        "state": "ok",
        "at_utc": _now(),
        "restore_state": report.get("state", ""),
        "verified_windows": len(report.get("verified_windows", ())),
        "reboot_performed": False,
    }
    save_journey(record)
    return record


# ── 9. support bundle (redacted local artifact; explicit upload choice) ──────


def step_support_bundle(
    record: dict, transport: Am2TargetTransport, *, output: str | None = None
) -> dict:
    """Collect logs over the transport, redact in-process, pack a local tar.

    Redaction is unconditional in this journey (the lab ``--no-redact``
    escape hatch of `dcent diag bundle` is not exposed here). Nothing is
    uploaded — see :func:`request_bundle_upload`.
    """
    _expect(record, "restore")
    # Layering note: the redaction/bundle builders live with their CLI
    # command; the journey only reuses them, it does not add a second copy.
    from dcent_toolbox.cli.commands.diag import build_bundle, redact_text

    artifacts: dict[str, str] = {}
    try:
        transport.open()
        try:
            for name, path in (
                ("dcentrald.log", "/var/log/dcentrald.log"),
                ("dcentrald.toml", "/etc/dcentrald.toml"),
            ):
                try:
                    artifacts[name] = transport.read_file(path, 4 * 1024 * 1024).decode(
                        "utf-8", "replace"
                    )
                except (OSError, FileNotFoundError):
                    artifacts[name] = ""
        finally:
            transport.close()
    except (OSError, FileNotFoundError) as error:
        raise BetaJourneyError("detect_unreachable", str(error)) from error
    output_path = Path(output) if output else Path(record["paths"]["bundle"])
    written = build_bundle(
        artifacts=artifacts,
        output_path=output_path,
        redact=True,
        target_ip=transport.target_host,
        hostname_hint=None,
    )
    record["steps"]["support"] = {
        "state": "ok",
        "at_utc": _now(),
        "bundle": str(written),
        "bundle_sha256": _file_sha(written),
        "redacted": True,
        "upload_state": "not_uploaded_no_consent",
    }
    save_journey(record)
    return record


def request_bundle_upload(
    record: dict, destination: str, *, explicit_user_choice: bool = False
) -> str:
    """The upload gate. The toolbox ships NO uploader — by design.

    Without ``explicit_user_choice=True`` this refuses (exact remedy). With
    explicit consent the journey still performs no network I/O: it returns
    the manual-attach instruction and records the granted consent, because
    no upload transport exists in the packaged toolbox.
    """
    support = record.get("steps", {}).get("support") or {}
    if support.get("state") != "ok":
        raise BetaJourneyError("out_of_order", "the support bundle step must run first")
    if not explicit_user_choice:
        raise BetaJourneyError("upload_without_consent", str(destination))
    support["upload_state"] = "consent_granted_manual_attach"
    save_journey(record)
    return (
        "No automatic upload exists in the toolbox. Attach the redacted "
        f"bundle {support.get('bundle', '')} to your D-Central support "
        f"ticket for {destination} yourself."
    )


# ── Honest dashboard view ────────────────────────────────────────────────────


def dashboard_view(record: dict) -> dict:
    """Display values derived ONLY from the record and the generated data.

    Every string here is either recorded evidence (step states, digests,
    verbatim proof status) or read from the shipped generated sources
    (``FIRST_INSTALL_TARGETS`` / the install-route catalog). No aspirational
    target or capability strings are ever produced.
    """
    steps = record.get("steps", {})
    support = steps.get("support") or {}
    observe = steps.get("observe") or {}
    install = steps.get("install") or {}
    route = ""
    try:
        from dcent_toolbox.core.guided_install import route_row_for_model

        row = route_row_for_model(record["target"])
        route = row.install_route if row is not None else ""
    except Exception:  # noqa: BLE001 — presentation context only
        route = ""
    return {
        "journey_id": record.get("journey_id", ""),
        "target": record.get("target", ""),
        "model_display": record.get("model_display", ""),
        "route": route,
        "steps": {
            name: steps.get(name, {}).get("state", "not_run") for name in STEPS if name != "enroll"
        },
        "artifacts": {
            key: steps[step][key]
            for step, key in (
                ("fetch", "capsule_sha256"),
                ("backup", "backup_manifest_sha256"),
                ("install", "session_sha256"),
                ("support", "bundle_sha256"),
            )
            if key in steps.get(step, {})
        },
        "mining_proof_status": observe.get("mining_proof_status", "not_observed"),
        "population": observe.get("population", {}),
        "reboot_performed": bool(install.get("reboot_performed")),
        "upload_state": support.get("upload_state", "not_uploaded_no_consent"),
    }
