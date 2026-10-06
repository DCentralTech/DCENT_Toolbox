# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BraiinsOS / BraiinsOS+ revert-to-stock orchestration (planning + command
construction + transaction execution).

Reverse-engineered mechanism (see module-level NOTES below for sources). This
module builds the *plan* and the *exact on-miner command sequence* that reverts
a Braiins OS device back to stock Bitmain firmware over SSH, mirroring upstream
``restore2factory.py``. Since the I05 lane it also carries a REAL transaction
body: ``execute_revert_to_stock`` drives the model-specific revert through a
supplied transport adapter (:mod:`dcent_toolbox.core.stock_revert_transaction`)
with fault injection proven against the pure-Python flash/env model — the
planner and command-construction logic stay fully unit-testable offline, and
with NO adapter the executor refuses honestly and contacts nothing.

============================================================================
RE NOTES — how Braiins OS revert-to-stock actually works (end to end)
============================================================================

Upstream tool: ``restore2factory.py`` (shipped in the braiins-os SSH toolset;
the modern GUI equivalent is "Braiins Toolbox → Uninstall"). Two invocations:

  # (A) Restore from the backup captured at INSTALL time (all models):
  python3 restore2factory.py backup/<MAC>-<DATE>/ <miner-ip>

  # (B) Restore from a downloaded stock factory image (Antminer S9 ONLY):
  python3 restore2factory.py --factory-image <FACTORY_IMAGE.tar.gz> <miner-ip>

WHAT ARTIFACT IS RESTORED
  - Path (A) restores the EXACT original firmware that ``upgrade2bos.py`` /
    Braiins Toolbox backed up off the miner's NAND when Braiins OS was first
    installed. Whatever was on the unit at install time (typically stock
    Bitmain, occasionally another custom fw) is what comes back. The backup is
    written to ``backup/<MAC>-<DATE>/`` automatically at install and MUST be
    kept safe — if ``upgrade2bos.py --no-nand-backup`` was used, only the config
    was saved and a full NAND restore via path (A) is impossible.
  - Path (B) (S9 only) does NOT need a per-unit NAND backup: it combines a
    canonical Bitmain factory ``tar.gz`` (downloaded from Bitmain; pinned by
    MD5 in upstream ``upgrade/am1/platform.py``) with the saved config. This is
    "land on a clean stock Bitmain image" rather than "restore this unit's
    original bytes."

MECHANISM (restore2factory.py internals, RE'd from the open fork sources):
  1. SSH to the miner running Braiins OS (root; BraiinsOS default password is
     empty / "root").
  2. ``detect_bos_mode(ssh)`` — figure out whether the unit is in the normal
     "nand" runtime or already in the SD/recovery environment.
  3. Backup handling: if the positional ``backup`` arg is a ``.tgz`` it is
     extracted and validated to contain ``uEnv.txt``; if omitted it is located
     by MAC (``backup.ssh_mac(ssh)``) under ``backup/``.
  4. RECOVERY-MODE ENTRY (the crux): set the U-Boot recovery mtdparts and
     trigger the recovery boot, then wait for the unit to come back on :22:
         ssh.run('fw_setenv', <RECOVERY_MTDPARTS>, '"<mtdparts_params>"')
         ssh.run('miner', 'run_recovery')
         wait_for_port(<ip>, 22, REBOOT_DELAY)   # ~3-8 s settle, then reconnect
     ``miner run_recovery`` reboots into Braiins' minimal recovery rootfs, which
     has the NAND tools needed to rewrite the stock partition layout safely.
  5. FIRMWARE RESTORE (inside recovery): ``platform.restore_firmware(...)``
     rewrites the stock boot chain + firmware onto NAND from the backup (or the
     factory image + config), restoring the ORIGINAL Bitmain 3-partition layout
     and U-Boot env (undoing Braiins' 10-partition UBI repartition).
  6. The unit reboots into stock Bitmain. For SD-recovery on a bricked unit,
     the operator then moves the J3 jumper back to NAND boot.

PRECONDITIONS
  - SSH reachable on the Braiins OS unit.
  - Path (A): a matching backup dir/tarball exists for this unit's MAC AND it
    is a full-NAND backup (not a ``--no-nand-backup`` config-only backup).
  - Path (B): model is Antminer S9 AND a supported factory image (MD5-pinned)
    is supplied.
  - Modern S17/S19/S21: Braiins recommends the GUI **Braiins Toolbox →
    Uninstall** which performs the same recovery-mode restore "leaving no trace"
    — but it still needs the install-time backup to land back on the exact stock
    image. Without a backup, those models cannot be cleanly reverted by Braiins'
    own tooling (this is the honest limitation, surfaced as a BLOCKER below).

COMPLETION DETECTION
  - upstream assumes success if ``restore_firmware()`` returns without raising
    ``RestoreStop`` / ``PlatformStop``. That is NOT verified evidence. This
    module models stronger proof: after the recovery reboot we re-fingerprint
    the unit and only report ``rollback_committed`` once the unit answers as
    stock Bitmain (CGMiner/Bitmain web fingerprint), NOT merely "back on :22".

Sources: academy.braiins.com/en/braiins-os/installation/uninstall/ ;
docs.braiins.com (Setup/upgrade_downgrade_uninstall) ; KoreNBeatZ/braiins-os
docs/index.md ; VirusHQ/braiins_uninstaller files/restore2factory.py ;
repu1sion/braiins-os upgrade/am1/platform.py ;
research/ecosystem/BRAIINSOS_REVERSE_ENGINEERING.md §13.

EXECUTION BOUNDARY: ``execute_revert_to_stock`` performs destructive writes
ONLY through a :class:`StockRevertAdapter` transport. A pinned SSH configuration
constructs the production adapter; tests use inert peers. Execution requires
the exact retained source/workspace and checked hardware owner. The historical
upstream recipes above are planning context, not commands executed by this path.
No test contacts a real miner; hardware validation remains separate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# Proof-ladder vocabulary (shared with installer.py / braiins_installer.py).
# Never report success as "reverted"/"flashed" without verified evidence.
PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
PROOF_DRY_RUN_READY = "dry_run_ready"
PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
PROOF_RECOVERY_ENTERED = "recovery_entered"
PROOF_DEVICE_ONLINE_AFTER_RESTORE = "device_online_after_restore"
PROOF_ROLLBACK_COMMITTED = "rollback_committed"

# BraiinsOS default SSH credentials (root; empty or "root" password).
BRAIINS_SSH_USER = "root"
BRAIINS_SSH_PASSWORDS = ("", "root")

# Reboot settle window before re-probing :22 after `miner run_recovery`
# (upstream restore2factory uses a short 3-8 s delay then polls the port).
RECOVERY_REBOOT_DELAY_S = 8.0

# Models for which the S9-only `--factory-image` (combine stock tar.gz +
# saved config, no full NAND backup required) path is valid.
FACTORY_IMAGE_MODELS = frozenset({
    "Antminer S9", "Antminer S9i", "Antminer S9j", "Antminer R4",
})


class RevertMethod(str, Enum):
    """How the stock image is sourced for the restore."""

    # Path (A): restore the per-unit NAND backup captured at install time.
    NAND_BACKUP_RESTORE = "nand_backup_restore"
    # Path (B): S9-only — combine a downloaded stock factory tar.gz + config.
    FACTORY_IMAGE_RESTORE = "factory_image_restore"
    # Modern models with no usable backup: must use Braiins Toolbox GUI, and
    # only if a backup exists. We can plan/guide but not execute the SSH path.
    TOOLBOX_GUI_REQUIRED = "toolbox_gui_required"


class RevertTransport(str, Enum):
    """Transport used to drive the revert."""

    SSH_RECOVERY = "ssh_recovery"          # restore2factory-style SSH path
    TOOLBOX_GUI = "toolbox_gui"            # operator drives Braiins Toolbox
    SD_RECOVERY = "sd_recovery"            # bricked unit: boot SD then restore


@dataclass(frozen=True)
class RevertBlocker:
    """A precondition that is not satisfied; the plan must not execute."""

    code: str
    message: str


@dataclass(frozen=True)
class RevertStep:
    """One concrete step in the revert sequence (display + argv/command)."""

    name: str
    description: str
    transport: str
    # The literal command that would run (on the operator host for the
    # restore2factory invocation, or on the miner for the on-device step).
    command: str = ""
    destructive: bool = False
    target: str = "operator-host"  # "operator-host" | "miner"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "transport": self.transport,
            "command": self.command,
            "destructive": self.destructive,
            "target": self.target,
        }


@dataclass
class RevertPlan:
    """Result of planning a BraiinsOS revert-to-stock (no hardware contact)."""

    ip: str
    model: str
    method: RevertMethod
    transport: RevertTransport
    steps: list[RevertStep] = field(default_factory=list)
    blockers: list[RevertBlocker] = field(default_factory=list)
    proof_ladder_state: str = PROOF_DRY_RUN_READY
    # What the unit lands on after a successful revert.
    lands_on: str = ""
    notes: list[str] = field(default_factory=list)

    @property
    def executable(self) -> bool:
        """True only when there are no blockers and a non-empty SSH plan."""
        return not self.blockers and bool(self.steps) and (
            self.transport == RevertTransport.SSH_RECOVERY
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "model": self.model,
            "method": self.method.value,
            "transport": self.transport.value,
            "executable": self.executable,
            "lands_on": self.lands_on,
            "proof_ladder_state": self.proof_ladder_state,
            "steps": [s.to_dict() for s in self.steps],
            "blockers": [{"code": b.code, "message": b.message} for b in self.blockers],
            "notes": list(self.notes),
        }


@dataclass
class RevertResult:
    """Outcome of an attempted revert. Mirrors :class:`BraiinsInstallResult` shape for consistency with the installer module.

    ``success`` is procedural ("the sequence ran without error"), NOT proof of
    a committed rollback — branch on ``proof_ladder_state`` instead.
    """

    success: bool
    proof_ladder_state: str
    log: str = ""
    error: str = ""
    reboot_sent: bool = False
    fingerprint_after: str = ""


# --------------------------------------------------------------------------
# Command construction (pure, offline, unit-testable)
# --------------------------------------------------------------------------

def build_restore2factory_command(
    *,
    ip: str,
    method: RevertMethod,
    backup_dir: str | None = None,
    factory_image: str | None = None,
    python_exe: str = "python3",
) -> str:
    """Construct the exact ``restore2factory.py`` invocation.

    This is the operator-host command that upstream Braiins tooling runs to
    drive the SSH recovery restore. We reproduce its exact argument shape:

        restore2factory.py <backup-dir> <ip>
        restore2factory.py --factory-image <FACTORY_IMAGE> <ip>

    On Windows, upstream documents using ``python`` instead of ``python3`` —
    callers may pass ``python_exe="python"``.
    """
    if method == RevertMethod.NAND_BACKUP_RESTORE:
        if not backup_dir:
            raise ValueError("NAND_BACKUP_RESTORE requires backup_dir")
        return f"{python_exe} restore2factory.py {backup_dir} {ip}"
    if method == RevertMethod.FACTORY_IMAGE_RESTORE:
        if not factory_image:
            raise ValueError("FACTORY_IMAGE_RESTORE requires factory_image")
        return f"{python_exe} restore2factory.py --factory-image {factory_image} {ip}"
    raise ValueError(f"method {method} has no restore2factory.py command")


def build_recovery_entry_commands(mtdparts_params: str) -> list[str]:
    """The on-miner commands restore2factory issues to enter recovery mode.

    RE'd from the open restore2factory.py fork. ``fw_setenv`` re-points the
    U-Boot recovery mtdparts, then ``miner run_recovery`` reboots into the
    Braiins recovery rootfs which carries the NAND tools to rewrite stock.
    """
    return [
        f'fw_setenv recovery_mtdparts "{mtdparts_params}"',
        "miner run_recovery",
    ]


# --------------------------------------------------------------------------
# Planner (pure, offline, unit-testable)
# --------------------------------------------------------------------------

def plan_revert_to_stock(
    *,
    ip: str,
    model: str,
    has_nand_backup: bool,
    backup_dir: str | None = None,
    factory_image: str | None = None,
    python_exe: str = "python3",
) -> RevertPlan:
    """Plan a BraiinsOS revert-to-stock. Contacts NO hardware.

    Args:
        ip: Miner IP / hostname.
        model: Detected model string (e.g. "Antminer S9", "Antminer S19j Pro").
        has_nand_backup: Whether a full-NAND install-time backup exists for
            this unit (path A precondition). If only a config-only backup
            exists (``--no-nand-backup`` at install), pass False.
        backup_dir: Path to ``backup/<MAC>-<DATE>/`` for the NAND-backup path.
        factory_image: Path/URL to a stock factory ``tar.gz`` for the S9 path.
        python_exe: ``python3`` (Linux/macOS) or ``python`` (Windows).

    Returns a fully-formed :class:`RevertPlan` with the concrete step sequence,
    any blockers, and the proof-ladder state. ``plan.executable`` is True only
    when the SSH recovery path can run with no blockers.
    """
    is_s9_class = (model in FACTORY_IMAGE_MODELS) or ("S9" in model) or ("R4" in model)

    # --- Decide method + transport -----------------------------------------
    blockers: list[RevertBlocker] = []
    notes: list[str] = []

    if has_nand_backup and backup_dir:
        method = RevertMethod.NAND_BACKUP_RESTORE
        transport = RevertTransport.SSH_RECOVERY
        lands_on = (
            "the EXACT firmware backed up off this unit at Braiins OS install "
            "time (typically stock Bitmain; whatever was present at install)"
        )
    elif (model in FACTORY_IMAGE_MODELS) and factory_image:
        method = RevertMethod.FACTORY_IMAGE_RESTORE
        transport = RevertTransport.SSH_RECOVERY
        lands_on = (
            "a clean stock Bitmain factory image (downloaded tar.gz + saved "
            "config; S9-class only)"
        )
    elif factory_image and (model not in FACTORY_IMAGE_MODELS):
        # Factory-image path requested for a non-S9 model — not supported upstream.
        method = RevertMethod.TOOLBOX_GUI_REQUIRED
        transport = RevertTransport.TOOLBOX_GUI
        lands_on = "stock Bitmain (only if an install-time NAND backup exists)"
        blockers.append(RevertBlocker(
            code="factory_image_s9_only",
            message=(
                f"--factory-image restore is Antminer S9-class only; model "
                f"'{model}' must use a NAND backup restore (path A) or the "
                f"Braiins Toolbox Uninstall GUI."
            ),
        ))
    else:
        # No usable backup and no valid factory-image path.
        method = RevertMethod.TOOLBOX_GUI_REQUIRED
        transport = RevertTransport.TOOLBOX_GUI
        lands_on = "stock Bitmain (only if an install-time NAND backup exists)"
        if not has_nand_backup:
            blockers.append(RevertBlocker(
                code="no_nand_backup",
                message=(
                    "No full-NAND install-time backup found for this unit. "
                    "Braiins OS can only land back on the exact stock image via "
                    "the backup captured at install. If install used "
                    "--no-nand-backup (config-only), a clean revert is NOT "
                    "possible from Braiins' own tooling — re-source a stock "
                    "factory image (S9) or reflash via SD/USB recovery."
                ),
            ))
        else:
            blockers.append(RevertBlocker(
                code="backup_dir_missing",
                message=(
                    "A NAND backup is reported to exist but no backup_dir was "
                    "supplied. Provide backup/<MAC>-<DATE>/ to plan path A."
                ),
            ))

    # --- Honest modern-model note ------------------------------------------
    if not is_s9_class and method == RevertMethod.NAND_BACKUP_RESTORE:
        notes.append(
            "Modern S17/S19/S21 control boards: Braiins recommends the Braiins "
            "Toolbox 'Uninstall' GUI, which performs the same recovery-mode "
            "restore and leaves no trace, but still requires the install-time "
            "backup. The restore2factory.py SSH path modeled here is best "
            "validated against an S9; treat the SSH sequence on newer models as "
            "requiring live-hardware validation."
        )

    # --- Build the step sequence -------------------------------------------
    steps: list[RevertStep] = []

    if transport == RevertTransport.SSH_RECOVERY:
        cmd = build_restore2factory_command(
            ip=ip,
            method=method,
            backup_dir=backup_dir,
            factory_image=factory_image,
            python_exe=python_exe,
        )
        steps = [
            RevertStep(
                name="ssh_connect",
                description=(
                    "SSH to the Braiins OS unit as root (empty or 'root' "
                    "password) and detect bOS mode (nand vs recovery)."
                ),
                transport="ssh",
                command=f"ssh {BRAIINS_SSH_USER}@{ip}   # detect_bos_mode()",
                destructive=False,
                target="miner",
            ),
            RevertStep(
                name="recovery_entry",
                description=(
                    "Re-point U-Boot recovery mtdparts and reboot into the "
                    "Braiins recovery rootfs (this is where stock NAND is "
                    "rewritten)."
                ),
                transport="ssh",
                command="; ".join(build_recovery_entry_commands("<recovery_mtdparts>")),
                destructive=True,
                target="miner",
            ),
            RevertStep(
                name="restore_firmware",
                description=(
                    "Drive restore2factory.py: rewrite the stock boot chain + "
                    "firmware onto NAND from the "
                    + ("install-time NAND backup"
                       if method == RevertMethod.NAND_BACKUP_RESTORE
                       else "factory image + saved config")
                    + ", restoring the original Bitmain 3-partition layout "
                    "(undoes Braiins' 10-partition UBI repartition)."
                ),
                transport="ssh",
                command=cmd,
                destructive=True,
                target="operator-host",
            ),
            RevertStep(
                name="await_stock_boot",
                description=(
                    f"Wait ~{RECOVERY_REBOOT_DELAY_S:.0f}s, poll :22, then "
                    "re-fingerprint. Only report rollback_committed once the "
                    "unit answers as stock Bitmain — NOT merely back on :22."
                ),
                transport="ssh",
                command=f"wait_for_port({ip}, 22) ; fingerprint -> expect Bitmain",
                destructive=False,
                target="miner",
            ),
        ]
    else:
        # Toolbox-GUI / blocked path: guidance only, no executable SSH steps.
        steps = [
            RevertStep(
                name="toolbox_uninstall",
                description=(
                    "Open Braiins Toolbox -> select the miner -> Uninstall. "
                    "This performs the same recovery-mode restore. Requires the "
                    "install-time backup to land on the exact stock image."
                ),
                transport="toolbox_gui",
                command="braiins-toolbox  # GUI: Uninstall",
                destructive=True,
                target="operator-host",
            ),
        ]

    proof = PROOF_DRY_RUN_READY if not blockers else PROOF_LOCAL_ARTIFACT_ONLY

    return RevertPlan(
        ip=ip,
        model=model,
        method=method,
        transport=transport,
        steps=steps,
        blockers=blockers,
        proof_ladder_state=proof,
        lands_on=lands_on,
        notes=notes,
    )


# === EXECUTION BOUNDARY ====================================================
# Everything below drives REAL mutations — but only THROUGH the transport
# adapter the caller supplies (:class:`core.stock_revert_transaction.
# StockRevertAdapter`; production = SSH/recovery transport, tests = the pure
# Python flash/env model). With no adapter this function refuses honestly and
# contacts nothing; it never claims a rollback it did not observe.
# ===========================================================================

async def execute_revert_to_stock(
    plan: RevertPlan,
    *,
    skip_confirm: bool = False,
    dry_run: bool = True,
    adapter=None,
    source=None,
    workspace=None,
    ssh_config=None,
) -> RevertResult:
    """Execute a planned revert. Fail-closed and honest about proof.

    SAFETY ENVELOPE (unchanged):

    * ``dry_run=True`` (default) never contacts the miner; returns
      ``dry_run_ready``.
    * Without ``skip_confirm`` (the CLI ``--yes`` gate), returns
      ``confirmation_required`` and does NOT execute — matching the toolbox's
      ``confirmation_gate`` discipline for destructive writes.
    * If the plan has blockers / is not executable, refuses with
      ``local_artifact_only`` (no contact).

    REAL TRANSACTION BODY (I05): with an ``adapter`` (a
    :class:`~dcent_toolbox.core.stock_revert_transaction.StockRevertAdapter`),
    a verified install-time ``source``
    (:class:`~dcent_toolbox.core.stock_revert_transaction.StockRestoreSource`)
    and a ``workspace`` directory, the revert runs the model-specific
    transaction in :mod:`dcent_toolbox.core.stock_revert_transaction`:
    observe identity/layout -> capture factory bytes -> restore the family's
    exact windows (verified by independent readback) -> flip the env through
    the fw_setenv seam LAST -> settle at ``stock_restored_boot_pending``.
    Faults at any interruption point are recovered via the transaction's
    resume/restore entries. No adapter/source/workspace -> an honest refusal
    envelope (no exception, no contact): the planner + command sequence
    remains fully usable, and nothing claims a rollback it did not observe.
    """
    from dcent_toolbox.core import stock_revert_transaction as tx

    if not plan.executable:
        return RevertResult(
            success=False,
            proof_ladder_state=PROOF_LOCAL_ARTIFACT_ONLY,
            error=(
                "Plan is not executable (blockers present or non-SSH "
                "transport). No miner was contacted. Blockers: "
                + "; ".join(b.code for b in plan.blockers)
            ),
        )

    if dry_run:
        return RevertResult(
            success=True,
            proof_ladder_state=PROOF_DRY_RUN_READY,
            log="DRY RUN: planned revert validated; no miner contacted.",
        )

    if not skip_confirm:
        return RevertResult(
            success=False,
            proof_ladder_state=PROOF_CONFIRMATION_REQUIRED,
            error=(
                "Destructive revert-to-stock requires explicit authorization "
                "(--yes / skip_confirm=True). No miner was contacted."
            ),
        )

    if adapter is None and ssh_config is None:
        return RevertResult(
            success=False,
            proof_ladder_state=PROOF_LOCAL_ARTIFACT_ONLY,
            error=(
                "No on-device transport adapter was supplied; the revert "
                "transaction only runs through a StockRevertAdapter (live "
                "SSH configuration with pinned host identity is required). "
                "No miner was contacted."
            ),
        )
    if source is None or workspace is None:
        return RevertResult(
            success=False,
            proof_ladder_state=PROOF_LOCAL_ARTIFACT_ONLY,
            error=(
                "Revert requires the verified install-time backup (source) "
                "and a transaction workspace; without a full-NAND backup a "
                "clean revert is not possible. Nothing was mutated."
            ),
        )

    owned_adapter = None
    prepared = False
    try:
        if adapter is None:
            from dcent_toolbox.core.stock_revert_ssh import ParamikoStockRevertAdapter
            if ssh_config.host != plan.ip:
                raise tx.RevertTransactionError("SSH host differs from the selected revert target")
            from dataclasses import replace
            source.verified()
            options = {"expected_identity": dict(source.unit)}
            if source.family_key == tx.AM1_S9_10MTD.key:
                from dcent_toolbox.core.s9_stock_restore import validate_s9_stock_source
                validate_s9_stock_source(source)
                options["s9_stock_environment"] = dict(source.stock_env)
            owned_adapter = ParamikoStockRevertAdapter(replace(ssh_config, **options))
            adapter = owned_adapter.open()
            family = tx.resolve_family(adapter.proc_mtd_rows())
            tx._identity_gate(None, adapter, source, family)
            adapter.quiesce()
        tx.prepare_revert(adapter, source, workspace)
        prepared = True
        outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    except (tx.RevertTransactionError, ConnectionError) as error:
        return RevertResult(
            success=False,
            proof_ladder_state=(tx.PROOF_RECOVERY_REQUIRED if prepared else PROOF_LOCAL_ARTIFACT_ONLY),
            error=f"Restore refused; retain the transaction workspace: {error}",
        )
    finally:
        if owned_adapter is not None:
            owned_adapter.close()
    result = RevertResult(
        success=outcome["state"] == "stock_restored_boot_pending",
        proof_ladder_state=outcome["proof_ladder_state"],
        log=(
            outcome.get("note", "")
            + f" [family={outcome.get('family_key', '?')}]"
        ),
        reboot_sent=False,
    )
    if outcome.get("error"):
        result.error = outcome["error"]
    if outcome["state"] == "stock_restored_boot_pending":
        result.fingerprint_after = outcome["boot_observation"]["running_firmware"]
        result.log += (
            "; operator reboot + fresh fingerprint confirmation is still "
            "required for rollback_committed"
        )
    return result
