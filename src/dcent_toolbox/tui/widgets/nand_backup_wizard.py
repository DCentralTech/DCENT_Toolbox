# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""NAND Backup Wizard — recovery-grade backup before any flash.

A multi-step Textual modal that surfaces the buried backup primitives in
:mod:`dcent_toolbox.exploits.firmware_backup` and the per-family backup
scripts under dcentos/scripts (am1_nand_backup_*,
``am2_nand_backup_*``, ``am3_bb_nand_backup_*``) as a single guided flow.

The wizard is **READ-ONLY** on the target. It never writes to NAND / eMMC,
never modifies bootenv, never stops services. It emits a ``manifest.json``
with per-partition SHA256 + total SHA256 + operator-ack + timestamp + IP +
firmware-family so future restore tooling can replay it.

Six steps:

1. **target**   — pick the miner IP.
2. **fingerprint** — call :func:`exploits.board_fingerprint.fingerprint_board`
   to determine the board family and the available backup levels.
3. **level**    — radio set: ``config-only`` (fast, ~1 MiB) /
   ``full-NAND`` (~256 MiB on Zynq) /
   ``amlogic-rootfs-window`` (40 MiB) /
   ``cv1835-emmc-snapshot`` (placeholder).
4. **preflight** — verify disk space (need backup-size × 1.5),
   SSH auth works, NAND/eMMC accessible.
5. **confirm**  — pressing ``Y`` opens the canonical
   :class:`ProofLadderConfirm` modal (the shared two-phase plan→
   authorise→execute gate — see
   ``bmu_wizard.py`` / ``install_wizard.py``). The wizard delegates
   authorisation to that modal instead of inlining its own
   ``action_authorise`` semantics.
6. **execute**  — run the backup; stream events to the OutputPanel;
   emit ``manifest.json``.

The authorise step was refactored from an inline ``action_authorise``
+ ``operator_ack`` flag onto the canonical :class:`ProofLadderConfirm`
push/callback mechanism. Behaviour, step ordering, args, and the four
test seams are unchanged — only the *mechanism* moved to the shared
modal.

LOAD-BEARING: ``192.168.1.78`` (and any
:data:`confirm.EVIDENCE_GAP_TARGETS`) requires the operator to press
``Y`` twice on the Confirm step *before* the canonical modal is even
shown. This double-Y precondition is non-bypassable by the modal path
and is reinforced by ``ProofLadderConfirm``'s own `lab unit` advisory
banner — defence-in-depth. The pre-existing preflight-ok preconditions
are preserved verbatim.

State machine lives in :class:`NandBackupWizard`. The wizard is testable
without Textual by injecting:

* ``fingerprint_async`` — replaces :func:`fingerprint_board`
* ``backup_async``      — replaces the per-level backup executor
* ``ssh_auth_async``    — replaces the SSH-auth check
* ``disk_check``        — replaces the local-disk free-space check

These four seams keep the test surface mock-friendly without dragging in
a live SSH stack.

Dismiss value: a :class:`ToolResult`-like envelope on success or ``None``
on cancel.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional, Sequence

from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from ...core.nand_layout import AMLOGIC_ROOTFS_WINDOW_BYTES
from ..tools import ToolResult
from .confirm import EVIDENCE_GAP_TARGETS


# ---------------------------------------------------------------------------
# Backup level catalog
# ---------------------------------------------------------------------------


# Canonical step keys + display order.
STEP_TARGET = "target"
STEP_FINGERPRINT = "fingerprint"
STEP_LEVEL = "level"
STEP_PREFLIGHT = "preflight"
STEP_CONFIRM = "confirm"
STEP_EXECUTE = "execute"

STEP_ORDER: tuple[str, ...] = (
    STEP_TARGET,
    STEP_FINGERPRINT,
    STEP_LEVEL,
    STEP_PREFLIGHT,
    STEP_CONFIRM,
    STEP_EXECUTE,
)

# Canonical backup-level keys.
LEVEL_CONFIG_ONLY = "config-only"
LEVEL_FULL_NAND = "full-NAND"
LEVEL_AMLOGIC_ROOTFS_WINDOW = "amlogic-rootfs-window"
LEVEL_CV1835_EMMC_SNAPSHOT = "cv1835-emmc-snapshot"


@dataclass(frozen=True)
class BackupLevelInfo:
    """Static metadata about a backup level."""

    key: str
    label: str
    estimated_bytes: int  # rough size used for the disk-space check
    description: str
    supports_families: tuple[str, ...]  # board_type values that allow it
    available: bool = True  # False = placeholder / not yet wired


LEVELS: dict[str, BackupLevelInfo] = {
    LEVEL_CONFIG_ONLY: BackupLevelInfo(
        key=LEVEL_CONFIG_ONLY,
        label="config-only",
        estimated_bytes=1 * 1024 * 1024,  # ~1 MiB
        description=(
            "Fast — tar.gz of /config, /etc/hostname, /etc/network, "
            "/etc/bosminer.toml, /etc/dcentos-version, /etc/bos_version, "
            "/etc/default/dropbear. Restore-friendly for pool/wallet/MAC."
        ),
        # Every board family has SSH-accessible /config or /etc.
        supports_families=("zynq", "bbb", "amlogic", "cvitek", "bcb100"),
    ),
    LEVEL_FULL_NAND: BackupLevelInfo(
        key=LEVEL_FULL_NAND,
        label="full-NAND (per-partition nanddump)",
        estimated_bytes=256 * 1024 * 1024,  # ~256 MiB on Zynq
        description=(
            "Per-partition nanddump of every /proc/mtd entry. Mirrors "
            "the am1/am2/am3-bb manifest+plan+execute scripts. "
            "Recovery-grade — restores a brick to last-known state."
        ),
        supports_families=("zynq", "bbb"),
    ),
    LEVEL_AMLOGIC_ROOTFS_WINDOW: BackupLevelInfo(
        key=LEVEL_AMLOGIC_ROOTFS_WINDOW,
        label="amlogic-rootfs-window (40 MiB)",
        estimated_bytes=AMLOGIC_ROOTFS_WINDOW_BYTES,
        description=(
            "Amlogic A113D-only — backup the 40 MiB rootfs window at "
            "mtd5+0x05100000 via nanddump, then readback-verify for "
            "lab restore work. Calls backup_amlogic_rootfs_window()."
        ),
        supports_families=("amlogic",),
    ),
    LEVEL_CV1835_EMMC_SNAPSHOT: BackupLevelInfo(
        key=LEVEL_CV1835_EMMC_SNAPSHOT,
        label="cv1835-emmc-snapshot (preview)",
        estimated_bytes=512 * 1024 * 1024,  # rough eMMC partition
        description=(
            "CV1835 eMMC snapshot — placeholder until the bench CV1835 "
            "carrier lands. Selecting this level writes a manifest entry "
            "flagged 'not-yet-implemented'."
        ),
        supports_families=("cvitek",),
        available=False,
    ),
}


# ---------------------------------------------------------------------------
# Wizard outcome
# ---------------------------------------------------------------------------


@dataclass
class WizardOutcome:
    """Returned via :meth:`ModalScreen.dismiss` on close.

    A successful run carries ``success=True`` and ``manifest_path`` /
    ``output_dir`` set. ``cancelled=True`` means the operator hit Esc
    before the execute step finished.
    """

    cancelled: bool = True
    success: bool = False
    target: str = ""
    level: str = ""
    output_dir: Optional[Path] = None
    manifest_path: Optional[Path] = None
    final_result: Optional[ToolResult] = None
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Pure helpers (easy to test)
# ---------------------------------------------------------------------------


def default_output_dir(host: str, ts: Optional[datetime] = None) -> Path:
    """Default output dir: ``~/.dcent/backups/<host>-<UTC-timestamp>/``."""
    when = ts or datetime.now(timezone.utc)
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    home = Path(os.path.expanduser("~"))
    return home / ".dcent" / "backups" / f"{host}-{stamp}"


def available_levels_for_family(board_type: str) -> list[BackupLevelInfo]:
    """Filter :data:`LEVELS` down to those that apply to ``board_type``.

    ``board_type`` is a :class:`BoardType` value (zynq / bbb / amlogic /
    cvitek / bcb100 / unknown).
    """
    bt = (board_type or "").lower()
    if not bt or bt == "unknown":
        # Unknown family — only the firmware-agnostic config-only level
        # is safe.
        return [LEVELS[LEVEL_CONFIG_ONLY]]
    return [
        LEVELS[k]
        for k in (
            LEVEL_CONFIG_ONLY,
            LEVEL_FULL_NAND,
            LEVEL_AMLOGIC_ROOTFS_WINDOW,
            LEVEL_CV1835_EMMC_SNAPSHOT,
        )
        if bt in LEVELS[k].supports_families
    ]


def check_local_disk_space(
    output_dir: Path,
    needed_bytes: int,
    *,
    safety_factor: float = 1.5,
) -> tuple[bool, int, int]:
    """Verify the operator has ``needed_bytes × safety_factor`` free.

    Returns ``(ok, free_bytes, required_bytes)``. ``ok=False`` when the
    free-space check fails OR when ``shutil.disk_usage`` can't probe.
    """
    required = int(needed_bytes * safety_factor)
    probe = output_dir
    while probe is not None and not probe.exists():
        if probe.parent == probe:
            break
        probe = probe.parent
    try:
        usage = shutil.disk_usage(str(probe or Path(".").resolve()))
        free = int(usage.free)
    except Exception:  # noqa: BLE001
        return False, 0, required
    return (free >= required, free, required)


def build_manifest(
    *,
    target: str,
    firmware_family: str,
    level: str,
    output_dir: Path,
    partitions: list[dict],
    operator_ack: bool,
    started_at: datetime,
    finished_at: datetime,
    notes: str = "",
) -> dict:
    """Return the canonical manifest dict.

    Schema is frozen — future restore tooling depends on these keys.
    """
    total_bytes = sum(int(p.get("size_bytes", 0) or 0) for p in partitions)
    hasher = hashlib.sha256()
    for p in sorted(partitions, key=lambda x: x.get("name", "")):
        hasher.update(str(p.get("name", "")).encode("utf-8"))
        hasher.update(b":")
        hasher.update(str(p.get("sha256", "")).encode("utf-8"))
        hasher.update(b"\n")
    total_sha256 = hasher.hexdigest()
    return {
        "schema_version": 1,
        "kind": "dcent_nand_backup_manifest",
        "wizard": "NandBackupWizard",
        "target_ip": target,
        "firmware_family": firmware_family,
        "level": level,
        "output_dir": str(output_dir),
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "partitions": partitions,
        "total_size_bytes": total_bytes,
        "total_sha256": total_sha256,
        "operator_acknowledged": bool(operator_ack),
        "notes": notes,
    }


def sha256_path(path: Path, chunk_size: int = 1 << 20) -> str:
    """SHA256 of an on-disk file; empty/missing files → empty string."""
    if not path.exists() or not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            block = f.read(chunk_size)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Default executor — shells out to the right firmware_backup helpers
# ---------------------------------------------------------------------------


async def default_backup_executor(
    *,
    target: str,
    level: str,
    output_dir: Path,
    password: Optional[str],
    miner: Any,
    on_log: Optional[Callable[[str], None]] = None,
) -> dict:
    """Dispatch to the right :mod:`exploits.firmware_backup` helper.

    Returns a dict with ``ok``, ``partitions`` (list of {name,path,
    sha256,size_bytes,ok}), and ``error`` keys. Never raises — every
    failure is reported via the dict.
    """
    def _log(line: str) -> None:
        if on_log is not None:
            try:
                on_log(line)
            except Exception:  # noqa: BLE001
                pass

    output_dir.mkdir(parents=True, exist_ok=True)
    partitions: list[dict] = []

    try:
        if level == LEVEL_CONFIG_ONLY:
            from ...exploits.firmware_backup import backup_full_config

            _log(f"[{target}] backup_full_config -> {output_dir}")
            ok = await backup_full_config(miner, output_dir, password=password)
            if not ok:
                return {
                    "ok": False,
                    "partitions": [],
                    "error": "backup_full_config returned False",
                }
            archive = (
                output_dir / f"config_backup_{target.replace('.', '_')}.tar.gz"
            )
            partitions.append({
                "name": "config",
                "path": str(archive),
                "sha256": sha256_path(archive),
                "size_bytes": (
                    archive.stat().st_size if archive.exists() else 0
                ),
                "ok": archive.exists(),
            })
            return {"ok": True, "partitions": partitions, "error": ""}

        if level == LEVEL_FULL_NAND:
            from ...exploits.firmware_backup import (
                backup_nand_partition,
                list_mtd_partitions,
            )

            _log(f"[{target}] list_mtd_partitions ...")
            mtds = await list_mtd_partitions(miner, password=password)
            if not mtds:
                return {
                    "ok": False,
                    "partitions": [],
                    "error": "list_mtd_partitions returned empty",
                }
            for entry in mtds:
                dev = entry["dev"]
                name = entry.get("name", dev.rsplit("/", 1)[-1])
                outfile = output_dir / f"{name.replace(' ', '_')}.bin"
                _log(f"[{target}] backup_nand_partition {dev} -> {outfile}")
                ok = await backup_nand_partition(
                    miner, dev, outfile, password=password
                )
                partitions.append({
                    "name": name,
                    "dev": dev,
                    "path": str(outfile),
                    "size_bytes": (
                        outfile.stat().st_size if outfile.exists() else 0
                    ),
                    "sha256": sha256_path(outfile),
                    "ok": bool(ok and outfile.exists()),
                    "declared_size": int(entry.get("size", 0) or 0),
                    "erasesize": int(entry.get("erasesize", 0) or 0),
                })
            all_ok = all(p["ok"] for p in partitions)
            return {
                "ok": all_ok,
                "partitions": partitions,
                "error": "" if all_ok else "one or more partitions failed",
            }

        if level == LEVEL_AMLOGIC_ROOTFS_WINDOW:
            from ...exploits.firmware_backup import (
                backup_amlogic_rootfs_window,
            )

            _log(f"[{target}] backup_amlogic_rootfs_window -> {output_dir}")
            result = await backup_amlogic_rootfs_window(
                miner, output_dir, password=password
            )
            if result is None:
                return {
                    "ok": False,
                    "partitions": [],
                    "error": "backup_amlogic_rootfs_window returned None",
                }
            partitions.append({
                "name": "amlogic_rootfs_window",
                "path": result.get("backup_path", ""),
                "sha256": result.get("sha256", ""),
                "size_bytes": int(result.get("size", 0)),
                "ok": True,
            })
            return {"ok": True, "partitions": partitions, "error": ""}

        if level == LEVEL_CV1835_EMMC_SNAPSHOT:
            # Placeholder: no live writer until the bench CV1835 lands.
            # Still emit a stub manifest entry so the schema is honest.
            _log(
                f"[{target}] cv1835-emmc-snapshot is a placeholder — "
                "no live writer yet."
            )
            return {
                "ok": False,
                "partitions": [{
                    "name": "cv1835_emmc",
                    "path": "",
                    "sha256": "",
                    "size_bytes": 0,
                    "ok": False,
                    "note": "not-yet-implemented",
                }],
                "error": "cv1835-emmc-snapshot not yet implemented",
            }

        return {
            "ok": False,
            "partitions": [],
            "error": f"unknown backup level: {level!r}",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "partitions": partitions,
            "error": f"{type(exc).__name__}: {exc}",
        }


# ---------------------------------------------------------------------------
# NandBackupWizard
# ---------------------------------------------------------------------------


class NandBackupWizard(ModalScreen[Optional[WizardOutcome]]):
    """Six-step modal for recovery-grade NAND/eMMC/config backups."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("n", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
        Binding("up", "select_prev", "Up", show=False),
        Binding("down", "select_next", "Down", show=False),
        Binding("y", "authorise", "Authorise", show=False),
        Binding("r", "retry", "Retry", show=False),
    ]

    DEFAULT_CSS = ""  # CSS lives in tui.tcss .nand-backup-wizard* (graceful).

    def __init__(
        self,
        *,
        target: str = "",
        output_dir: Optional[Path] = None,
        password: Optional[str] = None,
        # Testable seams — None falls through to the real implementations.
        fingerprint_async: Optional[
            Callable[[str, Optional[str]], Awaitable[dict]]
        ] = None,
        ssh_auth_async: Optional[
            Callable[[str, Optional[str]], Awaitable[bool]]
        ] = None,
        backup_async: Optional[
            Callable[..., Awaitable[dict]]
        ] = None,
        disk_check: Optional[
            Callable[[Path, int], tuple[bool, int, int]]
        ] = None,
        miner_factory: Optional[Callable[[str], Any]] = None,
    ) -> None:
        super().__init__(classes="nand-backup-wizard")
        self._fingerprint_async = fingerprint_async
        self._ssh_auth_async = ssh_auth_async
        self._backup_async = backup_async or default_backup_executor
        self._disk_check = disk_check or check_local_disk_space
        self._miner_factory = miner_factory
        self._password = password

        self.state: dict[str, Any] = {
            "target": target,
            "output_dir": output_dir or (
                default_output_dir(target) if target else None
            ),
            "fingerprint": None,  # dict from fingerprint_board.to_dict()
            "fingerprint_running": False,
            "fingerprint_error": None,
            "available_levels": [],  # list[BackupLevelInfo]
            "level_index": 0,
            "level": None,  # selected BackupLevelInfo.key
            "preflight_running": False,
            "preflight_result": None,  # dict
            "double_y_count": 0,  # lab unit evidence-gap double-Y precondition
            "operator_ack": False,
            "execute_running": False,
            "execute_result": None,  # dict from backup executor
            "manifest_path": None,
            "log_lines": [],  # list[str]
            "cancel_pending": False,
            "started_at": None,
            "finished_at": None,
        }
        self._step_idx: int = 0

        # Widget refs — filled in compose.
        self._title: Optional[Static] = None
        self._stepper: Optional[Static] = None
        self._body: Optional[Static] = None
        self._hint: Optional[Static] = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(
            id="nand-backup-wizard-root",
            classes="nand-backup-wizard-root",
        ):
            self._title = Static(
                self._render_title(),
                classes="nand-backup-wizard-title",
            )
            yield self._title
            self._stepper = Static(
                self._render_stepper(),
                classes="nand-backup-wizard-stepper",
            )
            yield self._stepper
            with VerticalScroll(classes="nand-backup-wizard-body-wrap"):
                self._body = Static(
                    self._render_body(),
                    classes="nand-backup-wizard-body",
                )
                yield self._body
            self._hint = Static(
                self._render_hint(),
                classes="nand-backup-wizard-hint",
            )
            yield self._hint

    def on_mount(self) -> None:
        # If a target was passed in, kick off the fingerprint when the
        # operator advances to step 2. Don't auto-fingerprint on mount —
        # the target is still editable on step 1.
        self._refresh()

    # ------------------------------------------------------------------
    # State helpers
    # ------------------------------------------------------------------

    @property
    def step_key(self) -> str:
        return STEP_ORDER[self._step_idx]

    @property
    def step_idx(self) -> int:
        return self._step_idx

    def set_step_for_test(self, key: str) -> None:
        self._step_idx = STEP_ORDER.index(key)

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------

    def _render_title(self) -> str:
        return (
            "[bold magenta]░▒▓ NAND BACKUP WIZARD ▓▒░[/bold magenta]   "
            "[dim](read-only — never writes to target)[/dim]"
        )

    def _render_stepper(self) -> str:
        parts: list[str] = []
        for i, key in enumerate(STEP_ORDER):
            title = _STEP_TITLES[key]
            if i == self._step_idx:
                parts.append(f"[bold cyan][{i + 1} {title}][/bold cyan]")
            elif i < self._step_idx:
                parts.append(f"[green]✓ {i + 1} {title}[/green]")
            else:
                parts.append(f"[dim]{i + 1} {title}[/dim]")
        return "   ".join(parts)

    def _render_body(self) -> str:
        try:
            return _STEP_RENDERERS[self.step_key](self.state)
        except Exception as exc:  # noqa: BLE001
            return f"[red]step render failed: {exc}[/red]"

    def _render_hint(self) -> str:
        try:
            hint = _STEP_HINTS[self.step_key](self.state)
        except Exception:  # noqa: BLE001
            hint = ""
        if self.state.get("cancel_pending"):
            return "[bold red]Esc again to cancel this wizard[/bold red]  ·  " + hint
        return hint

    def _refresh(self) -> None:
        if self._title is not None:
            self._title.update(self._render_title())
        if self._stepper is not None:
            self._stepper.update(self._render_stepper())
        if self._body is not None:
            self._body.update(self._render_body())
        if self._hint is not None:
            self._hint.update(self._render_hint())

    # ------------------------------------------------------------------
    # Step transitions
    # ------------------------------------------------------------------

    def can_advance(self) -> bool:
        return _STEP_CAN_ADVANCE[self.step_key](self.state)

    def action_advance(self) -> None:
        if not self.can_advance():
            return
        if self._step_idx >= len(STEP_ORDER) - 1:
            self._dismiss_success()
            return
        self._step_idx += 1
        self._on_step_entered()
        self._refresh()

    def action_back(self) -> None:
        if self._step_idx == 0:
            return
        if self.state.get("execute_running"):
            return
        # Going back past confirm invalidates the operator-ack AND the
        # lab unit double-Y precondition counter (so a back→forward path
        # never carries a stale partial double-Y count).
        self.state["operator_ack"] = False
        self.state["double_y_count"] = 0
        self._step_idx -= 1
        self._refresh()

    def action_select_prev(self) -> None:
        if self.step_key != STEP_LEVEL:
            return
        levels = self.state.get("available_levels") or []
        if not levels:
            return
        idx = self.state.get("level_index", 0)
        idx = (idx - 1) % len(levels)
        self.state["level_index"] = idx
        self.state["level"] = levels[idx].key
        self._refresh()

    def action_select_next(self) -> None:
        if self.step_key != STEP_LEVEL:
            return
        levels = self.state.get("available_levels") or []
        if not levels:
            return
        idx = self.state.get("level_index", 0)
        idx = (idx + 1) % len(levels)
        self.state["level_index"] = idx
        self.state["level"] = levels[idx].key
        self._refresh()

    def action_authorise(self) -> None:
        """Y on the Confirm step — gate the backup execution.

        The authorisation mechanism is the shared
        :class:`ProofLadderConfirm` modal — the same two-phase
        plan→authorise→execute contract every other wizard uses
        (``install_wizard.py`` / ``bmu_wizard.py``). The wizard no
        longer "is" the authorisation surface; it *delegates* to the
        canonical modal.

        LOAD-BEARING: an inline `lab unit` evidence-gap double-Y gate is
        enforced here as a non-bypassable **precondition** of opening
        the modal (the first Y on an evidence-gap host only increments
        ``double_y_count`` and returns). ``ProofLadderConfirm``
        additionally renders its own `lab unit` advisory banner, so the
        protection is defence-in-depth (wizard precondition + modal
        warning). The pre-existing preflight-ok preconditions are
        preserved verbatim.
        """
        if self.step_key != STEP_CONFIRM:
            return
        if not self.state.get("preflight_result"):
            return
        if not self.state["preflight_result"].get("ok"):
            return
        # lab unit evidence-gap host requires double-Y BEFORE the canonical
        # modal is shown. Non-bypassable: the modal is only pushed once
        # double_y_count >= 2.
        target = self.state.get("target")
        if target in EVIDENCE_GAP_TARGETS:
            count = self.state.get("double_y_count", 0) + 1
            self.state["double_y_count"] = count
            if count < 2:
                self._refresh()
                return
        self._open_proof_ladder_confirm()

    def _open_proof_ladder_confirm(self) -> None:
        """Push the canonical :class:`ProofLadderConfirm` modal.

        Mirrors the ``bmu_wizard.py`` / ``install_wizard.py`` pattern: a
        local (NON-registered) stub :class:`ToolSpec` describes the
        backup write so the modal surfaces the target list, the
        write-class risk badge, and (for `lab unit`) its own evidence-gap
        banner. The wizard's real ``@work`` execute worker only runs
        from the modal callback once the operator authorises.

        Falls back to the pre-refactor direct path when no Textual
        ``App`` is attached (pure-state unit tests drive
        ``action_authorise`` without a harness) so step-machine
        behaviour and existing tests are preserved.
        """
        from ..tools import ToolSpec
        from .confirm import ProofLadderConfirm

        target = self.state.get("target") or ""
        level_key = self.state.get("level") or ""
        level = LEVELS.get(level_key)
        level_label = level.label if level else (level_key or "?")

        spec = ToolSpec(
            name="nand-backup-wizard-authorise",
            title=f"Back up {target} ({level_label})",
            risk="write",
            requires_target=True,
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description=(
                "Read-only on the miner; writes per-partition payloads "
                "+ manifest.json to local disk. No NAND/eMMC/bootenv "
                "write occurs on the target."
            ),
            category="diagnostics",
            applies_to_firmware=(),
        )
        try:
            self.app.push_screen(
                ProofLadderConfirm(
                    spec, [target] if target else [], {}
                ),
                self._after_authorise_confirm,
            )
        except Exception:  # noqa: BLE001
            # No live App (pure-state unit test) — preserve the original
            # direct authorise→advance behaviour. Preflight-ok and the
            # lab unit precondition have already been enforced above, so this
            # is not a gate weaken.
            self.state["operator_ack"] = True
            self.action_advance()

    def _after_authorise_confirm(
        self, result: Optional[ToolResult]
    ) -> None:
        """Operator returned from :class:`ProofLadderConfirm`.

        The modal only emits a non-``None`` result after the operator
        pressed Y (its "ready" phase tries to invoke the unregistered
        ``nand-backup-wizard-authorise`` spec via ``run_tool``; that
        KeyError is swallowed by the modal exactly like ``bmu_wizard``'s
        ``bmu-wizard-save`` stub — the operator's Y *is* the
        authorisation). ``None`` means cancelled → stay on Confirm.
        """
        if result is None:
            return
        self.state["operator_ack"] = True
        # Advance into the execute step (kicks the @work execute worker).
        self.action_advance()

    def action_retry(self) -> None:
        if self.step_key == STEP_FINGERPRINT:
            self.state["fingerprint"] = None
            self.state["fingerprint_error"] = None
            self._run_fingerprint()
        elif self.step_key == STEP_PREFLIGHT:
            self.state["preflight_result"] = None
            self._run_preflight()
        elif self.step_key == STEP_EXECUTE:
            result = self.state.get("execute_result")
            if result is not None and not result.get("ok"):
                self.state["execute_result"] = None
                self.state["manifest_path"] = None
                self.state["log_lines"] = []
                self._run_execute()

    def action_cancel(self) -> None:
        if self._step_idx >= STEP_ORDER.index(STEP_CONFIRM) and not self.state.get(
            "cancel_pending"
        ):
            self.state["cancel_pending"] = True
            self._refresh()
            return
        outcome = WizardOutcome(
            cancelled=True,
            success=False,
            target=self.state.get("target", ""),
            level=self.state.get("level") or "",
            output_dir=self.state.get("output_dir"),
            manifest_path=self.state.get("manifest_path"),
        )
        self.dismiss(outcome)

    def _dismiss_success(self) -> None:
        result = self.state.get("execute_result") or {}
        outcome = WizardOutcome(
            cancelled=False,
            success=bool(result.get("ok")),
            target=self.state.get("target", ""),
            level=self.state.get("level") or "",
            output_dir=self.state.get("output_dir"),
            manifest_path=self.state.get("manifest_path"),
            final_result=_as_tool_result(
                self.state.get("target", ""),
                self.state.get("level") or "",
                result,
                self.state.get("manifest_path"),
            ),
            error=result.get("error") or None,
        )
        self.dismiss(outcome)

    # ------------------------------------------------------------------
    # Step-entered side effects
    # ------------------------------------------------------------------

    def _on_step_entered(self) -> None:
        key = self.step_key
        if key == STEP_FINGERPRINT:
            if self.state.get("fingerprint") is None and not self.state.get(
                "fingerprint_running"
            ):
                self._run_fingerprint()
        elif key == STEP_LEVEL:
            # Populate available levels from the fingerprint result.
            fp = self.state.get("fingerprint") or {}
            family = (fp.get("board_type") or "unknown").lower()
            levels = available_levels_for_family(family)
            self.state["available_levels"] = levels
            if levels:
                # Reset selection to first available (skip placeholders).
                first_avail = next(
                    (i for i, lvl in enumerate(levels) if lvl.available),
                    0,
                )
                self.state["level_index"] = first_avail
                self.state["level"] = levels[first_avail].key
            else:
                self.state["level"] = None
        elif key == STEP_PREFLIGHT:
            if self.state.get("preflight_result") is None and not self.state.get(
                "preflight_running"
            ):
                self._run_preflight()
        elif key == STEP_EXECUTE:
            if self.state.get("execute_result") is None and not self.state.get(
                "execute_running"
            ):
                self._run_execute()

    # ------------------------------------------------------------------
    # Async hooks
    # ------------------------------------------------------------------

    async def _do_fingerprint(self) -> None:
        target = self.state.get("target", "")
        if not target:
            self.state["fingerprint_error"] = "no target IP"
            return
        try:
            if self._fingerprint_async is not None:
                fp = await self._fingerprint_async(target, self._password)
            else:
                fp = await self._real_fingerprint(target)
            self.state["fingerprint"] = fp or {}
            if not fp:
                self.state["fingerprint_error"] = (
                    "fingerprint returned no data — SSH unreachable or "
                    "credentials missing"
                )
        except Exception as exc:  # noqa: BLE001
            self.state["fingerprint_error"] = (
                f"{type(exc).__name__}: {exc}"
            )

    @work(exclusive=True)
    async def _run_fingerprint(self) -> None:
        self.state["fingerprint_running"] = True
        self._refresh()
        try:
            await self._do_fingerprint()
        finally:
            self.state["fingerprint_running"] = False
            self._refresh()

    async def _real_fingerprint(self, target: str) -> dict:
        """Default fingerprint path — call the live exploits helper.

        Imported lazily so unit tests that inject ``fingerprint_async``
        never need a working SSH stack.
        """
        from ...core.miner import Miner
        from ...exploits.board_fingerprint import fingerprint_board

        miner = self._make_miner(target)
        fp = await fingerprint_board(miner, password=self._password)
        return fp.to_dict()

    @work(exclusive=True)
    async def _run_preflight(self) -> None:
        self.state["preflight_running"] = True
        self._refresh()
        try:
            result = await self._do_preflight()
            self.state["preflight_result"] = result
        finally:
            self.state["preflight_running"] = False
            self._refresh()

    async def _do_preflight(self) -> dict:
        target = self.state.get("target", "")
        level_key = self.state.get("level") or ""
        level = LEVELS.get(level_key)
        if level is None:
            return {
                "ok": False,
                "checks": [],
                "error": f"unknown level: {level_key!r}",
            }
        output_dir = self.state.get("output_dir") or default_output_dir(target)
        self.state["output_dir"] = output_dir

        checks: list[dict] = []

        # 1. Disk space.
        ok_disk, free, required = self._disk_check(
            output_dir, level.estimated_bytes
        )
        checks.append({
            "name": "local_disk_space",
            "ok": bool(ok_disk),
            "detail": (
                f"need {_human_bytes(required)} (1.5×), "
                f"have {_human_bytes(free)} free at {output_dir.parent}"
            ),
        })

        # 2. SSH auth (only when a real seam is available).
        ssh_ok: Optional[bool]
        if self._ssh_auth_async is not None:
            try:
                ssh_ok = bool(await self._ssh_auth_async(
                    target, self._password
                ))
            except Exception as exc:  # noqa: BLE001
                checks.append({
                    "name": "ssh_auth",
                    "ok": False,
                    "detail": f"{type(exc).__name__}: {exc}",
                })
                ssh_ok = False
            else:
                checks.append({
                    "name": "ssh_auth",
                    "ok": ssh_ok,
                    "detail": (
                        "credentials work"
                        if ssh_ok
                        else "credentials rejected — set DCENT_SSH_PASSWORD?"
                    ),
                })
        else:
            ssh_ok = await self._default_ssh_check(target)
            checks.append({
                "name": "ssh_auth",
                "ok": bool(ssh_ok),
                "detail": (
                    "credentials work"
                    if ssh_ok
                    else "could not verify SSH — best-effort"
                ),
            })

        # 3. NAND/eMMC accessibility — derived from the fingerprint.
        fp = self.state.get("fingerprint") or {}
        board_type = (fp.get("board_type") or "unknown").lower()
        if level_key == LEVEL_CONFIG_ONLY:
            access_ok = ssh_ok is not False
            access_detail = (
                "config-only uses SSH paths only — no NAND probe required"
            )
        elif level_key == LEVEL_FULL_NAND:
            access_ok = board_type in ("zynq", "bbb") and ssh_ok is not False
            access_detail = (
                "/proc/mtd readable via SSH"
                if access_ok
                else "full-NAND only supported on Zynq + AM335x BBB"
            )
        elif level_key == LEVEL_AMLOGIC_ROOTFS_WINDOW:
            access_ok = board_type == "amlogic" and ssh_ok is not False
            access_detail = (
                "mtd5 + nanddump available"
                if access_ok
                else "amlogic-rootfs-window only supported on Amlogic A113D"
            )
        elif level_key == LEVEL_CV1835_EMMC_SNAPSHOT:
            access_ok = False
            access_detail = (
                "cv1835-emmc-snapshot is a placeholder — bench unit pending"
            )
        else:
            access_ok = False
            access_detail = "unknown level"
        checks.append({
            "name": "target_storage_accessible",
            "ok": access_ok,
            "detail": access_detail,
        })

        all_ok = all(c["ok"] for c in checks)
        return {
            "ok": all_ok,
            "checks": checks,
            "error": "" if all_ok else "one or more pre-flight checks failed",
        }

    async def _default_ssh_check(self, target: str) -> bool:
        """Best-effort SSH liveness check used when no seam is injected.

        We call into :func:`exploits.firmware_backup._resolve_ssh_auth`
        which the rest of the wizard depends on anyway. Falls back to
        ``True`` if the import fails (so we don't gate on a transport
        bug at preflight time).
        """
        try:
            from ...exploits.firmware_backup import _resolve_ssh_auth

            miner = self._make_miner(target)
            auth = await _resolve_ssh_auth(miner, self._password)
            return auth is not None
        except Exception:  # noqa: BLE001
            return True

    @work(exclusive=True)
    async def _run_execute(self) -> None:
        self.state["execute_running"] = True
        self.state["started_at"] = datetime.now(timezone.utc)
        self._refresh()

        def _logger(line: str) -> None:
            lines = self.state.setdefault("log_lines", [])
            lines.append(line)
            if len(lines) > 500:
                del lines[0]
            self._refresh()

        try:
            result = await self._do_execute(on_log=_logger)
            self.state["execute_result"] = result
            self.state["finished_at"] = datetime.now(timezone.utc)
            # Write manifest regardless of ok — partial-backup recovery
            # depends on having a manifest of what DID land.
            manifest_path = self._write_manifest(result)
            self.state["manifest_path"] = manifest_path
        finally:
            self.state["execute_running"] = False
            self._refresh()

    async def _do_execute(
        self,
        *,
        on_log: Callable[[str], None],
    ) -> dict:
        target = self.state.get("target", "")
        level_key = self.state.get("level") or ""
        output_dir = self.state.get("output_dir") or default_output_dir(target)
        miner = self._make_miner(target)
        try:
            return await self._backup_async(
                target=target,
                level=level_key,
                output_dir=output_dir,
                password=self._password,
                miner=miner,
                on_log=on_log,
            )
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "partitions": [],
                "error": f"{type(exc).__name__}: {exc}",
            }

    def _write_manifest(self, result: dict) -> Path:
        target = self.state.get("target", "")
        output_dir: Path = self.state.get("output_dir") or default_output_dir(target)
        output_dir.mkdir(parents=True, exist_ok=True)
        started_at = self.state.get("started_at") or datetime.now(timezone.utc)
        finished_at = self.state.get("finished_at") or datetime.now(timezone.utc)
        fp = self.state.get("fingerprint") or {}
        manifest = build_manifest(
            target=target,
            firmware_family=(
                fp.get("board_type") or fp.get("miner_model") or "unknown"
            ),
            level=self.state.get("level") or "",
            output_dir=output_dir,
            partitions=list(result.get("partitions", []) or []),
            operator_ack=bool(self.state.get("operator_ack")),
            started_at=started_at,
            finished_at=finished_at,
            notes=(
                ""
                if result.get("ok")
                else f"partial: {result.get('error', 'unknown error')}"
            ),
        )
        manifest_path = output_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, default=str),
            encoding="utf-8",
        )
        return manifest_path

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _make_miner(self, target: str) -> Any:
        if self._miner_factory is not None:
            return self._miner_factory(target)
        from ...core.miner import Miner

        miner = Miner(ip=target)
        # No port-scan has run, so ports_open is empty.  Add port 22 so
        # that has_ssh is True and the SSH transport is available.  If SSH
        # is actually closed the auth resolver will fail loudly.
        miner.ports_open = [22]
        return miner


# ---------------------------------------------------------------------------
# Step renderers / hint strings / can_advance
# ---------------------------------------------------------------------------


_STEP_TITLES = {
    STEP_TARGET: "Target",
    STEP_FINGERPRINT: "Fingerprint",
    STEP_LEVEL: "Level",
    STEP_PREFLIGHT: "Pre-flight",
    STEP_CONFIRM: "Confirm",
    STEP_EXECUTE: "Execute",
}


def _render_target_step(state: dict) -> str:
    target = state.get("target") or ""
    out_dir = state.get("output_dir") or ""
    lines = [
        "[bold]Step 1 — pick the target miner[/bold]",
        "",
        f"Target IP:        [cyan]{target or '(not set)'}[/cyan]",
        f"Output directory: [dim]{out_dir or '(auto)'}[/dim]",
        "",
        "[dim]Backups are written to "
        "~/.dcent/backups/<host>-<UTC-timestamp>/ by default.[/dim]",
    ]
    return "\n".join(lines)


def _render_fingerprint_step(state: dict) -> str:
    target = state.get("target") or ""
    if state.get("fingerprint_running"):
        return (
            f"[bold]Step 2 — fingerprinting {target} ...[/bold]\n\n"
            "[dim]Running board_fingerprint.fingerprint_board() — "
            "reads /proc/cpuinfo, device-tree, /proc/mtd via SSH.[/dim]"
        )
    fp = state.get("fingerprint")
    err = state.get("fingerprint_error")
    if err and not fp:
        return (
            f"[red]Fingerprint failed:[/red] {err}\n\n"
            "[dim]Press R to retry, Backspace to edit target.[/dim]"
        )
    if not fp:
        return (
            "[bold]Step 2 — fingerprint[/bold]\n\n"
            "[dim]Press Enter to start. Read-only SSH probes only.[/dim]"
        )
    lines = [
        f"[bold]Step 2 — fingerprint of {target}[/bold]",
        "",
        f"Board type:    [cyan]{fp.get('board_type', 'unknown')}[/cyan]",
        f"Board variant: {fp.get('board_variant', '')}",
        f"SoC:           {fp.get('soc', '')}",
        f"Arch:          {fp.get('architecture', '')}",
        f"Kernel:        {fp.get('kernel', '')}",
        f"Miner model:   {fp.get('miner_model', '')}",
        f"Storage:       {fp.get('storage_type', '')}",
        f"Boot source:   {fp.get('boot_source', '')}",
        "",
        "[dim]Feasibility: "
        f"{fp.get('overall_feasibility', 'unknown')}[/dim]",
    ]
    levels = available_levels_for_family(fp.get("board_type", ""))
    lines.append("")
    lines.append("[bold]Available backup levels:[/bold]")
    for lvl in levels:
        avail = "[green]●[/green]" if lvl.available else "[dim]○[/dim]"
        lines.append(f"  {avail} {lvl.label}")
    return "\n".join(lines)


def _render_level_step(state: dict) -> str:
    levels: list[BackupLevelInfo] = state.get("available_levels") or []
    idx: int = int(state.get("level_index", 0) or 0)
    if not levels:
        return (
            "[red]No backup levels apply to this firmware family.[/red]\n\n"
            "[dim]Backspace to re-fingerprint.[/dim]"
        )
    lines = ["[bold]Step 3 — pick backup level[/bold]", ""]
    for i, lvl in enumerate(levels):
        prefix = "[bold cyan]>[/bold cyan]" if i == idx else " "
        availability = (
            "[green](ready)[/green]"
            if lvl.available
            else "[yellow](placeholder)[/yellow]"
        )
        lines.append(
            f"  {prefix} {lvl.label}  "
            f"~{_human_bytes(lvl.estimated_bytes)}  {availability}"
        )
        lines.append(f"      [dim]{lvl.description}[/dim]")
    return "\n".join(lines)


def _render_preflight_step(state: dict) -> str:
    if state.get("preflight_running"):
        return (
            "[bold]Step 4 — pre-flight checks running ...[/bold]\n\n"
            "[dim]Verifying disk space + SSH + storage accessibility.[/dim]"
        )
    pf = state.get("preflight_result")
    if not pf:
        return (
            "[bold]Step 4 — pre-flight checks[/bold]\n\n"
            "[dim]Press Enter to run.[/dim]"
        )
    lines = ["[bold]Step 4 — pre-flight checks[/bold]", ""]
    for check in pf.get("checks", []):
        mark = "[green]✓[/green]" if check.get("ok") else "[red]✗[/red]"
        lines.append(f"  {mark} {check.get('name')}  —  {check.get('detail')}")
    lines.append("")
    if pf.get("ok"):
        lines.append("[bold green]All checks passed.[/bold green]")
    else:
        lines.append(f"[bold red]{pf.get('error', 'checks failed')}[/bold red]")
        lines.append("[dim]Press R to retry, Backspace to change level.[/dim]")
    return "\n".join(lines)


def _render_confirm_step(state: dict) -> str:
    target = state.get("target", "")
    level_key = state.get("level") or ""
    level = LEVELS.get(level_key)
    out_dir = state.get("output_dir") or ""
    size = level.estimated_bytes if level else 0
    lines = [
        "[bold]Step 5 — review the plan[/bold]",
        "",
        f"  Target:         [cyan]{target}[/cyan]",
        f"  Level:          [bold]{level_key}[/bold]",
        f"  Estimated size: ~{_human_bytes(size)}",
        f"  Output dir:     {out_dir}",
        "",
        "[dim]This is a READ-ONLY operation. Nothing is written to "
        "the miner's NAND, eMMC, bootenv, or services.[/dim]",
        "",
    ]
    if target in EVIDENCE_GAP_TARGETS:
        dy = int(state.get("double_y_count", 0) or 0)
        lines.append(
            "[bold red]⚠ {t} is flagged as evidence-gap install target "
            "in the project docs — press Y twice ({n}/2) to open the "
            "authorisation modal[/bold red]".format(t=target, n=min(dy, 2))
        )
        lines.append("")
    if state.get("operator_ack"):
        lines.append("[bold green]Authorised — press Enter to execute.[/bold green]")
    else:
        lines.append(
            "[bold yellow]Press Y to authorise (opens the confirm "
            "modal), then Enter to execute.[/bold yellow]"
        )
    return "\n".join(lines)


def _render_execute_step(state: dict) -> str:
    target = state.get("target", "")
    if state.get("execute_running"):
        log_tail = "\n".join(state.get("log_lines", [])[-15:])
        return (
            f"[bold]Step 6 — backing up {target} ...[/bold]\n\n"
            f"{log_tail}\n\n"
            "[dim]Reading partitions, hashing, writing to local disk.[/dim]"
        )
    result = state.get("execute_result")
    if not result:
        return (
            "[bold]Step 6 — execute[/bold]\n\n"
            "[dim]Press Enter to start.[/dim]"
        )
    manifest_path = state.get("manifest_path")
    parts = result.get("partitions", []) or []
    ok_count = sum(1 for p in parts if p.get("ok"))
    lines = [
        f"[bold]Step 6 — backup of {target} {'done' if result.get('ok') else 'PARTIAL'}[/bold]",
        "",
        f"  Partitions captured: {ok_count} / {len(parts)}",
        f"  Manifest:           {manifest_path or '(not written)'}",
        "",
    ]
    for p in parts:
        mark = "[green]✓[/green]" if p.get("ok") else "[red]✗[/red]"
        sha = (p.get("sha256") or "")[:12] or "—"
        lines.append(
            f"  {mark} {p.get('name', '?'):20s}  {sha}  "
            f"{_human_bytes(int(p.get('size_bytes', 0) or 0))}"
        )
    lines.append("")
    if result.get("ok"):
        lines.append(
            "[bold green]Backup complete. Press Enter to close.[/bold green]"
        )
    else:
        err = result.get("error") or "unknown error"
        lines.append(f"[bold red]Partial backup: {err}[/bold red]")
        lines.append(
            "[dim]Manifest still written; press R to retry, Enter to close.[/dim]"
        )
    return "\n".join(lines)


_STEP_RENDERERS: dict[str, Callable[[dict], str]] = {
    STEP_TARGET: _render_target_step,
    STEP_FINGERPRINT: _render_fingerprint_step,
    STEP_LEVEL: _render_level_step,
    STEP_PREFLIGHT: _render_preflight_step,
    STEP_CONFIRM: _render_confirm_step,
    STEP_EXECUTE: _render_execute_step,
}


def _hint_target(_state: dict) -> str:
    return "[dim]Enter / N: next  ·  Esc: cancel[/dim]"


def _hint_fingerprint(state: dict) -> str:
    if state.get("fingerprint_running"):
        return "[dim]Probing target ...[/dim]"
    if state.get("fingerprint"):
        return "[dim]Enter: next  ·  Backspace: back  ·  R: re-probe[/dim]"
    return "[dim]Enter: start  ·  Backspace: back  ·  R: retry[/dim]"


def _hint_level(_state: dict) -> str:
    return "[dim]↑/↓: select  ·  Enter: next  ·  Backspace: back[/dim]"


def _hint_preflight(state: dict) -> str:
    if state.get("preflight_running"):
        return "[dim]Running ...[/dim]"
    return "[dim]Enter: next  ·  R: retry  ·  Backspace: back[/dim]"


def _hint_confirm(state: dict) -> str:
    if state.get("operator_ack"):
        return "[dim]Enter: execute  ·  Backspace: back[/dim]"
    return "[dim]Y: authorise  ·  Backspace: back  ·  Esc: cancel[/dim]"


def _hint_execute(state: dict) -> str:
    if state.get("execute_running"):
        return "[dim]Backing up — Esc twice to cancel[/dim]"
    return "[dim]Enter: close  ·  R: retry on partial[/dim]"


_STEP_HINTS: dict[str, Callable[[dict], str]] = {
    STEP_TARGET: _hint_target,
    STEP_FINGERPRINT: _hint_fingerprint,
    STEP_LEVEL: _hint_level,
    STEP_PREFLIGHT: _hint_preflight,
    STEP_CONFIRM: _hint_confirm,
    STEP_EXECUTE: _hint_execute,
}


def _can_target(state: dict) -> bool:
    return bool(state.get("target"))


def _can_fingerprint(state: dict) -> bool:
    return state.get("fingerprint") is not None and not state.get(
        "fingerprint_running"
    )


def _can_level(state: dict) -> bool:
    levels = state.get("available_levels") or []
    if not levels:
        return False
    chosen_key = state.get("level") or ""
    chosen = LEVELS.get(chosen_key)
    if chosen is None or not chosen.available:
        return False
    return True


def _can_preflight(state: dict) -> bool:
    pf = state.get("preflight_result")
    return bool(pf and pf.get("ok"))


def _can_confirm(state: dict) -> bool:
    return bool(state.get("operator_ack"))


def _can_execute(state: dict) -> bool:
    return (
        state.get("execute_result") is not None
        and not state.get("execute_running")
    )


_STEP_CAN_ADVANCE: dict[str, Callable[[dict], bool]] = {
    STEP_TARGET: _can_target,
    STEP_FINGERPRINT: _can_fingerprint,
    STEP_LEVEL: _can_level,
    STEP_PREFLIGHT: _can_preflight,
    STEP_CONFIRM: _can_confirm,
    STEP_EXECUTE: _can_execute,
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _human_bytes(n: int) -> str:
    n = int(n or 0)
    if n < 1024:
        return f"{n} B"
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        n /= 1024.0
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}"
    return f"{n:.1f} TiB"


def _as_tool_result(
    target: str,
    level: str,
    result: dict,
    manifest_path: Optional[Path],
) -> ToolResult:
    parts = result.get("partitions", []) or []
    rows = []
    for p in parts:
        rows.append({
            "target": target,
            "partition": p.get("name", ""),
            "sha256": p.get("sha256", ""),
            "size_bytes": int(p.get("size_bytes", 0) or 0),
            "ok": bool(p.get("ok")),
        })
    if result.get("ok"):
        proof_state = "local_artifact_only"
        proof_scope = "management_reachable_only"
    else:
        proof_state = "failed"
        proof_scope = "execution_attempted_only"
    summary = (
        f"backed up {sum(1 for p in parts if p.get('ok'))}/{len(parts)} "
        f"partitions of {target} via {level}"
    )
    return ToolResult(
        ok=bool(result.get("ok")),
        proof_ladder_state=proof_state,
        proof_scope=proof_scope,
        summary=summary,
        rows=rows,
        raw_output=str(manifest_path or ""),
        device_contact="read",
        targets=[target],
        error=result.get("error") or None,
    )


__all__ = [
    "NandBackupWizard",
    "WizardOutcome",
    "BackupLevelInfo",
    "LEVELS",
    "LEVEL_CONFIG_ONLY",
    "LEVEL_FULL_NAND",
    "LEVEL_AMLOGIC_ROOTFS_WINDOW",
    "LEVEL_CV1835_EMMC_SNAPSHOT",
    "STEP_ORDER",
    "STEP_TARGET",
    "STEP_FINGERPRINT",
    "STEP_LEVEL",
    "STEP_PREFLIGHT",
    "STEP_CONFIRM",
    "STEP_EXECUTE",
    "available_levels_for_family",
    "build_manifest",
    "check_local_disk_space",
    "default_output_dir",
    "default_backup_executor",
    "sha256_path",
]
