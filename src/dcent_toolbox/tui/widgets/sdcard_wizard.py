# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD-card wizard — unify the 8 sdcard subcommands behind one modal flow.

The toolbox CLI ships 8 sdcard subcommands today (``build`` / ``validate``
/ ``guide`` / ``matrix`` / ``am2-build`` / ``am3-bb-validate`` /
``am3-bb-stage`` / ``write``). This wizard composes the underlying
builders and the raw-writer behind a single 6-step modal so
the operator never has to remember which subcommand maps to which
board / artifact / verb combination.

Steps:

1. **Board** — radio set: am1-s9, am2-s19jpro, am3-bb-s19jpro,
   am3-bb-s19jpro-vnish-bootbin (VNish-verbatim flow).
2. **Template** — default builder per board, or a "custom" override.
   For ``am3-bb-s19jpro-vnish-bootbin`` this is auto-locked to the
   VNish-bootbin template.
3. **Payload artifacts** — kernel uImage / DTB / initramfs / boot.bin
   paths. Defaults from the live captured artifact dir for am3-bb
   boards (dcentos/output/am3-bb-s19jpro-79-boot-artifacts-LIVE-20260514T214500Z/).
4. **Build .img** — ProofLadderConfirm two-phase: plan (show command
   + estimated output size) → execute (subprocess to the appropriate
   ``build_*`` script). Stream lines into the output panel.
5. **Optional write** — radio set: skip / write to ``<device>``. If
   write is selected, ProofLadderConfirm again before calling
   :func:`dcent_toolbox.core.sdcard_writer.write_sdcard` with the right
   safety knobs.
6. **Optional sign** — call dcentos/scripts/sign_sd_image.sh
   (Ed25519). Emits a sibling ``.sig`` file next to the .img.

The wizard never bypasses any of the underlying safety gates — refuses
oversized devices, refuses OS-disk writes, honors ``--no-fx``.

Dismiss value: the final :class:`ToolResult` (or None on cancel).
"""

from __future__ import annotations

import asyncio
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from rich.markup import escape
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from ...core.amlogic_native_sd import TARGET as CLASSIC_TARGET
from ...core.current_sd_copy import CopyError
from ...core.install_methods import NATIVE_AM1_SD_TARGETS
from ...core.sdcard_devices import SdcardDevice, discover_sdcard_devices
from ...core.sdcard_write_record import finish_write_record, start_write_record
from ...core.sdcard_writer import detect_platform, full_image_readback_verified, write_sdcard
from ..tools import ToolResult

# Sentinel IP — flagged in the project docs as evidence-gap install target.
# SINGLE SOURCE: imported from confirm (the canonical owner) rather than
# re-declared, so this wizard's lab unit double-Y / typed-ack gate can never
# drift from the proof-ladder modal's. Re-exported below for back-compat.
from .confirm import EVIDENCE_GAP_TARGETS


# ---------------------------------------------------------------------------
# Step machine
# ---------------------------------------------------------------------------

STEP_BOARD = "board"
STEP_TEMPLATE = "template"
STEP_PAYLOAD = "payload"
STEP_BUILD = "build"
STEP_WRITE = "write"
STEP_SIGN = "sign"
AMLOGIC_NOPIC_STOCK_MODEL = "amlogic-nopic-stock-model"
C78_STOCK_MODEL = "c78-stock-model"

STEP_ORDER: tuple[str, ...] = (
    STEP_BOARD,
    STEP_TEMPLATE,
    STEP_PAYLOAD,
    STEP_BUILD,
    STEP_WRITE,
    STEP_SIGN,
)

STEP_TITLES: dict[str, str] = {
    STEP_BOARD: "Board",
    STEP_TEMPLATE: "Template",
    STEP_PAYLOAD: "Payload artifacts",
    STEP_BUILD: "Build .img",
    STEP_WRITE: "Write to SD",
    STEP_SIGN: "Sign (Ed25519)",
}


# ---------------------------------------------------------------------------
# Board catalog
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BoardSpec:
    """Static metadata for one supported SD target."""

    key: str
    label: str
    description: str
    # Default builder template key for this board. The wizard maps this
    # to a script path during the build step.
    default_template: str
    # When True the wizard hard-locks the template selection to
    # ``default_template`` regardless of what the operator picks. Used
    # for the VNish-bootbin board so an operator can't accidentally
    # downgrade to the broken resident-U-Boot path.
    template_locked: bool = False
    # Whether the build step requires explicit payload artifacts
    # (uImage / DTB / initramfs). False for boards where the Buildroot
    # output already contains everything.
    requires_payload_artifacts: bool = True


BOARDS: tuple[BoardSpec, ...] = (
    BoardSpec(
        key="am1-s9",
        label="am1-s9 (Antminer S9 Zynq)",
        description=(
            "Generic Xilinx Zynq SD image (build_sd_image.sh). "
            "JP4 jumper required on the S9 control board."
        ),
        default_template="zynq-generic",
        template_locked=False,
        requires_payload_artifacts=True,
    ),
    BoardSpec(
        key="am2-s19jpro",
        label="am2-s19jpro (S19j Pro Zynq 7007S)",
        description=(
            "AM2 Zynq S19j Pro SD lab image "
            "(build_am2_s19jpro_sd_disk_image.sh)."
        ),
        default_template="am2-s19jpro",
        template_locked=False,
        requires_payload_artifacts=True,
    ),
    BoardSpec(
        key="am3-bb-s19jpro",
        label="am3-bb-s19jpro (S19j Pro AM335x BB)",
        description=(
            "AM3 BeagleBone S19j Pro SD image (build_am3_bb_sd_disk_image.sh). "
            "Bench-pending on lab unit; see the project docs SD-first DEFERRED note."
        ),
        default_template="am3-bb-default",
        template_locked=False,
        requires_payload_artifacts=True,
    ),
    BoardSpec(
        key="am3-bb-s19jpro-vnish-bootbin",
        label="am3-bb-s19jpro VNish boot.bin",
        description=(
            "VNish-verbatim boot.bin SD flow "
            "(build_am3_bb_sd_vnish_bootbin_image.sh) — fallback "
            "for the lab unit 8-10s reset loop."
        ),
        default_template="am3-bb-vnish-bootbin",
        template_locked=True,
        requires_payload_artifacts=True,
    ),
)


BOARDS += tuple(BoardSpec(
    key=target, label=f"{target} (Antminer {model} native beta)",
    description="Select the complete native SD image and manifest; hardware qualification remains experimental.",
    default_template="native-image", template_locked=True,
) for target, model in (("am1-s9i", "S9i"), ("am1-s9j", "S9j"), ("am1-s9se", "S9 SE / C43"), ("am1-s9k", "S9k / C43"), ("am1-s15", "S15 / BM1391"), ("am1-t15", "T15 / BM1391")))
BOARDS += (BoardSpec(
    key=AMLOGIC_NOPIC_STOCK_MODEL,
    label="S19j Pro Amlogic A113D stock (NoPIC development models)",
    description="Verify the exact signed NoPIC development image and optionally prepare a local .img.",
    default_template=AMLOGIC_NOPIC_STOCK_MODEL,
    template_locked=True,
), BoardSpec(
    key=C78_STOCK_MODEL,
    label="S19j Pro C78 / AM335x stock (development models)",
    description="Verify a signed C78 model against stock Bitmain firmware and optionally prepare a local .img.",
    default_template=C78_STOCK_MODEL,
    template_locked=True,
), BoardSpec(
    key=CLASSIC_TARGET,
    label="S19j Pro Classic (Amlogic A113D / BHB42601 PIC)",
    description="Verify and write the signed Classic recovery SD ZIP.",
    default_template="classic-zip",
    template_locked=True,
),)

BOARD_BY_KEY: dict[str, BoardSpec] = {b.key: b for b in BOARDS}


# ---------------------------------------------------------------------------
# Template catalog
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TemplateSpec:
    """A buildable template — maps to a script path under dcentos/scripts."""

    key: str
    label: str
    # Script path relative to the repo root.
    script_relpath: str
    # Approximate output .img size (MB) for the plan estimate.
    estimated_size_mb: int = 128


TEMPLATES: tuple[TemplateSpec, ...] = (
    TemplateSpec(key="native-image", label="Complete native beta image", script_relpath="", estimated_size_mb=257),
    TemplateSpec(key="classic-zip", label="Signed Classic release ZIP", script_relpath="", estimated_size_mb=64),
    TemplateSpec(key=AMLOGIC_NOPIC_STOCK_MODEL, label="Signed Amlogic NoPIC development image", script_relpath="", estimated_size_mb=128),
    TemplateSpec(key=C78_STOCK_MODEL, label="Signed C78 development image", script_relpath="", estimated_size_mb=128),
    TemplateSpec(
        key="zynq-generic",
        label="Zynq generic SD (S9-family)",
        script_relpath="projects/dcentos/scripts/build_sd_image.sh",
        estimated_size_mb=64,
    ),
    TemplateSpec(
        key="am2-s19jpro",
        label="AM2 S19j Pro SD lab",
        script_relpath="projects/dcentos/scripts/build_am2_s19jpro_sd_disk_image.sh",
        estimated_size_mb=128,
    ),
    TemplateSpec(
        key="am3-bb-default",
        label="AM3 BB default (resident-U-Boot)",
        script_relpath="projects/dcentos/scripts/build_am3_bb_sd_disk_image.sh",
        estimated_size_mb=128,
    ),
    TemplateSpec(
        key="am3-bb-vnish-bootbin",
        label="AM3 BB VNish boot.bin",
        script_relpath="projects/dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh",
        estimated_size_mb=128,
    ),
    TemplateSpec(
        key="custom",
        label="Custom (pick your own script)",
        script_relpath="",
        estimated_size_mb=128,
    ),
)


TEMPLATE_BY_KEY: dict[str, TemplateSpec] = {t.key: t for t in TEMPLATES}


# Per-board template visibility — the wizard hides templates that don't
# apply to the selected board (plus "custom" which is always available).
TEMPLATES_BY_BOARD: dict[str, tuple[str, ...]] = {
    **{target: ("native-image",) for target in NATIVE_AM1_SD_TARGETS},
    CLASSIC_TARGET: ("classic-zip",),
    AMLOGIC_NOPIC_STOCK_MODEL: (AMLOGIC_NOPIC_STOCK_MODEL,),
    C78_STOCK_MODEL: (C78_STOCK_MODEL,),
    "am1-s9": ("zynq-generic", "custom"),
    "am2-s19jpro": ("am2-s19jpro", "custom"),
    "am3-bb-s19jpro": ("am3-bb-default", "am3-bb-vnish-bootbin", "custom"),
    "am3-bb-s19jpro-vnish-bootbin": ("am3-bb-vnish-bootbin",),
}


# ---------------------------------------------------------------------------
# Default payload artifact locations
# ---------------------------------------------------------------------------


# When the operator picks an am3-bb board we pre-fill these paths from
# the live-captured artifact dir per the project docs "AM3 BB SD-first DEFERRED"
# section (the LIVE-20260514T214500Z capture). Operator can override at
# the payload step.
AM3_BB_LIVE_ARTIFACT_REL = (
    "projects/dcentos/output/am3-bb-s19jpro-79-boot-artifacts-LIVE-20260514T214500Z"
)

AM3_BB_DEFAULT_PAYLOAD = {
    "uimage": "uImage",
    "dtb": "devicetree.dtb",
    "initramfs": "uramdisk.image.gz",
    # boot.bin lives in the vnish-extracted-artifacts dir; populated
    # only for the VNish-bootbin board.
    "bootbin": "",
}


# ---------------------------------------------------------------------------
# State container
# ---------------------------------------------------------------------------


@dataclass
class WizardState:
    """All wizard selections — passed by reference between steps."""

    board_key: Optional[str] = None
    template_key: Optional[str] = None
    custom_script: str = ""

    # Payload artifact paths (absolute or repo-relative).
    payload: dict[str, str] = field(default_factory=lambda: dict(AM3_BB_DEFAULT_PAYLOAD))
    native_media: dict[str, Any] = field(default_factory=dict)

    # Build step.
    output_img: str = ""
    label: str = "DCENTOS"
    build_plan_text: str = ""
    build_log: list[str] = field(default_factory=list)
    build_result: Optional[ToolResult] = None
    build_authorised: bool = False

    # Write step.
    write_skip: bool = True  # default = skip
    write_device: str = ""
    write_verify: bool = True
    write_yes: bool = False  # allow >256 GB devices
    write_log: list[str] = field(default_factory=list)
    write_result: Optional[ToolResult] = None
    write_authorised: bool = False
    classic_destination: SdcardDevice | None = None
    classic_write_preview: dict | None = None
    classic_write_record: Path | None = None
    classic_write_record_error: str | None = None
    destination_review_pending: bool = False
    destination_reviewed: bool = False

    # Sign step.
    sign_skip: bool = True
    sign_key_path: str = ""  # blank → DCENT_RELEASE_SIGNING_KEY env
    sign_log: list[str] = field(default_factory=list)
    sign_result: Optional[ToolResult] = None
    sign_authorised: bool = False

    # Last final result returned on dismiss (build / write / sign).
    final_result: Optional[ToolResult] = None

    # Cancel-pending counter so Esc requires confirmation past Build.
    cancel_pending: bool = False

    # lab unit evidence-gap double-Y counter. When the write device resolves
    # to the 203.0.113.78 evidence-gap host (defence-in-depth — a
    # local block-device path should never BE an IP, but the operator
    # could fat-finger one in, and this wizard never bypasses the
    # the project docs evidence-gap policy), the destructive step requires a
    # second explicit Y before the canonical ProofLadderConfirm opens.
    # Mirrors the inline ssh_enabler_wizard double-Y idiom.
    double_y_count: int = 0


# ---------------------------------------------------------------------------
# Subprocess runner — broken out for tests so we can monkeypatch it.
# ---------------------------------------------------------------------------


async def _run_subprocess_default(
    cmd: list[str],
    *,
    cwd: Optional[str] = None,
    on_log: Optional[Callable[[str], None]] = None,
) -> tuple[int, str, str]:
    """Run ``cmd`` asynchronously and stream lines through ``on_log``.

    Returns ``(returncode, stdout, stderr)``. ``stdout`` is joined from
    streamed lines; ``stderr`` is the captured stderr block. Never raises.
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=cwd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        msg = f"[red]exec failed: {exc}[/red]"
        if on_log is not None:
            on_log(msg)
        return 127, "", str(exc)
    except OSError as exc:
        msg = f"[red]exec failed: {exc}[/red]"
        if on_log is not None:
            on_log(msg)
        return 1, "", str(exc)

    out_lines: list[str] = []

    async def _drain(stream, out: list[str]) -> None:
        if stream is None:
            return
        while True:
            line = await stream.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip()
            out.append(text)
            if on_log is not None:
                try:
                    on_log(text)
                except Exception:  # noqa: BLE001
                    pass

    stderr_lines: list[str] = []
    await asyncio.gather(
        _drain(proc.stdout, out_lines),
        _drain(proc.stderr, stderr_lines),
    )
    rc = await proc.wait()
    return rc, "\n".join(out_lines), "\n".join(stderr_lines)


# Module-level hook the tests can replace.
# NOTE: The full production signature of _run_subprocess_default also accepts
# keyword arguments ``cwd`` and ``on_log``. Injected test stubs currently
# receive only the positional ``cmd`` list (the dispatch at the call sites
# uses ``runner is _run_subprocess_default`` to decide whether to pass kwargs).
# As a result, test-injected runners cannot observe the working directory and
# ``state.build_log`` / ``state.sign_log`` are never populated from an
# injected runner. If you need to assert on ``build_log`` or ``sign_log`` in
# tests, make your stub accept ``**kwargs`` and call ``on_log`` yourself.
# See: tests/test_sdcard_wizard.py fake_runner stubs.
SubprocessRunner = Callable[
    ...,  # positional cmd: list[str], optional cwd/on_log kwargs
    Awaitable[tuple[int, str, str]],
]


# ---------------------------------------------------------------------------
# The wizard
# ---------------------------------------------------------------------------


class SdCardWizard(ModalScreen[Optional[ToolResult]]):
    """Multi-step modal wizard for SD-card workflows.

    See module docstring for the full step flow. The wizard never
    contacts a miner — every step is local-only (build / write to a
    local block device / sign with a local key). The
    ``write_sdcard`` safety gates (OS-disk refusal + oversized refusal)
    are enforced; this wizard does not relax them.
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("enter", "advance", "Next", show=False),
        Binding("n", "advance", "Next", show=False),
        Binding("backspace", "back", "Back", show=False),
        Binding("up", "select_prev", "Up", show=False),
        Binding("down", "select_next", "Down", show=False),
        Binding("y", "authorise", "Authorise", show=False),
        Binding("s", "skip_step", "Skip", show=False),
        Binding("e", "edit_inputs", "Choose image / device", show=False),
    ]

    DEFAULT_CSS = ""  # tui.tcss .sdcard-wizard*.

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        run_subprocess: Optional[SubprocessRunner] = None,
        write_sdcard_hook: Optional[Callable[..., Awaitable[Any]]] = None,
    ) -> None:
        super().__init__(classes="sdcard-wizard")
        self._repo_root = Path(repo_root) if repo_root else _discover_repo_root()
        # Allow tests to inject a stub subprocess runner.
        self._run_subprocess = run_subprocess
        # Allow tests to inject a stub write_sdcard callable.
        self._write_sdcard_hook = write_sdcard_hook
        self.state: WizardState = WizardState()
        # Preset the build output path under the repo's buildroot output dir.
        self.state.output_img = str(
            self._repo_root / "projects" / "dcentos" / "buildroot" / "output"
            / "images" / "dcentos-sd.img"
        )
        self._step_idx: int = 0
        # Widgets — filled in compose.
        self._title_label: Optional[Static] = None
        self._stepper_label: Optional[Static] = None
        self._body_label: Optional[Static] = None
        self._hint_label: Optional[Static] = None
        # Internal selection cursors for radio-style steps.
        self._board_cursor: int = 0
        self._template_cursor: int = 0
        self._write_cursor: int = 0  # 0=skip, 1=write
        self._sign_cursor: int = 0   # 0=skip, 1=sign

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="sdcard-wizard-root", classes="sdcard-wizard-root"):
            self._title_label = Static(
                self._render_title(),
                classes="sdcard-wizard-title",
            )
            yield self._title_label
            self._stepper_label = Static(
                self._render_stepper(),
                classes="sdcard-wizard-stepper",
            )
            yield self._stepper_label
            with VerticalScroll(classes="sdcard-wizard-body-wrap"):
                self._body_label = Static(
                    self._render_body(),
                    classes="sdcard-wizard-body",
                )
                yield self._body_label
            self._hint_label = Static(
                self._render_hint(),
                classes="sdcard-wizard-hint",
            )
            yield self._hint_label

    def on_mount(self) -> None:
        self._refresh()

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    @property
    def step_key(self) -> str:
        return STEP_ORDER[self._step_idx]

    @property
    def step_idx(self) -> int:
        return self._step_idx

    def _render_title(self) -> str:
        return "[bold magenta]░▒▓ DCENT_OS SD-CARD WIZARD ▓▒░[/bold magenta]"

    def _render_stepper(self) -> str:
        parts: list[str] = []
        steps = STEP_ORDER[:4] if self._stock_model_selected() else STEP_ORDER
        for i, key in enumerate(steps):
            title = STEP_TITLES[key]
            if self._native_image_selected():
                title = {STEP_BUILD: "Verify release", STEP_SIGN: "Finish"}.get(key, title)
            if key == STEP_BUILD and self._stock_model_selected():
                title = "Verify model"
            if i == self._step_idx:
                parts.append(f"[bold cyan][{i + 1} {title}][/bold cyan]")
            elif i < self._step_idx:
                parts.append(f"[green]✓ {i + 1} {title}[/green]")
            else:
                parts.append(f"[dim]{i + 1} {title}[/dim]")
        return "   ".join(parts)

    def _render_body(self) -> str:
        try:
            renderer = _BODY_RENDERERS[self.step_key]
            return renderer(self)
        except Exception as exc:  # noqa: BLE001
            return f"[red]step render failed: {exc}[/red]"

    def _gap_hint_suffix(self) -> str:
        """Extra hint copy when the write device is the lab unit evidence-gap
        host and a second Y is still owed before the confirm modal."""
        if self.has_evidence_gap_target and self.state.double_y_count == 1:
            return (
                "  ·  [bold red]⚠ 203.0.113.78 evidence-gap — press Y "
                "again to confirm[/bold red]"
            )
        return ""

    def _render_hint(self) -> str:
        if self.state.cancel_pending:
            return "[bold red]Esc again to cancel[/bold red]"
        if self.step_key == STEP_BOARD:
            return "[dim]↑/↓ to pick · Enter to continue · Esc to cancel[/dim]"
        if self.step_key == STEP_TEMPLATE:
            return "[dim]↑/↓ to pick · Enter to continue · Backspace to go back[/dim]"
        if self.step_key == STEP_PAYLOAD:
            if self._stock_model_selected():
                return "[dim]E to edit inputs · Enter to verify or prepare · Backspace to go back[/dim]"
            if self._native_image_selected():
                return "[dim]E to select the release · Enter to validate · Backspace to go back[/dim]"
            return "[dim]Enter to continue with defaults · Backspace to go back[/dim]"
        if self.step_key == STEP_BUILD:
            if self._stock_model_selected():
                if self.state.build_authorised:
                    return "[dim]Checking the stock inputs and signed model…[/dim]"
                if self.state.build_result and self.state.build_result.ok:
                    return "[dim]Enter to finish · Backspace to edit inputs[/dim]"
                return "[dim]Backspace to edit inputs[/dim]"
            if self.state.build_result is not None and self.state.build_result.ok:
                return "[dim]Enter to continue to Write step[/dim]"
            if self.state.build_authorised:
                return "[dim]Checking the release…[/dim]" if self._native_image_selected() else "[dim]building... please wait[/dim]"
            if self._native_image_selected():
                return "[dim]Y to verify again · Backspace to select another release[/dim]"
            return (
                "[bold]Y[/bold] to confirm build · [bold]Esc[/bold] to cancel"
                + self._gap_hint_suffix()
            )
        if self.step_key == STEP_WRITE:
            if self._classic_selected():
                if self.state.write_skip:
                    return "[dim]↓ to choose write · Enter to finish with verification only[/dim]"
                if self.state.destination_review_pending:
                    return "[dim]Checking the selected files and destination…[/dim]"
                if self.state.write_authorised:
                    return "[dim]Writing and reading back the complete image…[/dim]"
                if self.state.write_result is not None and self.state.write_result.ok:
                    return "[dim]Enter for recovery-entry guidance[/dim]"
                return "[dim]E to choose an SD card · Y to review the write[/dim]"
            if self.state.write_skip:
                return "[dim]↑/↓ to toggle · Enter or S to skip and continue[/dim]"
            if self.state.write_result is not None:
                return "[dim]Enter to continue to Sign step[/dim]"
            if self.state.write_authorised:
                return "[dim]writing... please wait[/dim]"
            return (
                "[bold]E[/bold] to enter the SD device · [bold]Y[/bold] to confirm write · [bold]Esc[/bold] to cancel"
                + self._gap_hint_suffix()
            )
        if self.step_key == STEP_SIGN:
            if self.state.sign_skip:
                return "[dim]↑/↓ to toggle · Enter or S to finish[/dim]"
            if self.state.sign_result is not None:
                return "[dim]Enter to close wizard[/dim]"
            if self.state.sign_authorised:
                return "[dim]signing... please wait[/dim]"
            return (
                "[bold]Y[/bold] to confirm sign · [bold]Esc[/bold] to cancel"
                + self._gap_hint_suffix()
            )
        return ""

    def _refresh(self) -> None:
        if self._title_label is not None:
            self._title_label.update(self._render_title())
        if self._stepper_label is not None:
            self._stepper_label.update(self._render_stepper())
        if self._body_label is not None:
            self._body_label.update(self._render_body())
        if self._hint_label is not None:
            self._hint_label.update(self._render_hint())

    # ------------------------------------------------------------------
    # Step transitions
    # ------------------------------------------------------------------

    def action_advance(self) -> None:
        step = self.step_key
        if not self._can_advance():
            return
        # Build step: if no build_result yet, advancing is blocked
        # (we wait for the build worker). If build is done, advance.
        # Write step: if write_skip and final_result already set, just
        # advance to sign. If not skipping and no write_result yet, block.
        if step == STEP_BUILD:
            if self.state.build_result is None:
                return
            if self._stock_model_selected():
                self._dismiss_final()
                return
        if step == STEP_WRITE:
            if not self.state.write_skip and self.state.write_result is None:
                return
        if step == STEP_SIGN:
            if not self.state.sign_skip and self.state.sign_result is None:
                return
            # On Sign, advancing past the last step closes the wizard.
            self._dismiss_final()
            return

        # Step entering side-effects.
        prev_step = step
        self._step_idx += 1
        self._on_step_entered(prev_step)
        self._refresh()

    def action_back(self) -> None:
        if self._step_idx == 0:
            return
        # Refuse to go back during active worker phases.
        if self.state.build_authorised and self.state.build_result is None:
            return
        if self.state.write_authorised and self.state.write_result is None:
            return
        if self.state.destination_review_pending:
            return
        if self.state.sign_authorised and self.state.sign_result is None:
            return
        self._step_idx -= 1
        # Backing out of Build invalidates the authorised flag so the
        # operator must re-confirm if they advance back forward.
        if self.step_key in (STEP_BOARD, STEP_TEMPLATE, STEP_PAYLOAD):
            self.state.build_authorised = False
            self.state.build_result = None
            self.state.build_log = []
        # Navigating Back always resets the lab unit double-Y counter so the
        # operator can't accumulate a partial count across steps and
        # bypass the second confirmation (mirrors the double-Y reset
        # in install_wizard / ssh_enabler).
        self.state.double_y_count = 0
        self._refresh()

    def _can_advance(self) -> bool:
        if self.state.destination_review_pending:
            return False
        step = self.step_key
        if step == STEP_BOARD:
            return self.state.board_key is not None
        if step == STEP_TEMPLATE:
            return self.state.template_key is not None
        if step == STEP_PAYLOAD:
            if self._native_image_selected():
                return bool(self.state.payload.get("native_image", "").strip())
            # Payload is always advance-able — the operator may use defaults.
            return True
        if step == STEP_BUILD:
            return self.state.build_result is not None and self.state.build_result.ok
        if step == STEP_WRITE:
            if self.state.write_skip:
                return True
            return (
                self.state.write_result is not None
                and self.state.write_result.ok
            )
        if step == STEP_SIGN:
            if self.state.sign_skip:
                return True
            return (
                self.state.sign_result is not None
                and self.state.sign_result.ok
            )
        return True

    def action_select_prev(self) -> None:
        self._select(-1)

    def action_select_next(self) -> None:
        self._select(+1)

    def _select(self, delta: int) -> None:
        step = self.step_key
        if step == STEP_BOARD:
            n = len(BOARDS)
            self._board_cursor = (self._board_cursor + delta) % n
            self.state.board_key = BOARDS[self._board_cursor].key
            # Selecting a board resets template + payload defaults.
            self._prime_template_for_board()
            self._prime_payload_for_board()
        elif step == STEP_TEMPLATE:
            visible = self._visible_template_keys()
            if not visible:
                return
            n = len(visible)
            self._template_cursor = (self._template_cursor + delta) % n
            self.state.template_key = visible[self._template_cursor]
        elif step == STEP_WRITE:
            if self._classic_selected() and (self.state.destination_review_pending or self.state.write_authorised):
                return
            self._write_cursor = (self._write_cursor + delta) % 2
            self.state.write_skip = self._write_cursor == 0
        elif step == STEP_SIGN:
            if self._native_image_selected():
                return
            self._sign_cursor = (self._sign_cursor + delta) % 2
            self.state.sign_skip = self._sign_cursor == 0
        self._refresh()

    def action_skip_step(self) -> None:
        """``S`` shortcut on Write / Sign — flip to skip and advance."""
        step = self.step_key
        if step == STEP_WRITE:
            if self._classic_selected() and (self.state.destination_review_pending or self.state.write_authorised):
                return
            self.state.write_skip = True
            self._write_cursor = 0
            self.action_advance()
        elif step == STEP_SIGN:
            self.state.sign_skip = True
            self._sign_cursor = 0
            self.action_advance()

    def _classic_selected(self) -> bool:
        return self.state.board_key == CLASSIC_TARGET

    def _stock_model_selected(self) -> bool:
        return self.state.board_key in (AMLOGIC_NOPIC_STOCK_MODEL, C78_STOCK_MODEL)

    def _stock_model_label(self) -> str:
        return "Amlogic NoPIC" if self.state.board_key == AMLOGIC_NOPIC_STOCK_MODEL else "C78"

    def _native_image_selected(self) -> bool:
        return self.state.board_key in NATIVE_AM1_SD_TARGETS or self._classic_selected() or self._stock_model_selected()

    def _classic_stock_preflight(self) -> dict | None:
        evidence = self.state.payload.get("stock_evidence")
        bmu = self.state.payload.get("stock_bmu")
        if not evidence and not bmu:
            return None
        if not evidence or not bmu:
            raise ValueError("Supply the saved controller observations and the original Bitmain BMU together.")
        from ...cli.commands.controlboard_route import review_classic_stock_source

        return review_classic_stock_source(Path(evidence).expanduser(), Path(bmu).expanduser())

    def _validate_native_image(self) -> dict:
        if self._stock_model_selected():
            from ...cli.commands.controlboard_route import review_amlogic_nopic_stock_model, review_c78_stock_model

            inputs = self.state.payload
            common = (Path(inputs["stock_evidence"]), Path(inputs["stock_bmu"]),
                      Path(inputs["native_image"]).expanduser(), Path(inputs["trusted_key"]).expanduser(),
                      inputs["raw_sha256"])
            output = Path(inputs["model_output"]).expanduser() if inputs.get("model_output") else None
            if self.state.board_key == AMLOGIC_NOPIC_STOCK_MODEL:
                return review_amlogic_nopic_stock_model(
                    *common, Path(inputs["model_dir"]).expanduser(), Path(inputs["model_public_key"]).expanduser(),
                    output=output,
                )
            profile = inputs.get("profile_evidence")
            return review_c78_stock_model(
                *common, profile_evidence=Path(profile) if profile else None, output=output,
            )
        if self._classic_selected():
            from ...core.amlogic_native_sd import inspect_native_card

            path = Path(self.state.payload.get("native_image", "")).expanduser()
            if path.suffix.lower() != ".zip":
                raise ValueError("Select the original signed Classic release ZIP.")
            stock = self._classic_stock_preflight()
            media = inspect_native_card(path)
            if "source_archive" not in media:
                raise ValueError("Select the original signed Classic release ZIP.")
            if stock is not None:
                media["stock_preflight"] = stock
            return media
        from ...core.sd_first_install import plan_sd_first_install
        result = plan_sd_first_install(
            self.state.board_key or "", self.state.payload.get("native_image"),
            dry_run=True,
        )
        if result.get("sd_first_state") != "dry_run_ready" or not result.get("build_plan"):
            raise ValueError(result.get("message", "native image validation did not complete"))
        return result["build_plan"]

    def action_edit_inputs(self) -> None:
        """Use the existing editable path form; no build or device action."""
        from ..tools import ArgSpec
        from .arg_prompt import ArgPromptModal
        additional_fields = ()
        if self.step_key == STEP_PAYLOAD and self._native_image_selected():
            name = "native_image"
            title = "Choose signed Classic release ZIP" if self._classic_selected() else "Choose native SD image or build directory"
            initial = self.state.payload.get(name, "")
            description = ("Path to the signed native-sd.img.zip from the release publisher." if self._classic_selected()
                           else "Published .img with its .img.sig, or a complete native bundle.")
            if self._stock_model_selected():
                title = f"Choose the signed {self._stock_model_label()} development image and stock inputs"
                description = "Signed model .img or .img.gz."
                if self.state.board_key == AMLOGIC_NOPIC_STOCK_MODEL:
                    key_description = "Independently trusted RSA FIT public key PEM."
                    model_fields = (
                        ("model_dir", "path", True, "Signed management bundle directory."),
                        ("model_public_key", "path", True, "Independently trusted Ed25519 management public key PEM."),
                    )
                else:
                    key_description = "Independently trusted development public key PEM."
                    model_fields = (("profile_evidence", "path", False, "Required for NoPIC. Leave empty for BHB42621 PIC."),)
                requirements = (
                    ("stock_evidence", "path", True, "Saved controller and hashboard observations JSON."),
                    ("stock_bmu", "path", True, "Original Bitmain S19j Pro stock BMU."),
                    ("trusted_key", "path", True, key_description),
                    ("raw_sha256", "str", True, "Independently recorded SHA-256 of the raw model image."),
                    *model_fields,
                    ("model_output", "path", False, "New local .img path. Leave empty to verify only."),
                )
                additional_fields = tuple(
                    ArgSpec(field, kind, required=required, description=help_text,
                            default=self.state.payload.get(field, ""))
                    for field, kind, required, help_text in requirements
                )
            elif self._classic_selected():
                additional_fields = (
                    ArgSpec("stock_evidence", "path", default=self.state.payload.get("stock_evidence", ""),
                            description="Saved controller observations JSON for stock Bitmain preflight."),
                    ArgSpec("stock_bmu", "path", default=self.state.payload.get("stock_bmu", ""),
                            description="Original Bitmain firmware BMU. Enter both stock paths to check them."),
                )
        elif self.step_key == STEP_WRITE and not self.state.write_authorised:
            if self._classic_selected():
                if not self.state.write_skip and not self.state.destination_review_pending:
                    self._choose_classic_destination()
                return
            name, title, initial = "device", "Choose the physical SD device", self.state.write_device
            description = "Find the raw device with dcent sdcard devices --wait-for-card 30."
        else:
            return
        def selected(result):
            if result is None:
                return
            value = str(result.get(name, "")).strip()
            if name == "native_image":
                self.state.payload[name] = value
                for field in additional_fields:
                    self.state.payload[field.name] = (result.get(field.name) or "").strip()
                self.state.native_media.clear()
                self.state.build_result = None
                self.state.build_authorised = False
                self.state.classic_destination = None
                self.state.destination_reviewed = False
                self.state.write_result = None
            else:
                self.state.write_device = value
                self.state.write_result = None
            self._refresh()
        self.app.push_screen(ArgPromptModal(title, (
            ArgSpec(name, "path", required=True, default=initial, description=description),
            *additional_fields,
        ), preserve_optional_defaults=not additional_fields), selected)

    @work(exclusive=True, group="classic-destination")
    async def _choose_classic_destination(self) -> None:
        from ..tools import ArgSpec
        from .arg_prompt import ArgPromptModal

        try:
            cards = await asyncio.to_thread(discover_sdcard_devices, detect_platform())
            if not cards:
                raise ValueError("No writable SD or USB device found. Insert the card and press E again.")
        except (RuntimeError, ValueError) as error:
            self._write_refused(str(error))
            self._refresh()
            return
        if self.step_key != STEP_WRITE or self.state.write_skip or not self.is_current:
            return

        choices = {self._card_label(card): card for card in cards}

        def selected(result):
            if result is not None:
                card = choices[result["card"]]
                self.state.classic_destination = card
                self.state.write_device = card.device
                self.state.write_result = None
                self.state.destination_reviewed = False
                self._refresh()

        self.app.push_screen(ArgPromptModal("Choose the inserted SD card", (
            ArgSpec("card", "choice", required=True, choices=tuple(choices),
                    description="Match the device path, capacity and model to the card you inserted."),
        )), selected)

    @staticmethod
    def _card_label(card: SdcardDevice) -> str:
        return f"{card.device} · {card.size_bytes:,} bytes · {card.transport} · {card.model or 'model unavailable'}"
    # ------------------------------------------------------------------
    # Destructive-step authorisation — canonical ProofLadderConfirm path
    # ------------------------------------------------------------------

    def _write_target(self) -> str:
        """The 'target' of a destructive step.

        This wizard is local-only (build/write/sign), so the only
        operator-supplied identifier that could collide with the
        evidence-gap policy is the write device string. We surface it
        as the ProofLadderConfirm target so the lab unit advisory + the
        modal's own evidence-gap warning line both fire if the operator
        ever types that IP in.
        """
        return (self.state.write_device or "").strip()

    def _classic_write_options(self) -> dict:
        destination = self.state.classic_destination
        if destination is None or destination.device != self._write_target():
            raise ValueError("Choose the inserted SD card with E.")
        media = self.state.native_media
        if not media or media["source_archive"]["path"] != self.state.output_img:
            raise ValueError("Verify the signed Classic release before selecting a destination.")
        return {"expected_sha256": media["image_sha256"],
                "expected_release_archive_sha256": media["source_archive"]["sha256"],
                "expected_device": destination}

    async def _recheck_classic_stock_source(self) -> dict | None:
        stock = await asyncio.to_thread(self._classic_stock_preflight)
        if stock != self.state.native_media.get("stock_preflight"):
            raise ValueError("Stock controller observations or the Bitmain BMU changed since verification. Verify the inputs again.")
        return stock

    def _write_refused(self, message: str) -> None:
        self.state.write_result = ToolResult(
            ok=False, proof_ladder_state="failed", proof_scope="local_artifact_unreadable",
            summary=message, error=message, targets=[],
        )
        self.state.final_result = self.state.write_result

    def _classic_record_text(self) -> str:
        lines = []
        if record := self.state.classic_write_record:
            lines.append(f"SD write record  {escape(str(record))}")
        if error := self.state.classic_write_record_error:
            lines.append(f"[yellow]{escape(error)}[/yellow]")
        return "\n".join(lines)

    @work(exclusive=True, group="classic-destination")
    async def _review_classic_destination(self) -> None:
        self.state.classic_write_preview = None
        self.state.classic_write_record = None
        self.state.classic_write_record_error = None
        try:
            options = self._classic_write_options()
            stock = await self._recheck_classic_stock_source()
            writer = self._write_sdcard_hook or write_sdcard
            preview = await writer(
                img_path=Path(self.state.output_img), device=self._write_target(),
                verify=True, yes=self.state.write_yes, dry_run=True, **options,
            )
            if not preview.success:
                raise ValueError(preview.errors[0] if preview.errors else "The destination review failed.")
            if stock is not None:
                preview.stock_preflight = stock
        except (OSError, ValueError, RuntimeError) as error:
            self._write_refused(str(error))
        else:
            self.state.classic_write_preview = preview.manifest
            self.state.destination_reviewed = True
            self.state.write_result = None
            self._open_confirm_for_step(STEP_WRITE)
        finally:
            self.state.destination_review_pending = False
            self._refresh()

    @property
    def has_evidence_gap_target(self) -> bool:
        return self._write_target() in EVIDENCE_GAP_TARGETS

    def action_authorise(self) -> None:
        """``Y`` — open the canonical :class:`ProofLadderConfirm` modal
        for the current destructive step.

        H1 canonicalisation: instead of flipping a ``*_authorised``
        flag and directly calling the ``@work`` runner, every
        destructive step now pushes the canonical two-phase
        ``ProofLadderConfirm`` modal (per the ``install_wizard.py`` /
        ``bmu_wizard.py`` idiom). The modal owns plan→operator-Y→
        execute and the SAFETY double-execute guard; the wizard only
        chains its existing ``@work`` runner on the modal's positive
        dismiss.

        lab unit gate: when the write device resolves to the 203.0.113.78
        evidence-gap host, an extra explicit Y is required before the
        ProofLadderConfirm even opens (double-Y, mirrors the inline
        ssh_enabler_wizard idiom). The protection is not bypassable.
        """
        step = self.step_key
        # Only Build / (non-skipped) Write / (non-skipped) Sign are
        # destructive steps.
        if step == STEP_BUILD and self._native_image_selected():
            if not self._stock_model_selected() and not self.state.build_authorised:
                self._run_build()
            return
        if step == STEP_BUILD:
            if self.state.build_authorised or self.state.build_result is not None:
                return
        elif step == STEP_WRITE:
            if self.state.write_skip or self.state.write_authorised:
                return
            if self._classic_selected():
                if self.state.destination_review_pending or (self.state.write_result and self.state.write_result.ok):
                    return
                self.state.destination_review_pending = True
                self.state.destination_reviewed = False
                self._review_classic_destination()
                self._refresh()
                return
        elif step == STEP_SIGN:
            if self.state.sign_skip or self.state.sign_authorised:
                return
        else:
            return

        # lab unit evidence-gap host requires double-Y before we even open
        # the canonical confirm modal. Never bypassable.
        if self.has_evidence_gap_target:
            count = self.state.double_y_count + 1
            self.state.double_y_count = count
            if count < 2:
                self._refresh()
                return

        self._open_confirm_for_step(step)
        self._refresh()

    def _open_confirm_for_step(self, step: str) -> None:
        """Synthesise a local ToolSpec for ``step`` and push the
        canonical :class:`ProofLadderConfirm` modal.

        The spec is local — NOT registered in the global registry —
        exactly like ``bmu_wizard._authorise_save``. The modal collects
        the operator's Y/Esc decision; the actual work runs in the
        wizard's existing ``@work`` runner only on a positive dismiss.
        """
        from ..tools import ToolSpec
        from .confirm import ProofLadderConfirm

        approval_details = None
        if step == STEP_BUILD:
            tpl = TEMPLATE_BY_KEY.get(self.state.template_key or "")
            spec = ToolSpec(
                name="sdcard-wizard-build",
                title=f"Build SD .img → {self.state.output_img}",
                risk="destructive",
                requires_target=False,
                supports_bulk=False,
                has_plan_mode=False,
                args=(),
                description=(
                    "Run the SD-image builder script "
                    f"({tpl.label if tpl else self.state.template_key}). "
                    "Local-disk write only — no miner contact."
                ),
                category="firmware",
                applies_to_firmware=(),
            )
        elif step == STEP_WRITE:
            description = (
                "Raw block-device write. The sdcard writer safety gates "
                "(OS-disk refusal + oversized refusal) are enforced."
            )
            if self._classic_selected():
                destination = self.state.classic_destination
                if destination is None or not self.state.destination_reviewed:
                    return
                media = self.state.native_media
                stock = media.get("stock_preflight")
                source = (
                    f"Bitmain stock firmware {escape(stock['selected_inner_bmu']['variant'])} verified.\n"
                    if stock else ""
                )
                approval_details = (
                    f"Classic release {escape(media['version'])}.\n"
                    f"{source}"
                    f"Destination {escape(self._card_label(destination))}.\n"
                    "Existing data on the selected card will be overwritten. "
                    "Toolbox rechecks the release and destination, reads back the full image and saves a local write record."
                )
            spec = ToolSpec(
                name="sdcard-wizard-write",
                title=(
                    f"Write {escape(self.state.output_img)} → "
                    f"{escape(self.state.write_device or '(device)')}"
                ),
                risk="destructive",
                requires_target=False,
                supports_bulk=False,
                has_plan_mode=False,
                args=(),
                description=description,
                category="firmware",
                applies_to_firmware=(),
            )
        else:  # STEP_SIGN
            spec = ToolSpec(
                name="sdcard-wizard-sign",
                title=f"Sign {self.state.output_img} (Ed25519)",
                risk="write",
                requires_target=False,
                supports_bulk=False,
                has_plan_mode=False,
                args=(),
                description=(
                    "Run sign_sd_image.sh — emits a sibling .img.sig "
                    "next to the .img. Local-disk write only."
                ),
                category="firmware",
                applies_to_firmware=(),
            )

        # Surface the write device as the confirm target so the modal's
        # own lab unit evidence-gap warning line fires too (defence in depth).
        target = self._write_target()
        targets = [target] if (step == STEP_WRITE and target) else []
        confirm = (ProofLadderConfirm(spec, targets, {}, approval_details=approval_details)
                   if approval_details is not None else ProofLadderConfirm(spec, targets, {}))

        def _after_confirm(result: Optional[ToolResult]) -> None:
            self._after_step_confirm(step, result)

        try:
            self.app.push_screen(confirm, _after_confirm)
        except Exception:  # noqa: BLE001
            # No App attached (e.g. pure unit test) — leave the step
            # un-authorised so a test can drive the worker directly /
            # inspect state. Never auto-run the destructive worker
            # without the modal having returned a positive dismiss.
            pass

    def _after_step_confirm(
        self, step: str, result: Optional[ToolResult]
    ) -> None:
        """ProofLadderConfirm returned — chain the worker iff authorised.

        ProofLadderConfirm only emits a non-None final result after the
        operator pressed Y (and the execute phase ran). We treat any
        non-None result as "operator authorised continuing". A None
        result means the operator cancelled — do nothing.
        """
        if result is None:
            if step == STEP_WRITE and self._classic_selected():
                self.state.destination_reviewed = False
                self.state.classic_write_preview = None
            self._refresh()
            return
        if step == STEP_BUILD and not self.state.build_authorised:
            self.state.build_authorised = True
            self._run_build()
        elif (
            step == STEP_WRITE
            and not self.state.write_skip
            and not self.state.write_authorised
            and (not self._classic_selected() or (self.state.destination_reviewed and result.ok))
        ):
            self.state.write_authorised = True
            self._run_write()
        elif (
            step == STEP_SIGN
            and not self.state.sign_skip
            and not self.state.sign_authorised
        ):
            self.state.sign_authorised = True
            self._run_sign()
        self._refresh()

    def action_cancel(self) -> None:
        if self._stock_model_selected() and self.state.build_authorised:
            return
        # Past the build step, require a second Esc so a stray keypress
        # doesn't abandon a long-running build/write/sign window.
        if self._step_idx >= STEP_ORDER.index(STEP_BUILD) and not self.state.cancel_pending:
            self.state.cancel_pending = True
            self._refresh()
            return
        self.dismiss(self.state.final_result)

    def _dismiss_final(self) -> None:
        self.dismiss(self.state.final_result)

    def _on_step_entered(self, prev_step: str) -> None:
        # When entering Build, prime the plan text (the actual build runs
        # only after Y).
        if self.step_key == STEP_BUILD:
            self.state.build_plan_text = self._build_plan_text()
            if self._native_image_selected() and self.is_mounted:
                self._run_build()
        if self.step_key == STEP_PAYLOAD and self._native_image_selected() and self.is_mounted:
            if not self.state.payload.get("native_image"):
                self.call_after_refresh(self.action_edit_inputs)
        # When entering Write, default to skip + a sensible device prefix.
        if self.step_key == STEP_WRITE:
            self.state.write_skip = True
            self._write_cursor = 0
            self.state.destination_reviewed = False
        if self.step_key == STEP_SIGN:
            self.state.sign_skip = True
            self._sign_cursor = 0

    # ------------------------------------------------------------------
    # Step-specific helpers
    # ------------------------------------------------------------------

    def _prime_template_for_board(self) -> None:
        board = BOARD_BY_KEY.get(self.state.board_key or "")
        if board is None:
            return
        # Lock to default for VNish-bootbin board.
        if board.template_locked:
            self.state.template_key = board.default_template
            self._template_cursor = 0
            return
        visible = self._visible_template_keys()
        if board.default_template in visible:
            self._template_cursor = visible.index(board.default_template)
            self.state.template_key = board.default_template
        elif visible:
            self._template_cursor = 0
            self.state.template_key = visible[0]

    def _prime_payload_for_board(self) -> None:
        """Pre-fill payload paths from canonical capture dir for am3-bb."""
        board_key = self.state.board_key or ""
        self.state.native_media.clear()
        self.state.classic_destination = None
        self.state.destination_reviewed = False
        self.state.write_result = None
        if self._native_image_selected():
            self.state.payload = {"native_image": ""}
            self.state.output_img = ""
        elif board_key.startswith("am3-bb"):
            base = self._repo_root / AM3_BB_LIVE_ARTIFACT_REL
            self.state.payload = {
                "uimage": str(base / "uImage"),
                "dtb": str(base / "devicetree.dtb"),
                "initramfs": str(base / "uramdisk.image.gz"),
                "bootbin": str(
                    self._repo_root
                    / "projects" / "dcentos" / "output"
                    / "vnish-extracted-artifacts"
                    / "boot.bin-s19jpro-bb-v1.2.6"
                ) if board_key == "am3-bb-s19jpro-vnish-bootbin" else "",
            }
        else:
            self.state.payload = dict(AM3_BB_DEFAULT_PAYLOAD)

    def _visible_template_keys(self) -> tuple[str, ...]:
        board_key = self.state.board_key or ""
        return TEMPLATES_BY_BOARD.get(board_key, ("custom",))

    def _resolve_template_script(self) -> Optional[Path]:
        tpl_key = self.state.template_key or ""
        if tpl_key == "custom":
            return Path(self.state.custom_script) if self.state.custom_script else None
        tpl = TEMPLATE_BY_KEY.get(tpl_key)
        if tpl is None or not tpl.script_relpath:
            return None
        return self._repo_root / tpl.script_relpath

    def _build_command(self) -> list[str]:
        """Compose the subprocess cmd for the build step."""
        script = self._resolve_template_script()
        if script is None:
            return ["bash", "-c", "echo no template script resolved >&2; exit 2"]
        cmd: list[str] = ["bash", str(script)]
        tpl_key = self.state.template_key or ""

        # AM3-BB scripts take --uimage / --dtb / --initramfs / --bootbin.
        if tpl_key in ("am3-bb-default", "am3-bb-vnish-bootbin"):
            uimage = self.state.payload.get("uimage", "")
            dtb = self.state.payload.get("dtb", "")
            initramfs = self.state.payload.get("initramfs", "")
            if uimage:
                cmd += ["--uimage", uimage]
            if dtb:
                cmd += ["--dtb", dtb]
            if initramfs:
                cmd += ["--initramfs", initramfs]
            if tpl_key == "am3-bb-vnish-bootbin":
                bootbin = self.state.payload.get("bootbin", "")
                if bootbin:
                    cmd += ["--bootbin", bootbin]
                # VNish-verbatim label.
                cmd += ["--label", "ANTHILLOS"]
        return cmd

    def _build_plan_text(self) -> str:
        if self._stock_model_selected():
            inputs = self.state.payload
            lines = [f"Model image  {escape(inputs['native_image'])}",
                     f"Bitmain BMU  {escape(inputs['stock_bmu'])}"]
            if output := inputs.get("model_output"):
                lines.append(f"New local image  {escape(output)}")
            return "\n".join(lines)
        if self._classic_selected():
            path = escape(self.state.payload.get("native_image") or "(choose the ZIP)")
            return f"{path}\nToolbox checks the publisher signature and the complete Classic image."
        if self._native_image_selected():
            return (f"Verify the complete {self.state.board_key} image and its manifest:\n"
                    f"  {self.state.payload.get('native_image', '(choose an image)')}\n"
                    "This reads local files and checks the target's generated SD policy. No image is rebuilt.")
        cmd = self._build_command()
        cmd_disp = " ".join(shlex.quote(a) for a in cmd)
        tpl = TEMPLATE_BY_KEY.get(self.state.template_key or "")
        size = tpl.estimated_size_mb if tpl is not None else 128
        return (
            f"Command:\n  {cmd_disp}\n\n"
            f"Estimated .img size: ~{size} MB\n"
            f"Output: {self.state.output_img}\n"
        )

    # ------------------------------------------------------------------
    # Worker tasks — build / write / sign
    # ------------------------------------------------------------------

    @work(exclusive=True)
    async def _run_build(self) -> None:
        if self._native_image_selected():
            self.state.build_authorised = True
            self.state.build_result = None
            self._refresh()
            try:
                media = await asyncio.to_thread(self._validate_native_image)
                self.state.native_media = media
                rows = []
                if self._stock_model_selected():
                    report = media["report"]
                    self.state.output_img = report["image_path"]
                    summary = (f"Verified {self._stock_model_label()} {media['hashboard']} model. "
                               f"Image SHA-256 {report['image_sha256']}.")
                    if report.get("full_output_readback"):
                        summary += " Complete local image readback matched."
                    proof_scope = report["proof_scope"]
                    rows = [media]
                elif self._classic_selected():
                    self.state.output_img = media["source_archive"]["path"]
                    summary = f"Classic release {media['version']} verified. Image SHA-256 {media['image_sha256']}."
                    if media.get("stock_preflight"):
                        summary += " Stock BHB42601 observations and Bitmain firmware verified."
                        rows = [media["stock_preflight"]]
                    proof_scope = media["proof_scope"]
                else:
                    self.state.output_img = media["image_path"]
                    summary = "Exact native image, manifest and SD policy verified."
                    proof_scope = media["proof_scope"]
                result = ToolResult(ok=True, proof_ladder_state="local_artifact_only",
                                    proof_scope=proof_scope, summary=summary, targets=[], rows=rows)
            except Exception as exc:  # noqa: BLE001
                self.state.native_media.clear()
                self.state.output_img = ""
                rows = []
                if self._stock_model_selected() and isinstance(exc, CopyError) and exc.outcome.get("output_created"):
                    rows = [{"image_path": self.state.payload["model_output"],
                             "output_created": True, "full_output_readback": False}]
                result = ToolResult(ok=False, proof_ladder_state="failed", proof_scope="local_artifact_unreadable",
                                    summary=f"Native image validation failed: {exc}", error=str(exc), targets=[], rows=rows)
            finally:
                self.state.build_authorised = False
            self.state.build_result = result
            self.state.final_result = result
            self._refresh()
            return
        def _log(line: str) -> None:
            self.state.build_log.append(line)
            self._refresh()

        cmd = self._build_command()
        runner = self._run_subprocess or _run_subprocess_default
        try:
            rc, stdout, stderr = await runner(
                cmd, cwd=str(self._repo_root), on_log=_log,
            ) if runner is _run_subprocess_default else await runner(cmd)
        except Exception as exc:  # noqa: BLE001
            self.state.build_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary=f"build failed: {exc}",
                error=str(exc),
                targets=[],
            )
            self._refresh()
            return

        ok = rc == 0
        self.state.build_result = ToolResult(
            ok=ok,
            proof_ladder_state="local_artifact_only" if ok else "failed",
            proof_scope="local_artifact_only" if ok else "local_artifact_unreadable",
            summary=(
                f"build exited rc={rc}"
                if ok
                else f"build failed (rc={rc}): {stderr.strip()[:200]}"
            ),
            rows=[],
            raw_output=stdout,
            error=None if ok else stderr,
            targets=[],
        )
        self.state.final_result = self.state.build_result
        self._refresh()

    @work(exclusive=True)
    async def _run_write(self) -> None:
        def _log(line: str) -> None:
            self.state.write_log.append(line)
            self._refresh()

        img_path = Path(self.state.output_img)
        device = self.state.write_device.strip()
        if not device:
            self.state.write_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary="write skipped: device argument is empty",
                error="device argument is empty",
                targets=[],
            )
            self._refresh()
            return

        writer = self._write_sdcard_hook or write_sdcard
        classic = self._classic_selected()
        try:
            native_args = {}
            stock = None
            if classic:
                preview = self.state.classic_write_preview
                if preview is None or not self.state.destination_reviewed or not self.state.write_authorised:
                    raise ValueError("Review the signed release and destination before writing.")
                native_args = self._classic_write_options()
                stock = await self._recheck_classic_stock_source()
                try:
                    self.state.classic_write_record = await asyncio.to_thread(start_write_record, preview)
                except (OSError, RuntimeError) as exc:
                    self.state.classic_write_record_error = f"Could not save the SD write plan. {exc}"
            elif self._native_image_selected():
                # Recheck both target policy and current image immediately before
                # the writer, and bind its byte digest to the operator's selection.
                selected = self.state.native_media.get("image_sha256")
                media = await asyncio.to_thread(self._validate_native_image)
                if not selected or media["image_sha256"] != selected or Path(media["image_path"]) != img_path:
                    raise ValueError("native image selection changed after validation")
                native_args = {"expected_sha256": selected}
            res = await writer(  # type: ignore[misc]
                img_path=img_path,
                device=device,
                verify=True if self._native_image_selected() else self.state.write_verify,
                yes=self.state.write_yes,
                platform="auto",
                **native_args,
            )
            if stock is not None:
                res.stock_preflight = stock
            if classic and self.state.classic_write_record is not None:
                try:
                    await asyncio.to_thread(finish_write_record, self.state.classic_write_record, res.manifest)
                except OSError as exc:
                    self.state.classic_write_record_error = f"Could not save the SD write result. {exc}"
        except Exception as exc:  # noqa: BLE001
            if classic:
                self._write_refused(str(exc))
                self._refresh()
                return
            self.state.write_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary=f"write crashed: {exc}",
                error=str(exc),
                targets=[],
            )
            self._refresh()
            return
        finally:
            if classic:
                self.state.classic_write_preview = None
                self.state.destination_reviewed = False
                self.state.write_authorised = False

        verified = full_image_readback_verified(res)
        ok = bool(getattr(res, "success", False)) and (not classic or verified)
        bytes_written = int(getattr(res, "bytes_written", 0))
        sha_match = getattr(res, "sha256_match", None)
        if ok and sha_match is True:
            proof = (
                "block_device_write_and_full_image_readback"
                if verified
                else "block_device_write_and_readback_sample"
            )
        elif ok:
            proof = "block_device_write_no_verify"
        else:
            proof = "local_artifact_unreadable"
        err_list = list(getattr(res, "errors", []) or [])
        if classic and not ok and not err_list:
            err_list.append("The complete Classic image readback was not verified.")
        self.state.write_result = ToolResult(
            ok=ok,
            proof_ladder_state="completed" if ok else "failed",
            proof_scope=proof,
            summary=(
                f"wrote {bytes_written:,} bytes to {device}"
                if ok
                else f"write failed: {'; '.join(err_list)[:200]}"
            ),
            rows=[res.manifest] if classic else [],
            raw_output="\n".join(self.state.write_log),
            error=None if ok else "; ".join(err_list),
            targets=[],
        )
        self.state.final_result = self.state.write_result
        self._refresh()

    @work(exclusive=True)
    async def _run_sign(self) -> None:
        if self._native_image_selected():
            self.state.sign_skip = True
            return
        def _log(line: str) -> None:
            self.state.sign_log.append(line)
            self._refresh()

        sign_script = (
            self._repo_root / "projects" / "dcentos" / "scripts" / "sign_sd_image.sh"
        )
        if not sign_script.exists():
            self.state.sign_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary=f"sign script not found: {sign_script}",
                error=f"missing: {sign_script}",
                targets=[],
            )
            self._refresh()
            return

        cmd = ["bash", str(sign_script), self.state.output_img]
        if self.state.sign_key_path:
            cmd += ["--key", self.state.sign_key_path]

        runner = self._run_subprocess or _run_subprocess_default
        try:
            rc, stdout, stderr = await runner(
                cmd, cwd=str(self._repo_root), on_log=_log,
            ) if runner is _run_subprocess_default else await runner(cmd)
        except Exception as exc:  # noqa: BLE001
            self.state.sign_result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary=f"sign failed: {exc}",
                error=str(exc),
                targets=[],
            )
            self._refresh()
            return

        ok = rc == 0
        self.state.sign_result = ToolResult(
            ok=ok,
            proof_ladder_state="completed" if ok else "failed",
            proof_scope="local_artifact_only" if ok else "local_artifact_unreadable",
            summary=(
                f"signed {self.state.output_img}"
                if ok
                else f"sign failed (rc={rc}): {stderr.strip()[:200]}"
            ),
            rows=[],
            raw_output=stdout,
            error=None if ok else stderr,
            targets=[],
        )
        self.state.final_result = self.state.sign_result
        self._refresh()

    # ------------------------------------------------------------------
    # Test helpers — expose internal state for the Pilot tests
    # ------------------------------------------------------------------

    def set_step_for_test(self, key: str) -> None:
        self._step_idx = STEP_ORDER.index(key)
        self._refresh()


# ---------------------------------------------------------------------------
# Body renderers
# ---------------------------------------------------------------------------


def _render_board_step(wiz: SdCardWizard) -> str:
    lines: list[str] = ["[bold]Step 1: pick the target board[/bold]\n"]
    for i, board in enumerate(BOARDS):
        marker = "[bold cyan]●[/bold cyan]" if i == wiz._board_cursor else "○"
        label = board.label
        lines.append(f"  {marker} {label}")
        lines.append(f"      [dim]{board.description}[/dim]")
    return "\n".join(lines)


def _render_template_step(wiz: SdCardWizard) -> str:
    board = BOARD_BY_KEY.get(wiz.state.board_key or "")
    if board is None:
        return "[red]no board selected — go back to Step 1[/red]"
    lines: list[str] = [
        f"[bold]Step 2: template for {board.label}[/bold]\n",
    ]
    if board.template_locked:
        tpl = TEMPLATE_BY_KEY.get(board.default_template)
        lines.append(
            "[yellow]Template auto-locked to "
            f"{tpl.label if tpl else board.default_template}[/yellow]"
        )
        if board.key == "am3-bb-s19jpro-vnish-bootbin":
            lines.append(
                "[dim]VNish boot.bin board uses the verbatim VNish flow — "
                "no other template is valid here.[/dim]"
            )
        return "\n".join(lines)
    visible = wiz._visible_template_keys()
    for i, key in enumerate(visible):
        marker = "[bold cyan]●[/bold cyan]" if i == wiz._template_cursor else "○"
        tpl = TEMPLATE_BY_KEY.get(key)
        label = tpl.label if tpl else key
        lines.append(f"  {marker} {label}")
        if tpl and tpl.script_relpath:
            lines.append(f"      [dim]{tpl.script_relpath}[/dim]")
    return "\n".join(lines)


def _render_payload_step(wiz: SdCardWizard) -> str:
    lines: list[str] = ["[bold]Step 3: payload artifacts[/bold]\n"]
    board_key = wiz.state.board_key or ""
    if wiz._stock_model_selected():
        inputs = wiz.state.payload
        fields = (
            ("Model image", "native_image"), ("Controller observations", "stock_evidence"),
            ("Bitmain BMU", "stock_bmu"), ("Trusted public key", "trusted_key"),
            ("Raw image SHA-256", "raw_sha256"), ("NoPIC profile evidence", "profile_evidence"),
            ("Management bundle", "model_dir"), ("Management public key", "model_public_key"),
        )
        lines.extend(f"  {label}  {escape(inputs[key])}" for label, key in fields if inputs.get(key))
        if output := inputs.get("model_output"):
            lines.append(f"\nEnter verifies the model and creates {escape(output)}.")
        else:
            lines.append("\nEnter verifies the signed development image.")
        lines.append("Scope: development model verification and local file preparation.")
        return "\n".join(lines)
    if wiz._classic_selected():
        payload = wiz.state.payload
        path = escape(payload.get("native_image") or "(choose the ZIP)")
        evidence = escape(payload.get("stock_evidence") or "(optional)")
        bmu = escape(payload.get("stock_bmu") or "(optional)")
        return (
            f"[bold]Signed Classic release ZIP[/bold]\n{path}\n\n"
            f"[bold]Saved controller observations[/bold]\n{evidence}\n\n"
            f"[bold]Original Bitmain firmware BMU[/bold]\n{bmu}\n\n"
            "For stock preflight, supply both stock files. Enter verifies the selected files."
        )
    if wiz._native_image_selected():
        return ("[bold]Step 3: select the complete native beta image[/bold]\n\n"
                f"Target: {board_key}\nImage or directory: {wiz.state.payload.get('native_image') or '(not selected)'}\n\n"
                "Press E to enter the published .img path or the path to a complete native bundle. "
                "Keep the .img.sig beside a published image or keep the bundle's files together.\n"
                "Enter validates the whole image and exact model before the write step.")
    if board_key.startswith("am3-bb"):
        lines.append("[dim]Defaults pulled from the live lab unit capture dir.[/dim]\n")
    pl = wiz.state.payload
    for label, key in (
        ("kernel uImage", "uimage"),
        ("device tree (DTB)", "dtb"),
        ("initramfs", "initramfs"),
        ("boot.bin (VNish only)", "bootbin"),
    ):
        val = pl.get(key, "")
        if key == "bootbin" and board_key != "am3-bb-s19jpro-vnish-bootbin":
            continue
        if val:
            lines.append(f"  [cyan]{label}[/cyan]: {val}")
        else:
            lines.append(f"  [yellow]{label}[/yellow]: (using builder default)")
    lines.append(
        "\n[dim]Press Enter to use the defaults. The full builder script "
        "honors the same CLI flags; advanced overrides can be added in "
        "a follow-up pass.[/dim]"
    )
    return "\n".join(lines)


def _render_build_step(wiz: SdCardWizard) -> str:
    if wiz._stock_model_selected():
        title = f"Verify {wiz._stock_model_label()} development model"
    elif wiz._native_image_selected():
        title = "validate native image"
    else:
        title = "build .img"
    lines = [f"[bold]Step 4: {title}[/bold]\n"]
    lines.append(wiz.state.build_plan_text or wiz._build_plan_text())
    if wiz.state.build_log:
        lines.append("\n[dim]Build log (last 20 lines):[/dim]")
        for ln in wiz.state.build_log[-20:]:
            lines.append(f"  {ln}")
    if wiz.state.build_result is not None:
        r = wiz.state.build_result
        color = "green" if r.ok else "red"
        lines.append(
            f"\n[bold {color}]{r.proof_ladder_state}[/bold {color}] · {escape(r.summary)}"
        )
        if wiz._stock_model_selected():
            if r.ok:
                lines.append("Physical stock boot and installation qualification remain pending.")
            elif r.rows and r.rows[0].get("output_created"):
                lines.append("The output file exists and its readback is unverified. Choose a new path to retry.")
    return "\n".join(lines)


def _render_write_step(wiz: SdCardWizard) -> str:
    lines: list[str] = ["[bold]Step 5: optional write to physical SD[/bold]\n"]
    skip_marker = "[bold cyan]●[/bold cyan]" if wiz._write_cursor == 0 else "○"
    write_marker = "[bold cyan]●[/bold cyan]" if wiz._write_cursor == 1 else "○"
    skip_label = "Finish after verification" if wiz._classic_selected() else "Skip (continue with .img only)"
    lines.append(f"  {skip_marker} {skip_label}")
    lines.append(f"  {write_marker} Write to device")
    if wiz._write_cursor == 1:
        if wiz._classic_selected():
            card = wiz.state.classic_destination
            detail = wiz._card_label(card) if card else "Insert your SD card and press E."
            lines.append(f"\n{escape(detail)}")
            lines.append("The writer verifies every image byte after writing the card.")
        else:
            lines.append(
                f"\n[bold]Device:[/bold] {wiz.state.write_device or '(not set — type in)'}"
            )
            lines.append(
                f"[bold]Image:[/bold] {wiz.state.output_img}"
            )
            lines.append(
                f"[bold]Verify (full-image SHA256 readback):[/bold] {wiz.state.write_verify}"
            )
            lines.append(
                f"[bold]Allow >256 GB device:[/bold] {wiz.state.write_yes}"
            )
            lines.append(
                "\n[red]OS-disk writes are refused outright. >256 GB devices "
                "require --yes (the writer's safety gates are not relaxed by "
                "this wizard).[/red]"
            )
    if wiz.state.write_log:
        lines.append("\n[dim]Write log (last 20 lines):[/dim]")
        for ln in wiz.state.write_log[-20:]:
            lines.append(f"  {ln}")
    if wiz.state.write_result is not None:
        r = wiz.state.write_result
        color = "green" if r.ok else "red"
        lines.append(
            f"\n[bold {color}]{r.proof_ladder_state}[/bold {color}] · {escape(r.summary)}"
        )
        if wiz._classic_selected() and (record_text := wiz._classic_record_text()):
            lines.append(record_text)
    return "\n".join(lines)


def _render_sign_step(wiz: SdCardWizard) -> str:
    if wiz._classic_selected():
        if wiz.state.write_skip:
            checked = "Release and stock inputs verified" if wiz.state.native_media.get("stock_preflight") else "Release verified"
            return f"[bold]{checked}[/bold]\n\nTo prepare the SD card, return to the Write step."
        lines = ["[bold]Classic SD image written and read back[/bold]"]
        if record_text := wiz._classic_record_text():
            lines.append(record_text)
        lines.append(
            "Use the exact resident loader's recovery/update SD entry. "
            "Consult the Classic recovery-entry guide for the entry contract.\n\n"
            "Physical boot and stock rollback qualification remain pending."
        )
        return "\n\n".join(lines)
    if wiz._native_image_selected():
        from ...core.install_ux import sd_card_instructions
        return "[bold]Finish: boot and configure your miner[/bold]\n\n" + "\n\n".join(sd_card_instructions(wiz.state.board_key or ""))
    lines: list[str] = ["[bold]Step 6: optional sign with Ed25519[/bold]\n"]
    skip_marker = "[bold cyan]●[/bold cyan]" if wiz._sign_cursor == 0 else "○"
    sign_marker = "[bold cyan]●[/bold cyan]" if wiz._sign_cursor == 1 else "○"
    lines.append(f"  {skip_marker} Skip")
    lines.append(f"  {sign_marker} Sign with Ed25519 (sign_sd_image.sh)")
    if wiz._sign_cursor == 1:
        key_disp = wiz.state.sign_key_path or "$DCENT_RELEASE_SIGNING_KEY"
        lines.append(f"\n[bold]Key:[/bold] {key_disp}")
        lines.append(f"[bold]Image:[/bold] {wiz.state.output_img}")
        lines.append(
            "\n[dim]Emits a sibling <name>.img.sig next to the .img.[/dim]"
        )
    if wiz.state.sign_log:
        lines.append("\n[dim]Sign log (last 20 lines):[/dim]")
        for ln in wiz.state.sign_log[-20:]:
            lines.append(f"  {ln}")
    if wiz.state.sign_result is not None:
        r = wiz.state.sign_result
        color = "green" if r.ok else "red"
        lines.append(
            f"\n[bold {color}]{r.proof_ladder_state}[/bold {color}] · {r.summary}"
        )
    return "\n".join(lines)


_BODY_RENDERERS: dict[str, Callable[["SdCardWizard"], str]] = {
    STEP_BOARD: _render_board_step,
    STEP_TEMPLATE: _render_template_step,
    STEP_PAYLOAD: _render_payload_step,
    STEP_BUILD: _render_build_step,
    STEP_WRITE: _render_write_step,
    STEP_SIGN: _render_sign_step,
}


# ---------------------------------------------------------------------------
# Repo-root discovery
# ---------------------------------------------------------------------------


def _discover_repo_root() -> Path:
    """Walk up from this file until we find a sibling ``projects`` dir.

    The wizard needs the repo root to resolve dcentos/scripts/...
    paths. Falls back to the current working directory.
    """
    here = Path(__file__).resolve()
    for cand in (here.parent, *here.parents):
        if (cand / "projects" / "dcentos" / "scripts").is_dir():
            return cand
    return Path.cwd()


__all__ = [
    "SdCardWizard",
    "WizardState",
    "EVIDENCE_GAP_TARGETS",
    "BoardSpec",
    "TemplateSpec",
    "BOARDS",
    "BOARD_BY_KEY",
    "TEMPLATES",
    "TEMPLATE_BY_KEY",
    "TEMPLATES_BY_BOARD",
    "STEP_ORDER",
    "STEP_BOARD",
    "STEP_TEMPLATE",
    "STEP_PAYLOAD",
    "STEP_BUILD",
    "STEP_WRITE",
    "STEP_SIGN",
]
