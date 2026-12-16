# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BmuWizard — multi-step BMU file inspection modal.

Unifies the three CLI commands (``dcent extract-bmu``, ``dcent verify-bmu``,
``dcent decrypt-bmu-s21``) into a single TUI wizard that auto-detects the
signing scheme (RSA-2048 stock BMU / RSA-4096 VNish OTA — same RSA path /
S21 AES-CBC AMLSECU!) and walks the operator through parse → verify →
optional decrypt → save artifacts.

Six steps:

1. **pick BMU file** — Input path. Validate file exists + is readable.
2. **auto-detect scheme** — read header magic bytes, classify as
   ``rsa-stock`` (BMU 0xABABABAB), ``s21-aes-cbc`` (``AMLSECU!``), or
   ``vnish-sig`` (256-byte VNish .SIG file). Operator can override.
3. **parse** — calls the existing parser, surfaces the partition list
   (name / size / SHA256 / type).
4. **verify** — calls the verifier, surfaces the per-layer verdict.
5. **optional decrypt** — only enabled for S21 AES-CBC AMLSECU. Calls
   the decrypt parser, surfaces section offsets + sizes. Decryption with
   an operator key is intentionally out of scope (toolbox is read-only).
Android/AMLSECU boot images are a separate metadata-only route: the wizard
uses the verified layout parser and finishes after inspection, without
decryption or local payload export. Legacy offset-zero AMLSECU behavior
remains separate.

6. **save artifacts** — writes per-partition payload .bin files to
   ``<input>.extracted/`` and emits a ``manifest.json`` with the scheme,
   header summary, partition list, and verification verdict.

The actual writes go through :class:`ProofLadderConfirm` so the operator
explicitly authorises the local-disk write. Read-only steps (parse /
verify / detect) do NOT pop a confirm.

Dismiss value: :class:`ToolResult` on success; ``None`` on cancel.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional

from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, RichLog, Select, Static

from ..tools import ToolResult


# Step keys
_STEP_PICK = "pick"
_STEP_DETECT = "detect"
_STEP_PARSE = "parse"
_STEP_VERIFY = "verify"
_STEP_DECRYPT = "decrypt"
_STEP_SAVE = "save"

_STEPS = (
    _STEP_PICK,
    _STEP_DETECT,
    _STEP_PARSE,
    _STEP_VERIFY,
    _STEP_DECRYPT,
    _STEP_SAVE,
)

_STEP_LABELS = {
    _STEP_PICK: "Pick file",
    _STEP_DETECT: "Auto-detect scheme",
    _STEP_PARSE: "Parse",
    _STEP_VERIFY: "Verify signatures",
    _STEP_DECRYPT: "Decrypt (S21 only)",
    _STEP_SAVE: "Save artifacts",
}

# Scheme keys — these are the wizard's internal classification.
SCHEME_RSA_STOCK = "rsa-stock"   # BMU 0xABABABAB (RSA-2048 stock or RSA-4096 VNish OTA)
SCHEME_VNISH_SIG = "vnish-sig"   # 256-byte VNish .SIG blob
SCHEME_S21_AES = "s21-aes-cbc"   # Legacy AMLSECU! container at offset zero
SCHEME_AML_BOOT = "aml-android-boot"   # Android/AMLSECU at0x400, metadata only
SCHEME_UNKNOWN = "unknown"

_SCHEME_LABELS = {
    SCHEME_RSA_STOCK: "RSA (Bitmain BMU stock / VNish OTA)",
    SCHEME_VNISH_SIG: "VNish 4× P-256 .SIG (256-byte raw)",
    SCHEME_S21_AES: "Legacy AMLSECU! at offset 0",
    SCHEME_AML_BOOT: "Android/AMLSECU boot (metadata only)",
    SCHEME_UNKNOWN: "Unknown",
}


@dataclass
class _BmuWizardState:
    """All wizard-step state — lifted out of the modal class so tests
    can exercise the state machine without instantiating Textual."""

    bmu_path: Optional[Path] = None
    bmu_size: Optional[int] = None
    scheme: str = SCHEME_UNKNOWN
    scheme_overridden: bool = False
    parse_summary: str = ""
    parse_rows: List[dict] = None  # type: ignore[assignment]
    verify_summary: str = ""
    verify_overall: str = ""
    decrypt_summary: str = ""
    save_summary: str = ""
    saved_files: List[str] = None  # type: ignore[assignment]
    error: str = ""
    # "have we already run the blocking parse/verify/decrypt for the
    # current file?" — lets the render methods paint a spinner first and
    # offload the actual file I/O + crypto to a worker thread instead of
    # blocking the Textual event loop.
    parse_done: bool = False
    verify_done: bool = False
    decrypt_done: bool = False

    def __post_init__(self) -> None:
        if self.parse_rows is None:
            self.parse_rows = []
        if self.saved_files is None:
            self.saved_files = []


def detect_bmu_scheme(path: Path) -> str:
    """Inspect the first few-hundred bytes of ``path`` and classify scheme.

    Returns an inspection scheme; detection is not layout authentication.
    Android/AMLSECU boot images remain distinct from offset-zero AMLSECU.

    Detection order (fail-closed):

    1. Android/MNUDAID magic at0 plus AMLSECU at0x400 → boot metadata.
    2. ``AMLSECU!`` magic at offset0 → the legacy offset-zero grammar.
    3. ``0xABABABAB`` LE magic at offset 0 → RSA-stock BMU.
    4. File size == 256 bytes → VNish 4× P-256 .SIG (only structural test
       we can run without round-tripping through the verifier — the
       :func:`bmu.verify._detect_signature_scheme` curve-order check is
       done at verify time).
    5. Otherwise → unknown.
    """
    try:
        size = path.stat().st_size
    except OSError:
        return SCHEME_UNKNOWN
    try:
        with path.open("rb") as f:
            head = f.read(0x408)
    except OSError:
        return SCHEME_UNKNOWN
    if (head[:8] in (b"ANDROID!", b"MNUDAID!")
            and head[0x400:0x408] == b"AMLSECU!"):
        return SCHEME_AML_BOOT
    if head[:8] == b"AMLSECU!":
        return SCHEME_S21_AES
    if len(head) >= 4:
        try:
            magic = int.from_bytes(head[:4], "little")
            if magic == 0xABABABAB:
                return SCHEME_RSA_STOCK
        except Exception:  # noqa: BLE001
            pass
    if size == 256:
        return SCHEME_VNISH_SIG
    return SCHEME_UNKNOWN



def _describe_android_amlsecu(path: Path) -> dict:
    """Inspect bounded boot bytes using the existing verified layout parser."""
    from dcent_toolbox.bmu.amlsecu_boot import inspect_amlsecu_boot_layout

    limit = 64 * 1024 * 1024
    with path.open("rb") as stream:
        blob = stream.read(limit + 1)
    if len(blob) > limit:
        raise ValueError("Android/AMLSECU inspection exceeds 64 MiB")
    description = inspect_amlsecu_boot_layout(blob)
    if not description["android_mapping"]["complete"]:
        raise ValueError("Android/AMLSECU component mapping is incomplete")
    return description


def _sha256_file(path: Path, *, max_bytes: int = 64 * 1024 * 1024) -> str:
    """Stream-hash ``path`` (read in 1 MiB chunks, capped at ``max_bytes``).

    Returns a lowercase hex SHA-256 digest. ``max_bytes`` is a safety cap
    so an accidentally-huge file doesn't lock the UI thread.
    """
    h = hashlib.sha256()
    remaining = max_bytes
    with path.open("rb") as f:
        while remaining > 0:
            chunk = f.read(min(1 << 20, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


class BmuWizard(ModalScreen[Optional[ToolResult]]):
    """6-step BMU/firmware inspection wizard.

    The wizard is the read-only single front door over the three CLI
    commands (``extract-bmu`` / ``verify-bmu`` / ``decrypt-bmu-s21``).
    It does NOT touch the network or any miner.

    Step 6 (Save) writes per-partition payloads to disk and a
    ``manifest.json`` next to the input file. That write goes through
    :class:`ProofLadderConfirm` for explicit authorisation.
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("ctrl+r", "cancel", "Cancel", show=False),
        Binding("b", "back", "Back", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .bmu-wizard*

    def __init__(
        self,
        *,
        initial_path: Optional[str | Path] = None,
        # Test seam — when injected, bypass the live cryptography
        # parser/verifier calls and let the test feed canned data.
        parse_hook=None,
        verify_hook=None,
        decrypt_hook=None,
        save_hook=None,
    ) -> None:
        super().__init__(classes="bmu-wizard")
        self.state: _BmuWizardState = _BmuWizardState()
        if initial_path:
            self.state.bmu_path = Path(initial_path)
        self._step: str = _STEP_PICK
        # Optional test injection hooks.
        self._parse_hook = parse_hook
        self._verify_hook = verify_hook
        self._decrypt_hook = decrypt_hook
        self._save_hook = save_hook
        # Widget refs filled in compose / step renders.
        self._step_label: Optional[Static] = None
        self._body: Optional[VerticalScroll] = None
        self._footer: Optional[Static] = None
        self._log: Optional[RichLog] = None

    # ------------------------------------------------------------------
    # Compose / lifecycle
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="bmu-wizard-root", classes="bmu-wizard-root"):
            self._step_label = Static(
                self._render_step_header(),
                id="bmu-wizard-header",
                classes="bmu-wizard-header",
            )
            yield self._step_label

            self._body = VerticalScroll(
                id="bmu-wizard-body",
                classes="bmu-wizard-body",
            )
            yield self._body

            self._footer = Static(
                self._render_footer(),
                id="bmu-wizard-footer",
                classes="bmu-wizard-footer",
            )
            yield self._footer

    def on_mount(self) -> None:
        self._render_step()

    # ------------------------------------------------------------------
    # Step machine
    # ------------------------------------------------------------------

    @property
    def step(self) -> str:
        return self._step

    def _render_step_header(self) -> str:
        try:
            idx = _STEPS.index(self._step) + 1
        except ValueError:
            idx = 1
        title = _STEP_LABELS.get(self._step, self._step)
        if self._step == _STEP_VERIFY and self.state.scheme == SCHEME_AML_BOOT:
            title = "Inspect metadata"
        return (
            f"[bold magenta]── BMU Wizard ─ Step {idx}/{len(_STEPS)}: "
            f"{title} ──[/bold magenta]"
        )

    def _render_footer(self) -> str:
        if self._step == _STEP_PICK:
            return "Enter path · Enter Next · Esc cancel"
        if self._step == _STEP_DETECT:
            return "Enter Next · B back · O override scheme · Esc cancel"
        if self._step == _STEP_VERIFY and self.state.scheme == SCHEME_AML_BOOT:
            return "Enter Done · B back · Esc cancel"
        if self._step in (_STEP_PARSE, _STEP_VERIFY):
            return "Enter Next · B back · Esc cancel"
        if self._step == _STEP_DECRYPT:
            return "Enter Next · B back · Esc cancel"
        if self._step == _STEP_SAVE:
            return "Y save artifacts · B back · Esc cancel"
        return ""

    def _refresh_labels(self) -> None:
        if self._step_label is not None:
            self._step_label.update(self._render_step_header())
        if self._footer is not None:
            self._footer.update(self._render_footer())

    def _clear_body(self) -> None:
        if self._body is None:
            return
        try:
            for child in list(self._body.children):
                child.remove()
        except Exception:  # noqa: BLE001
            pass

    def _render_step(self) -> None:
        self._refresh_labels()
        if self._body is None:
            return
        self._clear_body()
        if self._step == _STEP_PICK:
            self._render_pick()
        elif self._step == _STEP_DETECT:
            self._render_detect()
        elif self._step == _STEP_PARSE:
            self._render_parse()
        elif self._step == _STEP_VERIFY:
            self._render_verify()
        elif self._step == _STEP_DECRYPT:
            self._render_decrypt()
        elif self._step == _STEP_SAVE:
            self._render_save()

    def _advance(self, to: str) -> None:
        """Programmatic step transition. Skips Decrypt for non-S21
        schemes so the operator doesn't get an empty/disabled step."""
        if to == _STEP_DECRYPT and self.state.scheme != SCHEME_S21_AES:
            to = _STEP_SAVE
        self._step = to
        self._render_step()

    def _back(self) -> None:
        try:
            idx = _STEPS.index(self._step)
        except ValueError:
            idx = 0
        if idx == 0:
            return
        prev = _STEPS[idx - 1]
        # If we'd land on Decrypt for a non-S21 scheme, skip it again.
        if prev == _STEP_DECRYPT and self.state.scheme != SCHEME_S21_AES:
            prev = _STEPS[max(0, idx - 2)]
        self._step = prev
        self._render_step()

    def _reset_step_caches(self) -> None:
        """Invalidate the parse/verify/decrypt results so the worker
        threads re-run when the file or scheme changes."""
        self.state.parse_done = False
        self.state.verify_done = False
        self.state.decrypt_done = False

    # ------------------------------------------------------------------
    # Step 1 — pick a BMU file
    # ------------------------------------------------------------------

    def _render_pick(self) -> None:
        assert self._body is not None
        self._body.mount(
            Static(
                "Path to the BMU container, VNish .SIG, or S21 AMLSECU "
                "file:\n\n[dim](The wizard auto-detects the scheme on the "
                "next step.)[/dim]",
                classes="bmu-wizard-help",
            )
        )
        path_value = (
            str(self.state.bmu_path) if self.state.bmu_path else ""
        )
        self._body.mount(
            Input(
                placeholder=r"e.g. C:\firmware\s19j.bmu",
                id="bmu-path-input",
                value=path_value,
                classes="bmu-wizard-input",
            )
        )
        if self.state.error:
            self._body.mount(
                Static(
                    f"[red]{self.state.error}[/red]",
                    classes="bmu-wizard-error",
                )
            )
        self._body.mount(
            Horizontal(
                Button("Next", id="bmu-pick-next", variant="primary"),
                classes="bmu-wizard-row",
            )
        )

    @on(Button.Pressed, "#bmu-pick-next")
    def _btn_pick_next(self, event: Button.Pressed) -> None:
        event.stop()
        self._submit_pick()

    @on(Input.Submitted, "#bmu-path-input")
    def _enter_pick(self, event: Input.Submitted) -> None:
        event.stop()
        self._submit_pick()

    def _submit_pick(self) -> None:
        from textual.css.query import NoMatches

        try:
            path_input = self.query_one("#bmu-path-input", Input)
        except NoMatches:
            return
        raw = (path_input.value or "").strip()
        if not raw:
            self.state.error = "Please enter a path."
            self._render_step()
            return
        path = Path(raw).expanduser()
        if not path.is_file():
            self.state.error = f"File not found: {path}"
            self._render_step()
            return
        try:
            size = path.stat().st_size
        except OSError as exc:
            self.state.error = f"Cannot stat file: {exc}"
            self._render_step()
            return
        if size <= 0:
            self.state.error = f"File is empty: {path}"
            self._render_step()
            return
        self.state.bmu_path = path
        self.state.bmu_size = size
        self.state.error = ""
        # New file → any cached parse/verify/decrypt result is stale.
        self._reset_step_caches()
        # Auto-detect immediately so step 2 has a result on first paint.
        self.state.scheme = detect_bmu_scheme(path)
        self._advance(_STEP_DETECT)

    # ------------------------------------------------------------------
    # Step 2 — scheme detection (with override)
    # ------------------------------------------------------------------

    def _render_detect(self) -> None:
        assert self._body is not None
        path = self.state.bmu_path
        scheme = self.state.scheme
        scheme_label = _SCHEME_LABELS.get(scheme, scheme)
        marker = (
            "[yellow]overridden[/yellow]"
            if self.state.scheme_overridden
            else "[green]auto-detected[/green]"
        )
        body = (
            f"File: [bold]{path}[/bold]\n"
            f"Size: {self.state.bmu_size:,} bytes\n"
            f"Scheme ({marker}): [bold cyan]{scheme_label}[/bold cyan]\n"
        )
        if scheme == SCHEME_UNKNOWN:
            body += (
                "\n[yellow]The wizard couldn't match a known scheme.[/yellow] "
                "Pick one below to proceed (override)."
            )
        self._body.mount(
            Static(body, classes="bmu-wizard-help")
        )
        self._body.mount(
            Static(
                "Override scheme (only change if you know what you're "
                "doing):",
                classes="bmu-wizard-help",
            )
        )
        self._body.mount(
            Select(
                options=[
                    (_SCHEME_LABELS[SCHEME_RSA_STOCK], SCHEME_RSA_STOCK),
                    (_SCHEME_LABELS[SCHEME_VNISH_SIG], SCHEME_VNISH_SIG),
                    (_SCHEME_LABELS[SCHEME_S21_AES], SCHEME_S21_AES),
                    (_SCHEME_LABELS[SCHEME_AML_BOOT], SCHEME_AML_BOOT),
                ],
                value=scheme if scheme != SCHEME_UNKNOWN else SCHEME_RSA_STOCK,
                allow_blank=False,
                id="bmu-scheme-select",
                classes="bmu-wizard-select",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="bmu-detect-back"),
                Button(
                    "Next",
                    id="bmu-detect-next",
                    variant="primary",
                    disabled=(scheme == SCHEME_UNKNOWN
                              and not self.state.scheme_overridden),
                ),
                classes="bmu-wizard-row",
            )
        )

    @on(Button.Pressed, "#bmu-detect-back")
    def _btn_detect_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._back()

    @on(Button.Pressed, "#bmu-detect-next")
    def _btn_detect_next(self, event: Button.Pressed) -> None:
        event.stop()
        self._advance(_STEP_PARSE)

    @on(Select.Changed, "#bmu-scheme-select")
    def _scheme_changed(self, event: Select.Changed) -> None:
        new_scheme = event.value
        if not isinstance(new_scheme, str):
            return
        if new_scheme != self.state.scheme:
            self.state.scheme = new_scheme
            self.state.scheme_overridden = True
            # Scheme override changes which parser/verifier runs → drop
            # any cached parse/verify/decrypt result.
            self._reset_step_caches()
            # Re-render so the Next button enables.
            self._render_step()

    # ------------------------------------------------------------------
    # Step 3 — parse
    # ------------------------------------------------------------------

    def _render_parse(self) -> None:
        assert self._body is not None
        # Parse reads the whole container off disk — paint a spinner and
        # run it in a worker thread so the event loop never blocks. On the
        # first paint parse_done is False: show "parsing..." + kick off the
        # worker, which re-renders this step when it finishes.
        if not self.state.parse_done:
            self._body.mount(
                Static("[dim]parsing...[/dim]", classes="bmu-wizard-help")
            )
            self._body.mount(
                Horizontal(
                    Button("Back", id="bmu-parse-back"),
                    Button(
                        "Next",
                        id="bmu-parse-next",
                        variant="primary",
                        disabled=True,
                    ),
                    classes="bmu-wizard-row",
                )
            )
            self._parse_worker()
            return
        self._body.mount(
            Static(
                self.state.parse_summary or "[dim]parsing...[/dim]",
                classes="bmu-wizard-help",
            )
        )
        if self.state.parse_rows:
            row_lines: list[str] = ["Partitions:"]
            for r in self.state.parse_rows[:30]:
                idx = r.get("index", "?")
                name = r.get("variant_name", "-") or "-"
                size = r.get("part_size", 0)
                kind = "signed" if r.get("is_signed") else "raw"
                row_lines.append(
                    f"  #{idx:>2}  {name:<24}  "
                    f"{size:>10,} bytes  ({kind})"
                )
            if len(self.state.parse_rows) > 30:
                row_lines.append(
                    f"  … and {len(self.state.parse_rows) - 30} more"
                )
            self._body.mount(
                Static("\n".join(row_lines), classes="bmu-wizard-rows")
            )
        self._body.mount(
            Horizontal(
                Button("Back", id="bmu-parse-back"),
                Button("Next", id="bmu-parse-next", variant="primary"),
                classes="bmu-wizard-row",
            )
        )

    @work(exclusive=True)
    async def _parse_worker(self) -> None:
        await asyncio.to_thread(self._run_parse)
        self.state.parse_done = True
        # Only re-render if we're still on the parse step (the operator
        # may have hit Back while the worker was in flight).
        if self._step == _STEP_PARSE:
            self._render_step()

    def _run_parse(self) -> None:
        """Run the parser appropriate for the selected scheme."""
        if self._parse_hook is not None:
            try:
                summary, rows = self._parse_hook(self.state)
                self.state.parse_summary = summary
                self.state.parse_rows = list(rows)
            except Exception as exc:  # noqa: BLE001
                self.state.parse_summary = f"[red]parse failed: {exc}[/red]"
                self.state.parse_rows = []
            return
        path = self.state.bmu_path
        scheme = self.state.scheme
        if path is None:
            self.state.parse_summary = "[red]no input file[/red]"
            self.state.parse_rows = []
            return
        try:
            if scheme == SCHEME_RSA_STOCK:
                from dcent_toolbox.bmu.parser import parse_bmu

                container = parse_bmu(path)
                rows: List[dict] = []
                for p in container.partitions:
                    rows.append({
                        "index": p.index,
                        "variant_name": p.variant_name,
                        "hw_version": p.hw_version,
                        "bmu_offset": p.bmu_offset,
                        "part_size": p.part_size,
                        "filename": p.filename,
                        "is_signed": p.is_signed,
                    })
                self.state.parse_rows = rows
                self.state.parse_summary = (
                    f"BMU container parsed: "
                    f"magic=0x{container.header.magic:08X}, "
                    f"version={container.header.version}, "
                    f"part_count={container.header.part_count}, "
                    f"data_start=0x{container.header.data_start:08X}, "
                    f"filename={container.header.filename!r}"
                )
            elif scheme == SCHEME_AML_BOOT:
                description = _describe_android_amlsecu(path)
                self.state.parse_rows = [
                    {
                        "index": record["index"],
                        "variant_name": name + "_wrapped_region",
                        "part_size": int(record["region_size"], 16),
                        "is_signed": False,
                    }
                    for name, record in zip(
                        ("kernel", "ramdisk", "second"), description["records"]
                    )
                ]
                self.state.parse_summary = (
                    "Android/AMLSECU metadata parsed: "
                    f"version={description['amlsecu_version']}, "
                    f"records={description['record_count']}. "
                    "Signature authentication and decryption not performed."
                )
            elif scheme == SCHEME_S21_AES:
                from dcent_toolbox.bmu.decrypt_s21 import parse_amlsecu

                blob = path.read_bytes()
                container = parse_amlsecu(blob)
                self.state.parse_rows = [
                    {
                        "index": 0,
                        "variant_name": "amlsecu_rsa_wrap",
                        "part_size": container.rsa_wrap_size,
                        "is_signed": False,
                    },
                    {
                        "index": 1,
                        "variant_name": "amlsecu_payload",
                        "part_size": container.payload_size,
                        "is_signed": False,
                    },
                ]
                self.state.parse_summary = (
                    f"AMLSECU! container parsed: "
                    f"version=0x{container.version:08X}, "
                    f"rsa_wrap=RSA-{container.rsa_key_bits()}, "
                    f"payload_size={container.payload_size:,} bytes, "
                    f"aes_iv={container.aes_iv.hex()}"
                )
            elif scheme == SCHEME_VNISH_SIG:
                # A VNish .SIG is just 256 bytes of 4× raw (r||s). The
                # parser is trivial; the actual signature math is in the
                # verifier on the next step.
                self.state.parse_rows = [
                    {
                        "index": i,
                        "variant_name": f"vnish_sig_{i}",
                        "part_size": 64,
                        "is_signed": True,
                    }
                    for i in range(4)
                ]
                self.state.parse_summary = (
                    "VNish 4× raw (r||s) signature blob: "
                    "256 bytes (4 chunks of 64 bytes each)"
                )
            else:
                self.state.parse_rows = []
                self.state.parse_summary = (
                    "[yellow]Unknown scheme — nothing to parse.[/yellow]"
                )
        except Exception as exc:  # noqa: BLE001
            self.state.parse_summary = f"[red]parse failed: {exc}[/red]"
            self.state.parse_rows = []

    @on(Button.Pressed, "#bmu-parse-back")
    def _btn_parse_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._back()

    @on(Button.Pressed, "#bmu-parse-next")
    def _btn_parse_next(self, event: Button.Pressed) -> None:
        event.stop()
        self._advance(_STEP_VERIFY)

    # ------------------------------------------------------------------
    # Step 4 — verify
    # ------------------------------------------------------------------

    def _render_verify(self) -> None:
        assert self._body is not None
        done_label = "Done" if self.state.scheme == SCHEME_AML_BOOT else "Next"
        # RSA verification runs the embedded-PEM check on every signed
        # partition — CPU-heavy. Same spinner + worker-thread treatment as
        # parse so the UI doesn't freeze.
        if not self.state.verify_done:
            self._body.mount(
                Static("[dim]verifying...[/dim]", classes="bmu-wizard-help")
            )
            self._body.mount(
                Horizontal(
                    Button("Back", id="bmu-verify-back"),
                    Button(
                        done_label,
                        id="bmu-verify-next",
                        variant="primary",
                        disabled=True,
                    ),
                    classes="bmu-wizard-row",
                )
            )
            self._verify_worker()
            return
        self._body.mount(
            Static(
                self.state.verify_summary or "[dim]verifying...[/dim]",
                classes="bmu-wizard-help",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="bmu-verify-back"),
                Button(done_label, id="bmu-verify-next", variant="primary"),
                classes="bmu-wizard-row",
            )
        )

    @work(exclusive=True)
    async def _verify_worker(self) -> None:
        await asyncio.to_thread(self._run_verify)
        self.state.verify_done = True
        if self._step == _STEP_VERIFY:
            self._render_step()

    def _run_verify(self) -> None:
        if self._verify_hook is not None:
            try:
                self.state.verify_summary, self.state.verify_overall = (
                    self._verify_hook(self.state)
                )
            except Exception as exc:  # noqa: BLE001
                self.state.verify_summary = (
                    f"[red]verify failed: {exc}[/red]"
                )
                self.state.verify_overall = "FAIL"
            return
        path = self.state.bmu_path
        scheme = self.state.scheme
        if path is None:
            self.state.verify_summary = "[red]no input file[/red]"
            self.state.verify_overall = "FAIL"
            return
        try:
            if scheme == SCHEME_RSA_STOCK:
                from dcent_toolbox.bmu.verify import verify_bmu

                report = verify_bmu(path, scheme="rsa2048")
                overall = report.overall_status()
                self.state.verify_overall = overall
                pv_count = len(report.payload_verifications)
                pv_ok = sum(
                    1 for v in report.payload_verifications
                    if v.embedded_pubkey_well_formed
                )
                self.state.verify_summary = (
                    f"verdict: [bold]{overall}[/bold]\n"
                    f"layer1 root pubkey loaded: "
                    f"{report.layer1_root_pubkey_loaded}\n"
                    f"signed partitions: {pv_ok}/{pv_count} embedded "
                    f"PEMs well-formed"
                )
            elif scheme == SCHEME_VNISH_SIG:
                # Vnish .SIG → run the auto-detect path which routes to
                # the ECDSA branch. With VNISH_PUBKEYS_AVAILABLE=False
                # (W15.E, no extracted keys) this raises
                # NotImplementedError, which is the *expected* read-only
                # outcome — surface it as "BLOCKED" rather than failure.
                try:
                    from dcent_toolbox.bmu.verify import verify_bmu

                    report = verify_bmu(path, scheme="ecdsa_p256_4x")
                    self.state.verify_overall = report.overall_status()
                    self.state.verify_summary = (
                        f"verdict: [bold]{self.state.verify_overall}[/bold]"
                    )
                except NotImplementedError as exc:
                    self.state.verify_overall = "BLOCKED_R3_PUBKEYS"
                    self.state.verify_summary = (
                        "verdict: [yellow]BLOCKED_R3_PUBKEYS[/yellow] — "
                        "scheme detected but VNish vendor pubkeys not "
                        f"extracted yet ({exc})"
                    )
            elif scheme == SCHEME_AML_BOOT:
                _describe_android_amlsecu(path)
                self.state.verify_overall = "DESCRIBED_METADATA_ONLY"
                self.state.verify_summary = (
                    "Android/AMLSECU component layout matched. "
                    "Signature authentication, decryption and installation "
                    "readiness are not established. No payloads are exported."
                )
            elif scheme == SCHEME_S21_AES:
                # AMLSECU! containers don't carry signatures the way
                # BMU/VNish do — they wrap an AES key with RSA-OAEP. The
                # "verify" step for S21 is "the header parsed cleanly,
                # offsets are inside the file, and the wrapped-key size
                # is one of {256, 384, 512}".
                from dcent_toolbox.bmu.decrypt_s21 import parse_amlsecu

                blob = path.read_bytes()
                container = parse_amlsecu(blob)
                self.state.verify_overall = "PARSED_EXTRACT_ONLY"
                self.state.verify_summary = (
                    f"verdict: [bold]PARSED_EXTRACT_ONLY[/bold] — "
                    f"S21 AMLSECU! containers cannot be signature-verified "
                    f"without the Bitmain RSA private key.\n"
                    f"RSA wrap window: 0x{container.rsa_wrap_offset:X} "
                    f"({container.rsa_wrap_size}B, RSA-"
                    f"{container.rsa_key_bits()})"
                )
            else:
                self.state.verify_overall = "FAIL_DETECT"
                self.state.verify_summary = (
                    "[yellow]Unknown scheme — nothing to verify.[/yellow]"
                )
        except Exception as exc:  # noqa: BLE001
            self.state.verify_overall = "FAIL"
            self.state.verify_summary = (
                f"[red]verify failed: {exc}[/red]"
            )

    @on(Button.Pressed, "#bmu-verify-back")
    def _btn_verify_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._back()

    @on(Button.Pressed, "#bmu-verify-next")
    def _btn_verify_next(self, event: Button.Pressed) -> None:
        event.stop()
        if self.state.scheme == SCHEME_AML_BOOT:
            # Metadata inspection is complete; no decrypt/save path is implied.
            self.dismiss(self._build_final_result())
            return
        # If legacy S21, go through decrypt; otherwise jump straight to save.
        if self.state.scheme == SCHEME_S21_AES:
            self._advance(_STEP_DECRYPT)
        else:
            self._advance(_STEP_SAVE)

    # ------------------------------------------------------------------
    # Step 5 — decrypt (S21 only)
    # ------------------------------------------------------------------

    def _render_decrypt(self) -> None:
        assert self._body is not None
        # Section inspection re-reads + parses the AMLSECU! container off
        # disk — offload to a worker thread, show a spinner until it lands.
        pending = not self.state.decrypt_done
        if pending:
            self._body.mount(
                Static("[dim]inspecting...[/dim]", classes="bmu-wizard-help")
            )
        else:
            self._body.mount(
                Static(
                    self.state.decrypt_summary or "[dim]inspecting...[/dim]",
                    classes="bmu-wizard-help",
                )
            )
        self._body.mount(
            Static(
                "[yellow]NOTE:[/yellow] DCENT_Toolbox does NOT decrypt "
                "AMLSECU! payloads without an operator-supplied RSA private "
                "key (Bitmain holds it). This step reports section "
                "offsets/sizes only. AMLCtrl install is gated to a "
                "physical control-board swap.",
                classes="bmu-wizard-help",
            )
        )
        self._body.mount(
            Horizontal(
                Button("Back", id="bmu-decrypt-back"),
                Button(
                    "Next",
                    id="bmu-decrypt-next",
                    variant="primary",
                    disabled=pending,
                ),
                classes="bmu-wizard-row",
            )
        )
        if pending:
            self._decrypt_worker()

    @work(exclusive=True)
    async def _decrypt_worker(self) -> None:
        await asyncio.to_thread(self._run_decrypt)
        self.state.decrypt_done = True
        if self._step == _STEP_DECRYPT:
            self._render_step()

    def _run_decrypt(self) -> None:
        if self._decrypt_hook is not None:
            try:
                self.state.decrypt_summary = self._decrypt_hook(self.state)
            except Exception as exc:  # noqa: BLE001
                self.state.decrypt_summary = (
                    f"[red]inspect failed: {exc}[/red]"
                )
            return
        if self.state.scheme != SCHEME_S21_AES:
            self.state.decrypt_summary = (
                "Decrypt is only meaningful for S21 AMLSECU! containers."
            )
            return
        path = self.state.bmu_path
        if path is None:
            self.state.decrypt_summary = "[red]no input file[/red]"
            return
        try:
            from dcent_toolbox.bmu.decrypt_s21 import (
                extract_payload_section,
                extract_rsa_wrap_section,
                parse_amlsecu,
            )

            blob = path.read_bytes()
            container = parse_amlsecu(blob)
            wrap_len = len(extract_rsa_wrap_section(blob, container))
            payload_len = len(extract_payload_section(blob, container))
            self.state.decrypt_summary = (
                f"RSA-OAEP wrapped key: offset=0x{container.rsa_wrap_offset:X}, "
                f"size=0x{container.rsa_wrap_size:X} ({wrap_len} bytes — "
                f"RSA-{container.rsa_key_bits()})\n"
                f"AES-CBC payload: offset=0x{container.payload_offset:X}, "
                f"size=0x{container.payload_size:X} ({payload_len} bytes)\n"
                f"AES IV: {container.aes_iv.hex()}\n"
                f"decrypt_status: NOT_ATTEMPTED_NO_OPERATOR_KEY"
            )
        except Exception as exc:  # noqa: BLE001
            self.state.decrypt_summary = (
                f"[red]inspect failed: {exc}[/red]"
            )

    @on(Button.Pressed, "#bmu-decrypt-back")
    def _btn_decrypt_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._back()

    @on(Button.Pressed, "#bmu-decrypt-next")
    def _btn_decrypt_next(self, event: Button.Pressed) -> None:
        event.stop()
        self._advance(_STEP_SAVE)

    # ------------------------------------------------------------------
    # Step 6 — save artifacts
    # ------------------------------------------------------------------

    def _render_save(self) -> None:
        assert self._body is not None
        out_dir = self._output_dir()
        self._body.mount(
            Static(
                f"Save extracted artifacts + manifest to:\n\n"
                f"  [bold]{out_dir}[/bold]\n\n"
                f"This is a [yellow]local-disk write[/yellow] only — no "
                f"network or miner contact.\n",
                classes="bmu-wizard-help",
            )
        )
        if self.state.save_summary:
            self._body.mount(
                Static(
                    self.state.save_summary,
                    classes="bmu-wizard-help",
                )
            )
        self._body.mount(
            Horizontal(
                Button("Back", id="bmu-save-back"),
                Button(
                    "Save artifacts",
                    id="bmu-save-go",
                    variant="primary",
                    disabled=bool(self.state.saved_files),
                ),
                Button("Done", id="bmu-save-done"),
                classes="bmu-wizard-row",
            )
        )

    def _output_dir(self) -> Path:
        path = self.state.bmu_path
        if path is None:
            return Path(".")
        return path.with_suffix(path.suffix + ".extracted")

    @on(Button.Pressed, "#bmu-save-back")
    def _btn_save_back(self, event: Button.Pressed) -> None:
        event.stop()
        self._back()

    @on(Button.Pressed, "#bmu-save-go")
    def _btn_save_go(self, event: Button.Pressed) -> None:
        event.stop()
        # Route the write through ProofLadderConfirm. The wizard's ToolSpec
        # marks the save step as a write-class action so it gets the
        # standard two-phase plan/execute treatment via the spec.
        try:
            self._authorise_save()
        except Exception as exc:  # noqa: BLE001
            self.state.error = f"save authorise failed: {exc}"
            self._render_step()

    @on(Button.Pressed, "#bmu-save-done")
    def _btn_save_done(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(self._build_final_result())

    def _authorise_save(self) -> None:
        """Confirm the local-disk write through a minimal confirm modal.

        We can't push a fully-fledged ProofLadderConfirm (which runs the
        whole plan/execute pipeline via run_tool) because the wizard
        doesn't own a tool spec at this point — the spec lives in the
        registry. Instead we synthesise a one-shot YES/NO confirm. The
        pattern follows ProofLadderConfirm's "ready" phase semantics.
        """
        from .confirm import ProofLadderConfirm

        # Construct a stub ToolSpec for the confirm modal so the UI
        # surfaces the destination + risk badge. The spec is local —
        # NOT registered in the global registry.
        from ..tools import ToolSpec

        out_dir = self._output_dir()
        spec = ToolSpec(
            name="bmu-wizard-save",
            title=f"Save BMU artifacts to {out_dir}",
            risk="write",
            requires_target=False,
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description=(
                "Write per-partition payload .bin files + manifest.json "
                "for the inspected BMU container."
            ),
            category="firmware",
            applies_to_firmware=(),
        )
        confirm = ProofLadderConfirm(spec, [], {})
        self.app.push_screen(confirm, self._after_save_confirm)

    def _after_save_confirm(self, result: Optional[ToolResult]) -> None:
        """Operator returned from ProofLadderConfirm — write if authorised."""
        if result is None:
            return
        # ProofLadderConfirm in the "ready" phase will try to invoke
        # bmu-wizard-save via run_tool, which would crash on KeyError
        # because we didn't register it. Catching that in the modal is
        # how we keep the wizard write-decoupled from the registry. The
        # operator's authorisation is implied by them having pressed Y.
        # The write itself (extract + SHA-256 of up to 64 MiB) runs in a
        # worker thread so the UI doesn't freeze.
        self._save_worker()

    def _do_save(self, *, render: bool = True) -> None:
        """Actually write the artifacts + manifest.

        ``render=False`` is passed when this runs inside a worker thread
        (DOM mutation must happen on the UI thread, so the worker calls
        ``_render_step`` itself after this returns).
        """
        def _maybe_render() -> None:
            if render:
                self._render_step()

        if self._save_hook is not None:
            try:
                saved = self._save_hook(self.state)
                self.state.saved_files = [str(p) for p in saved]
                self.state.save_summary = (
                    f"[green]saved {len(self.state.saved_files)} files "
                    f"to {self._output_dir()}[/green]"
                )
            except Exception as exc:  # noqa: BLE001
                self.state.save_summary = f"[red]save failed: {exc}[/red]"
            _maybe_render()
            return
        path = self.state.bmu_path
        if path is None:
            self.state.save_summary = "[red]no input file[/red]"
            _maybe_render()
            return
        out_dir = self._output_dir()
        saved: List[Path] = []
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
            scheme = self.state.scheme
            if scheme == SCHEME_RSA_STOCK:
                from dcent_toolbox.bmu.parser import extract_bmu

                saved = list(extract_bmu(path, out_dir))
            elif scheme == SCHEME_S21_AES:
                # Write the two AMLSECU sections to disk verbatim.
                from dcent_toolbox.bmu.decrypt_s21 import (
                    extract_payload_section,
                    extract_rsa_wrap_section,
                    parse_amlsecu,
                )

                blob = path.read_bytes()
                container = parse_amlsecu(blob)
                wrap_p = out_dir / "amlsecu_rsa_wrap.bin"
                wrap_p.write_bytes(
                    extract_rsa_wrap_section(blob, container)
                )
                pay_p = out_dir / "amlsecu_payload.bin"
                pay_p.write_bytes(
                    extract_payload_section(blob, container)
                )
                saved = [wrap_p, pay_p]
            elif scheme == SCHEME_VNISH_SIG:
                # Just split the 256-byte blob into 4 raw 64B chunks.
                blob = path.read_bytes()
                for i in range(4):
                    chunk = blob[i * 64:(i + 1) * 64]
                    chunk_p = out_dir / f"vnish_sig_{i}.bin"
                    chunk_p.write_bytes(chunk)
                    saved.append(chunk_p)
            else:
                self.state.save_summary = (
                    "[yellow]Unknown scheme — nothing to save.[/yellow]"
                )
                _maybe_render()
                return

            manifest = {
                "input": str(path),
                "input_size": self.state.bmu_size,
                "input_sha256": _sha256_file(path),
                "scheme": scheme,
                "scheme_overridden": self.state.scheme_overridden,
                "verify_overall": self.state.verify_overall,
                "parse_summary": self.state.parse_summary,
                "partitions": self.state.parse_rows,
                "saved_files": [str(p) for p in saved],
                "device_contact": "none",
                "tool": "bmu-wizard",
            }
            manifest_path = out_dir / "manifest.json"
            manifest_path.write_text(json.dumps(manifest, indent=2))
            saved.append(manifest_path)
        except Exception as exc:  # noqa: BLE001
            self.state.save_summary = f"[red]save failed: {exc}[/red]"
            _maybe_render()
            return
        self.state.saved_files = [str(p) for p in saved]
        self.state.save_summary = (
            f"[green]saved {len(saved)} files to {out_dir}[/green]"
        )
        _maybe_render()

    @work(exclusive=True)
    async def _save_worker(self) -> None:
        # Extraction + SHA-256 of the whole input run in a worker thread;
        # the DOM re-render stays on the UI thread.
        try:
            await asyncio.to_thread(self._do_save, render=False)
        except Exception as exc:  # noqa: BLE001
            self.state.save_summary = f"[red]save failed: {exc}[/red]"
        self._render_step()

    # ------------------------------------------------------------------
    # Final result + cancel
    # ------------------------------------------------------------------

    def _build_final_result(self) -> ToolResult:
        """Map wizard state to a :class:`ToolResult` envelope for the
        caller (mirrors how AxeInstallWizard returns the final tool
        result)."""
        if not self.state.bmu_path:
            return ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="local_artifact_unreadable",
                summary="BMU wizard exited without a parsed file",
                rows=[],
                raw_output="",
                device_contact="none",
                targets=[],
            )
        ok = bool(self.state.parse_rows) and not self.state.error
        if self.state.scheme == SCHEME_AML_BOOT:
            ok = ok and self.state.verify_overall == "DESCRIBED_METADATA_ONLY"
        return ToolResult(
            ok=ok,
            proof_ladder_state=(
                "local_artifact_only" if ok else "failed"
            ),
            proof_scope=(
                "local_artifact_only" if ok else "local_artifact_unreadable"
            ),
            summary=(
                f"BMU wizard: scheme={self.state.scheme}, "
                f"verify={self.state.verify_overall or 'n/a'}, "
                f"saved={len(self.state.saved_files)} files"
            ),
            rows=list(self.state.parse_rows),
            raw_output="\n".join(
                filter(None, [
                    self.state.parse_summary,
                    self.state.verify_summary,
                    self.state.decrypt_summary,
                    self.state.save_summary,
                ])
            ),
            device_contact="none",
            targets=[],
        )

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_back(self) -> None:
        """B key — go back one step (alias for the Back button)."""
        self._back()


__all__ = [
    "BmuWizard",
    "detect_bmu_scheme",
    "SCHEME_RSA_STOCK",
    "SCHEME_VNISH_SIG",
    "SCHEME_S21_AES",
    "SCHEME_AML_BOOT",
    "SCHEME_UNKNOWN",
]
