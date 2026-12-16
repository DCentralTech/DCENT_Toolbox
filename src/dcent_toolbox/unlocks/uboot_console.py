# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""U-Boot serial-console automation library (pyserial-backed, fail-safe).

This is the **canonical single source of truth** for U-Boot serial-console
types and logic. :mod:`dcent_toolbox.locked_install.uboot_console` should
import its shared types from here (``UartBoardClass``, ``UartPinout``,
``UART_PINOUT_TABLE``, ``FakeSerial``, ``SerialTransport``,
``UbootConsoleDriver``, ``plan_uboot_console_session``,
``SerialTerminalSpec``, ``InterruptResult``, etc.) and keep only its
planner-specific wrapper logic. The module owns the thin **serial driver**
that actually talks to a board's debug UART:

  * interrupt the bootloader autoboot by sending a keypress inside the boot
    window (watch for the ``Hit any key to stop autoboot`` banner, then mash a
    key until the ``=>`` prompt appears);
  * read/set the U-Boot environment via console ``printenv`` / ``setenv``
    (the on-board equivalent of ``fw_printenv`` / ``fw_setenv``);
  * an **env-flip** helper (point ``bootcmd`` / ``bootargs`` / ``bootpart`` at
    a different rootfs without flashing the kernel);
  * **boot-without-flash** via ``tftpboot`` / ``loadb`` + ``bootm`` — run a
    custom kernel from RAM to validate it before any destructive NAND write.

Primary missions (per WAVE1-DISCOVERY-SYNTHESIS.md §6.1 and the bench state):

  * **Universal bricked-board rescue.** AM335x BeagleBone (BB18, S19j / S19j
    Pro) has no secure boot at any level, so the resident U-Boot is fully open
    over J1 (115200 8N1, 3.3 V). This is the rescue lever for any unit that
    won't boot.
  * **The deferred lab unit AM3-BB SD cold-boot unblock.** `lab unit` SD-first cold
    boot is DEFERRED pending UART serial-console capture
    ( /
    ). This library is the capture +
    drive tool for that work.

------------------------------------------------------------------------------
SAFETY + HONESTY CONTRACT (load-bearing)
------------------------------------------------------------------------------
* **pyserial is OPTIONAL.** It is imported lazily (mirrors the ``[axe]``
  esptool / ``serial.tools.list_ports`` pattern). When it is missing every
  *driver* call raises :class:`SerialDriverUnavailable` with a clear
  ``pip install -e ".[axe]"`` source-checkout message; the *pure* command-construction
  + pinout-table + plan functions keep working with no dependency at all.
* **Default-safe: no auto-execution against hardware.** Building / planning a
  command sequence never opens a port. The driver only touches a real port when
  the operator explicitly opts in — :class:`UbootConsoleDriver` must be
  constructed with ``confirm_live=True`` (or the convenience helpers passed
  ``confirm=True``) before :meth:`UbootConsoleDriver.open` will instantiate a
  real ``serial.Serial``. Without that opt-in the driver stays in plan mode.
* **Destructive sequences are flagged, never run by default.** ``saveenv`` /
  ``nand write`` / ``mmc write`` are marked ``destructive=True`` and are never
  emitted by the default plan. Persisting an env-flip on weak-ECC NAND uses
  ``fw_setenv`` (libubootenv, redundant-copy-atomic) ONLY — never raw
  nandwrite.
* **No timeout-as-proof.** A read that times out without seeing the ``=>``
  prompt is reported as *unknown / not interrupted*, never as success. The
  proof-ladder vocabulary is shared with the rest of the toolbox.

LIVE-EXECUTION BOUNDARY: the actual on-hardware drive (real port open, real
keystrokes, any NAND/eMMC write) has NOT been validated against a live board in
this session — no miner, no serial port, no hardware was contacted. The
:class:`FakeSerial` transport used by the unit tests is the only transport the
tests touch. Treat every live drive as operator-authorized + validation-pending.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional, Protocol, runtime_checkable

# Shared proof-ladder vocabulary — imported from the locked_install package so
# both modules speak the exact same truth language that
# tests/test_proof_vocabulary.py audits for. Imported defensively so this
# module never hard-fails if that package layout shifts.
try:  # pragma: no cover - trivial import shim
    from dcent_toolbox.locked_install import (
        LIVE_EXECUTION_BOUNDARY,
        PROOF_CONFIRMATION_REQUIRED,
        PROOF_DRY_RUN_READY,
    )
except Exception:  # pragma: no cover
    LIVE_EXECUTION_BOUNDARY = "LIVE_EXECUTION_BOUNDARY"
    PROOF_DRY_RUN_READY = "dry_run_ready"
    PROOF_CONFIRMATION_REQUIRED = "confirmation_required"


# ===========================================================================
# Optional pyserial — lazy import + graceful degradation
# ===========================================================================


class SerialDriverUnavailable(RuntimeError):
    """Raised when a live serial drive is attempted but pyserial is missing.

    The pure planning / command-construction / pinout functions in this module
    do NOT need pyserial and never raise this; only the driver's live ``open``
    path does (and only when the operator has already opted into a live drive).
    """


# pyserial ships under the [axe] / [esp] / [all] extras (see pyproject.toml);
# there is no standalone [serial] extra. Point operators at an extra that
# actually installs it, with bare `pip install pyserial` as the minimal route.
_PYSERIAL_HINT = (
    "pyserial is required for live U-Boot serial console drive. "
    'Install it from the source checkout with: pip install -e ".[axe]"  '
    "(or: pip install pyserial). "
    "All planning / command-construction / pinout functions work without it."
)


def pyserial_available() -> bool:
    """Return True if pyserial can be imported (does not open any port)."""
    try:
        import serial  # type: ignore  # noqa: F401
    except Exception:
        return False
    return True


def _require_pyserial():
    """Import pyserial lazily, raising a clear message if it is absent."""
    try:
        import serial  # type: ignore
    except Exception as exc:  # pragma: no cover - exercised via monkeypatch in tests
        raise SerialDriverUnavailable(_PYSERIAL_HINT) from exc
    return serial


# ===========================================================================
# Serial transport seam (real pyserial OR a fake, for tests)
# ===========================================================================


@runtime_checkable
class SerialTransport(Protocol):
    """Minimal byte transport the driver needs.

    A real ``serial.Serial`` satisfies this. The tests inject a
    :class:`FakeSerial`. Keeping the surface tiny means no live port is ever
    required to exercise the interrupt / env / boot logic.
    """

    def write(self, data: bytes) -> int: ...

    def read(self, size: int = 1) -> bytes: ...

    def close(self) -> None: ...


class FakeSerial:
    """In-memory serial transport for unit tests — never opens a real port.

    Construct with a list of byte chunks the "board" will emit on successive
    reads (e.g. the autoboot banner, then the prompt, then ``printenv`` output).
    Everything the driver writes is captured in :attr:`written` for assertions.

    This deliberately lives in the production module (not the test file) so the
    driver can be wired against it from anywhere and so callers have a documented
    fake to test their own automation against — there is no hidden test-only
    transport.
    """

    def __init__(self, rx_chunks: Optional[list[bytes]] = None):
        self._rx: list[bytes] = list(rx_chunks or [])
        self._buf = bytearray()
        self.written: list[bytes] = []
        self.closed = False

    def _refill(self) -> None:
        if not self._buf and self._rx:
            self._buf.extend(self._rx.pop(0))

    def write(self, data: bytes) -> int:
        if self.closed:
            raise ValueError("write on closed FakeSerial")
        self.written.append(bytes(data))
        return len(data)

    def read(self, size: int = 1) -> bytes:
        if self.closed:
            raise ValueError("read on closed FakeSerial")
        self._refill()
        if not self._buf:
            return b""  # nothing queued => behaves like a read timeout
        out = bytes(self._buf[:size])
        del self._buf[: len(out)]
        return out

    def feed(self, data: bytes) -> None:
        """Queue more bytes for the board to emit (test convenience)."""
        self._rx.append(data)

    @property
    def written_text(self) -> str:
        """All written bytes decoded for readable assertions."""
        return b"".join(self.written).decode("utf-8", errors="replace")

    def close(self) -> None:
        self.closed = True


# ===========================================================================
# Per-board UART pinout table (pure data)
# ===========================================================================


class UartBoardClass(str, Enum):
    """Control-board class for UART pinout lookup."""

    AM335X_BB18 = "am335x_bb18"   # BeagleBone, S19j / S19j Pro (no secure boot)
    ZYNQ_S9 = "zynq_s9"           # S9 / S9i Zynq C55 / C71
    ZYNQ_S17 = "zynq_s17"         # S17 / T17 Zynq
    AMLOGIC_A113D = "amlogic_a113d"  # A113D control board UART (debug header)


@dataclass(frozen=True)
class UartPinout:
    """One control board's debug-UART header description."""

    board_class: UartBoardClass
    header_label: str             # silkscreen, e.g. "J1" / "UART" / "DEBUG"
    pin_order: tuple[str, ...]    # e.g. ("GND", "TX", "RX", "VCC")
    voltage: str                  # logic level, e.g. "3.3V"
    baud: int
    fallback_baud: Optional[int] = None
    notes: str = ""

    def crossover_wiring(self) -> tuple[str, ...]:
        """The correct adapter<->board wiring (cross TX/RX, common GND, NO VCC)."""
        return (
            "adapter GND  <-> board GND",
            "adapter TX   <-> board RX",
            "adapter RX   <-> board TX",
            f"adapter VCC  -- DO NOT CONNECT (board self-powers at {self.voltage})",
        )


# The BB18 / J1 entry is the load-bearing one for the BeagleBone rescue + the
# deferred lab unit SD cold-boot unblock; the Zynq + Amlogic rows support the
# universal bricked-board rescue. Pin order follows the documented
# "GND, TX, RX, VCC" 4-pin convention near the SoC; J1 detail mirrors
# .
UART_PINOUT_TABLE: dict[UartBoardClass, UartPinout] = {
    UartBoardClass.AM335X_BB18: UartPinout(
        board_class=UartBoardClass.AM335X_BB18,
        header_label="J1",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        notes=(
            "S19j / S19j Pro BeagleBone (AM335x). No secure boot at any level — "
            "U-Boot fully open. 4-pin row near the SoC; the VCC pin is present "
            "but must NOT be driven from the adapter. Persist env-flips via "
            "fw_setenv (libubootenv, redundant-copy-atomic) on the weak-ECC "
            "NAND, never raw nandwrite. This is the lab unit SD cold-boot capture "
            "header."
        ),
    ),
    UartBoardClass.ZYNQ_S9: UartPinout(
        board_class=UartBoardClass.ZYNQ_S9,
        header_label="J1/DEBUG",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        fallback_baud=9600,
        notes=(
            "Some early S9 revisions run the console at 9600 baud — fall back to "
            "9600 if 115200 is garbage."
        ),
    ),
    UartBoardClass.ZYNQ_S17: UartPinout(
        board_class=UartBoardClass.ZYNQ_S17,
        header_label="UART",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        notes="S17 / T17 Zynq control board debug header.",
    ),
    UartBoardClass.AMLOGIC_A113D: UartPinout(
        board_class=UartBoardClass.AMLOGIC_A113D,
        header_label="UART/DEBUG",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        notes=(
            "A113D (S19k Pro / S21-class Amlogic) debug header. UART is for "
            "capture/inspection; the unlock RAIL for Amlogic is USB-OTG "
            "downgrade, not U-Boot console — see locked_install.amlogic_otg_unlock."
        ),
    ),
}


def get_uart_pinout(board_class: UartBoardClass) -> UartPinout:
    """Look up the UART pinout for a board class."""
    return UART_PINOUT_TABLE[board_class]


# ===========================================================================
# Terminal + interrupt spec (pure)
# ===========================================================================


@dataclass(frozen=True)
class SerialTerminalSpec:
    """Exact serial-terminal parameters + the autoboot-interrupt keystroke."""

    baud: int
    data_bits: int = 8
    parity: str = "N"
    stop_bits: int = 1
    # Substrings that signal the autoboot window is open. Lowercased on compare.
    interrupt_prompt_substrings: tuple[str, ...] = (
        "hit any key to stop autoboot",
        "press space to abort",
        "stop autoboot",
        "press a key to interrupt",
    )
    # Substrings that signal we have reached the interactive U-Boot prompt.
    uboot_prompt_substrings: tuple[str, ...] = ("=>", "u-boot#", "uboot#", "U-Boot>")
    interrupt_keystroke: str = " "   # SPACE is the universal-safe abort key
    # How long (s) to keep mashing the interrupt key once the banner appears.
    interrupt_mash_seconds: float = 2.0
    # Per-keystroke gap while mashing.
    interrupt_mash_interval: float = 0.05

    @property
    def mode(self) -> str:
        return f"{self.data_bits}{self.parity}{self.stop_bits}"  # "8N1"


def build_terminal_spec(board_class: UartBoardClass) -> SerialTerminalSpec:
    """Build the serial terminal spec (baud from the pinout table)."""
    return SerialTerminalSpec(baud=get_uart_pinout(board_class).baud)


def _looks_like(haystack: str, needles: tuple[str, ...]) -> bool:
    low = haystack.lower()
    return any(n.lower() in low for n in needles)


def detect_autoboot_window(text: str, spec: SerialTerminalSpec) -> bool:
    """True if ``text`` contains the autoboot-interrupt banner.

    Pure predicate — drives the interrupt logic and is independently testable.
    """
    return _looks_like(text, spec.interrupt_prompt_substrings)


def detect_uboot_prompt(text: str, spec: SerialTerminalSpec) -> bool:
    """True if ``text`` shows we've reached the interactive U-Boot prompt."""
    return _looks_like(text, spec.uboot_prompt_substrings)


# ===========================================================================
# U-Boot command-sequence construction (pure strings — review/test, no I/O)
# ===========================================================================


@dataclass(frozen=True)
class UbootSequence:
    """A named, ordered U-Boot command sequence."""

    name: str
    commands: tuple[str, ...]
    destructive: bool
    purpose: str

    def as_console_block(self) -> str:
        """Render the sequence as a pasteable ``=>`` console block."""
        return "\n".join(f"=> {c}" for c in self.commands)


def build_setenv_command(var: str, value: str) -> str:
    """Construct a single U-Boot ``setenv`` console command string.

    This is the on-console equivalent of ``fw_setenv``. Empty ``value`` clears
    the variable (``setenv <var>``), matching U-Boot semantics.
    """
    if not var or not var.strip():
        raise ValueError("setenv requires a variable name")
    if any(c.isspace() for c in var):
        raise ValueError(f"invalid U-Boot variable name: {var!r}")
    if value == "":
        return f"setenv {var}"
    return f"setenv {var} {value}"


def build_getenv_command(var: str) -> str:
    """Construct a U-Boot ``printenv <var>`` console command string."""
    if not var or not var.strip():
        raise ValueError("printenv requires a variable name")
    return f"printenv {var}"


def parse_printenv_output(text: str, var: str) -> Optional[str]:
    """Parse a single ``var=value`` line out of ``printenv`` console output.

    Returns the value (everything after the first ``=``) or ``None`` if the var
    isn't present. Tolerates the echoed command line and the trailing prompt.
    """
    prefix = f"{var}="
    for raw in text.splitlines():
        line = raw.strip()
        # Skip the echoed command itself (e.g. "printenv bootcmd").
        if line.startswith("printenv ") or line.startswith("=> printenv"):
            continue
        if line.startswith(prefix):
            return line[len(prefix):]
    return None


def build_env_flip(
    assignments: dict[str, str],
    *,
    save: bool = False,
    boot_after: bool = False,
) -> UbootSequence:
    """Build an env-flip sequence: ``setenv`` each var, optionally save / boot.

    ``save=False`` keeps the flip RAM-only (reverts on power cycle) — the safe
    default. ``save=True`` appends ``saveenv`` (DESTRUCTIVE: rewrites the U-Boot
    env in storage) and flips the sequence's ``destructive`` flag. The order is
    print-current -> setenv... -> (saveenv) -> (boot), so a reviewer can see the
    prior value before the change.
    """
    if not assignments:
        raise ValueError("env-flip needs at least one var=value assignment")
    cmds: list[str] = []
    for var in assignments:
        cmds.append(build_getenv_command(var))
    for var, value in assignments.items():
        cmds.append(build_setenv_command(var, value))
    if save:
        cmds.append("saveenv")
    if boot_after:
        cmds.append("boot")
    return UbootSequence(
        name="env_flip" + ("_persistent" if save else "_oneshot"),
        commands=tuple(cmds),
        destructive=save,  # only saveenv touches storage
        purpose=(
            "Re-point boot env (bootcmd/bootargs/bootpart) at a different rootfs "
            "without flashing the kernel."
        ),
    )


def build_root_shell_envflip(*, save: bool = False) -> UbootSequence:
    """Append ``init=/bin/sh`` to ``bootargs`` for a root shell (env-flip).

    ``save=False`` is one-shot (RAM only, reverts on power cycle) — safe default.
    ``save=True`` persists via ``saveenv`` (destructive).
    """
    cmds = [
        "printenv bootargs",
        "setenv bootargs ${bootargs} init=/bin/sh",
    ]
    if save:
        cmds.append("saveenv")
    cmds.append("boot")
    return UbootSequence(
        name="root_shell_envflip" + ("_persistent" if save else "_oneshot"),
        commands=tuple(cmds),
        destructive=save,
        purpose=(
            "Drop to a root shell (init=/bin/sh) to enable SSH / inspect the "
            "rootfs without flashing."
        ),
    )


def build_tftp_boot_without_flash(
    *,
    serverip: str,
    ipaddr: str,
    load_addr: str = "0x82000000",
    image_name: str = "uImage",
) -> UbootSequence:
    """Boot a kernel from TFTP into RAM and ``bootm`` — NAND untouched.

    Non-destructive by construction (RAM only). Proves a custom image boots
    before any destructive flash.
    """
    cmds = (
        f"setenv serverip {serverip}",
        f"setenv ipaddr {ipaddr}",
        f"tftpboot {load_addr} {image_name}",
        f"bootm {load_addr}",
    )
    return UbootSequence(
        name="tftp_boot_without_flash",
        commands=cmds,
        destructive=False,
        purpose=(
            "Load + boot a custom kernel from RAM over TFTP to validate it before "
            "committing to NAND. Storage is never written."
        ),
    )


def build_loadb_boot_without_flash(
    *,
    load_addr: str = "0x82000000",
) -> UbootSequence:
    """Receive a kernel over the serial line (``loadb``/Kermit) then ``bootm``.

    The no-network counterpart to TFTP boot-without-flash: when the rescue rig
    only has the UART, ``loadb`` pulls the image over the same serial line.
    Non-destructive (RAM only).
    """
    cmds = (
        f"loadb {load_addr}",
        f"bootm {load_addr}",
    )
    return UbootSequence(
        name="loadb_boot_without_flash",
        commands=cmds,
        destructive=False,
        purpose=(
            "Receive a kernel over the serial line (loadb / Kermit) and boot it "
            "from RAM — used when only the UART is available, no network. "
            "Storage is never written."
        ),
    )


def build_fw_setenv_argv(var: str, value: str) -> list[str]:
    """Construct a Linux-side ``fw_setenv`` argv (env-flip from a booted shell).

    Returned as an argv LIST. Per the load-bearing NAND rule, ``fw_setenv``
    (libubootenv, redundant-copy-atomic) is the ONLY sanctioned way to flip the
    env on weak-ECC pl35x-nand — never raw nandwrite. This builds the command;
    it does not run it.
    """
    if not var:
        raise ValueError("fw_setenv requires a variable name")
    return ["fw_setenv", var, value]


def render_fw_setenv_cmdline(var: str, value: str) -> str:
    """Human-reviewable, quoted rendering of the fw_setenv argv."""
    return " ".join(shlex.quote(a) for a in build_fw_setenv_argv(var, value))


# ===========================================================================
# Plan builder (pure)
# ===========================================================================


@dataclass(frozen=True)
class UbootConsolePlan:
    """Operator-facing plan + proof-ladder envelope for a U-Boot console session."""

    board_class: UartBoardClass
    pinout: UartPinout
    terminal: SerialTerminalSpec
    sequences: tuple[UbootSequence, ...]
    proof_ladder_state: str
    confirmation_state: str
    device_contact: str = "none"
    caveats: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "board_class": self.board_class.value,
            "header_label": self.pinout.header_label,
            "pin_order": list(self.pinout.pin_order),
            "voltage": self.pinout.voltage,
            "wiring": list(self.pinout.crossover_wiring()),
            "terminal": {
                "baud": self.terminal.baud,
                "fallback_baud": self.pinout.fallback_baud,
                "mode": self.terminal.mode,
                "interrupt_keystroke": "SPACE",
                "interrupt_on": list(self.terminal.interrupt_prompt_substrings),
            },
            "sequences": [
                {
                    "name": s.name,
                    "destructive": s.destructive,
                    "purpose": s.purpose,
                    "commands": list(s.commands),
                }
                for s in self.sequences
            ],
            "proof_ladder_state": self.proof_ladder_state,
            "confirmation_state": self.confirmation_state,
            "device_contact": self.device_contact,
            "pyserial_available": pyserial_available(),
            "caveats": list(self.caveats),
        }


def plan_uboot_console_session(
    board_class: UartBoardClass,
    *,
    serverip: str = "192.168.1.100",
    ipaddr: str = "192.168.1.200",
    image_name: str = "uImage",
    confirm: bool = False,
) -> UbootConsolePlan:
    """Build a full U-Boot console plan (pinout + terminal + safe sequences).

    Default sequences are the NON-destructive levers (root-shell one-shot +
    TFTP boot-without-flash). A persistent env-flip / NAND write is a separate
    operator opt-in past the live-execution boundary and is not auto-built here.
    ``confirm`` only flips ``confirmation_state``; nothing executes and no port
    is opened.
    """
    pinout = get_uart_pinout(board_class)
    terminal = build_terminal_spec(board_class)
    sequences = (
        build_root_shell_envflip(save=False),
        build_tftp_boot_without_flash(
            serverip=serverip, ipaddr=ipaddr, image_name=image_name
        ),
    )
    proof_state = PROOF_DRY_RUN_READY if confirm else PROOF_CONFIRMATION_REQUIRED
    confirmation_state = "acknowledged_yes" if confirm else "required"
    caveats = [
        "3.3 V logic — do NOT connect the adapter VCC; the board self-powers.",
        "Cross TX/RX (adapter TX->board RX). A straight-through wire is silent.",
        (
            f"This plan does not open a port ({LIVE_EXECUTION_BOUNDARY}). The live "
            "drive (UbootConsoleDriver) is a separate operator opt-in step."
        ),
        (
            "Persisting an env-flip uses fw_setenv (libubootenv) ONLY — never raw "
            "nandwrite on weak-ECC NAND."
        ),
    ]
    if not pyserial_available():
        caveats.append(
            "pyserial is NOT installed — only planning works here. "
            "Install dcent-toolbox[axe] (or pip install pyserial) before any "
            "live drive."
        )
    if pinout.fallback_baud:
        caveats.append(
            f"If {terminal.baud} baud is garbage, retry at {pinout.fallback_baud}."
        )
    return UbootConsolePlan(
        board_class=board_class,
        pinout=pinout,
        terminal=terminal,
        sequences=sequences,
        proof_ladder_state=proof_state,
        confirmation_state=confirmation_state,
        caveats=tuple(caveats),
    )


# ===========================================================================
# The driver — thin execute layer (opt-in gated)
# ===========================================================================


@dataclass
class InterruptResult:
    """Outcome of an autoboot-interrupt attempt — honest, never timeout-as-proof."""

    interrupted: bool          # True only if the U-Boot prompt was observed
    saw_autoboot_banner: bool  # banner detected (window was open)
    transcript: str            # everything read during the attempt
    proof_ladder_state: str
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "interrupted": self.interrupted,
            "saw_autoboot_banner": self.saw_autoboot_banner,
            "proof_ladder_state": self.proof_ladder_state,
            "note": self.note,
            "transcript_tail": self.transcript[-400:],
        }


# Proof states used by the driver. "prompt_reached" is the only state that means
# we actually interrupted; everything weaker is reported as such (no overclaim).
PROOF_PROMPT_REACHED = "uboot_prompt_reached"
PROOF_AUTOBOOT_WINDOW_MISSED = "autoboot_window_missed"
PROOF_INTERRUPT_UNKNOWN = "interrupt_unknown"


class UbootConsoleDriver:
    """Live serial driver for a U-Boot console — opt-in, fail-safe.

    Constructing the driver does NOT open a port. :meth:`open` only instantiates
    a real ``serial.Serial`` when ``confirm_live=True`` was passed AND no
    ``transport`` override was supplied. The tests always pass a
    :class:`FakeSerial`, so they never need pyserial nor a real port.

    Typical live use (operator-authorized):

        drv = UbootConsoleDriver(port="COM5", board_class=UartBoardClass.AM335X_BB18,
                                 confirm_live=True)
        drv.open()
        res = drv.interrupt_autoboot()        # cycle power now; mashes SPACE
        if res.interrupted:
            val = drv.get_env("bootcmd")
            drv.flip_env({"bootcmd": "run sd_boot"})   # RAM-only by default
        drv.close()
    """

    def __init__(
        self,
        *,
        port: Optional[str] = None,
        board_class: UartBoardClass = UartBoardClass.AM335X_BB18,
        spec: Optional[SerialTerminalSpec] = None,
        baud: Optional[int] = None,
        transport: Optional[SerialTransport] = None,
        confirm_live: bool = False,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.port = port
        self.board_class = board_class
        self.spec = spec or build_terminal_spec(board_class)
        if baud is not None:
            self.spec = SerialTerminalSpec(
                baud=baud,
                data_bits=self.spec.data_bits,
                parity=self.spec.parity,
                stop_bits=self.spec.stop_bits,
                interrupt_prompt_substrings=self.spec.interrupt_prompt_substrings,
                uboot_prompt_substrings=self.spec.uboot_prompt_substrings,
                interrupt_keystroke=self.spec.interrupt_keystroke,
                interrupt_mash_seconds=self.spec.interrupt_mash_seconds,
                interrupt_mash_interval=self.spec.interrupt_mash_interval,
            )
        self._transport = transport
        # If a transport was injected (tests / a custom rig), we are implicitly
        # live against THAT transport — but never against a real port unless the
        # operator opted in.
        self.confirm_live = confirm_live
        self._clock = clock
        self._sleep = sleep

    # -- lifecycle -------------------------------------------------------

    @property
    def is_open(self) -> bool:
        return self._transport is not None

    def open(self) -> SerialTransport:
        """Open the transport. Real ports require ``confirm_live=True`` + a port.

        If a transport was injected at construction (e.g. :class:`FakeSerial`),
        it is reused as-is. Otherwise we refuse to touch a real port unless the
        operator opted into a live drive, and we import pyserial lazily.
        """
        if self._transport is not None:
            return self._transport
        if not self.confirm_live:
            raise RuntimeError(
                "Refusing to open a real serial port without confirm_live=True. "
                "This is the default-safe gate: planning/command-construction "
                "needs no port; a live drive is an explicit operator opt-in."
            )
        if not self.port:
            raise ValueError("A live drive needs an explicit serial port (e.g. 'COM5').")
        serial = _require_pyserial()
        # read_timeout keeps reads non-blocking so the interrupt loop can poll.
        self._transport = serial.Serial(
            self.port,
            baudrate=self.spec.baud,
            bytesize=self.spec.data_bits,
            parity=self.spec.parity,
            stopbits=self.spec.stop_bits,
            timeout=0.1,
        )
        return self._transport

    def close(self) -> None:
        if self._transport is not None:
            try:
                self._transport.close()
            finally:
                self._transport = None

    def __enter__(self) -> "UbootConsoleDriver":
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- low-level I/O ---------------------------------------------------

    def _io(self) -> SerialTransport:
        if self._transport is None:
            return self.open()
        return self._transport

    def _write(self, data: bytes) -> None:
        self._io().write(data)

    def _read_for(self, duration: float, *, until: Optional[Callable[[str], bool]] = None) -> str:
        """Read up to ``duration`` seconds, accumulating text.

        Returns early when ``until(accumulated_text)`` is True. A drained
        transport that yields no bytes is honoured as a quiet line, not an error.
        """
        deadline = self._clock() + max(0.0, duration)
        chunks: list[str] = []
        acc = ""
        while self._clock() < deadline:
            raw = self._io().read(256)
            if raw:
                text = raw.decode("utf-8", errors="replace")
                chunks.append(text)
                acc += text
                if until is not None and until(acc):
                    break
            else:
                # nothing right now; brief yield so we don't busy-spin
                self._sleep(self.spec.interrupt_mash_interval)
        return "".join(chunks)

    def send_line(self, line: str) -> None:
        """Send a console command followed by CR (U-Boot uses CR)."""
        self._write((line + "\r").encode("utf-8"))

    # -- autoboot interrupt ---------------------------------------------

    def interrupt_autoboot(
        self,
        *,
        watch_seconds: float = 10.0,
    ) -> InterruptResult:
        """Watch for the autoboot banner and mash the abort key to reach ``=>``.

        Honest reporting:
          * prompt observed  -> interrupted=True,  proof=uboot_prompt_reached
          * banner seen, no prompt -> interrupted=False, proof=interrupt_unknown
          * no banner at all -> interrupted=False, proof=autoboot_window_missed

        A timeout WITHOUT the prompt is NEVER reported as success.
        """
        spec = self.spec
        transcript = ""

        # Phase 1: wait for the autoboot window to open.
        transcript += self._read_for(
            watch_seconds,
            until=lambda t: detect_autoboot_window(t, spec) or detect_uboot_prompt(t, spec),
        )
        saw_banner = detect_autoboot_window(transcript, spec)

        # If we already see the prompt (e.g. board already halted), done.
        if detect_uboot_prompt(transcript, spec):
            return InterruptResult(
                interrupted=True,
                saw_autoboot_banner=saw_banner,
                transcript=transcript,
                proof_ladder_state=PROOF_PROMPT_REACHED,
                note="U-Boot prompt already present.",
            )

        if not saw_banner:
            return InterruptResult(
                interrupted=False,
                saw_autoboot_banner=False,
                transcript=transcript,
                proof_ladder_state=PROOF_AUTOBOOT_WINDOW_MISSED,
                note=(
                    "Autoboot banner not observed within the watch window. Power-"
                    "cycle the board and retry; check baud (try fallback) + wiring."
                ),
            )

        # Phase 2: mash the abort key until the prompt appears or we run out.
        key = spec.interrupt_keystroke.encode("utf-8")
        mash_deadline = self._clock() + max(0.0, spec.interrupt_mash_seconds)
        while self._clock() < mash_deadline:
            self._write(key)
            transcript += self._read_for(
                spec.interrupt_mash_interval,
                until=lambda t: detect_uboot_prompt(t, spec),
            )
            if detect_uboot_prompt(transcript, spec):
                return InterruptResult(
                    interrupted=True,
                    saw_autoboot_banner=True,
                    transcript=transcript,
                    proof_ladder_state=PROOF_PROMPT_REACHED,
                    note="Autoboot interrupted; U-Boot prompt reached.",
                )

        return InterruptResult(
            interrupted=False,
            saw_autoboot_banner=True,
            transcript=transcript,
            proof_ladder_state=PROOF_INTERRUPT_UNKNOWN,
            note=(
                "Saw the autoboot banner but never observed the U-Boot prompt "
                "after mashing the abort key. Treated as UNKNOWN, not success."
            ),
        )

    # -- env get/set/flip ------------------------------------------------

    def get_env(self, var: str, *, read_seconds: float = 1.5) -> Optional[str]:
        """Read one env var via ``printenv <var>``. Returns value or None.

        None means the var was not found in the console output (which includes
        the case where the board didn't answer within ``read_seconds`` — that is
        an honest "unknown", not a fabricated value).
        """
        self.send_line(build_getenv_command(var))
        out = self._read_for(
            read_seconds,
            until=lambda t: (f"{var}=" in t) or detect_uboot_prompt(t, self.spec),
        )
        return parse_printenv_output(out, var)

    def set_env(self, var: str, value: str) -> None:
        """Set one env var via ``setenv`` (RAM only; does not save)."""
        self.send_line(build_setenv_command(var, value))
        # Drain the echo / prompt so the next command isn't confused by it.
        self._read_for(0.3, until=lambda t: detect_uboot_prompt(t, self.spec))

    def flip_env(
        self,
        assignments: dict[str, str],
        *,
        save: bool = False,
        boot_after: bool = False,
        confirm_destructive: bool = False,
    ) -> UbootSequence:
        """Apply an env-flip over the live console.

        RAM-only by default (``save=False``). ``save=True`` runs ``saveenv``,
        which is DESTRUCTIVE (rewrites the U-Boot env in storage) and therefore
        requires ``confirm_destructive=True`` — otherwise this refuses and
        nothing is written. Returns the :class:`UbootSequence` that was applied
        for the caller's record.
        """
        seq = build_env_flip(assignments, save=save, boot_after=boot_after)
        if seq.destructive and not confirm_destructive:
            raise PermissionError(
                "Refusing a destructive env-flip (saveenv rewrites the U-Boot env "
                "in storage) without confirm_destructive=True. On weak-ECC NAND "
                "prefer fw_setenv from a booted Linux shell."
            )
        for cmd in seq.commands:
            self.send_line(cmd)
            self._read_for(0.3, until=lambda t: detect_uboot_prompt(t, self.spec))
        return seq

    # -- boot-without-flash ---------------------------------------------

    def boot_without_flash_tftp(
        self,
        *,
        serverip: str,
        ipaddr: str,
        load_addr: str = "0x82000000",
        image_name: str = "uImage",
        confirm: bool = False,
    ) -> UbootSequence:
        """Drive a TFTP boot-without-flash sequence over the live console.

        Non-destructive (RAM only) but it DOES boot the board, so it requires an
        explicit ``confirm=True`` opt-in. Returns the applied sequence.
        """
        if not confirm:
            raise PermissionError(
                "boot-without-flash boots the board from RAM; pass confirm=True "
                "to drive it live."
            )
        seq = build_tftp_boot_without_flash(
            serverip=serverip, ipaddr=ipaddr, load_addr=load_addr, image_name=image_name
        )
        for cmd in seq.commands:
            self.send_line(cmd)
            self._read_for(0.3)
        return seq


__all__ = [
    # optional-dep helpers
    "SerialDriverUnavailable",
    "pyserial_available",
    # transport seam + fake
    "SerialTransport",
    "FakeSerial",
    # pinout table
    "UartBoardClass",
    "UartPinout",
    "UART_PINOUT_TABLE",
    "get_uart_pinout",
    # terminal + detect predicates
    "SerialTerminalSpec",
    "build_terminal_spec",
    "detect_autoboot_window",
    "detect_uboot_prompt",
    # command construction (pure)
    "UbootSequence",
    "build_setenv_command",
    "build_getenv_command",
    "parse_printenv_output",
    "build_env_flip",
    "build_root_shell_envflip",
    "build_tftp_boot_without_flash",
    "build_loadb_boot_without_flash",
    "build_fw_setenv_argv",
    "render_fw_setenv_cmdline",
    # plan
    "UbootConsolePlan",
    "plan_uboot_console_session",
    # driver
    "InterruptResult",
    "UbootConsoleDriver",
    "PROOF_PROMPT_REACHED",
    "PROOF_AUTOBOOT_WINDOW_MISSED",
    "PROOF_INTERRUPT_UNKNOWN",
]
