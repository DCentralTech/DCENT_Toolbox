# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""U-Boot UART serial-console orchestrator — AM335x BeagleBone (BB18) + rescue.

WAVE1-DISCOVERY-SYNTHESIS.md §6.1 (BeagleBone strategy) + UNLOCK-3. The
BeagleBone-based control boards (BB18, S19j / S19j Pro, TI AM335x Sitara) have
**no secure boot at any level** — so the resident U-Boot is fully open over the
serial console. This is both the locked-stock install vector for BB units and
the universal bricked-board rescue (e.g. the currently-deferred lab unit SD
cold-boot, per /
).

------------------------------------------------------------------------------
MECHANISM (end to end)
------------------------------------------------------------------------------
  1. Connect a 3.3 V USB-UART adapter (FTDI FT232RL / CP2102) to the board's
     debug header (silkscreen ``UART`` / ``J1`` / ``DEBUG``, a 4-pin row near
     the SoC). CROSS-connect adapter-TX→board-RX, adapter-RX→board-TX, common
     GND. **Do NOT connect VCC — the board supplies its own 3.3 V.**
  2. Open the serial console at **115200 8N1** (some old S9 revisions use
     9600). Power on and **interrupt autoboot** by mashing a key the instant
     the ``Hit any key to stop autoboot: N`` / ``Press SPACE to abort`` prompt
     appears → land at the ``=>`` / ``uboot#`` prompt.
  3. From the U-Boot shell you have three non-destructive levers and one
     destructive one:
       a. ``printenv`` / ``fw_printenv`` — read the boot env.
       b. **env-flip** (``setenv`` / ``saveenv`` at the U-Boot shell, or
          ``fw_setenv`` from Linux): point ``bootcmd`` / ``bootpart`` /
          ``bootargs`` at a different rootfs (e.g. ``init=/bin/sh`` for a root
          shell, or the SD/alt partition) WITHOUT flashing the kernel.
       c. **boot-without-flash**: ``tftpboot``/``loadb`` a kernel+ramdisk into
          RAM then ``bootm`` — runs a custom image from RAM, NAND untouched.
          This is how you prove an image boots before committing it.
       d. (destructive) ``nand write`` / ``mmc write`` to actually flash.
  4. SD card recovery is the no-UART fallback: FAT32/MBR/32 KB-cluster card
     with stock firmware, hold IP/Reset + power on, hold 5-10 s; red LED blinks
     during flash, solid green = done.

------------------------------------------------------------------------------
WHAT THIS MODULE DOES vs DOES NOT DO
------------------------------------------------------------------------------
DOES (pure, unit-testable, no I/O):
  * A per-board UART pinout table (BB18 / S9-Zynq / S17-Zynq) keyed by board
    class, with header label, pin order, voltage, baud.
  * Build the interrupt-autoboot keystroke spec + the serial terminal params.
  * Construct the exact U-Boot command SEQUENCES (env-flip, tftpboot+bootm
    boot-without-flash, root-shell via init=/bin/sh) and the ``fw_setenv``
    invocations — all as STRINGS — for review/testing.
  * Emit proof-ladder states + a confirmation gate; mark which sequences are
    destructive.

DOES (P3 — the pyserial LIVE driver, opt-in / --yes gated):
  * :class:`UbootConsoleDriver` opens the real serial port (lazy pyserial),
    watches for the autoboot banner, mashes the abort key to reach ``=>``,
    drives the ``setenv bootargs init=/bin/sh`` + ``bootm`` ROOT-SHELL sequence,
    and applies the ``fw_setenv`` env-flip. This converts the planner from
    PLANNER_ONLY -> AUTOMATED. It is default-safe: constructing it opens no
    port, and :meth:`UbootConsoleDriver.open` refuses a real port unless the
    operator passed ``confirm_live=True``. pyserial is OPTIONAL — when absent,
    a live open degrades with a clear ``pip install`` message; all planning /
    command-construction keeps working with no dependency.

DOES NOT (the LIVE EXECUTION BOUNDARY):
  * Open a real serial port / write NAND/eMMC by itself — only an explicit
    operator opt-in (``confirm_live=True`` + a destructive ``confirm=True`` for
    ``saveenv`` / ``bootm``) crosses the boundary.
  * Decide a board "booted" or "recovered" on a timeout — a read that never
    sees ``=>`` is reported as UNKNOWN, never success. ``fw_setenv`` on weak-ECC
    NAND must follow the libubootenv rule
     — NEVER raw
    nandwrite.
  * Contact any real port in tests — every driver test drives a
    :class:`FakeSerial`; pyserial is never required to exercise the logic.

D-Central Technologies, 2026 — Wave-3 UNLOCK-3 + P3 UART live driver.
"""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional, Protocol, runtime_checkable

from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
)


class UartBoardClass(str, Enum):
    """Control-board class for UART pinout lookup."""

    AM335X_BB18 = "am335x_bb18"     # BeagleBone, S19j / S19j Pro (no secure boot)
    ZYNQ_S9 = "zynq_s9"            # S9/S9i Zynq C55/C71
    ZYNQ_S17 = "zynq_s17"          # S17/T17 Zynq


@dataclass(frozen=True)
class UartPinout:
    """One control board's debug-UART header description."""

    board_class: UartBoardClass
    header_label: str               # silkscreen, e.g. "J1" / "UART" / "DEBUG"
    pin_order: tuple[str, ...]      # e.g. ("GND", "TX", "RX", "VCC")
    voltage: str                    # logic level, e.g. "3.3V"
    baud: int
    notes: str = ""

    def crossover_wiring(self) -> tuple[str, ...]:
        """The correct adapter↔board wiring (cross TX/RX, common GND, NO VCC)."""
        return (
            "adapter GND  <-> board GND",
            "adapter TX   <-> board RX",
            "adapter RX   <-> board TX",
            "adapter VCC  -- DO NOT CONNECT (board self-powers at "
            f"{self.voltage})",
        )


# Per-board UART pinout table. The BB18/J1 entry is the load-bearing one for the
# BeagleBone locked-install + lab unit rescue; the Zynq rows support the universal
# bricked-board rescue. Pin order matches the documented "GND, TX, RX, VCC"
# 4-pin convention near the SoC; the J1 header detail mirrors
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
            "U-Boot fully open. 4-pin row near the SoC; VCC pin present but must "
            "NOT be driven from the adapter. fw_setenv must use libubootenv "
            "(redundant-copy-atomic) on the weak-ECC NAND, never raw nandwrite."
        ),
    ),
    UartBoardClass.ZYNQ_S9: UartPinout(
        board_class=UartBoardClass.ZYNQ_S9,
        header_label="J1/DEBUG",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        notes="Some early S9 revisions run the console at 9600 baud — fall back "
              "to 9600 if 115200 is garbage.",
    ),
    UartBoardClass.ZYNQ_S17: UartPinout(
        board_class=UartBoardClass.ZYNQ_S17,
        header_label="UART",
        pin_order=("GND", "TX", "RX", "VCC"),
        voltage="3.3V",
        baud=115200,
        notes="S17/T17 Zynq control board debug header.",
    ),
}


def get_uart_pinout(board_class: UartBoardClass) -> UartPinout:
    """Look up the UART pinout for a board class."""
    return UART_PINOUT_TABLE[board_class]


# ---------------------------------------------------------------------------
# Interrupt-autoboot + terminal spec (pure)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SerialTerminalSpec:
    """Exact serial-terminal parameters + the autoboot-interrupt keystroke."""

    baud: int
    data_bits: int = 8
    parity: str = "N"
    stop_bits: int = 1
    interrupt_prompt_substrings: tuple[str, ...] = (
        "Hit any key to stop autoboot",
        "Press SPACE to abort",
        "stop autoboot",
        "Press a key to interrupt",
    )
    # Substrings that signal we've reached the interactive U-Boot prompt.
    uboot_prompt_substrings: tuple[str, ...] = ("=>", "u-boot#", "uboot#", "U-Boot>")
    interrupt_keystroke: str = " "  # SPACE is the universal-safe abort key
    settle_seconds: float = 0.0     # operator mashes the key; no programmatic wait
    # How long (s) to keep mashing the abort key once the banner appears, and
    # the per-keystroke gap. Used by the live driver only (pure plan ignores).
    interrupt_mash_seconds: float = 2.0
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
    """True if ``text`` contains the autoboot-interrupt banner (pure predicate)."""
    return _looks_like(text, spec.interrupt_prompt_substrings)


def detect_uboot_prompt(text: str, spec: SerialTerminalSpec) -> bool:
    """True if ``text`` shows we've reached the interactive U-Boot prompt."""
    return _looks_like(text, spec.uboot_prompt_substrings)


def parse_printenv_output(text: str, var: str) -> Optional[str]:
    """Parse one ``var=value`` line out of ``printenv`` console output.

    Returns the value (everything after the first ``=``) or ``None`` if the var
    isn't present. Tolerates the echoed command line + the trailing prompt; an
    absent var is an honest ``None``, never a fabricated value.
    """
    prefix = f"{var}="
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("printenv ") or line.startswith("=> printenv"):
            continue
        if line.startswith(prefix):
            return line[len(prefix):]
    return None


# ---------------------------------------------------------------------------
# U-Boot command-sequence construction (pure strings — review/test, no I/O)
# ---------------------------------------------------------------------------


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


def build_root_shell_envflip(
    *, save: bool = False
) -> UbootSequence:
    """Set ``bootargs`` to ``init=/bin/sh`` for a root shell (env-flip).

    ``save=False`` keeps it one-shot (RAM only, reverts on power cycle) — the
    safe default. ``save=True`` persists via ``saveenv`` (destructive: rewrites
    the U-Boot env) and is only for an operator who explicitly wants it sticky.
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
        destructive=save,  # only saveenv touches storage
        purpose="Drop to a root shell (init=/bin/sh) to enable SSH / inspect "
                "the rootfs without flashing.",
    )


def build_tftp_boot_without_flash(
    *,
    serverip: str,
    ipaddr: str,
    load_addr: str = "0x82000000",
    image_name: str = "uImage",
) -> UbootSequence:
    """Boot a kernel from TFTP into RAM and ``bootm`` — NAND untouched.

    This proves a custom image boots before any destructive flash. Non-
    destructive by construction (RAM only).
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
        purpose="Load + boot a custom kernel from RAM over TFTP to validate it "
                "before committing to NAND. Storage is never written.",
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


def build_setenv_command(var: str, value: str) -> str:
    """Construct a single U-Boot console ``setenv`` command string.

    On-console equivalent of ``fw_setenv``. Empty ``value`` clears the variable
    (``setenv <var>``), matching U-Boot semantics. Rejects whitespace in the var
    name (would split into two console tokens).
    """
    if not var or not var.strip():
        raise ValueError("setenv requires a variable name")
    if any(c.isspace() for c in var):
        raise ValueError(f"invalid U-Boot variable name: {var!r}")
    return f"setenv {var}" if value == "" else f"setenv {var} {value}"


def build_getenv_command(var: str) -> str:
    """Construct a U-Boot ``printenv <var>`` console command string."""
    if not var or not var.strip():
        raise ValueError("printenv requires a variable name")
    return f"printenv {var}"


# ---------------------------------------------------------------------------
# Plan builder (pure)
# ---------------------------------------------------------------------------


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
    operator opt-in past :data:`LIVE_EXECUTION_BOUNDARY` and is not auto-built
    here. ``confirm`` only flips confirmation_state; nothing executes.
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
        "Cross TX/RX (adapter TX→board RX). A straight-through wire is silent.",
        f"The live drive (UbootConsoleDriver) sits behind this plan past "
        f"{LIVE_EXECUTION_BOUNDARY}: it opens no port until confirm_live=True.",
        "Persisting an env-flip uses fw_setenv (libubootenv) ONLY — never raw "
        "nandwrite on weak-ECC NAND.",
    ]
    if not pyserial_available():
        caveats.append(
            "pyserial is NOT installed — only planning works here. Install "
            "dcent-toolbox[axe] (or pip install pyserial) before any live drive."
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
# Optional pyserial — lazy import + graceful degradation
# ===========================================================================


class SerialDriverUnavailable(RuntimeError):
    """Raised when a live serial drive is attempted but pyserial is missing.

    The pure planning / command-construction / pinout functions never raise
    this; only the driver's live ``open`` path does (and only after the operator
    has opted into a live drive).
    """


# pyserial ships under the [axe] / [esp] / [all] extras (see pyproject.toml);
# there is no standalone [serial] extra.
_PYSERIAL_HINT = (
    "pyserial is required for the live U-Boot serial-console drive. "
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
    except Exception as exc:  # exercised via monkeypatch in tests
        raise SerialDriverUnavailable(_PYSERIAL_HINT) from exc
    return serial


# ===========================================================================
# Serial transport seam (real pyserial OR a fake, for tests)
# ===========================================================================


@runtime_checkable
class SerialTransport(Protocol):
    """Minimal byte transport the driver needs.

    A real ``serial.Serial`` satisfies this; the tests inject a
    :class:`FakeSerial`. Keeping the surface tiny means no live port is ever
    required to exercise the interrupt / env-flip / root-shell logic.
    """

    def write(self, data: bytes) -> int: ...

    def read(self, size: int = 1) -> bytes: ...

    def close(self) -> None: ...


class FakeSerial:
    """In-memory serial transport for unit tests — never opens a real port.

    Construct with the byte chunks the "board" emits on successive reads (e.g.
    the autoboot banner, then the ``=>`` prompt, then ``printenv`` output).
    Everything the driver writes is captured in :attr:`written` for assertions.
    Lives in the production module (not the test file) so the driver can be
    wired against it from anywhere — there is no hidden test-only transport.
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
# Driver result — honest, never timeout-as-proof
# ===========================================================================


# Proof states used by the driver. "uboot_prompt_reached" is the ONLY state
# that means we actually interrupted; everything weaker reports as such.
PROOF_PROMPT_REACHED = "uboot_prompt_reached"
PROOF_AUTOBOOT_WINDOW_MISSED = "autoboot_window_missed"
PROOF_INTERRUPT_UNKNOWN = "interrupt_unknown"


@dataclass
class InterruptResult:
    """Outcome of an autoboot-interrupt attempt — never timeout-as-proof."""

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


# ===========================================================================
# The live driver — converts PLANNER_ONLY -> AUTOMATED (opt-in gated)
# ===========================================================================


class UbootConsoleDriver:
    """Live pyserial driver for a U-Boot console — opt-in, fail-safe.

    Sits behind :func:`plan_uboot_console_session`. Constructing it opens NO
    port. :meth:`open` only instantiates a real ``serial.Serial`` when
    ``confirm_live=True`` was passed AND no ``transport`` override was supplied.
    The tests always inject a :class:`FakeSerial`, so they need neither pyserial
    nor a real port.

    Typical live use (operator-authorized):

        drv = UbootConsoleDriver(port="COM5",
                                 board_class=UartBoardClass.AM335X_BB18,
                                 confirm_live=True)
        drv.open()
        res = drv.interrupt_autoboot()          # power-cycle now; mashes SPACE
        if res.interrupted:
            drv.drive_root_shell(confirm=True)  # setenv bootargs init=/bin/sh; bootm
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
                settle_seconds=self.spec.settle_seconds,
                interrupt_mash_seconds=self.spec.interrupt_mash_seconds,
                interrupt_mash_interval=self.spec.interrupt_mash_interval,
            )
        self._transport = transport
        self.confirm_live = confirm_live
        self._clock = clock
        self._sleep = sleep

    # -- lifecycle -------------------------------------------------------

    @property
    def is_open(self) -> bool:
        return self._transport is not None

    def open(self) -> SerialTransport:
        """Open the transport. Real ports require ``confirm_live=True`` + a port.

        An injected transport (e.g. :class:`FakeSerial`) is reused as-is.
        Otherwise we refuse to touch a real port unless the operator opted into
        a live drive, and pyserial is imported lazily.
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
        self._transport = serial.Serial(
            self.port,
            baudrate=self.spec.baud,
            bytesize=self.spec.data_bits,
            parity=self.spec.parity,
            stopbits=self.spec.stop_bits,
            timeout=0.1,  # non-blocking reads so the interrupt loop can poll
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
        return self._transport if self._transport is not None else self.open()

    def _write(self, data: bytes) -> None:
        self._io().write(data)

    def _read_for(
        self, duration: float, *, until: Optional[Callable[[str], bool]] = None
    ) -> str:
        """Read up to ``duration`` seconds, returning early when ``until`` matches.

        A drained transport that yields no bytes is honoured as a quiet line,
        not an error.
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
                self._sleep(self.spec.interrupt_mash_interval)
        return "".join(chunks)

    def send_line(self, line: str) -> None:
        """Send a console command followed by CR (U-Boot uses CR)."""
        self._write((line + "\r").encode("utf-8"))

    # -- autoboot interrupt ---------------------------------------------

    def interrupt_autoboot(self, *, watch_seconds: float = 10.0) -> InterruptResult:
        """Watch for the autoboot banner and mash the abort key to reach ``=>``.

        Honest reporting:
          * prompt observed         -> interrupted=True,  uboot_prompt_reached
          * banner seen, no prompt  -> interrupted=False, interrupt_unknown
          * no banner at all        -> interrupted=False, autoboot_window_missed

        A timeout WITHOUT the prompt is NEVER reported as success.
        """
        spec = self.spec
        transcript = self._read_for(
            watch_seconds,
            until=lambda t: detect_autoboot_window(t, spec) or detect_uboot_prompt(t, spec),
        )
        saw_banner = detect_autoboot_window(transcript, spec)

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

    # -- env get/set/flip over the live console -------------------------

    def get_env(self, var: str, *, read_seconds: float = 1.5) -> Optional[str]:
        """Read one env var via ``printenv <var>``. Returns value or None.

        None is an honest "unknown" (var absent or board silent), never a
        fabricated value.
        """
        self.send_line(build_getenv_command(var))
        out = self._read_for(
            read_seconds,
            until=lambda t: (f"{var}=" in t) or detect_uboot_prompt(t, self.spec),
        )
        return parse_printenv_output(out, var)

    def set_env(self, var: str, value: str) -> None:
        """Set one env var via console ``setenv`` (RAM only; does not save)."""
        self.send_line(build_setenv_command(var, value))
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
        which is DESTRUCTIVE (rewrites the U-Boot env in storage) and requires
        ``confirm_destructive=True`` — otherwise this refuses and writes nothing.
        Returns the :class:`UbootSequence` that was applied.
        """
        if not assignments:
            raise ValueError("env-flip needs at least one var=value assignment")
        cmds: list[str] = [build_getenv_command(v) for v in assignments]
        cmds += [build_setenv_command(v, val) for v, val in assignments.items()]
        if save:
            cmds.append("saveenv")
        if boot_after:
            cmds.append("boot")
        seq = UbootSequence(
            name="env_flip" + ("_persistent" if save else "_oneshot"),
            commands=tuple(cmds),
            destructive=save,
            purpose="Re-point boot env at a different rootfs without flashing.",
        )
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

    # -- root shell + boot-without-flash --------------------------------

    def drive_root_shell(self, *, save: bool = False, confirm: bool = False) -> UbootSequence:
        """Drive the ``setenv bootargs ... init=/bin/sh`` + ``bootm`` ROOT SHELL.

        This BOOTS the board (into a root shell), so it requires an explicit
        ``confirm=True`` opt-in. ``save=False`` (default) keeps the bootargs
        change RAM-only; ``save=True`` persists it via ``saveenv`` (destructive).
        Returns the applied sequence.
        """
        if not confirm:
            raise PermissionError(
                "drive_root_shell boots the board into a root shell; pass "
                "confirm=True to drive it live."
            )
        seq = build_root_shell_envflip(save=save)
        for cmd in seq.commands:
            self.send_line(cmd)
            self._read_for(0.3, until=lambda t: detect_uboot_prompt(t, self.spec))
        return seq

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

    def run_fw_setenv(self, var: str, value: str) -> list[str]:
        """Build (NOT run) the Linux-side ``fw_setenv`` argv for a booted shell.

        Persisting an env-flip on weak-ECC NAND MUST use ``fw_setenv``
        (libubootenv, redundant-copy-atomic), never raw nandwrite — this driver
        deliberately does not raw-write NAND. The argv is returned for the caller
        to execute over the booted root shell (the SSH/exec layer owns that).
        """
        return build_fw_setenv_argv(var, value)


__all__ = [
    "UartBoardClass",
    "UartPinout",
    "UART_PINOUT_TABLE",
    "get_uart_pinout",
    "SerialTerminalSpec",
    "build_terminal_spec",
    "detect_autoboot_window",
    "detect_uboot_prompt",
    "parse_printenv_output",
    "UbootSequence",
    "build_root_shell_envflip",
    "build_tftp_boot_without_flash",
    "build_fw_setenv_argv",
    "render_fw_setenv_cmdline",
    "build_setenv_command",
    "build_getenv_command",
    "UbootConsolePlan",
    "plan_uboot_console_session",
    # optional-dep helpers
    "SerialDriverUnavailable",
    "pyserial_available",
    # transport seam + fake
    "SerialTransport",
    "FakeSerial",
    # driver
    "InterruptResult",
    "UbootConsoleDriver",
    "PROOF_PROMPT_REACHED",
    "PROOF_AUTOBOOT_WINDOW_MISSED",
    "PROOF_INTERRUPT_UNKNOWN",
]
