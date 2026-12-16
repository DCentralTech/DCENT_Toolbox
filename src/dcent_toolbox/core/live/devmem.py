# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""devmem peek + poke engine — SSH-orchestrated BusyBox ``devmem``.

This engine turns the running target into a memory-mapped debug surface.
``peek`` is harmless; ``poke`` is destructive and ALWAYS dangerous: a
single mis-aimed write into the FPGA control register or a voltage
controller can brick the chain or downgrade firmware. The engine
enforces two independent gates on the poke path:

1. The CLI surface refuses ``poke`` unless the operator passes the
   exact flag ``--yes-i-know-what-im-doing`` (no shorter form). This is
   enforced in :mod:`dcent_toolbox.cli.commands.live`.
2. This engine maintains a hardcoded :data:`DANGEROUS_ADDRESSES`
   blocklist of ranges that have killed live hardware in this codebase
   (FPGA CTRL_REG at offset 0, dsPIC corruption addresses, voltage
   controller registers, ASIC chain UART relay regs). ``poke`` refuses
   any address in the blocklist EVEN with the safety flag set — the
   blocklist is final.

See for the
load-bearing contract. NEVER weaken either gate.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from dcent_toolbox.transport.ssh import ssh_command


SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


# ---------------------------------------------------------------------------
# Dangerous-address blocklist
# ---------------------------------------------------------------------------
#
# Each entry is a (low, high, name, why) tuple. The poke path refuses any
# address in [low, high] EVEN when the operator has passed the safety
# flag. Cross-referenced documentation (the project docs memory rules) is cited
# in the ``why`` field so future maintainers understand why each range is
# load-bearing and must not be removed.
#
# Numbers come from durable memory rules + Wave 10/11/12/15 RE:
#
#   - FPGA AXI base 0x43C00000 + offset 0x000 = HARDWARE_VERSION (read)
#     but the same kernel module exposes CTRL_REG-class semantics at the
#     same base; writes to offset 0 on Bitmain-stock can re-initialise
#     the work-distributor in an undefined state mid-mining. We block
#     ALL writes to offset 0 across every known FPGA bitstream variant
#     (stock + Braiins s9io1/2/3 + dcent).
#   - dsPIC fw=0x86 corruption can be triggered by writes to the I²C
#     bus 0x10 controller via mmap-tunnelled IIC engines. The W11.16
#     catalog drift fix corrected Apw121215a to 0x10 — same I²C address
#     as PIC1704 telemetry on some platforms. The mmap IIC register
#     range maps to the FPGA IIC_COMMAND/QN_WRITE registers at
#     offset 0x030-0x040 on stock, NEVER poke.
#   - APW12 SMBus / Apw121215a / PIC1704 are I²C-attached, NOT MMIO.
#     The MMIO-side IIC engine is the only way to reach them through
#     devmem. Block the FPGA IIC engine entirely on poke.
#   - UartRelayReg bitfield (W12.7) carries enable bits for the nonce
#     return path. RE3 marked exact write values as carry-forward (R10-2
#     HIGH). Wrong values brick the chain in software.
#
# Format: ``(start, end, name, why)`` — inclusive on both ends.

DANGEROUS_ADDRESSES: list[tuple[int, int, str, str]] = [
    # FPGA CTRL_REG = offset 0 in every known bitstream variant.
    (0x43C00000, 0x43C00003,
     "FPGA_CTRL_REG (stock AXI base + 0x000)",
     "Mid-mining writes can re-initialise work distributor in undefined state"),
    (0x43C50000, 0x43C50003,
     "FPGA_CTRL_REG (Braiins s9io_5 base + 0x000)",
     "Same as stock CTRL_REG — Braiins layout differs but offset 0 stays load-bearing"),
    (0x43C60000, 0x43C60003,
     "FPGA_CTRL_REG (Braiins s9io_6 base + 0x000)",
     "Same as stock CTRL_REG — Braiins layout differs but offset 0 stays load-bearing"),
    (0x43C70000, 0x43C70003,
     "FPGA_CTRL_REG (Braiins s9io_7 base + 0x000)",
     "Same as stock CTRL_REG — Braiins layout differs but offset 0 stays load-bearing"),
    # FPGA IIC engine (any bitstream): writes here mutate I²C bus state
    # and have historically toggled APW12/dsPIC/PIC1704. See
    # the project docs "Corruption-prevention guarantees" §1 — EEPROM I²C
    # addresses are write-protected at the HAL by an explicit denylist
    # because the lab units incident downgraded a dsPIC to fw=0x86.
    (0x43C00030, 0x43C0003F,
     "FPGA_IIC_COMMAND (stock + Braiins compatible)",
     "I²C tunnel — writes have corrupted dsPIC firmware to fw=0x86"),
    # QN_WRITE / nonce return relay control (W12.7 UartRelayReg).
    (0x43C00040, 0x43C00043,
     "FPGA_QN_WRITE (stock)",
     "Nonce-return relay control — R10-2 exact write values still RE-inferred"),
    # AM335x BB devmem GPIOs that own ASIC reset + board enable
    # (S19J_IO_BOARD_V2_0: BOARD_ENABLE=gpio59, ASIC_RST={49,60,27,22}).
    # The GPIO data-output register is at AM335x base 0x4804C13C
    # (GPIO1 DATA_OUT). Pokes here mid-mining cut chain power.
    (0x4804C13C, 0x4804C13F,
     "AM335x GPIO1 DATA_OUT (BB carrier ASIC reset / board enable)",
     "Pokes mid-mining cut chain power — board enable + ASIC reset live here"),
    # Amlogic A113D GPIO 437 PWR_EN (active-HIGH per W15.A6). The
    # Amlogic GPIO mmio is grouped under AOBUS — 0xFF800000-ish. We
    # block the immediate window around the PWR_EN bit.
    (0xFF634400, 0xFF6344FF,
     "Amlogic GPIO_AO PWR_EN window (S19j Pro AML)",
     "PWR_EN bit lives here — writes cut chip rail (W15.A6 active-HIGH)"),
]


def is_dangerous(addr: int, width: int = 32) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if ``addr`` falls in :data:`DANGEROUS_ADDRESSES`.

    ``width`` is the access width in bits (8, 16, 32, 64). The check
    covers every byte in the access range, so a 32-bit poke at the byte
    immediately before a blocked register still trips the guard when it
    overlaps.
    """
    if width not in (8, 16, 32, 64):
        raise ValueError(f"unsupported width {width!r} (must be 8/16/32/64)")
    bytes_n = width // 8
    end = addr + bytes_n - 1
    for low, high, name, why in DANGEROUS_ADDRESSES:
        if not (end < low or addr > high):
            return True, f"{name} — {why}"
    return False, None


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class PeekResult:
    target: str
    user: str
    address: int
    address_hex: str
    width: int
    value: int | None
    value_hex: str | None
    raw_output: str = ""
    error: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "address": self.address_hex,
            "width": self.width,
            "value": self.value_hex,
            "raw_output": self.raw_output,
            "error": self.error,
            "notes": list(self.notes),
        }


@dataclass
class PokeResult:
    target: str
    user: str
    address: int
    address_hex: str
    width: int
    value_written: int
    value_written_hex: str
    refused: bool = False
    refusal_reason: str | None = None
    raw_output: str = ""
    error: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "address": self.address_hex,
            "width": self.width,
            "value_written": self.value_written_hex,
            "refused": self.refused,
            "refusal_reason": self.refusal_reason,
            "raw_output": self.raw_output,
            "error": self.error,
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------
# devmem output parser (BusyBox)
# ---------------------------------------------------------------------------


_DEVMEM_VAL_RE = re.compile(r"0x([0-9a-fA-F]{1,16})")


def parse_devmem_output(text: str) -> int | None:
    """Pull the last hex token from each non-empty line of ``devmem`` output.

    BusyBox `devmem` prints the value as ``0xDEADBEEF`` on its own line;
    some variants prefix it with the address. We pick the LAST hex token
    on each line and return the first such hit across all lines. Returns
    ``None`` if no hex token is present.
    """
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        matches = _DEVMEM_VAL_RE.findall(line)
        if matches:
            return int(matches[-1], 16) & 0xFFFFFFFFFFFFFFFF
    return None


# ---------------------------------------------------------------------------
# peek
# ---------------------------------------------------------------------------


async def peek(
    ip: str,
    address: int,
    *,
    width: int = 32,
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> PeekResult:
    """SSH-execute ``devmem <addr> <width>`` on the target and decode.

    READ-only: the command issued is ``devmem 0xADDR <width>`` with no
    third "value to write" argument. BusyBox `devmem` is byte-addressed
    and supports 8/16/32/64-bit widths.
    """
    if width not in (8, 16, 32, 64):
        raise ValueError(f"unsupported width {width!r} (must be 8/16/32/64)")

    invoker = ssh or ssh_command
    notes: list[str] = []

    # Probe for devmem before issuing the real read so the error mode
    # ("devmem missing") is distinguishable from "ssh failed".
    probe = await invoker(
        ip, user, password,
        "command -v devmem 2>/dev/null || which devmem 2>/dev/null || echo MISSING",
        timeout,
    )
    if probe is None:
        notes.append("devmem presence check failed (transport error)")
    elif "MISSING" in (probe or ""):
        notes.append(
            "devmem not found on target — most BusyBox images carry it; "
            "consider PATH including /usr/sbin or building a static "
            "devmem if absent"
        )

    cmd = f"PATH=$PATH:/usr/sbin:/sbin devmem 0x{address:X} {width} 2>&1 || true"
    raw = await invoker(ip, user, password, cmd, timeout)
    if raw is None:
        return PeekResult(
            target=ip,
            user=user,
            address=address,
            address_hex=f"0x{address:08X}",
            width=width,
            value=None,
            value_hex=None,
            raw_output="",
            error="ssh command failed",
            notes=notes,
        )

    value = parse_devmem_output(raw)
    if value is None:
        return PeekResult(
            target=ip,
            user=user,
            address=address,
            address_hex=f"0x{address:08X}",
            width=width,
            value=None,
            value_hex=None,
            raw_output=raw,
            error="failed to parse devmem output",
            notes=notes,
        )

    # Mask to the access width so the result hex matches the read width.
    mask = (1 << width) - 1
    value &= mask
    hex_width_chars = width // 4
    return PeekResult(
        target=ip,
        user=user,
        address=address,
        address_hex=f"0x{address:08X}",
        width=width,
        value=value,
        value_hex=f"0x{value:0{hex_width_chars}X}",
        raw_output=raw,
        error=None,
        notes=notes,
    )


def peek_sync(
    ip: str,
    address: int,
    *,
    width: int = 32,
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> PeekResult:
    """Synchronous wrapper around :func:`peek`."""
    return asyncio.run(
        peek(
            ip,
            address,
            width=width,
            user=user,
            password=password,
            timeout=timeout,
            ssh=ssh,
        )
    )


# ---------------------------------------------------------------------------
# poke (DESTRUCTIVE — double-gated)
# ---------------------------------------------------------------------------


async def poke(
    ip: str,
    address: int,
    value: int,
    *,
    width: int = 32,
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    confirmed: bool = False,
    ssh: SshInvoker | None = None,
) -> PokeResult:
    """SSH-execute ``devmem <addr> <width> <value>`` on the target.

    DESTRUCTIVE. Two independent gates apply:

    1. ``confirmed`` must be ``True``. This is set by the CLI surface
       ONLY when the operator has passed the literal flag
       ``--yes-i-know-what-im-doing``. Programmatic callers must
       explicitly pass ``confirmed=True``; the default refuses.
    2. ``address`` is rejected if it overlaps any entry in
       :data:`DANGEROUS_ADDRESSES`. The blocklist gate is FINAL — even
       with ``confirmed=True`` the engine will refuse.

    The function never raises on refusal; it returns a :class:`PokeResult`
    with ``refused=True`` and a ``refusal_reason``. This keeps the CLI
    surface single-path (always emit a result row, even on refusal).
    """
    if width not in (8, 16, 32, 64):
        raise ValueError(f"unsupported width {width!r} (must be 8/16/32/64)")

    address_hex = f"0x{address:08X}"
    hex_width_chars = width // 4
    value_hex = f"0x{value:0{hex_width_chars}X}"

    # Gate 1 — operator confirmation
    if not confirmed:
        return PokeResult(
            target=ip,
            user=user,
            address=address,
            address_hex=address_hex,
            width=width,
            value_written=value,
            value_written_hex=value_hex,
            refused=True,
            refusal_reason=(
                "destructive poke refused: --yes-i-know-what-im-doing flag "
                "is required (no shorter alias). poke writes are NEVER "
                "default — see feedback_dcent_live_devmem_destructive_gating"
            ),
        )

    # Gate 2 — dangerous-address blocklist (final)
    bad, why = is_dangerous(address, width=width)
    if bad:
        return PokeResult(
            target=ip,
            user=user,
            address=address,
            address_hex=address_hex,
            width=width,
            value_written=value,
            value_written_hex=value_hex,
            refused=True,
            refusal_reason=(
                f"dangerous address refused — blocklist entry: {why}. "
                "this blocklist is final and cannot be bypassed by any "
                "operator flag. see DANGEROUS_ADDRESSES in "
                "dcent_toolbox.core.live.devmem"
            ),
        )

    # Both gates passed — execute the destructive write.
    invoker = ssh or ssh_command
    notes: list[str] = []
    cmd = (
        f"PATH=$PATH:/usr/sbin:/sbin devmem 0x{address:X} {width} "
        f"0x{value:X} 2>&1 || true"
    )
    raw = await invoker(ip, user, password, cmd, timeout)
    if raw is None:
        return PokeResult(
            target=ip,
            user=user,
            address=address,
            address_hex=address_hex,
            width=width,
            value_written=value,
            value_written_hex=value_hex,
            refused=False,
            error="ssh command failed",
            raw_output="",
            notes=notes,
        )
    return PokeResult(
        target=ip,
        user=user,
        address=address,
        address_hex=address_hex,
        width=width,
        value_written=value,
        value_written_hex=value_hex,
        refused=False,
        raw_output=raw,
        error=None,
        notes=notes,
    )


def poke_sync(
    ip: str,
    address: int,
    value: int,
    *,
    width: int = 32,
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    confirmed: bool = False,
    ssh: SshInvoker | None = None,
) -> PokeResult:
    """Synchronous wrapper around :func:`poke`."""
    return asyncio.run(
        poke(
            ip,
            address,
            value,
            width=width,
            user=user,
            password=password,
            timeout=timeout,
            confirmed=confirmed,
            ssh=ssh,
        )
    )
