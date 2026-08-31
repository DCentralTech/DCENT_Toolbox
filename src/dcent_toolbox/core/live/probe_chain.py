# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Chain probing engine — SSH-orchestrated GetAddress over chain UART.

Sends a BM13xx/BM136x ``GetAddress`` broadcast on the target's chain
UART and decodes the response. The exact wire shape varies by ASIC
family — :data:`CHAIN_PROBE_PROFILES` enumerates the known-good profiles
captured from live mining runs:

  - **am2-zynq-fpga** (S9/S17/S19 family): chain UART is exposed via the
    FPGA work-distributor; on-target probes use ``tools/asic_probe.py``
    against ``/dev/mem`` or ``/dev/axi_fpga_dev``. Over SSH we shell out
    to that tool when available and parse its output.
  - **am3-bb-serial** (lab unit BeagleBone S19j Pro): chain UART is
    ``/dev/ttyS1`` / ``ttyS2`` / ``ttyS4`` at 115200, BM1362 sends
    GetAddress as the 88-byte serial work codec preamble — but for
    *probing* we use the smaller 4-byte ``54 05 00 00`` broadcast that
    every BM family understands.
  - **am3-aml-serial**: retained as an offline research profile only. Exact
    Amlogic UART ownership, numbering, and GetAddress framing have not been
    bound to a callable board identity, so live dispatch is refused.
  - **cv1835-soc** (S19j Pro CV): SoC peripheral UART; same 4-byte
    broadcast.

READ-only: the engine sends a single broadcast frame (no per-chip
writes, no chain-init writes that could collapse addressing — see the
2026-05-15 XIL milestone where `DCENT_AM2_SKIP_115200_PER_CHIP=1` was
load-bearing because chain-init writes can drop a working chain).
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from dcent_toolbox.transport.ssh import ssh_command


SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


# ---------------------------------------------------------------------------
# Profiles — board family → wire details
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainProbeProfile:
    key: str                  # e.g. "am3-bb-serial"
    description: str
    transport: str            # "fpga-mmap" | "serial-uart"
    default_baud: int         # 115200 / 3000000
    uarts: tuple[str, ...]    # candidate /dev/tty paths, indexed by chain
    notes: str = ""
    live_dispatch_available: bool = True


CHAIN_PROBE_PROFILES: dict[str, ChainProbeProfile] = {
    "am2-zynq-fpga": ChainProbeProfile(
        key="am2-zynq-fpga",
        description="S9 / S17 / S19 / S19 Pro / S19j Pro Loki XIL (Zynq FPGA work distributor)",
        transport="fpga-mmap",
        default_baud=115200,
        uarts=("/dev/mem", "/dev/axi_fpga_dev"),
        notes="On-target probe via tools/asic_probe.py against AXI base 0x43C00000",
    ),
    "am3-bb-serial": ChainProbeProfile(
        key="am3-bb-serial",
        description="AM335x BeagleBone Black S19j Pro (lab unit carrier)",
        transport="serial-uart",
        default_baud=115200,
        # ttyS1/ttyS2/ttyS4 per LuxOS BB layout (S19J_IO_BOARD_V2_0)
        uarts=("/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS4"),
        notes="Bare-serial; per lab unit accepted-share proof 2026-05-13",
    ),
    "am3-aml-serial": ChainProbeProfile(
        key="am3-aml-serial",
        description="Amlogic A113D research profile (exact UART binding unresolved)",
        transport="serial-uart",
        default_baud=115200,
        # Candidate numbering retained for offline comparison only.
        uarts=("/dev/ttyAML1", "/dev/ttyAML2", "/dev/ttyAML3"),
        notes=(
            "Offline-only: no board-target has evidence binding ttyAML1/2/3 "
            "and the BB GetAddress frame to a safe live Amlogic probe"
        ),
        live_dispatch_available=False,
    ),
    "cv1835-soc": ChainProbeProfile(
        key="cv1835-soc",
        description="CVitek CV1835 S19j Pro (eMMC-first, no FPGA)",
        transport="serial-uart",
        default_baud=115200,
        uarts=("/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS3"),
        notes="cv183x_base.ko SoC peripheral path",
    ),
}


def list_profiles() -> list[str]:
    return sorted(CHAIN_PROBE_PROFILES.keys())


# ---------------------------------------------------------------------------
# GetAddress wire format
# ---------------------------------------------------------------------------
#
# BM family GetAddress broadcast (canonical 4-byte form, accepted by
# BM1387/91/93/97/98 + BM1362/66/68):
#
#   0x54  preamble (command opcode)
#   0x05  length (5 bytes including itself? — or "broadcast" marker)
#   0x00  chip address (0 = broadcast)
#   0x00  CRC5 placeholder (low-level UART tools fill it)
#
# Each chip replies with 4 bytes of its own: the chip_id (16-bit) +
# address (8-bit) + status (8-bit). See tools/asic_probe.py +
# cmd_getaddress_broadcast for the on-target reference.

GETADDRESS_FRAME_4B: bytes = bytes([0x54, 0x05, 0x00, 0x00])

# BM1362-family chip frame uses the 88-byte serial work codec preamble.
# For probing we use the 4-byte form because every BM family
# understands it; the 88-byte form is for live work dispatch only.


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class ChipResponse:
    chip_id: int
    address: int
    raw_hex: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "chip_id": f"0x{self.chip_id:04X}",
            "address": f"0x{self.address:02X}",
            "raw_hex": self.raw_hex,
        }


@dataclass
class ChainProbeResult:
    target: str
    user: str
    profile: str
    chain: int
    uart: str
    baud: int
    chips_seen: int
    responses: list[ChipResponse] = field(default_factory=list)
    raw_output: str = ""
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    command_issued: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "profile": self.profile,
            "chain": self.chain,
            "uart": self.uart,
            "baud": self.baud,
            "chips_seen": self.chips_seen,
            "responses": [r.as_dict() for r in self.responses],
            "command_issued": self.command_issued,
            "raw_output": self.raw_output,
            "error": self.error,
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------
# Response parser
# ---------------------------------------------------------------------------


_RESPONSE_LINE = re.compile(r"([0-9a-fA-F]{2})")


def parse_chip_responses(hex_blob: str) -> list[ChipResponse]:
    """Pull chip responses out of a hex blob.

    Accepts the output of ``od -An -tx1`` (space-separated hex bytes) or
    any whitespace-separated hex byte stream. Groups bytes into 4-byte
    chip frames: ``[id_hi, id_lo, addr, status]``. Stops at the first
    partial group; never raises.
    """
    bytes_seen = _RESPONSE_LINE.findall(hex_blob)
    responses: list[ChipResponse] = []
    for i in range(0, (len(bytes_seen) // 4) * 4, 4):
        b = bytes_seen[i : i + 4]
        chip_id = (int(b[0], 16) << 8) | int(b[1], 16)
        addr = int(b[2], 16)
        raw = " ".join(b)
        responses.append(ChipResponse(chip_id=chip_id, address=addr, raw_hex=raw))
    return responses


# ---------------------------------------------------------------------------
# Probe orchestration
# ---------------------------------------------------------------------------


_UART_PATH_RE = re.compile(r"/dev/[A-Za-z0-9_./-]+")


def _bash_send_getaddress(uart: str, baud: int, settle_ms: int = 500) -> str:
    """Return a single-line shell command that sends GetAddress + reads back.

    Uses ``stty`` to set the baud rate, ``printf`` to emit the 4-byte
    broadcast, and ``od -An -tx1`` to read back. The read is bounded by
    ``dd count=128`` to avoid hangs. Per the read-only contract, the
    only thing that touches the chip is one broadcast emit + one passive
    read — no per-chip init writes (see XIL 2026-05-15 fix).
    """
    # `uart` reaches an SSH-executed shell command unquoted, so it must
    # match a strict /dev path allowlist — anything else (e.g.
    # "/dev/ttyS1; reboot" or "$(...)") would inject on the remote miner.
    if not _UART_PATH_RE.fullmatch(uart):
        raise ValueError(f"refusing unsafe UART path for shell command: {uart!r}")
    # printf '\x54\x05\x00\x00' produces the 4-byte broadcast.
    # We pre-set the UART line with stty, write, then read. settle_ms is
    # rendered as whole-second fractional form (500 -> 0.500, 2000 -> 2.000)
    # so the sleep matches the dd timeout below across the full range.
    return (
        f"stty -F {uart} {baud} raw -echo -ixon -crtscts 2>&1; "
        f"printf '\\x54\\x05\\x00\\x00' > {uart}; "
        f"sleep {settle_ms / 1000:.3f}; "
        f"timeout {max(1, settle_ms // 1000 + 1)} dd if={uart} bs=4 count=128 "
        f"2>/dev/null | od -An -tx1"
    )


async def probe_chain(
    ip: str,
    chain: int,
    *,
    profile: str = "am3-bb-serial",
    user: str = "root",
    password: str = "",
    uart: str | None = None,
    baud: int | None = None,
    timeout: float = 15.0,
    ssh: SshInvoker | None = None,
) -> ChainProbeResult:
    """Send GetAddress to a chain UART and decode the response.

    Args:
        ip: target miner IP
        chain: chain index (0-based; profile-specific UART table)
        profile: one of :data:`CHAIN_PROBE_PROFILES` keys
        uart: override the profile UART (full /dev path)
        baud: override the profile baud rate
        timeout: per-SSH command timeout

    READ-only — sends one broadcast frame + one passive read.
    """
    if profile not in CHAIN_PROBE_PROFILES:
        raise KeyError(
            f"unknown chain-probe profile {profile!r}; pick one of "
            f"{list_profiles()}"
        )

    p = CHAIN_PROBE_PROFILES[profile]
    invoker = ssh or ssh_command
    notes: list[str] = []

    if uart is not None and uart not in p.uarts:
        return ChainProbeResult(
            target=ip,
            user=user,
            profile=profile,
            chain=chain,
            uart=uart,
            baud=baud or p.default_baud,
            chips_seen=0,
            error=(
                f"UART override {uart!r} is not admitted by profile {profile}; "
                "live dispatch is bound to the profile's evidenced UART set"
            ),
        )

    # Resolve the UART path: explicit override > profile index > fail
    selected_uart = uart
    if selected_uart is None:
        if chain < 0 or chain >= len(p.uarts):
            return ChainProbeResult(
                target=ip,
                user=user,
                profile=profile,
                chain=chain,
                uart="",
                baud=baud or p.default_baud,
                chips_seen=0,
                error=(
                    f"chain index {chain} out of range for profile "
                    f"{profile} (has {len(p.uarts)} UARTs: {list(p.uarts)})"
                ),
            )
        selected_uart = p.uarts[chain]

    selected_baud = baud if baud is not None else p.default_baud

    if not p.live_dispatch_available:
        notes.append(p.notes)
        return ChainProbeResult(
            target=ip,
            user=user,
            profile=profile,
            chain=chain,
            uart=selected_uart,
            baud=selected_baud,
            chips_seen=0,
            notes=notes,
            error=(
                f"profile {profile} is offline-only; exact board identity, UART ownership, "
                "and wire framing must be reconstructed before live dispatch"
            ),
        )

    if p.transport == "fpga-mmap":
        # FPGA path: shell out to the on-target asic_probe.py (carried
        # in the dcent-toolbox firmware /tmp deploy) or warn that direct
        # SSH probe needs the tool installed. We don't ship asic_probe
        # over SFTP from here — that's an explicit operator action via
        # `dcent ssh put`.
        notes.append(
            "fpga-mmap profile: this engine cannot drive the AXI work "
            "FIFO over a plain SSH shell — use `dcent asic fpga-regs` "
            "for register state, or stage tools/asic_probe.py to /tmp "
            "with `dcent ssh put` and run it on-target"
        )
        return ChainProbeResult(
            target=ip,
            user=user,
            profile=profile,
            chain=chain,
            uart=selected_uart,
            baud=selected_baud,
            chips_seen=0,
            notes=notes,
            error="fpga-mmap profile requires on-target tool (see notes)",
        )

    # Serial-UART path
    cmd = _bash_send_getaddress(selected_uart, selected_baud)
    raw = await invoker(ip, user, password, cmd, timeout)
    if raw is None:
        return ChainProbeResult(
            target=ip,
            user=user,
            profile=profile,
            chain=chain,
            uart=selected_uart,
            baud=selected_baud,
            chips_seen=0,
            command_issued=cmd,
            error="ssh command failed",
            notes=notes,
        )

    responses = parse_chip_responses(raw)
    return ChainProbeResult(
        target=ip,
        user=user,
        profile=profile,
        chain=chain,
        uart=selected_uart,
        baud=selected_baud,
        chips_seen=len(responses),
        responses=responses,
        raw_output=raw,
        command_issued=cmd,
        error=None,
        notes=notes,
    )


def probe_chain_sync(
    ip: str,
    chain: int,
    *,
    profile: str = "am3-bb-serial",
    user: str = "root",
    password: str = "",
    uart: str | None = None,
    baud: int | None = None,
    timeout: float = 15.0,
    ssh: SshInvoker | None = None,
) -> ChainProbeResult:
    """Synchronous wrapper around :func:`probe_chain`."""
    return asyncio.run(
        probe_chain(
            ip,
            chain,
            profile=profile,
            user=user,
            password=password,
            uart=uart,
            baud=baud,
            timeout=timeout,
            ssh=ssh,
        )
    )
