# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FPGA register dump engine — bitstream-aware wrapper around fpga_regs.

The :mod:`dcent_toolbox.core.asic.fpga_regs` engine already does a
generic devmem-over-SSH dump against the canonical stock FPGA register
table (AXI base 0x43C00000). This engine adds bitstream-variant
awareness so the operator can request a dump for the layout actually
loaded on the target:

  - ``stock``   — Bitmain stock bitstream (AXI base 0x43C00000, 0x160 bytes).
                   Uses the canonical ``FPGA_REGISTERS`` table from
                   ``tools/fpga_register_scanner.py``.
  - ``braiins`` — Braiins s9io layout (3 sub-cores at 0x43C50000 /
                   0x43C60000 / 0x43C70000, each 0x4000 bytes wide with
                   sub-blocks at +0x0000/+0x1000/+0x2000/+0x3000).
                   Uses canonical offsets from
                   ``tools/fpga_register_scanner.py:1162-1167``.
  - ``dcent``   — DCENT_OS bitstream (currently identical to stock for
                   the published surface; reserved for future divergence).

READ-only — every issued SSH command is ``devmem <addr> 32`` (no write
form). All writes are routed through the dangerous-address blocklist
in ``dcent_toolbox.core.live.devmem`` and refused by default.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from dcent_toolbox.core.asic import fpga_regs as asic_fpga_regs
from dcent_toolbox.transport.ssh import ssh_command


SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


# ---------------------------------------------------------------------------
# Bitstream profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BitstreamProfile:
    key: str                       # "stock" | "braiins" | "dcent"
    description: str
    bases: tuple[int, ...]         # AXI base addresses
    register_space_size: int       # bytes per base
    notes: str = ""


BITSTREAM_PROFILES: dict[str, BitstreamProfile] = {
    "stock": BitstreamProfile(
        key="stock",
        description="Bitmain stock FPGA bitstream (bitmain_axi.ko)",
        bases=(0x43C00000,),
        register_space_size=0x160,
        notes="Canonical 352-byte register space at AXI base 0x43C00000",
    ),
    "braiins": BitstreamProfile(
        key="braiins",
        description="Braiins s9io bitstream (3 sub-cores)",
        bases=(0x43C50000, 0x43C60000, 0x43C70000),
        # Each Braiins core exposes 4 sub-blocks at +0x0000/+0x1000/+0x2000/+0x3000
        # — for a regdump we sample the same canonical offsets at each base.
        register_space_size=0x4000,
        notes="3 sub-cores per zynq-io-am1-s9 map.svd",
    ),
    "dcent": BitstreamProfile(
        key="dcent",
        description="DCENT_OS bitstream (mirrors stock surface)",
        bases=(0x43C00000,),
        register_space_size=0x160,
        notes="Reserved for future divergence; currently mirrors stock",
    ),
}


def list_bitstreams() -> list[str]:
    return sorted(BITSTREAM_PROFILES.keys())


# ---------------------------------------------------------------------------
# Result dataclasses
# ---------------------------------------------------------------------------


@dataclass
class BaseDump:
    base: int
    base_hex: str
    registers: list[asic_fpga_regs.FpgaRegisterRead] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "base": self.base_hex,
            "registers": [
                {
                    "offset": r.offset_hex,
                    "name": r.name,
                    "value": r.value_hex,
                    "decoded": r.decoded,
                    "error": r.error,
                }
                for r in self.registers
            ],
            "notes": list(self.notes),
        }


@dataclass
class FpgaRegDumpResult:
    target: str
    user: str
    bitstream: str
    bases: list[BaseDump] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "bitstream": self.bitstream,
            "bases": [b.as_dict() for b in self.bases],
            "notes": list(self.notes),
        }


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


async def regdump(
    ip: str,
    *,
    bitstream: str = "stock",
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> FpgaRegDumpResult:
    """Dump FPGA registers for the requested bitstream variant.

    For each base in the profile, we delegate to
    :func:`asic_fpga_regs.read_registers` (canonical stock offset table)
    so the decoder logic is shared across bitstreams. Braiins-specific
    sub-core decoding is currently noted but not separately decoded —
    the operator gets the raw values + the canonical offsets at each
    base, which is enough for diff/inspection.
    """
    if bitstream not in BITSTREAM_PROFILES:
        raise KeyError(
            f"unknown bitstream {bitstream!r}; pick one of "
            f"{list_bitstreams()}"
        )

    profile = BITSTREAM_PROFILES[bitstream]
    invoker = ssh or ssh_command

    bases: list[BaseDump] = []
    notes: list[str] = [
        f"bitstream={bitstream} ({profile.description})",
    ]
    if profile.notes:
        notes.append(profile.notes)

    for base in profile.bases:
        scan = await asic_fpga_regs.read_registers(
            ip,
            user=user,
            password=password,
            axi_base=base,
            timeout=timeout,
            ssh=invoker,
        )
        bases.append(
            BaseDump(
                base=base,
                base_hex=f"0x{base:08X}",
                registers=scan.registers,
                notes=list(scan.notes),
            )
        )

    return FpgaRegDumpResult(
        target=ip,
        user=user,
        bitstream=bitstream,
        bases=bases,
        notes=notes,
    )


def regdump_sync(
    ip: str,
    *,
    bitstream: str = "stock",
    user: str = "root",
    password: str = "",
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> FpgaRegDumpResult:
    """Synchronous wrapper around :func:`regdump`."""
    return asyncio.run(
        regdump(
            ip,
            bitstream=bitstream,
            user=user,
            password=password,
            timeout=timeout,
            ssh=ssh,
        )
    )
