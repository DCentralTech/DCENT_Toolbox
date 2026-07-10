# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FPGA register reader engine — SSH-orchestrated `devmem`.

The standalone `tools/fpga_register_scanner.py` runs on the miner using
mmap against `/dev/axi_fpga_dev` / `/dev/mem`. For toolbox usage we run
the BusyBox `devmem` command over SSH against AXI_BASE + offset and
decode each value locally using the same `FPGA_REGISTERS` table as the
standalone tool.

READ-only: every issued SSH command is `devmem <addr> 32`. No writes.
"""

from __future__ import annotations

import asyncio
import importlib.util
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable

from dcent_toolbox.transport.ssh import ssh_command


_TOOL_MODULE: Any | None = None


def _locate_tool() -> Path:
    """Locate the bundled ``fpga_register_scanner.py`` helper.

    Resolves the copy vendored inside the package (``dcent_toolbox/_tools/``) so a
    pip-installed wheel / standalone checkout is self-contained; falls back to a
    repo-root ``tools/`` dir in a development monorepo.
    """
    from dcent_toolbox._tools import resolve

    path = resolve("fpga_register_scanner.py")
    if path is None:
        raise FileNotFoundError(
            "Could not locate the bundled fpga_register_scanner.py helper "
            "(expected in dcent_toolbox/_tools/)."
        )
    return path


def _load_tool() -> Any:
    global _TOOL_MODULE
    if _TOOL_MODULE is not None:
        return _TOOL_MODULE
    path = _locate_tool()
    spec = importlib.util.spec_from_file_location(
        "_dcent_fpga_register_scanner", str(path)
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("_dcent_fpga_register_scanner", module)
    spec.loader.exec_module(module)
    _TOOL_MODULE = module
    return module


# Stable constants pulled from the standalone tool. We keep our own
# copies so importers don't need the tool loaded just to read AXI_BASE.
AXI_BASE = 0x43C00000
REGISTER_SPACE_SIZE = 0x160  # bytes


def get_register_map() -> dict[int, dict[str, Any]]:
    """Return the canonical `FPGA_REGISTERS` table (offset → meta)."""
    tool = _load_tool()
    return dict(tool.FPGA_REGISTERS)


def decode_register(offset: int, value: int) -> dict[str, Any]:
    """Decode a single register value via the standalone tool's logic."""
    tool = _load_tool()
    # `FPGARegisters.decode_register` is an instance method on the
    # tool; we replicate its behavior by looking up the meta + calling
    # the named decode function directly.
    meta = tool.FPGA_REGISTERS.get(offset)
    if meta is None:
        return {
            "name": f"REG_0x{offset:03X}",
            "offset": offset,
            "value": value,
            "value_hex": f"0x{value:08X}",
            "description": "unknown register",
        }
    result = {
        "name": meta["name"],
        "offset": offset,
        "value": value,
        "value_hex": f"0x{value:08X}",
        "access": meta.get("access", ""),
        "description": meta.get("description", ""),
    }
    decode_fn_name = meta.get("decode")
    if decode_fn_name:
        decode_fn = getattr(tool, decode_fn_name, None)
        if callable(decode_fn):
            try:
                result["decoded"] = decode_fn(value)
            except Exception as exc:
                result["decoded_error"] = repr(exc)
    return result


# ---------------------------------------------------------------------------
# SSH orchestration via devmem
# ---------------------------------------------------------------------------


SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


_DEVMEM_VAL_RE = re.compile(r"0x([0-9a-fA-F]{1,8})")


def parse_devmem_output(text: str) -> int | None:
    """Pull a 32-bit hex value out of BusyBox `devmem` output.

    BusyBox prints the value as `0xDEADBEEF` on its own line; some
    variants also include the address. We take the LAST hex token on
    each non-empty line (the value comes after the address when both
    are present) and return the first such value across lines.
    Returns None on parse failure.
    """
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        matches = _DEVMEM_VAL_RE.findall(line)
        if matches:
            return int(matches[-1], 16) & 0xFFFFFFFF
    return None


@dataclass
class FpgaRegisterRead:
    offset: int
    offset_hex: str
    name: str
    value: int | None
    value_hex: str | None
    decoded: dict[str, Any] | None = None
    raw_output: str = ""
    error: str | None = None


@dataclass
class FpgaScanResult:
    target: str
    user: str
    axi_base: int
    offsets_scanned: list[int]
    registers: list[FpgaRegisterRead] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "axi_base": f"0x{self.axi_base:08X}",
            "offsets_scanned": [f"0x{o:03X}" for o in self.offsets_scanned],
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


def _default_offsets() -> list[int]:
    """Sorted offsets from the canonical register map."""
    return sorted(get_register_map().keys())


async def read_registers(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    offsets: Iterable[int] | None = None,
    axi_base: int = AXI_BASE,
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> FpgaScanResult:
    """Read a set of FPGA registers via `devmem` over SSH.

    Args:
        ip: target miner IP.
        user/password: SSH credentials.
        offsets: offsets to read (default: all known offsets).
        axi_base: AXI base address. Default is 0x43C00000 (Zynq C5).
        timeout: per-SSH command timeout.
        ssh: optional SSH invoker (for tests).
    """
    invoker = ssh or ssh_command
    reg_map = get_register_map()
    ofs = list(offsets) if offsets is not None else _default_offsets()

    notes: list[str] = []

    # Probe for devmem on the target.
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

    reads: list[FpgaRegisterRead] = []
    for offset in ofs:
        meta = reg_map.get(offset, {})
        name = meta.get("name", f"REG_0x{offset:03X}")
        addr = axi_base + offset
        cmd = f"PATH=$PATH:/usr/sbin:/sbin devmem 0x{addr:08X} 32 2>&1 || true"
        out = await invoker(ip, user, password, cmd, timeout)
        if out is None:
            reads.append(
                FpgaRegisterRead(
                    offset=offset,
                    offset_hex=f"0x{offset:03X}",
                    name=name,
                    value=None,
                    value_hex=None,
                    raw_output="",
                    error="ssh command failed",
                )
            )
            continue
        value = parse_devmem_output(out)
        if value is None:
            reads.append(
                FpgaRegisterRead(
                    offset=offset,
                    offset_hex=f"0x{offset:03X}",
                    name=name,
                    value=None,
                    value_hex=None,
                    raw_output=out,
                    error="failed to parse devmem output",
                )
            )
            continue
        decoded = decode_register(offset, value)
        reads.append(
            FpgaRegisterRead(
                offset=offset,
                offset_hex=f"0x{offset:03X}",
                name=name,
                value=value,
                value_hex=f"0x{value:08X}",
                decoded=decoded.get("decoded"),
                raw_output=out,
                error=None,
            )
        )

    return FpgaScanResult(
        target=ip,
        user=user,
        axi_base=axi_base,
        offsets_scanned=ofs,
        registers=reads,
        notes=notes,
    )


def read_registers_sync(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    offsets: Iterable[int] | None = None,
    axi_base: int = AXI_BASE,
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> FpgaScanResult:
    """Synchronous wrapper around :func:`read_registers`."""
    return asyncio.run(
        read_registers(
            ip,
            user=user,
            password=password,
            offsets=offsets,
            axi_base=axi_base,
            timeout=timeout,
            ssh=ssh,
        )
    )
