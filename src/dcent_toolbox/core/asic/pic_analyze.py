# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""PIC protocol analyzer engine — wraps `tools/pic_protocol_analyzer.py`.

The standalone tool is pure-Python reference data (model→I²C maps,
voltage formulas, command generators). For live use we add an SSH log-
capture path that scrapes likely PIC traffic markers from kernel/dmesg
and bmminer/luxminer logs against a running target, then cross-walks
the I²C addresses seen against the canonical map for the indicated
model family.

READ-only: the SSH-side helpers are `dmesg`, `cat /var/log/*`,
`tail -n`, `i2cget -y`. No `i2cset`, no writes.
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
    """Locate the bundled ``pic_protocol_analyzer.py`` helper.

    Resolves the copy vendored inside the package (``dcent_toolbox/_tools/``) so a
    pip-installed wheel / standalone checkout is self-contained; falls back to a
    repo-root ``tools/`` dir in a development monorepo.
    """
    from dcent_toolbox._tools import resolve

    path = resolve("pic_protocol_analyzer.py")
    if path is None:
        raise FileNotFoundError(
            "Could not locate the bundled pic_protocol_analyzer.py helper "
            "(expected in dcent_toolbox/_tools/)."
        )
    return path


def _load_tool() -> Any:
    global _TOOL_MODULE
    if _TOOL_MODULE is not None:
        return _TOOL_MODULE
    path = _locate_tool()
    spec = importlib.util.spec_from_file_location(
        "_dcent_pic_protocol_analyzer", str(path)
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("_dcent_pic_protocol_analyzer", module)
    spec.loader.exec_module(module)
    _TOOL_MODULE = module
    return module


# ---------------------------------------------------------------------------
# Static reference re-exports (use lazy attr hook so importers don't pay
# the cost until they ask for one).
# ---------------------------------------------------------------------------


def __getattr__(name: str) -> Any:
    if name in {
        "I2C_MAPS",
        "pic_value_to_voltage",
        "voltage_to_pic_value",
        "pic_voltage_ramp_sequence",
        "generate_read_voltage",
        "generate_set_voltage",
        "generate_read_temperature",
        "generate_get_version",
    }:
        return getattr(_load_tool(), name)
    raise AttributeError(name)


# Stable model-key enum mirrored from the standalone tool's
# ``I2C_MAPS`` keys. Static copy (same philosophy as
# ``fpga_regs.AXI_BASE`` / ``init_gen.CHIP_FAMILIES``) so the
# ``dcent asic pic-analyze`` argparse help string — built for *every*
# ``dcent`` invocation — never forces the standalone tool to load. A
# pruned pip distribution has no ``tools/`` dir. Drift against the real
# ``list_models()`` is regression-pinned by
# ``tests/test_asic_standalone_static_mirror.py``.
KNOWN_MODELS: tuple[str, ...] = (
    "S9",
    "S17",
    "S19",
    "S19jPro",
    "S19XP",
    "S21",
    "S21Pro",
)


def list_models() -> list[str]:
    """Return supported model keys from the standalone tool.

    Falls back to the static :data:`KNOWN_MODELS` mirror when the
    standalone ``tools/pic_protocol_analyzer.py`` is unavailable (pruned
    pip distribution) so callers degrade gracefully instead of raising.
    """
    try:
        tool = _load_tool()
    except (FileNotFoundError, ImportError):
        return sorted(KNOWN_MODELS)
    return sorted(tool.I2C_MAPS.keys())


def get_model_map(model: str) -> dict[str, Any]:
    """Return a dict-serialised I²C map for the requested model."""
    tool = _load_tool()
    m = tool.I2C_MAPS.get(model)
    if m is None:
        raise KeyError(f"unknown model: {model!r}; choices: {list_models()}")
    return {
        "model": m.model,
        "pic_base_addr": m.pic_base_addr,
        "has_pic": m.has_pic,
        "voltage_controller": m.voltage_controller,
        "notes": m.notes,
        "boards": [
            {
                "slot": b.slot,
                "pic_addr": b.pic_addr,
                "temp_sensor_1": b.temp_sensor_1,
                "temp_sensor_2": b.temp_sensor_2,
                "eeprom_addr": b.eeprom_addr,
            }
            for b in m.boards
        ],
    }


# ---------------------------------------------------------------------------
# SSH-side log capture + scrape
# ---------------------------------------------------------------------------


SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


# Common I²C address occurrences in dmesg / miner logs. Examples:
#   [   42.123] bm1387: pic addr=0x55 voltage=0x40
#   bmminer: I2C write to 0x60 reg 0x18 data=0xff
_I2C_HEX_RE = re.compile(r"\b0x([0-9a-fA-F]{2})\b")
_PIC_MENTIONS_RE = re.compile(
    r"(?i)(pic[_\s-]*addr|pic[_\s-]*version|set[_\s-]*voltage|"
    r"voltage[_\s-]*get|iic[_\s-]*command|i2c|smbus)"
)


@dataclass
class PicLogScrape:
    source: str
    lines: int
    pic_lines: list[str] = field(default_factory=list)
    addresses_seen: list[int] = field(default_factory=list)
    error: str | None = None


@dataclass
class PicAnalyzeResult:
    target: str
    user: str
    model: str | None
    model_map: dict[str, Any] | None
    sources: list[PicLogScrape] = field(default_factory=list)
    cross_walk: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "model": self.model,
            "model_map": self.model_map,
            "sources": [
                {
                    "source": s.source,
                    "lines": s.lines,
                    "pic_lines": list(s.pic_lines),
                    "addresses_seen": [f"0x{a:02X}" for a in s.addresses_seen],
                    "error": s.error,
                }
                for s in self.sources
            ],
            "cross_walk": dict(self.cross_walk),
            "notes": list(self.notes),
        }


def _scrape_text(source: str, text: str) -> PicLogScrape:
    if not text:
        return PicLogScrape(source=source, lines=0)
    lines = text.splitlines()
    pic_lines: list[str] = []
    addrs: set[int] = set()
    for line in lines:
        if _PIC_MENTIONS_RE.search(line):
            pic_lines.append(line[-512:])  # truncate absurd lines
            for m in _I2C_HEX_RE.finditer(line):
                try:
                    addrs.add(int(m.group(1), 16))
                except ValueError:
                    continue
    return PicLogScrape(
        source=source,
        lines=len(lines),
        pic_lines=pic_lines,
        addresses_seen=sorted(addrs),
    )


def _cross_walk(addresses: Iterable[int], model_map: dict[str, Any]) -> dict[str, Any]:
    """Match observed I²C addresses against the model's canonical map."""
    by_slot: dict[int, list[dict[str, Any]]] = {}
    unknown: list[int] = []
    boards = {b["slot"]: b for b in model_map.get("boards", [])}
    expected: dict[int, list[tuple[str, int]]] = {}
    for slot, b in boards.items():
        for kind, addr in (
            ("pic_addr", b["pic_addr"]),
            ("temp_sensor_1", b["temp_sensor_1"]),
            ("temp_sensor_2", b["temp_sensor_2"]),
            ("eeprom_addr", b["eeprom_addr"]),
        ):
            expected.setdefault(addr, []).append((kind, slot))
    for a in sorted(set(addresses)):
        hits = expected.get(a)
        if hits is None:
            unknown.append(a)
            continue
        for kind, slot in hits:
            by_slot.setdefault(slot, []).append(
                {"addr": a, "addr_hex": f"0x{a:02X}", "role": kind}
            )
    return {
        "slots": {
            str(slot): hits for slot, hits in sorted(by_slot.items())
        },
        "unknown_addresses": [f"0x{a:02X}" for a in unknown],
    }


async def analyze_target(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    model: str | None = None,
    log_lines: int = 200,
    timeout: float = 15.0,
    ssh: SshInvoker | None = None,
    log_paths: Iterable[str] | None = None,
) -> PicAnalyzeResult:
    """Capture PIC↔I²C activity from a live target and cross-walk.

    Args:
        ip: target miner IP.
        user/password: SSH credentials.
        model: optional model key (see :func:`list_models`). When set,
            the result's `cross_walk` aligns seen addresses to that
            model's canonical PIC/temp/eeprom map.
        log_lines: tail length for each log source.
        timeout: per-SSH-command timeout.
        ssh: optional SSH invoker (for tests).
        log_paths: extra log file paths to scrape (defaults: dmesg,
            /var/log/messages, /var/log/syslog, /var/log/cgminer.log,
            /tmp/dcentrald*.log).
    """
    invoker = ssh or ssh_command
    notes: list[str] = []

    model_map: dict[str, Any] | None = None
    if model:
        try:
            model_map = get_model_map(model)
        except KeyError as exc:
            notes.append(str(exc))

    sources_to_try = list(log_paths) if log_paths is not None else [
        "/var/log/messages",
        "/var/log/syslog",
        "/var/log/cgminer.log",
        "/tmp/dcentrald.log",
        "/tmp/dcentrald_am3bb.log",
    ]

    scrapes: list[PicLogScrape] = []

    # dmesg is always tried first — it's where Bitmain kernel-side
    # i2c/IIC_COMMAND traffic shows up on most stock images.
    dmesg_cmd = f"dmesg 2>/dev/null | tail -n {log_lines} || true"
    dmesg_out = await invoker(ip, user, password, dmesg_cmd, timeout)
    if dmesg_out is None:
        scrapes.append(PicLogScrape(source="dmesg", lines=0, error="ssh failed"))
    else:
        scrapes.append(_scrape_text("dmesg", dmesg_out))

    for path in sources_to_try:
        cmd = (
            f"test -r {path} && tail -n {log_lines} {path} 2>/dev/null "
            f"|| echo '__DCENT_NOT_FOUND__:{path}'"
        )
        out = await invoker(ip, user, password, cmd, timeout)
        if out is None:
            scrapes.append(PicLogScrape(source=path, lines=0, error="ssh failed"))
            continue
        if f"__DCENT_NOT_FOUND__:{path}" in out:
            # absent log — don't pollute scrapes with empty entries
            continue
        scrapes.append(_scrape_text(path, out))

    # Combine all addresses for cross-walking.
    all_addrs: set[int] = set()
    for s in scrapes:
        all_addrs.update(s.addresses_seen)

    cross_walk = {}
    if model_map is not None:
        cross_walk = _cross_walk(all_addrs, model_map)
    else:
        notes.append(
            "no model specified — pass --model {S9,S17,S19,S19jPro,S19XP,S21,S21Pro} "
            "to cross-walk observed I²C addresses against the canonical map"
        )

    return PicAnalyzeResult(
        target=ip,
        user=user,
        model=model,
        model_map=model_map,
        sources=scrapes,
        cross_walk=cross_walk,
        notes=notes,
    )


def analyze_target_sync(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    model: str | None = None,
    log_lines: int = 200,
    timeout: float = 15.0,
    ssh: SshInvoker | None = None,
    log_paths: Iterable[str] | None = None,
) -> PicAnalyzeResult:
    """Synchronous wrapper around :func:`analyze_target`."""
    return asyncio.run(
        analyze_target(
            ip,
            user=user,
            password=password,
            model=model,
            log_lines=log_lines,
            timeout=timeout,
            ssh=ssh,
            log_paths=log_paths,
        )
    )
