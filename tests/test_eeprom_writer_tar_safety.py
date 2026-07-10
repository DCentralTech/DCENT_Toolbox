"""Safety regression tests for the dormant EEPROM writer + tar extractor.

Covers Vibe-Wave-W0 B2:
  - H7: ``write_eeprom_i2c`` MUST refuse by default (no ``confirmed=True``)
        and issue NO i2cset / no SSH at all on the refusal path. It mirrors
        the ``dcent live devmem poke`` contract.
  - M2: ``extract_firmware`` MUST NOT let a hostile tar member with
        ``../`` / absolute / symlink components escape ``output_dir``.

All offline — no network, no real miner.
"""

from __future__ import annotations

import asyncio
import io
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.exploits import eeprom_writer
from dcent_toolbox.exploits.eeprom_writer import write_eeprom_i2c
from dcent_toolbox.exploits.firmware_unpacker import (
    _is_safe_member,
    extract_firmware,
)


# ---------------------------------------------------------------------------
# H7 — write_eeprom_i2c refuses by default
# ---------------------------------------------------------------------------


def test_write_eeprom_i2c_refuses_by_default(monkeypatch):
    """No ``confirmed=True`` → refuse, and NOT a single SSH/i2cset issued."""
    ssh_calls: list[tuple] = []

    async def _boom_ssh(*args, **kwargs):  # pragma: no cover - must never run
        ssh_calls.append((args, kwargs))
        return "OK"

    # Any SSH attempt on the refusal path is a bug. Trip every seam.
    monkeypatch.setattr(eeprom_writer, "ssh_command", _boom_ssh)

    miner = Miner(ip="192.168.0.123")
    result = asyncio.run(write_eeprom_i2c(miner, b"\x00" * 256))

    assert result.success is False
    assert result.refused is True
    assert result.refusal_reason and "confirmed" in result.refusal_reason
    assert "no i2cset issued" in result.message
    # The load-bearing assertion: the function returned BEFORE any SSH.
    assert ssh_calls == [], "refusal path must not contact the target"


def test_write_eeprom_i2c_refusal_precedes_size_check(monkeypatch):
    """Even malformed data is refused at the confirm gate, before SSH."""
    async def _boom_ssh(*args, **kwargs):  # pragma: no cover
        raise AssertionError("SSH must not be called on the refusal path")

    monkeypatch.setattr(eeprom_writer, "ssh_command", _boom_ssh)

    miner = Miner(ip="10.0.0.7")
    result = asyncio.run(write_eeprom_i2c(miner, b"too-short"))

    assert result.refused is True
    assert result.success is False


def test_write_eeprom_i2c_confirmed_is_keyword_only():
    """``confirmed`` must be keyword-only so it can't be set by accident."""
    import inspect

    sig = inspect.signature(write_eeprom_i2c)
    param = sig.parameters["confirmed"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY
    assert param.default is False


# ---------------------------------------------------------------------------
# M2 — tar path-traversal containment
# ---------------------------------------------------------------------------


def _make_tar(members: list[tuple[str, bytes]]) -> Path:
    """Build an in-memory tar.gz and return a temp path to it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf


def test_is_safe_member_rejects_traversal(tmp_path):
    out = tmp_path / "out"
    out.mkdir()

    evil = tarfile.TarInfo(name="../../../etc/cron.d/x")
    evil.size = 1
    assert _is_safe_member(evil, out) is False

    abs_evil = tarfile.TarInfo(name="/etc/passwd")
    abs_evil.size = 1
    assert _is_safe_member(abs_evil, out) is False

    sym = tarfile.TarInfo(name="link")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    assert _is_safe_member(sym, out) is False

    good = tarfile.TarInfo(name="sub/dir/firmware.bin")
    good.size = 4
    assert _is_safe_member(good, out) is True


def test_extract_firmware_contains_escape_member(tmp_path):
    """A crafted ``../escape`` member must NOT land outside output_dir."""
    fw = tmp_path / "hostile.tar.gz"
    buf = _make_tar(
        [
            ("../escape.txt", b"PWNED"),
            ("../../escape2.txt", b"PWNED2"),
            ("legit/inside.bin", b"OK"),
        ]
    )
    fw.write_bytes(buf.getvalue())

    out_dir = tmp_path / "extract_here"
    extracted = extract_firmware(fw, out_dir)

    # The escape members must be skipped; only the legit file extracted.
    # (Note: `tmp_path` itself is named after the test fn which contains
    # the substring "escape" — assert on basenames, not the full path.)
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "escape2.txt").exists()
    assert (out_dir / "legit" / "inside.bin").exists()
    basenames = {Path(p).name for p in extracted}
    assert basenames == {"inside.bin"}, basenames


def test_extract_firmware_absolute_member_contained(tmp_path):
    """An absolute-path member must not write to an absolute location."""
    fw = tmp_path / "abs.tar.gz"
    sentinel = tmp_path / "abs_sentinel.txt"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        # Absolute name targeting a path we can check.
        info = tarfile.TarInfo(name=str(sentinel))
        payload = b"PWNED"
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    fw.write_bytes(buf.getvalue())

    out_dir = tmp_path / "abs_out"
    extract_firmware(fw, out_dir)

    assert not sentinel.exists(), "absolute member escaped the extract root"
