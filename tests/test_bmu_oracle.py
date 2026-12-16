# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the qemu-arm FileParser oracle module.

2026-10-12 toolbox-oracle lane. Layered so every host gets value:

- **pure unit** — run classification (rc 0/30/other), device-stdout hash
  parsing, ``preimage_confirmed`` against the house CityHash64, qemu
  probe fail-closed behavior, uImage+gzip unpacking. No qemu needed.
- **qemu-gated e2e** (skipped without ``qemu-arm`` on PATH) — the
  surviving derived oracle environment from the held U3S21EXPH firmware
  is re-driven: correct identity accepts (rc=0), wrong identity rejects
  (rc=30), and the device-printed ``miner_type_hash`` equals the house
  ``city_hash64`` of the identity (the preimage confirmation).
- **corpus-gated derive e2e** (skipped without the held corpus and
  qemu+debugfs) — ``derive_fileparser_env`` recovers the enforcing
  minerfs parser + sysroot + key from the frontier BMU itself and the
  oracle reproduces the doc §2 resolution through the toolbox path.

The corpus root resolves to the repo checkout's research/ by
default; set ``DCENT_TOOLBOX_CORPUS_ROOT`` to point at a corpus mirror
(read-only — tests only read artifacts; scratch writes go to tmp_path).
"""

from __future__ import annotations

import gzip
import os
import shutil
import struct
import zlib
from pathlib import Path

import pytest

from dcent_toolbox.bmu.oracle import (
    FILEPARSER_ACCEPT_RC,
    FILEPARSER_FILENAME_TOO_LONG_RC,
    FILEPARSER_MINER_TYPE_MISMATCH_RC,
    FileParserOracle,
    OracleRun,
    OracleUnavailableError,
    derive_fileparser_env,
    probe_qemu_arm,
    require_qemu_arm,
    unpack_uimage_gzip_component,
)
from dcent_toolbox.bmu.parser import city_hash64

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CORPUS_ENV = "DCENT_TOOLBOX_CORPUS_ROOT"

_FRONTIER_P1 = (
    "research/firmware-archive/acquisition-20260915/u3s21exph/"
    "FR-1.76(260202-U3S21EXPH).bmu"
)
_FRONTIER_P1_SHA256 = (
    "861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5"
)


def _corpus_root() -> Path:
    configured = os.environ.get(_CORPUS_ENV)
    return Path(configured).expanduser() if configured else _REPO_ROOT


_HAS_QEMU = shutil.which("qemu-arm") is not None
_requires_qemu = pytest.mark.skipif(
    not _HAS_QEMU,
    reason="qemu-arm not on PATH — install the host package 'qemu-user' (operator action; the toolbox never installs it)",
)

_FRONTIER_BMU = _corpus_root() / _FRONTIER_P1
_requires_frontier = pytest.mark.skipif(
    not (_HAS_QEMU and _FRONTIER_BMU.is_file() and shutil.which("debugfs")),
    reason=(
        "needs qemu-arm + debugfs on PATH and the held frontier BMU "
        f"under the corpus root (set {_CORPUS_ENV} to a corpus mirror)"
    ),
)


# ==================== run classification (pure) =======================

def _run(**kwargs) -> OracleRun:
    base = dict(
        identity="x",
        returncode=None,
        stdout="",
        stderr="",
        timeout_s=1.0,
    )
    base.update(kwargs)
    return OracleRun(**base)


_DEVICE_OUTPUT_MATCH = (
    "miner_type zynq7007_HHB70XXX\n"
    "miner_type_hash 7ac599f8d7cef945, bmu_hash 7ac599f8d7cef945\n"
    "file[0] size:[2772160]\n"
    "All Done!\n"
)
_DEVICE_OUTPUT_MISMATCH = (
    "miner_type S21\n"
    "miner_type_hash 62b21719467a8195, bmu_hash 7ac599f8d7cef945\n"
    "input miner_type and bmu miner type donot match!\n"
)


def test_oracle_run_verdicts():
    accept = _run(returncode=FILEPARSER_ACCEPT_RC, stdout=_DEVICE_OUTPUT_MATCH)
    assert accept.verdict == "accepted"
    assert accept.accepted

    reject = _run(returncode=FILEPARSER_MINER_TYPE_MISMATCH_RC, stdout=_DEVICE_OUTPUT_MISMATCH)
    assert reject.verdict == "rejected_type_mismatch"
    assert not reject.accepted

    assert _run(returncode=2).verdict == "inconclusive"
    assert _run(returncode=None, error="timeout after 3s").verdict == "inconclusive"


def test_oracle_run_parses_device_printed_hashes():
    accept = _run(
        identity="zynq7007_HHB70XXX",
        returncode=0,
        stdout=_DEVICE_OUTPUT_MATCH,
    )
    assert accept.parser_reported_hash == 0x7AC599F8D7CEF945
    assert accept.bmu_hash == 0x7AC599F8D7CEF945


def test_preimage_confirmed_against_house_cityhash64():
    """The device binary's own printed hash must equal the house
    CityHash64 of the identity — that equality IS the preimage proof."""
    accept = _run(
        identity="zynq7007_HHB70XXX",
        returncode=0,
        stdout=_DEVICE_OUTPUT_MATCH,
    )
    assert accept.preimage_confirmed is True
    assert accept.parser_reported_hash == city_hash64(b"zynq7007_HHB70XXX")

    # A device hash that disagrees with our reimplementation must NOT
    # count as confirmation even on rc=0.
    forged = _DEVICE_OUTPUT_MATCH.replace("7ac599f8d7cef945, ", "deadbeefdeadbeef, ", 1)
    assert _run(identity="zynq7007_HHB70XXX", returncode=0, stdout=forged).preimage_confirmed is False

    # No parseable hash at all → no confirmation.
    assert _run(identity="x", returncode=0, stdout="nothing here").preimage_confirmed is False


def test_oracle_run_hash_parsing_edges():
    run = _run(
        returncode=0,
        stdout="miner_type_hash 000000001234abcd, bmu_hash 00000000deadbeef",
    )
    assert run.parser_reported_hash == 0x1234ABCD
    assert run.bmu_hash == 0xDEADBEEF
    assert _run(returncode=0, stdout="").parser_reported_hash is None
    assert _run(returncode=0, stdout="").bmu_hash is None
    # The device prints bare hex; a 0x-prefixed form is NOT the device
    # format and must not be silently half-parsed into a wrong value.
    weird = _run(returncode=0, stdout="miner_type_hash 0x1234abcd")
    assert weird.parser_reported_hash is None


def test_oracle_run_flags_filename_too_long():
    """rc 3 + 'Too Long' stdout classifies inconclusive with an
    actionable error (the device binary path-checks before opening)."""
    run = _run(returncode=FILEPARSER_FILENAME_TOO_LONG_RC, stdout="fileName Too Long!\n")
    assert run.verdict == "inconclusive"
    assert run.error is not None
    assert "too long" in run.error


# ==================== qemu probe (pure) ===============================

def test_probe_qemu_arm_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    probe = probe_qemu_arm()
    assert probe.available is False
    assert probe.qemu_path is None
    assert "qemu-user" in probe.detail
    with pytest.raises(OracleUnavailableError, match="qemu-user"):
        require_qemu_arm()


def test_probe_qemu_arm_custom_name(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/opt/{name}" if name == "qemu-arm-fork" else None)
    probe = probe_qemu_arm("qemu-arm-fork")
    assert probe.available is True
    assert probe.qemu_path == "/opt/qemu-arm-fork"


def test_probe_qemu_arm_on_host():
    """On hosts WITH qemu-user this must report available (never raises)."""
    probe = probe_qemu_arm()
    if _HAS_QEMU:
        assert probe.available is True
        assert probe.qemu_path
    else:
        assert probe.available is False


# ==================== uImage+gzip unpack (pure) ========================

def _uimage(body: bytes) -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x27\x05\x19\x56"  # IH_MAGIC
    struct.pack_into(">I", header, 12, len(body))  # ih_size (informative)
    return bytes(header) + body


def test_unpack_uimage_gzip_component_roundtrip():
    payload = b"ext2 blob bytes" * 64
    raw = _uimage(gzip.compress(payload))
    assert unpack_uimage_gzip_component(raw) == payload


def test_unpack_uimage_tolerates_zlib_wrapped_gzip():
    payload = b"data" * 128
    compressor = zlib.compressobj(9, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    gz = compressor.compress(payload) + compressor.flush()
    assert unpack_uimage_gzip_component(_uimage(gz)) == payload


def test_unpack_uimage_rejects_non_uimage():
    with pytest.raises(ValueError, match="uImage"):
        unpack_uimage_gzip_component(b"\x00" * 128)
    with pytest.raises(ValueError, match="uImage"):
        unpack_uimage_gzip_component(b"short")


# ==================== FileParserOracle argument checks ================

def test_oracle_run_missing_inputs(tmp_path):
    fake_fp = tmp_path / "FileParser"
    fake_fp.write_bytes(b"\x7fELF")
    oracle = FileParserOracle()
    if not _HAS_QEMU:
        pytest.skip("qemu-arm not on PATH")
    with pytest.raises(FileNotFoundError, match="BMU image"):
        oracle.run(fake_fp, tmp_path / "missing.bmu", "x", tmp_path / "pub")
    with pytest.raises(FileNotFoundError, match="pubkey"):
        (tmp_path / "m.bmu").write_bytes(b"\x26" + b"\x00" * 4095)
        oracle.run(fake_fp, tmp_path / "m.bmu", "x", tmp_path / "missing.pub")


def test_oracle_run_requires_qemu(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    fp = tmp_path / "FileParser"
    fp.write_bytes(b"\x7fELF")
    bmu = tmp_path / "m.bmu"
    bmu.write_bytes(b"\x26" + b"\x00" * 4095)
    pub = tmp_path / "pub"
    pub.write_bytes(b"pub")
    with pytest.raises(OracleUnavailableError):
        FileParserOracle().run(fp, bmu, "x", pub)


def test_derive_env_rejects_bmu_without_components(tmp_path):
    synth = tmp_path / "synth.bmu"
    header = bytearray(2048)
    header[0] = 0x26
    synth.write_bytes(bytes(header))
    with pytest.raises(ValueError, match="no FileParser environment"):
        derive_fileparser_env(synth, tmp_path / "work")


# ==================== e2e: live oracle drive (qemu-gated) =============

@_requires_frontier
def test_live_oracle_frontier_p1(tmp_path):
    """Drive the derived U3S21EXPH minerfs FileParser under qemu-arm.

    Uses the frontier BMU from the corpus root when present; otherwise
    skips (this is an evidence test, not a unit contract).
    """
    import hashlib

    if not _FRONTIER_BMU.is_file():
        pytest.skip(f"held frontier BMU not present at {_FRONTIER_BMU}")
    digest = hashlib.sha256(_FRONTIER_BMU.read_bytes()).hexdigest()
    assert digest == _FRONTIER_P1_SHA256, "frontier artifact provenance pin changed"

    # Work on a COPY in tmp_path; the corpus stays read-only.
    bmu_copy = tmp_path / "p1.bmu"
    bmu_copy.write_bytes(_FRONTIER_BMU.read_bytes())

    env = derive_fileparser_env(bmu_copy, tmp_path / "derive")
    assert env.environment == "minerfs"  # the enforcing build
    assert env.subtype == "zynq7007_HHB70XXX"  # the stock derivation input

    oracle = FileParserOracle(timeout_s=180.0)

    good = oracle.run(env.fileparser, bmu_copy, env.subtype, env.bitmain_pub, sysroot=env.sysroot)
    assert good.returncode == FILEPARSER_ACCEPT_RC, good.stderr
    assert good.verdict == "accepted"
    assert good.preimage_confirmed is True  # device hash == house city_hash64
    assert good.parser_reported_hash == 0x7AC599F8D7CEF945
    assert good.bmu_hash == 0x7AC599F8D7CEF945

    bad = oracle.run(env.fileparser, bmu_copy, "S21", env.bitmain_pub, sysroot=env.sysroot)
    assert bad.returncode == FILEPARSER_MINER_TYPE_MISMATCH_RC
    assert bad.verdict == "rejected_type_mismatch"
    assert bad.parser_reported_hash == city_hash64(b"S21")
    assert bad.bmu_hash == 0x7AC599F8D7CEF945
