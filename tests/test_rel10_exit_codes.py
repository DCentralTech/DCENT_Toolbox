# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-10: read/scan commands must exit non-zero on genuine failure.

Before this change every read/scan handler returned ``None`` and
``main()`` discarded it, so ``dcent scan ... || alert`` NEVER fired even
when the scan crashed or every target was unreachable.

The corrected contract (process exit code only — JSON/CSV envelope
contents and proof-ladder vocabulary are UNCHANGED):

- Exit 0 when: at least one target produced a success/observed row; OR
  the command ran fine but found nothing (scan completed, 0 miners); OR
  any ``--dry-run/--plan`` path. A mixed batch (some succeed, some fail)
  is exit 0.
- Exit 1 when: the operation as a whole failed / produced no successful
  result row — scan errored (SCAN_STATE_FAILED), or every target of
  info/detect/audit/fingerprint was unreachable/failed (or no targets
  resolved), or a firmware artifact was unreadable.

These tests assert the handler return value (the ``import_profile`` tests
already treat ``run()``'s int return as the exit code) AND, for a couple
of commands, the end-to-end ``main()`` → ``sys.exit`` wiring in app.py.

All offline — the scanner/detector/backend/audit/fingerprint seams are
mocked, so no socket is opened.
"""

from __future__ import annotations

import argparse
from typing import Any

import pytest

from dcent_toolbox.cli.app import main
from dcent_toolbox.cli.commands import audit, detect, fingerprint, info, scan
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerStatus


# ---------------------------------------------------------------------------
# arg builders (mirror the per-command test files)
# ---------------------------------------------------------------------------


def _scan_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        range="192.168.1.0/24",
        timeout=1.0,
        concurrency=50,
        no_identify=False,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _batch_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def test_scan_failure_returns_exit_1(capsys, monkeypatch):
    """A scan that raises must exit 1 so `scan ... || alert` fires."""
    async def boom(*args, **kwargs):
        raise RuntimeError("invalid CIDR")

    monkeypatch.setattr(scan, "scan_network", boom)
    rc = scan.run(_scan_args(range="not-a-cidr"))
    assert rc == 1
    # Envelope contents unchanged — the failure envelope is still emitted.
    assert "scan_failed" in capsys.readouterr().out


def test_scan_completed_zero_miners_returns_exit_0(capsys, monkeypatch):
    """Zero miners found is SUCCESS, not failure — exit 0."""
    async def empty(*args, **kwargs):
        return []

    monkeypatch.setattr(scan, "scan_network", empty)
    rc = scan.run(_scan_args())
    assert rc == 0
    assert "scan_completed" in capsys.readouterr().out


def test_scan_completed_with_miners_returns_exit_0(capsys, monkeypatch):
    async def found(*args, **kwargs):
        m = Miner(ip="192.168.1.10")
        m.firmware = FirmwareType.STOCK_BITMAIN
        return [m]

    monkeypatch.setattr(scan, "scan_network", found)
    assert scan.run(_scan_args()) == 0


def test_scan_dry_run_returns_exit_0(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("scan_network must not run during --dry-run")

    monkeypatch.setattr(scan, "scan_network", fail)
    assert scan.run(_scan_args(dry_run=True)) == 0


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------


def _wire_info(monkeypatch, miners, backend_factory):
    monkeypatch.setattr(info, "get_targets", lambda args: miners)

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", backend_factory)


class _LiveInfoBackend:
    async def get_info(self, miner):
        miner.firmware = FirmwareType.STOCK_BITMAIN
        miner.firmware_version = "1.0"

    async def get_status(self, miner):
        return MinerStatus(hashrate_ghs=13000.0, uptime=3600)

    async def get_pools(self, miner):
        return []


class _DeadInfoBackend:
    async def get_info(self, miner):
        return None

    async def get_status(self, miner):
        return None

    async def get_pools(self, miner):
        return []


def test_info_all_unreachable_returns_exit_1(monkeypatch):
    _wire_info(monkeypatch, [Miner(ip="10.9.9.9")], lambda m: _DeadInfoBackend())
    assert info.run(_batch_args(targets=["10.9.9.9"])) == 1


def test_info_collected_returns_exit_0(monkeypatch):
    _wire_info(monkeypatch, [Miner(ip="10.9.9.9")], lambda m: _LiveInfoBackend())
    assert info.run(_batch_args(targets=["10.9.9.9"])) == 0


def test_info_mixed_batch_returns_exit_0(monkeypatch):
    miners = [Miner(ip="10.0.0.1"), Miner(ip="10.0.0.2")]

    def factory(miner):
        return _LiveInfoBackend() if miner.ip == "10.0.0.1" else _DeadInfoBackend()

    _wire_info(monkeypatch, miners, factory)
    # One collected + one unreachable → the command did its job → exit 0.
    assert info.run(_batch_args(targets=["10.0.0.1", "10.0.0.2"])) == 0


def test_info_dry_run_returns_exit_0(monkeypatch):
    monkeypatch.setattr(info, "get_targets", lambda args: [Miner(ip="10.0.0.1")])
    assert info.run(_batch_args(dry_run=True)) == 0


def test_info_no_targets_returns_exit_1(monkeypatch):
    monkeypatch.setattr(info, "get_targets", lambda args: [])
    assert info.run(_batch_args()) == 1


# ---------------------------------------------------------------------------
# detect
# ---------------------------------------------------------------------------


def _wire_detect(monkeypatch, miners, detect_impl):
    monkeypatch.setattr(detect, "get_targets", lambda args: miners)
    monkeypatch.setattr(detect, "detect_firmware", detect_impl)


def test_detect_all_unreachable_returns_exit_1(monkeypatch):
    async def raises(miner, password=None):
        raise RuntimeError("SSH timeout")

    _wire_detect(monkeypatch, [Miner(ip="10.0.0.1")], raises)
    assert detect.run(_batch_args(targets=["10.0.0.1"])) == 1


def test_detect_identified_returns_exit_0(monkeypatch):
    async def known(miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS

    _wire_detect(monkeypatch, [Miner(ip="10.0.0.1")], known)
    assert detect.run(_batch_args(targets=["10.0.0.1"])) == 0


def test_detect_firmware_unknown_but_reachable_returns_exit_0(monkeypatch):
    """A reachable host running unrecognized firmware is NOT a failure —
    the probe completed. Exit 0 (do not fire `|| alert`)."""
    async def unknown(miner, password=None):
        miner.firmware = FirmwareType.UNKNOWN

    _wire_detect(monkeypatch, [Miner(ip="10.0.0.1")], unknown)
    assert detect.run(_batch_args(targets=["10.0.0.1"])) == 0


def test_detect_mixed_batch_returns_exit_0(monkeypatch):
    miners = [Miner(ip="10.0.0.1"), Miner(ip="10.0.0.2")]

    async def mixed(miner, password=None):
        if miner.ip == "10.0.0.1":
            miner.firmware = FirmwareType.VNISH
        else:
            raise RuntimeError("HTTP 502")

    _wire_detect(monkeypatch, miners, mixed)
    assert detect.run(_batch_args(targets=["10.0.0.1", "10.0.0.2"])) == 0


def test_detect_no_targets_returns_exit_1(monkeypatch):
    monkeypatch.setattr(detect, "get_targets", lambda args: [])
    assert detect.run(_batch_args()) == 1


# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------


class _AuditReport:
    def __init__(self, ip, findings, firmware="vnish"):
        self.ip = ip
        self.firmware = firmware
        self.findings = findings

    @property
    def critical_count(self):
        return 0

    @property
    def high_count(self):
        return 0

    def to_dict(self):
        return {"ip": self.ip, "firmware": self.firmware, "findings": self.findings}


def _wire_audit(monkeypatch, miners, audit_impl):
    monkeypatch.setattr(audit, "get_targets", lambda args: miners)

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", audit_impl)


def test_audit_all_unreachable_returns_exit_1(monkeypatch):
    async def raises(miner, password=None):
        raise RuntimeError("SSH timeout")

    _wire_audit(monkeypatch, [Miner(ip="10.0.0.1")], raises)
    assert audit.run(_batch_args(targets=["10.0.0.1"])) == 1


def test_audit_clean_returns_exit_0(monkeypatch):
    async def clean(miner, password=None):
        return _AuditReport(miner.ip, findings=[])

    _wire_audit(monkeypatch, [Miner(ip="10.0.0.1")], clean)
    # A clean audit COMPLETED — exit 0.
    assert audit.run(_batch_args(targets=["10.0.0.1"])) == 0


def test_audit_findings_present_returns_exit_0(monkeypatch):
    async def dirty(miner, password=None):
        return _AuditReport(miner.ip, findings=["DCENT-2026-001"])

    _wire_audit(monkeypatch, [Miner(ip="10.0.0.1")], dirty)
    # DETECTING findings is a successful audit, not an operation failure.
    assert audit.run(_batch_args(targets=["10.0.0.1"])) == 0


def test_audit_dry_run_returns_exit_0(monkeypatch):
    monkeypatch.setattr(audit, "get_targets", lambda args: [Miner(ip="10.0.0.1")])
    assert audit.run(_batch_args(dry_run=True)) == 0


def test_audit_no_targets_returns_exit_1(monkeypatch):
    monkeypatch.setattr(audit, "get_targets", lambda args: [])
    assert audit.run(_batch_args()) == 1


def test_audit_firmware_missing_path_returns_exit_1(tmp_path):
    missing = str(tmp_path / "does-not-exist.tar.gz")
    args = argparse.Namespace(
        targets=["firmware", missing], dry_run=False, output_format="json",
    )
    assert audit.run(args) == 1


def test_audit_firmware_usage_error_returns_exit_1():
    # `dcent audit firmware` with no path is a usage error → exit 1.
    args = argparse.Namespace(
        targets=["firmware"], dry_run=False, output_format="table",
    )
    assert audit.run(args) == 1


def test_audit_firmware_dry_run_returns_exit_0():
    args = argparse.Namespace(
        targets=["firmware", "/nonexistent.tar"],
        dry_run=True,
        output_format="json",
    )
    assert audit.run(args) == 0


def test_audit_self_returns_exit_0():
    # The local posture check always RUNS to completion — findings-present
    # is a result, not an operation failure. Exit 0.
    args = argparse.Namespace(
        targets=["self"], dry_run=False, output_format="json",
    )
    assert audit.run(args) == 0


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------


class _FpBoardType:
    def __init__(self, value):
        self.value = value


class _FpFeas:
    def __init__(self, value):
        self.value = value


class _FakeFp:
    def __init__(self, ip, board_type="zynq"):
        self.ip = ip
        self.board_type = _FpBoardType(board_type)
        self.board_variant = "C55"
        self.soc = "Zynq-7010"
        self.architecture = "armv7l"
        self.kernel = ""
        self.boot_source = ""
        self.efuse_status = ""
        self.memory_mb = 256
        self.storage_type = "nand"
        self.miner_model = "S9"
        self.unlocks = []
        self.feasibility = _FpFeas("easy")

    def to_dict(self):
        return {"ip": self.ip, "board_type": self.board_type.value}


def _wire_fp(monkeypatch, miners, fp_impl):
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: miners)

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fp_impl)


def test_fingerprint_all_unreachable_returns_exit_1(monkeypatch):
    async def raises(miner, password=None):
        raise RuntimeError("SSH timeout")

    _wire_fp(monkeypatch, [Miner(ip="10.0.0.1")], raises)
    assert fingerprint.run(
        argparse.Namespace(targets=["10.0.0.1"], dry_run=False,
                           output_format="json", runnable_unlocks=False)
    ) == 1


def test_fingerprint_identified_returns_exit_0(monkeypatch):
    async def known(miner, password=None):
        return _FakeFp(miner.ip, board_type="zynq")

    _wire_fp(monkeypatch, [Miner(ip="10.0.0.1")], known)
    assert fingerprint.run(
        argparse.Namespace(targets=["10.0.0.1"], dry_run=False,
                           output_format="json", runnable_unlocks=False)
    ) == 0


def test_fingerprint_unidentified_but_reachable_returns_exit_0(monkeypatch):
    """board_type=unknown but the op completed → reached the target → 0."""
    async def unknown_board(miner, password=None):
        return _FakeFp(miner.ip, board_type="unknown")

    _wire_fp(monkeypatch, [Miner(ip="10.0.0.1")], unknown_board)
    assert fingerprint.run(
        argparse.Namespace(targets=["10.0.0.1"], dry_run=False,
                           output_format="json", runnable_unlocks=False)
    ) == 0


def test_fingerprint_no_targets_returns_exit_1(monkeypatch):
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [])
    assert fingerprint.run(
        argparse.Namespace(targets=["x"], dry_run=False,
                           output_format="json", runnable_unlocks=False)
    ) == 1


# ---------------------------------------------------------------------------
# end-to-end main() dispatch → sys.exit wiring (app.py)
# ---------------------------------------------------------------------------


def test_main_scan_failure_exits_process_1(monkeypatch):
    """`dcent scan` that crashes must make the PROCESS exit 1 (SystemExit)
    — this is the `dcent scan ... || alert` fix at the dispatch layer."""
    async def boom(*args, **kwargs):
        raise RuntimeError("invalid CIDR")

    monkeypatch.setattr(scan, "scan_network", boom)
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--json", "--range", "not-a-cidr"])
    assert exc.value.code == 1


def test_main_scan_completed_zero_miners_exits_process_0(monkeypatch):
    """A clean scan that found nothing must NOT raise SystemExit — exit 0."""
    async def empty(*args, **kwargs):
        return []

    from dcent_toolbox.core.lan_discovery import LanDiscoveryResult

    monkeypatch.setattr(scan, "discover_without_cidr", lambda **kw: LanDiscoveryResult((), (), False, "fixture"))
    monkeypatch.setattr(scan, "resolve_scan_range", lambda _: "192.0.2.0/30")
    monkeypatch.setattr(scan, "probe_presence", empty)
    monkeypatch.setattr(scan, "scan_hosts", empty)
    monkeypatch.setattr(scan, "scan_network", empty)
    # No SystemExit raised → success (exit 0).
    main(["scan", "--json"])


def test_main_info_all_unreachable_exits_process_1(monkeypatch):
    """`dcent info <dead-host>` must make the process exit 1."""
    monkeypatch.setattr(info, "get_targets", lambda args: [Miner(ip="10.9.9.9")])

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _DeadInfoBackend())
    with pytest.raises(SystemExit) as exc:
        main(["info", "--json", "10.9.9.9"])
    assert exc.value.code == 1


def test_main_info_collected_exits_process_0(monkeypatch):
    monkeypatch.setattr(info, "get_targets", lambda args: [Miner(ip="10.9.9.9")])

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _LiveInfoBackend())
    # No SystemExit → success.
    main(["info", "--json", "10.9.9.9"])
