# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import held_s9_fdt_capability_evidence as evidence_module
from dcent_toolbox.core.flattened_device_tree import FdtFormatError
from dcent_toolbox.core.held_s9_fdt_capability_evidence import (
    HeldS9FdtCapabilityEvidenceError,
    SOURCE_RELATIVE_PATH,
    SOURCE_SHA256,
    SOURCE_SIZE_BYTES,
    analyze_held_s9_fdt_capability_evidence,
    main,
    render_held_s9_fdt_capability_evidence,
)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_DTB = _REPO_ROOT / SOURCE_RELATIVE_PATH


def _source_at(root: Path) -> Path:
    source = root / SOURCE_RELATIVE_PATH
    source.parent.mkdir(parents=True)
    return source


def test_missing_wrong_size_and_wrong_hash_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(HeldS9FdtCapabilityEvidenceError, match="snapshot read failed"):
        analyze_held_s9_fdt_capability_evidence(tmp_path)

    source = _source_at(tmp_path)
    source.write_bytes(b"short")
    with pytest.raises(HeldS9FdtCapabilityEvidenceError, match="size drift"):
        analyze_held_s9_fdt_capability_evidence(tmp_path)

    source.write_bytes(bytes(SOURCE_SIZE_BYTES))
    with pytest.raises(HeldS9FdtCapabilityEvidenceError, match="SHA-256 drift"):
        analyze_held_s9_fdt_capability_evidence(tmp_path)


def test_symlink_source_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        Path,
        "lstat",
        lambda _path: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777),
    )

    with pytest.raises(HeldS9FdtCapabilityEvidenceError, match="not a regular file"):
        analyze_held_s9_fdt_capability_evidence(tmp_path)


def test_fdt_parser_errors_are_normalized(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        evidence_module,
        "_read_exact_snapshot",
        lambda _path: (bytes(SOURCE_SIZE_BYTES), object()),
    )
    monkeypatch.setattr(
        evidence_module,
        "parse_fdt",
        lambda _snapshot, limits: (_ for _ in ()).throw(FdtFormatError("synthetic drift")),
    )

    with pytest.raises(
        HeldS9FdtCapabilityEvidenceError,
        match="structure/property drift: synthetic drift",
    ):
        analyze_held_s9_fdt_capability_evidence(Path("unused"))


@pytest.mark.skipif(not _HELD_DTB.is_file(), reason="exact held S9 DTB is absent")
def test_exact_held_s9_fdt_evidence_is_deterministic_and_non_authorizing() -> None:
    assert _HELD_DTB.stat().st_size == SOURCE_SIZE_BYTES
    assert hashlib.sha256(_HELD_DTB.read_bytes()).hexdigest() == SOURCE_SHA256

    first = render_held_s9_fdt_capability_evidence(_REPO_ROOT)
    second = render_held_s9_fdt_capability_evidence(_REPO_ROOT)
    assert first == second
    assert len(first.encode("ascii")) == 3_117
    assert hashlib.sha256(first.encode("ascii")).hexdigest() == (
        "ad86b5ecebcdf50a1028099d23d2c2eeb91f1720a7ecfdf7d5cd46ce0aa01810"
    )

    evidence = json.loads(first)
    assert evidence["fdt"] == {
        "format": "flattened-device-tree-v17",
        "node_count": 72,
        "property_count": 416,
        "reservation_count": 1,
        "structural_status": "verified",
    }
    assert evidence["registry_assessment"] == {
        "bounded_increment": "exact-held-vendor-dtb-topology-evidence",
        "identity": "fpga_fifo_carriers::am1-s9",
        "prior_state": "registered-unassessed",
    }
    topology = evidence["vendor_declared_topology"]
    assert topology["root_model"] == "AntMiner S9 Miner Control Board"
    assert topology["root_compatible"] == "xlnx,zynq-7000"
    assert topology["gpio_controllers"] == [
        {
            "base_address": 0x41200000,
            "declared_direction": "all-inputs",
            "gpio_width": 9,
            "path": "/amba_pl/gpio@41200000",
            "window_size_bytes": 0x10000,
        },
        {
            "base_address": 0x41210000,
            "declared_direction": "all-outputs",
            "gpio_width": 13,
            "path": "/amba_pl/gpio@41210000",
            "window_size_bytes": 0x10000,
        },
    ]
    assert topology["i2c_controller"]["base_address"] == 0x41600000
    assert len(topology["generic_uio_windows"]) == 14
    assert topology["generic_uio_windows"][0]["role"] == "fan-control"
    assert topology["generic_uio_windows"][-1]["role"] == "miner-glitch-monitor"

    proof = evidence["proof_scope"]
    assert proof["vendor_declared_topology_only"] is True
    assert proof["analysis_authorized"] is True
    assert all(
        proof[key] is False
        for key in (
            "board_identity_authority",
            "filesystem_mutation",
            "install_authority",
            "recovery_authority",
            "register_access_authority",
            "runtime_address_authority",
            "writer_authority",
        )
    )
    assert proof["device_contact"] == "none"
    assert proof["network_contact"] == "none"


def test_cli_fails_closed_without_writing_stdout(tmp_path: Path, capsys) -> None:
    assert main([str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error:" in captured.err
