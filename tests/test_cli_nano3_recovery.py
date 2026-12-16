# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CLI smoke for ``dcent nano3-recovery`` (gap G4): plan/build/inspect/import.

Local host files only — no device, no block device, no network.  The fixture
reuses the exact payload-contract helpers from
``test_nano3_recovery_payload`` so the CLI is exercised against the same
admitted format the writer suite proves.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.app import main
from dcent_toolbox.cli.commands import nano3_recovery as command
from dcent_toolbox.core import nano3_recovery_payload as payload_module

from tests.test_nano3_recovery_payload import _expected, _inputs, _sha


@pytest.fixture
def loader(monkeypatch: pytest.MonkeyPatch) -> bytes:
    data = b"pinned-test-read-lba-loader"
    monkeypatch.setattr(payload_module, "TRUSTED_READ_LBA_LOADER_SHA256", _sha(data))
    return data


@pytest.fixture
def medium_set(loader: bytes, tmp_path: Path) -> dict:
    """A CLI-shaped workspace: bindings record + input dir (+ composed set)."""
    inputs = _inputs(loader)
    expected = _expected(inputs)
    input_dir = tmp_path / "inputs"
    input_dir.mkdir()
    for item in inputs:
        (input_dir / item.filename).write_bytes(item.data)
    from dcent_toolbox.core.nano3_recovery_medium_writer import (
        nano3_recovery_expected_bindings_record,
    )

    bindings_path = tmp_path / "bindings.json"
    bindings_path.write_text(
        json.dumps(
            nano3_recovery_expected_bindings_record(expected), indent=2, sort_keys=True
        ),
        encoding="utf-8",
    )
    return {
        "inputs": inputs,
        "expected": expected,
        "input_dir": input_dir,
        "bindings": bindings_path,
    }


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="dcent")
    command.register(root.add_subparsers(dest="command"))
    return root


def test_command_is_registered_in_the_app_tree() -> None:
    root = parser()
    args = root.parse_args(
        ["nano3-recovery", "plan", "--bindings", "b.json", "--input-dir", "in/"]
    )
    assert args.func is command.run
    assert args.nano3_recovery_mode == "plan"


@pytest.mark.parametrize(
    "mode,required",
    [
        ("plan", ["--bindings", "b.json", "--input-dir", "in/"]),
        ("build", ["--bindings", "b.json", "--input-dir", "in/", "--output", "out.img"]),
        ("inspect", ["--image", "m.img"]),
        ("import", ["--image", "m.img", "--output-dir", "out/"]),
    ],
)
@pytest.mark.parametrize(
    "forbidden", ["--device", "--flash", "--kburn", "--yes", "--execute"]
)
def test_no_device_or_execution_authority_flags(mode: str, required: list, forbidden: str) -> None:
    with pytest.raises(SystemExit) as error:
        parser().parse_args(["nano3-recovery", mode, *required, forbidden, "unused"])
    assert error.value.code == 2


def test_full_cli_journey_plan_build_inspect_import(
    loader: bytes, medium_set: dict, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    image = tmp_path / "nano3-recovery-medium.img"

    main([
        "--json", "nano3-recovery", "plan",
        "--bindings", str(medium_set["bindings"]),
        "--input-dir", str(medium_set["input_dir"]),
    ])
    planned = json.loads(capsys.readouterr().out)
    assert planned["state"] == "planned"
    assert planned["device_contact"] == "none"
    assert planned["physical_medium_written"] is False

    main([
        "--json", "nano3-recovery", "build",
        "--bindings", str(medium_set["bindings"]),
        "--input-dir", str(medium_set["input_dir"]),
        "--output", str(image),
    ])
    built = json.loads(capsys.readouterr().out)
    assert built["state"] == "composed"
    assert built["verified_by_inspector"] is True
    assert image.is_file()
    assert Path(str(image) + ".manifest.json").is_file()

    main(["--json", "nano3-recovery", "inspect", "--image", str(image)])
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["state"] == "inspected"
    assert inspected["bindings_source"] == "manifest-record"
    assert inspected["rail_consumption"]["rollback"]["partitions"] == [
        "rootfs_1",
        "rootfs_2",
    ]

    out_dir = tmp_path / "extracted"
    out_dir.mkdir()
    # ADV-S19-11: import WITHOUT the caller-owned bindings record refuses —
    # the medium's own manifest is not a trust anchor for extraction.
    with pytest.raises(SystemExit) as error:
        main([
            "--json", "nano3-recovery", "import",
            "--image", str(image),
            "--output-dir", str(out_dir),
        ])
    assert error.value.code == 2
    refused = json.loads(capsys.readouterr().out)
    assert refused["state"] == "refused"
    assert "not a trust anchor" in refused["error"]
    # The honest flow: the same caller-owned record the build consumed.
    main([
        "--json", "nano3-recovery", "import",
        "--image", str(image),
        "--output-dir", str(out_dir),
        "--bindings", str(medium_set["bindings"]),
    ])
    imported = json.loads(capsys.readouterr().out)
    assert imported["state"] == "imported"
    assert imported["bindings_source"] == "caller-owned-record"
    assert imported["device_write_authority"] is False
    by_role = {item.role: item.data for item in medium_set["inputs"]}
    for row in imported["extracted"]:
        assert (out_dir / row["filename"]).read_bytes() == by_role[row["role"]]
        assert row["sha256"] == hashlib.sha256(by_role[row["role"]]).hexdigest()


def test_cli_refuses_missing_inputs_structured(
    loader: bytes, medium_set: dict, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    (medium_set["input_dir"] / "RECOVER.txt").unlink()
    with pytest.raises(SystemExit) as error:
        main([
            "--json", "nano3-recovery", "build",
            "--bindings", str(medium_set["bindings"]),
            "--input-dir", str(medium_set["input_dir"]),
            "--output", str(tmp_path / "out.img"),
        ])
    assert error.value.code == 2
    refused = json.loads(capsys.readouterr().out)
    assert refused["state"] == "refused"
    assert "instructions" in refused["error"]
    assert refused["device_contact"] == "none"
    assert refused["device_write_authority"] is False
    assert not (tmp_path / "out.img").exists()


def test_cli_refuses_device_output_path(
    loader: bytes, medium_set: dict, capsys: pytest.CaptureFixture
) -> None:
    with pytest.raises(SystemExit) as error:
        main([
            "--json", "nano3-recovery", "build",
            "--bindings", str(medium_set["bindings"]),
            "--input-dir", str(medium_set["input_dir"]),
            "--output", "/dev/sdb",
        ])
    assert error.value.code == 2
    refused = json.loads(capsys.readouterr().out)
    assert refused["state"] == "refused"
    assert "block device" in refused["error"]


def test_cli_import_accepts_explicit_caller_bindings(
    loader: bytes, medium_set: dict, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    image = tmp_path / "medium.img"
    main([
        "--json", "nano3-recovery", "build",
        "--bindings", str(medium_set["bindings"]),
        "--input-dir", str(medium_set["input_dir"]),
        "--output", str(image),
    ])
    capsys.readouterr()
    out_dir = tmp_path / "extracted"
    out_dir.mkdir()
    main([
        "--json", "nano3-recovery", "import",
        "--image", str(image),
        "--output-dir", str(out_dir),
        "--bindings", str(medium_set["bindings"]),
    ])
    imported = json.loads(capsys.readouterr().out)
    assert imported["state"] == "imported"
    assert imported["bindings_source"] == "caller-owned-record"
