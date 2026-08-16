"""CLI gates for CV1835 runtime staging never contact by default."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import cv1835_runtime
from dcent_toolbox.core.cv1835_nvdata_prep import (
    ADMITTED_RUNTIME_HELPER,
    ADMITTED_SOURCE_RUNTIME,
    Cv1835OpenRuntimeEvidence,
    prepare_cv1835_nvdata_runtime_bundle,
)
from dcent_toolbox.core.cv1835_nvdata_runtime import Cv1835RuntimeRemoteError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="output_format", action="store_const", const="json")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--password")
    parser.add_argument("--timeout", type=float, default=30.0)
    subparsers = parser.add_subparsers(dest="command", required=True)
    cv1835_runtime.register(subparsers)
    return parser


def _bundle(tmp_path: Path) -> Path:
    payload = tmp_path / "payload"
    payload.write_bytes(b"runtime")
    output = tmp_path / "bundle"
    prepare_cv1835_nvdata_runtime_bundle(
        payload_path=payload,
        output_dir=output,
        evidence=Cv1835OpenRuntimeEvidence(
            board_target="cv1835-s19jpro",
            soc="cv1835",
            source_runtime=ADMITTED_SOURCE_RUNTIME,
            root_shell=True,
            emmc_device="/dev/mmcblk0",
            config_partition="/dev/mmcblk0p5",
            nvdata_partition="/dev/mmcblk0p7",
            nvdata_mount="/nvdata",
            nvdata_filesystem="ext4",
            anthillos_runtime_helper=ADMITTED_RUNTIME_HELPER,
        ),
    )
    return output


def test_stage_defaults_to_no_contact_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("default stage contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--json",
            "cv1835-runtime",
            "stage",
            "192.0.2.10",
            "--bundle",
            str(_bundle(tmp_path)),
        ]
    )

    assert args.func(args) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["device_contact"] == "none"
    assert output["execution_state"] == "not_started"
    assert output["external_reinjection_required"] is True


def test_execute_missing_one_gate_refuses_before_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("incomplete gates contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--yes",
            "cv1835-runtime",
            "stage",
            "192.0.2.10",
            "--bundle",
            str(_bundle(tmp_path)),
            "--execute",
            "--allow-nvdata-candidate-write",
            "--confirm-token",
            "CV1835-STAGE:192.0.2.10:cv1835-s19jpro",
        ]
    )

    with pytest.raises(Cv1835RuntimeRemoteError, match="contact refused"):
        args.func(args)


def test_execute_requires_distinct_first_contact_host_key_acknowledgement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("missing host-key acknowledgement contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--yes",
            "cv1835-runtime",
            "stage",
            "192.0.2.10",
            "--bundle",
            str(_bundle(tmp_path)),
            "--execute",
            "--allow-nvdata-candidate-write",
            "--acknowledge-external-reinjection-required",
            "--confirm-token",
            "CV1835-STAGE:192.0.2.10:cv1835-s19jpro",
        ]
    )

    with pytest.raises(Cv1835RuntimeRemoteError, match="first-contact-host-key"):
        args.func(args)


def test_invalid_deployment_id_refuses_before_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("invalid deployment id contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--yes",
            "cv1835-runtime",
            "stage",
            "192.0.2.10",
            "--bundle",
            str(_bundle(tmp_path)),
            "--execute",
            "--allow-nvdata-candidate-write",
            "--acknowledge-external-reinjection-required",
            "--confirm-token",
            "CV1835-STAGE:192.0.2.10:cv1835-s19jpro",
            "--deployment-id",
            "NOT-HEX",
        ]
    )

    with pytest.raises(Cv1835RuntimeRemoteError, match="contact refused"):
        args.func(args)


def test_rollback_defaults_to_no_contact_plan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("default rollback contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--json",
            "cv1835-runtime",
            "rollback",
            "192.0.2.10",
            "--deployment-id",
            "0123456789abcdef",
        ]
    )

    assert args.func(args) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["device_contact"] == "none"
    assert output["required_confirmation_token"].startswith("CV1835-ROLLBACK:")


def test_reinject_defaults_to_no_contact_plan(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("default reinjection contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--json",
            "cv1835-runtime",
            "reinject",
            "192.0.2.10",
            "--deployment-id",
            "0123456789abcdef",
        ]
    )

    assert args.func(args) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["device_contact"] == "none"
    assert output["external_janitor_mode"] == "explicit_one_shot_only"
    assert output["automatic_on_device_boot_hook_proven"] is False
    assert output["local_dcent_payload_start_authorized"] is False
    assert output["required_confirmation_token"].startswith("CV1835-REINJECT:")


def test_reinject_missing_one_gate_refuses_before_contact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("incomplete reinjection gates contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--yes",
            "cv1835-runtime",
            "reinject",
            "192.0.2.10",
            "--deployment-id",
            "0123456789abcdef",
            "--execute",
            "--allow-vendor-overlay-reinjection",
            "--acknowledge-vendor-helper-volatile-mutations",
            "--acknowledge-no-local-boot-hook",
            "--acknowledge-first-contact-host-key",
            "--confirm-token",
            "CV1835-REINJECT:192.0.2.10:cv1835-s19jpro:0123456789abcdef",
        ]
    )

    with pytest.raises(Cv1835RuntimeRemoteError, match="contact refused"):
        args.func(args)


def test_reinject_invalid_delay_refuses_before_contact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def forbidden_contact(_args):
        raise AssertionError("invalid verification delay contacted a miner")

    monkeypatch.setattr(cv1835_runtime, "_connect_session", forbidden_contact)
    args = _parser().parse_args(
        [
            "--yes",
            "cv1835-runtime",
            "reinject",
            "192.0.2.10",
            "--deployment-id",
            "0123456789abcdef",
            "--verify-delay-seconds",
            "61",
            "--execute",
        ]
    )

    with pytest.raises(Cv1835RuntimeRemoteError, match="verify-delay-seconds"):
        args.func(args)
