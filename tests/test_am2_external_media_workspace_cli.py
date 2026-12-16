# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import am2_external_media


def _parsed(*argv):
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(["sdcard", "am2-build", *argv])
    args.output_format = "json"
    return args


def _inputs(**overrides):
    values = dict.fromkeys((
        "rootfs", "runtime", "output", "artifacts", "payload_tar", "payload_dir",
        "bitstream", "xil_config", "size_mb",
    ))
    values.update(overrides)
    return values


def _closed_api(monkeypatch, *, result=None, allow_prepare=True):
    calls = []
    response = result if result is not None else {
        "success": True,
        "state": "donor_verified_build_ready",
        "device_contact": "none",
        "block_device_write": "none",
        "persistent_install_authorized": False,
        "nand_mutation_authorized": False,
    }

    def prepare(target, **kwargs):
        if not allow_prepare:
            raise AssertionError("refused legacy args must not reach the media API")
        calls.append((target, kwargs))
        return {**response, "board_target": target}

    async def forbidden_writer(*args, **kwargs):
        raise AssertionError("workspace selection must not open a device")

    monkeypatch.setattr(am2_external_media, "prepare_am2_external_media", prepare)
    monkeypatch.setattr(sdcard, "write_sdcard", forbidden_writer)
    return calls


def test_parser_has_explicit_workspace_path_without_a_generic_root_attribute():
    args = _parsed("--repo-root", "operator workspace", "--dry-run")
    assert args.am2_repo_root == Path("operator workspace")
    assert not hasattr(args, "repo_root")
    assert args.func is sdcard.run_am2_build
    assert args.build_args == []


def test_parser_omitted_workspace_keeps_the_default():
    args = _parsed("--dry-run")
    assert args.am2_repo_root is None
    assert args.board_target is None


def test_parser_requires_a_value_for_explicit_workspace():
    with pytest.raises(SystemExit) as failure:
        _parsed("--repo-root")
    assert failure.value.code == 2


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("selected_root", [Path("relative workspace"), "~/operator workspace"])
def test_handler_forwards_only_the_explicit_workspace(
    monkeypatch, capsys, tmp_path, dry_run, selected_root,
):
    monkeypatch.setenv("HOME", str(tmp_path / "private-home"))
    args = SimpleNamespace(
        output_format="json", build_args=[], board_target="am2-s17p",
        dry_run=dry_run, am2_repo_root=selected_root,
        rootfs="relative-rootfs", runtime="relative-runtime",
    )
    calls = _closed_api(monkeypatch)
    sdcard.run_am2_build(args)
    document = json.loads(capsys.readouterr().out)
    assert calls == [("am2-s17p", {
        "execute": not dry_run,
        "builder_inputs": _inputs(rootfs="relative-rootfs", runtime="relative-runtime"),
        "repo_root": Path(selected_root).expanduser(),
    })]
    assert document["device_contact"] == document["block_device_write"] == "none"
    assert document["persistent_install_authorized"] is False
    assert document["nand_mutation_authorized"] is False


def test_real_parser_forwards_workspace_with_exact_s19j_input_flags(monkeypatch, capsys):
    args = _parsed(
        "--repo-root", "companion source", "--board-target", "am2-s19j",
        "--artifacts", "local-boot", "--payload-dir", "local-rootfs", "--dry-run",
    )
    calls = _closed_api(monkeypatch)
    args.func(args)
    json.loads(capsys.readouterr().out)
    assert calls == [("am2-s19j", {
        "execute": False,
        "builder_inputs": _inputs(artifacts="local-boot", payload_dir="local-rootfs"),
        "repo_root": Path("companion source"),
    })]


@pytest.mark.parametrize("namespace_kind", ["parsed", "old", "explicit-none"])
def test_omitted_workspace_preserves_the_exact_legacy_api_keyword_set(
    monkeypatch, capsys, namespace_kind,
):
    if namespace_kind == "parsed":
        args = _parsed("--board-target", "am2-s17p", "--dry-run")
    else:
        args = SimpleNamespace(
            output_format="json", build_args=[], board_target="am2-s17p", dry_run=True,
        )
        if namespace_kind == "explicit-none":
            args.am2_repo_root = None
        else:
            assert not hasattr(args, "am2_repo_root")
    calls = _closed_api(monkeypatch)
    sdcard.run_am2_build(args)
    json.loads(capsys.readouterr().out)
    assert calls == [("am2-s17p", {"execute": False, "builder_inputs": _inputs()})]


@pytest.mark.parametrize("state", [
    "builder_missing", "builder_failed", "policy_refused", "input_required",
])
def test_api_failure_is_preserved_and_cannot_reach_the_writer(monkeypatch, capsys, state):
    failure = {
        "success": False, "state": state, "message": "authored API refusal",
        "device_contact": "none", "block_device_write": "none",
        "persistent_install_authorized": False, "nand_mutation_authorized": False,
    }
    args = _parsed(
        "--repo-root", "operator source", "--board-target", "am2-s17p",
        "--device", "never-open-device", "--accept-lab-media",
    )
    calls = _closed_api(monkeypatch, result=failure)
    args.func(args)
    document = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0][1]["repo_root"] == Path("operator source")
    assert all(document[key] == value for key, value in failure.items())
    assert document["requested_device"] == "never-open-device"


def test_workspace_preserves_the_allowed_legacy_variant_and_donor_only(monkeypatch, capsys):
    args = _parsed(
        "--repo-root", "operator source", "--", "--variant", "s17p", "--verify-donor-only",
    )
    calls = _closed_api(monkeypatch)
    args.func(args)
    json.loads(capsys.readouterr().out)
    assert calls == [("am2-s17p", {
        "execute": False, "builder_inputs": _inputs(), "repo_root": Path("operator source"),
    })]


def test_workspace_option_does_not_expand_the_legacy_remainder_allowlist(monkeypatch, capsys):
    args = _parsed("--", "--repo-root", "not-an-allowed-legacy-option")
    calls = _closed_api(monkeypatch, allow_prepare=False)
    args.func(args)
    document = json.loads(capsys.readouterr().out)
    assert calls == []
    assert document["success"] is False
    assert document["error_state"] == "legacy_arg_refused"
