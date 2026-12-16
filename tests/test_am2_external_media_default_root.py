# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from dcent_toolbox.core import am2_external_media as media
from dcent_toolbox.core import vnish_sd_builder


TARGETS = (
    "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
    "am2-s19pro", "am2-s19j",
)


def _source_layout(tmp_path, monkeypatch, *, nested_checkout):
    outer = tmp_path / "workspace"
    (outer / "projects").mkdir(parents=True)
    (outer / "knowledge-base").mkdir()
    root = outer / "projects" / "nested-checkout" if nested_checkout else outer
    core = root / "projects" / "dcent-toolbox" / "src" / "dcent_toolbox" / "core"
    core.mkdir(parents=True)
    (root / "knowledge-base").mkdir(exist_ok=True)
    # Exercise the maintained helper itself, selecting the nearest marked checkout.
    monkeypatch.setattr(media, "__file__", str(core / "am2_external_media.py"))
    monkeypatch.setattr(vnish_sd_builder, "__file__", str(core / "vnish_sd_builder.py"))
    unrelated = tmp_path / "unrelated-cwd"
    unrelated.mkdir()
    monkeypatch.chdir(unrelated)
    return root


def _builder(root, target):
    path = root / media.AM2_MEDIA_SPECS[target].builder_relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    return path


def _s19j_inputs(root):
    artifacts = root / "local-artifacts"
    artifacts.mkdir()
    records = {}
    for name in ("BOOT.bin", "uImage", "devicetree.dtb"):
        body = ("authored fixture " + name).encode()
        (artifacts / name).write_bytes(body)
        records[name] = {
            "bytes": len(body), "present": True,
            "sha256": hashlib.sha256(body).hexdigest(), "source_name": name,
        }
    (artifacts / "artifacts.manifest.json").write_text(
        json.dumps({
            "artifacts": records, "board_target": "am2-s19j",
            "control_board_family": "zynq-bm3-am2",
            "media_target": "am2-s19jpro-sd",
            "provenance_scope": "local-snapshot-integrity-only",
            "ready_for_complete_build": True,
            "schema": "dcentos.am2_sd_artifacts_stage.v2",
        }), encoding="utf-8",
    )
    return {"artifacts": "local-artifacts"}


@pytest.mark.parametrize("nested_checkout", [False, True], ids=["checkout", "nested-checkout"])
@pytest.mark.parametrize("target", TARGETS)
def test_default_root_reaches_exact_builder_from_unrelated_cwd(
    tmp_path, monkeypatch, nested_checkout, target,
):
    root = _source_layout(tmp_path, monkeypatch, nested_checkout=nested_checkout)
    builder = _builder(root, target)
    if target == "am2-s19j":
        inputs = _s19j_inputs(root)
    else:
        (root / "rootfs.fixture").write_bytes(b"inert rootfs input")
        (root / "runtime.fixture").write_bytes(b"inert runtime input")
        inputs = {"rootfs": "rootfs.fixture", "runtime": "runtime.fixture"}
    calls = []

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="fixture verified", stderr="")

    # Deliberately omit repo_root, as the real am2-build handler does.
    result = media.prepare_am2_external_media(target, runner=runner, builder_inputs=inputs)
    spec = media.AM2_MEDIA_SPECS[target]
    assert result["success"] is True
    assert result["state"] == (
        "inputs_verified_build_ready" if target == "am2-s19j"
        else "donor_verified_build_ready"
    )
    expected = ["bash", str(builder), *spec.fixed_args]
    if target == "am2-s19j":
        expected += ["--artifacts", "local-artifacts", "--validate-inputs-only"]
    else:
        expected += [
            "--verify-donor-only", "--rootfs", str(root / "rootfs.fixture"),
            "--runtime", str(root / "runtime.fixture"),
        ]
    assert calls == [(expected, {
        "cwd": str(root), "check": False, "capture_output": True, "text": True,
    })]
    assert result["image_path"] == str(root / spec.image_relative)
    assert not Path(result["image_path"]).exists()
    assert result["external_media_mode"] == "boot_only"
    assert result["external_media_authorization"] == "lab_only"
    assert result["persistent_install_authorized"] is False
    assert result["nand_mutation_authorized"] is False
    assert result["device_contact"] == "none"
    assert result["block_device_write"] == "none"


def test_explicit_root_bypasses_default_helper(tmp_path, monkeypatch):
    root = tmp_path / "explicit"
    builder = _builder(root, "am2-s17p")
    calls = []

    def forbidden_default():
        raise AssertionError("explicit root must remain authoritative")

    def runner(command, **kwargs):
        calls.append((command, kwargs["cwd"]))
        return subprocess.CompletedProcess(command, 0, stdout="verified", stderr="")

    monkeypatch.setattr(media, "repo_root_from_here", forbidden_default)
    result = media.prepare_am2_external_media("am2-s17p", repo_root=root, runner=runner)
    assert result["success"] is True
    assert calls == [([
        "bash", str(builder), "--variant", "s17p", "--verify-donor-only",
    ], str(root))]


def test_default_root_still_refuses_missing_builder(tmp_path, monkeypatch):
    root = _source_layout(tmp_path, monkeypatch, nested_checkout=False)

    def forbidden_runner(*args, **kwargs):
        raise AssertionError("missing builder must not run")

    result = media.prepare_am2_external_media("am2-s17p", runner=forbidden_runner)
    assert result["success"] is False
    assert result["state"] == "builder_missing"
    assert str(root / media.AM2_MEDIA_SPECS["am2-s17p"].builder_relative) in result["message"]


def test_unknown_target_still_refuses_before_root_or_runner(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unknown target must not resolve paths or run")

    monkeypatch.setattr(media, "repo_root_from_here", forbidden)
    result = media.prepare_am2_external_media("am2-future", runner=forbidden)
    assert result["success"] is False
    assert result["state"] == "unsupported_target"
