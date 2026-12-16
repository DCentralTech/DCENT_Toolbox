# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import k210_install_executor as executor


def _sha(char: str) -> str:
    return char * 64


def _model_result(
    artifact_sha256: str, route: str = "native_aes0_flash"
) -> dict:
    fingerprint = _sha("1")
    joined = {
        "target_id": "a1246",
        "selected_route": route,
        "unit_fingerprint_sha256": fingerprint,
        "installed_artifact_sha256": artifact_sha256,
    }
    gates = {
        gate_id: {"qualifies": True, "state": "qualified"}
        for gate_id in executor.REQUIRED_QUALIFIED_GATES
    }
    gates["release_authority"] = {
        "qualifies": False,
        "state": "exact_scope_preauthorized_install_pending",
    }
    return {
        "id": "a1246",
        "gates": gates,
        "first_blocker": "release_authority",
        "production_ready": False,
        "release_capstone": None,
        "replacement_firmware_artifact": dict(joined),
        "rollback_qualification": dict(joined),
        "first_light_qualification": dict(joined),
        "bench_mining_qualification": dict(joined),
        "endurance_fault_qualification": dict(joined),
        "release_preauthorization": {
            **joined,
            "state": "verified_exact_scope_preauthorization",
            "install_authority_scope_eligible": True,
            "authority_granted": False,
            "generic_future_authority_granted": False,
            "preauthorization_id": _sha("2"),
            "release_scope_sha256": _sha("3"),
        },
    }


def _verified_admission(
    tmp_path: Path,
    monkeypatch,
    artifact: bytes,
    route: str = "native_aes0_flash",
):
    repo = tmp_path / "repo"
    gauntlet = repo / "projects/dcentos-avalon/scripts/k210_gauntlet.py"
    gauntlet.parent.mkdir(parents=True)
    gauntlet.write_text("# test verifier placeholder\n", encoding="utf-8")
    bundles = {}
    for kind in executor.PREINSTALL_BUNDLE_FLAGS:
        path = repo / "evidence" / kind
        path.mkdir(parents=True)
        bundles[kind] = path.relative_to(repo).as_posix()
    model = _model_result(hashlib.sha256(artifact).hexdigest(), route)
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=json.dumps(model), stderr="")

    monkeypatch.setattr(executor.subprocess, "run", fake_run)
    admission = executor.verify_k210_preinstall_bundles(
        "a1246", bundles, repo_root=repo
    )
    return admission, repo, bundles, captured, model


def _authorization(admission: executor.K210ExecutorAdmission):
    return executor.K210ExecutionAuthorization(
        model=admission.model,
        unit_fingerprint_sha256=admission.unit_fingerprint_sha256,
        selected_route=admission.selected_route,
        installed_artifact_sha256=admission.installed_artifact_sha256,
        preauthorization_id=admission.preauthorization_id,
        release_scope_sha256=admission.release_scope_sha256,
        allow_exact_install=True,
        acknowledge_recovery_first=True,
        acknowledge_independent_cutoff_and_cooling=True,
        confirmation_token=executor.execution_confirmation_token(admission),
    )


class FakeAdapter:
    def __init__(self, admission, *, readback=None, deploy_error=None, restore=True):
        self.admission = admission
        self.readback = readback or admission.installed_artifact_sha256
        self.deploy_error = deploy_error
        self.restore = restore
        self.calls = []
        self.artifact = None

    def preflight(self, admission):
        self.calls.append("preflight")
        return executor.K210AdapterPreflight(
            model=admission.model,
            unit_fingerprint_sha256=admission.unit_fingerprint_sha256,
            selected_route=admission.selected_route,
            stock_restore_ready=True,
            independent_cutoff_ready=True,
            cooling_custody_ready=True,
            hash_power_off=True,
        )

    def deploy(self, admission, artifact):
        self.calls.append("deploy")
        self.artifact = artifact
        if self.deploy_error:
            raise self.deploy_error

    def readback_sha256(self, admission):
        self.calls.append("readback")
        return self.readback

    def restore_stock(self, admission):
        self.calls.append("restore")
        return executor.K210RestoreResult(
            stock_bytes_restored=self.restore,
            full_readback_verified=self.restore,
            cold_boot_identity_verified=self.restore,
        )


def test_gauntlet_replay_uses_exact_eleven_bundle_set(tmp_path, monkeypatch):
    admission, repo, bundles, captured, _model = _verified_admission(
        tmp_path, monkeypatch, b"route-artifact"
    )
    assert admission.model == "a1246"
    assert admission.selected_route == "native_aes0_flash"
    assert admission.release_capstone_required is True
    assert admission.generic_future_authority_granted is False
    command = captured["command"]
    assert command[:3] == [
        executor.sys.executable,
        str(repo / "projects/dcentos-avalon/scripts/k210_gauntlet.py"),
        "check",
    ]
    for kind, flag in executor.PREINSTALL_BUNDLE_FLAGS.items():
        assert command.count(flag) == 1
        assert bundles[kind] in command
    assert "--release-bundle" not in command
    assert captured["kwargs"]["check"] is False
    assert captured["kwargs"]["cwd"] == repo


def test_bundle_set_and_gauntlet_failure_refuse_before_admission(tmp_path, monkeypatch):
    admission, repo, bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, b"route-artifact"
    )
    assert admission
    incomplete = dict(bundles)
    incomplete.pop("capture")
    with pytest.raises(executor.K210ExecutorError, match="bundle set is not exact"):
        executor.verify_k210_preinstall_bundles(
            "a1246", incomplete, repo_root=repo
        )

    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=3, stdout="", stderr="refused"
        ),
    )
    with pytest.raises(executor.K210ExecutorError, match="gauntlet rejected"):
        executor.verify_k210_preinstall_bundles(
            "a1246", bundles, repo_root=repo
        )


@pytest.mark.parametrize(
    "mutation,error",
    (
        ("release_green", "not exact preinstall state"),
        ("missing_gate", "required gate bench_mining"),
        ("broad_authority", "not narrowly eligible"),
        ("spliced_route", "does not exact-join"),
    ),
)
def test_tampered_or_spliced_gauntlet_results_refuse(
    tmp_path, monkeypatch, mutation, error
):
    artifact = b"route-artifact"
    admission, repo, bundles, _captured, model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    assert admission
    if mutation == "release_green":
        model["gates"]["release_authority"]["qualifies"] = True
    elif mutation == "missing_gate":
        model["gates"]["bench_mining"]["qualifies"] = False
    elif mutation == "broad_authority":
        model["release_preauthorization"]["authority_granted"] = True
    else:
        model["rollback_qualification"]["selected_route"] = "jtag_sram_bootstrap"
    monkeypatch.setattr(
        executor.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(model), stderr=""
        ),
    )
    with pytest.raises(executor.K210ExecutorError, match=error):
        executor.verify_k210_preinstall_bundles(
            "a1246", bundles, repo_root=repo
        )


def test_successful_injected_execution_is_still_release_pending(tmp_path, monkeypatch):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission)
    result = executor.execute_k210_install(
        admission, _authorization(admission), artifact_path, adapter
    )
    assert adapter.calls == ["preflight", "deploy", "readback"]
    assert adapter.artifact == artifact
    assert result.readback_verified is True
    assert result.release_capstone_required is True
    assert result.release_authority_granted is False
    assert result.generic_future_authority_granted is False


@pytest.mark.parametrize("route", executor.ROUTES)
def test_all_four_routes_preserve_release_capstone_boundary(
    tmp_path, monkeypatch, route
):
    artifact = f"route-artifact:{route}".encode("ascii")
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact, route
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission)
    result = executor.execute_k210_install(
        admission, _authorization(admission), artifact_path, adapter
    )
    assert result.selected_route == route
    assert result.release_capstone_required is True
    assert result.release_authority_granted is False


def test_mismatched_authorization_and_artifact_refuse_before_adapter(tmp_path, monkeypatch):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission)
    wrong = replace(_authorization(admission), selected_route="jtag_sram_bootstrap")
    with pytest.raises(executor.K210ExecutorError, match="authorization"):
        executor.execute_k210_install(admission, wrong, artifact_path, adapter)
    assert adapter.calls == []

    artifact_path.write_bytes(b"tampered")
    with pytest.raises(executor.K210ExecutorError, match="artifact bytes"):
        executor.execute_k210_install(
            admission, _authorization(admission), artifact_path, adapter
        )
    assert adapter.calls == []


def test_preflight_requires_recovery_cutoff_cooling_and_hash_off(tmp_path, monkeypatch):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission)
    adapter.preflight = lambda admitted: executor.K210AdapterPreflight(
        model=admitted.model,
        unit_fingerprint_sha256=admitted.unit_fingerprint_sha256,
        selected_route=admitted.selected_route,
        stock_restore_ready=True,
        independent_cutoff_ready=False,
        cooling_custody_ready=True,
        hash_power_off=True,
    )
    with pytest.raises(executor.K210ExecutorError, match="not exact and fail-safe"):
        executor.execute_k210_install(
            admission, _authorization(admission), artifact_path, adapter
        )
    assert "deploy" not in adapter.calls


@pytest.mark.parametrize("failure", ("readback", "deploy", "interrupt"))
def test_failure_forces_verified_stock_restore(tmp_path, monkeypatch, failure):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(
        admission,
        readback=_sha("f") if failure == "readback" else None,
        deploy_error=(
            RuntimeError("transport failed")
            if failure == "deploy"
            else KeyboardInterrupt()
            if failure == "interrupt"
            else None
        ),
    )
    with pytest.raises(executor.K210ExecutorError, match="restoration was independently verified"):
        executor.execute_k210_install(
            admission, _authorization(admission), artifact_path, adapter
        )
    assert adapter.calls[-1] == "restore"


def test_restore_transport_exception_is_reported_as_unverified(tmp_path, monkeypatch):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission, deploy_error=RuntimeError("deploy failed"))

    def failed_restore(_admission):
        adapter.calls.append("restore")
        raise OSError("programmer unavailable")

    adapter.restore_stock = failed_restore
    with pytest.raises(executor.K210ExecutorError, match="restoration is unverified"):
        executor.execute_k210_install(
            admission, _authorization(admission), artifact_path, adapter
        )
    assert adapter.calls[-1] == "restore"


def test_unverified_restore_and_forged_admission_never_succeed(tmp_path, monkeypatch):
    artifact = b"route-artifact"
    admission, _repo, _bundles, _captured, _model = _verified_admission(
        tmp_path, monkeypatch, artifact
    )
    artifact_path = tmp_path / "artifact.bin"
    artifact_path.write_bytes(artifact)
    adapter = FakeAdapter(admission, readback=_sha("f"), restore=False)
    with pytest.raises(executor.K210ExecutorError, match="restoration is unverified"):
        executor.execute_k210_install(
            admission, _authorization(admission), artifact_path, adapter
        )

    forged = replace(admission, _seal=None)
    with pytest.raises(executor.K210ExecutorError, match="fresh canonical"):
        executor.execution_confirmation_token(forged)
