# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G18: plan-ready only after a real local inspect + pin, not a stub."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from dcent_toolbox.core.artifact_catalog import (
    LOCAL_PIN_ENV,
    load_local_pins,
    pin_by_filename,
)
from dcent_toolbox.core.artifact_fetch import (
    inspect_located_artifact,
    probe_archive_signature,
)
from dcent_toolbox.core.artifact_locator import locate_signed_artifact_from_mapping
from dcent_toolbox.core.first_install_readiness import (
    READINESS_BLOCKED,
    READINESS_PLAN_READY,
    plan_first_install_readiness_from_mapping,
)


def _write_tar(path: Path, members: list[tuple[str, bytes]]) -> None:
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(payload))


def _authority_members() -> list[tuple[str, bytes]]:
    kernel = b"K"
    root = b"R"
    meta = b"M"
    key = b"P"
    prefix = "sysupgrade-am1-s9"
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": "g18-fixture",
        "status": "release",
        "payloads": {
            "kernel": {
                "path": f"{prefix}/kernel",
                "size": len(kernel),
                "sha256": hashlib.sha256(kernel).hexdigest(),
            },
            "rootfs": {
                "path": f"{prefix}/root",
                "size": len(root),
                "sha256": hashlib.sha256(root).hexdigest(),
            },
            "metadata": {
                "path": f"{prefix}/METADATA",
                "size": len(meta),
                "sha256": hashlib.sha256(meta).hexdigest(),
            },
            "verification_key": {
                "path": f"{prefix}/release_ed25519.pub",
                "size": len(key),
                "sha256": hashlib.sha256(key).hexdigest(),
            },
        },
    }
    return [
        (f"{prefix}/MANIFEST.json", json.dumps(manifest).encode()),
        (f"{prefix}/kernel", kernel),
        (f"{prefix}/root", root),
        (f"{prefix}/METADATA", meta),
        (f"{prefix}/release_ed25519.pub", key),
    ]


def _s9_facts() -> dict:
    return {
        "ip": "203.0.113.20",
        "model": "Antminer S9",
        "board_target": "am1-s9",
        "firmware": "stock",
        "ssh_authenticated": False,
        "ssh_port_open": False,
    }


def _stage_s9_package(tmp_path: Path) -> tuple[Path, str]:
    artifact = tmp_path / "dcentos-sysupgrade-am1-s9.tar"
    _write_tar(artifact, _authority_members())
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "filename": "dcentos-sysupgrade-am1-s9.tar",
                        "sha256": digest,
                        "board_targets": ["am1-s9"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return artifact, digest


def test_local_pin_file_loads_catalog_id_without_url(tmp_path: Path, monkeypatch):
    _stage_s9_package(tmp_path)
    monkeypatch.setenv(LOCAL_PIN_ENV, str(tmp_path / "pins.json"))
    pins = load_local_pins()
    assert len(pins) == 1
    assert pins[0].url is None
    assert pins[0].board_targets == ("am1-s9",)
    assert pin_by_filename("dcentos-sysupgrade-am1-s9.tar") == pins[0]


def test_local_pin_with_url_is_refused(tmp_path: Path, monkeypatch):
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "filename": "dcentos-sysupgrade-am1-s9.tar",
                        "sha256": "ab" * 32,
                        "board_targets": ["am1-s9"],
                        "url": "https://github.com/DCentralTech/invented/x.tar",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(LOCAL_PIN_ENV, str(pins))
    assert load_local_pins() == ()


def test_local_pin_s19k_cannot_name_s21_file(tmp_path: Path, monkeypatch):
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "filename": "dcentos-sysupgrade-am3-s21.tar",
                        "sha256": "cd" * 32,
                        "board_targets": ["amlogic-s19k"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(LOCAL_PIN_ENV, str(pins))
    assert load_local_pins() == ()


def test_real_inspect_then_plan_ready_is_not_ed25519(tmp_path: Path, monkeypatch):
    artifact, digest = _stage_s9_package(tmp_path)
    monkeypatch.setenv(LOCAL_PIN_ENV, str(tmp_path / "pins.json"))
    monkeypatch.setenv("DCENT_ARTIFACT_DIR", str(tmp_path))

    locate = locate_signed_artifact_from_mapping(_s9_facts(), search_roots=(tmp_path,))
    assert locate.status == "found"
    inspect = inspect_located_artifact(locate)
    assert inspect.inspect_ok is True
    assert inspect.hash_verified is True
    assert inspect.content_sha256 == digest
    assert inspect.signature_status == "pin_hash_verified"
    assert probe_archive_signature(str(artifact)) == "unsigned"

    plan = plan_first_install_readiness_from_mapping(
        _s9_facts(), search_roots=(tmp_path,)
    )
    assert plan.status == READINESS_PLAN_READY
    assert plan.ready_for_plan is True
    assert plan.write_allowed is False
    assert plan.execution_allowed is False
    assert plan.fetch is False
    assert plan.ed25519_verified is False
    assert plan.signature_proof == "pin_hash_verified"
    assert plan.to_dict()["ed25519_verified"] is False
    assert "--yes" not in plan.next_action


def test_wrong_local_pin_hash_is_not_plan_ready(tmp_path: Path, monkeypatch):
    _stage_s9_package(tmp_path)
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "filename": "dcentos-sysupgrade-am1-s9.tar",
                        "sha256": "00" * 32,
                        "board_targets": ["am1-s9"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(LOCAL_PIN_ENV, str(pins))
    plan = plan_first_install_readiness_from_mapping(
        _s9_facts(), search_roots=(tmp_path,)
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "artifact" in plan.blockers


def test_unsigned_lab_near_miss_is_not_plan_ready(tmp_path: Path, monkeypatch):
    kernel = b"K"
    root = b"R"
    meta = b"M"
    prefix = "sysupgrade-am1-s9"
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "version": "lab",
        "status": "release",
        "payloads": {
            "kernel": {
                "path": f"{prefix}/kernel",
                "size": 1,
                "sha256": hashlib.sha256(kernel).hexdigest(),
            },
            "rootfs": {
                "path": f"{prefix}/root",
                "size": 1,
                "sha256": hashlib.sha256(root).hexdigest(),
            },
            "metadata": {
                "path": f"{prefix}/METADATA",
                "size": 1,
                "sha256": hashlib.sha256(meta).hexdigest(),
            },
        },
    }
    artifact = tmp_path / "dcentos-sysupgrade-am1-s9.tar"
    _write_tar(
        artifact,
        [
            (f"{prefix}/MANIFEST.json", json.dumps(manifest).encode()),
            (f"{prefix}/kernel", kernel),
            (f"{prefix}/root", root),
            (f"{prefix}/METADATA", meta),
        ],
    )
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    (tmp_path / "pins.json").write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "filename": "dcentos-sysupgrade-am1-s9.tar",
                        "sha256": digest,
                        "board_targets": ["am1-s9"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv(LOCAL_PIN_ENV, str(tmp_path / "pins.json"))
    locate = locate_signed_artifact_from_mapping(_s9_facts(), search_roots=(tmp_path,))
    inspect = inspect_located_artifact(locate)
    assert inspect.inspect_ok is False
    plan = plan_first_install_readiness_from_mapping(
        _s9_facts(), search_roots=(tmp_path,)
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False


def test_stock_s19_stays_blocked_even_with_local_s9_package(tmp_path: Path, monkeypatch):
    _stage_s9_package(tmp_path)
    monkeypatch.setenv(LOCAL_PIN_ENV, str(tmp_path / "pins.json"))
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.40",
            "model": "Antminer S19",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        },
        search_roots=(tmp_path,),
    )
    assert plan.status == READINESS_BLOCKED
    assert "first_install" in plan.blockers
    assert plan.ready_for_plan is False
    assert plan.write_allowed is False
