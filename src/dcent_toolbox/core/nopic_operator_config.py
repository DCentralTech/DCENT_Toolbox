# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect and copy an independently pinned NoPIC operator TOML on the host."""
from __future__ import annotations

import os
from pathlib import Path
from tempfile import TemporaryDirectory

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from .classic_aml_candidate import _plain_path, _sync_directory, _write_new, pin, regular_bytes
from .firmware_validator import SHA256_HEX_RE
from .nopic_aml_candidate import PROFILES, inspect_candidate, require

MODELS = {"am3-s19jproa": "s19jproa", "am3-s19jproplus": "s19jproplus"}
MAX_CONFIG_BYTES = 1024 * 1024
BOUNDARIES = {"device_contact": "none", "persistent_install_authorized": False,
              "physical_runtime_validation": False}


def _validate_config(raw: bytes, target: str, platform: str) -> None:
    try:
        config = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("configuration must be valid UTF-8 TOML") from None
    mining = config.get("mining")
    identity = config.get("platform")
    require(isinstance(mining, dict) and mining.get("model") == MODELS[target],
            "configuration mining.model differs from the exact target")
    require(isinstance(identity, dict) and identity.get("target") == platform,
            "configuration platform.target differs from the exact target")
    require(identity.get("board_target") == target,
            "configuration platform.board_target differs from the exact target")


def _export_new(output: Path, raw: bytes) -> Path:
    destination = _plain_path(output)
    # Publish only a complete, read-back private file. A concurrent export
    # or a pre-existing path wins the name without ever being replaced.
    with TemporaryDirectory(prefix=".nopic-config-", dir=destination.parent) as staging:
        staged = Path(staging) / "config.toml"
        _write_new(staged, raw)
        require(regular_bytes(staged, MAX_CONFIG_BYTES) == raw, "staged configuration readback differs")
        os.link(staged, destination)
    _sync_directory(destination.parent)
    require(regular_bytes(destination, MAX_CONFIG_BYTES) == raw, "exported configuration readback differs")
    return destination


def _inspect_config(raw: bytes, runtime: Path, expected_target: str, output: Path | None) -> dict:
    require(expected_target in MODELS, "explicit exact NoPIC target required")
    platform = PROFILES[expected_target]["platform"]
    _validate_config(raw, expected_target, platform)
    release = inspect_candidate(runtime, expected_target=expected_target)
    require(release["release_signature_verified"], "independently trusted signed NoPIC runtime required")

    report = {
        "schema": "dcentos.nopic_operator_config.v1",
        "status": "local_nopic_config_verified",
        "board_target": expected_target,
        "platform": platform,
        "expected_runtime_config_path": "/data/dcentrald.toml",
        "config_validation": "toml_syntax_and_exact_identity",
        "config": pin(raw),
        "runtime": {key: release[key] for key in ("archive", "manifest", "rootfs", "release_signature_verified")},
        **BOUNDARIES,
    }
    if output is not None:
        destination = _export_new(output, raw)
        report.update(status="local_nopic_config_exported", output=str(destination), output_readback_verified=True)
    return report


def inspect_operator_config(config: Path, runtime: Path, *, expected_target: str,
                            expected_config_sha256: str, output: Path | None = None) -> dict:
    """Match a captured file to a signed board package, optionally publishing an exact copy."""
    require(expected_target in MODELS, "explicit exact NoPIC target required")
    require(isinstance(expected_config_sha256, str) and SHA256_HEX_RE.fullmatch(expected_config_sha256),
            "independently recorded configuration SHA-256 required")
    raw = regular_bytes(config, MAX_CONFIG_BYTES)
    require(pin(raw)["sha256"] == expected_config_sha256.lower(),
            "configuration SHA-256 differs from the supplied pin")
    return {**_inspect_config(raw, runtime, expected_target, output), "capture_source": "operator_supplied"}
