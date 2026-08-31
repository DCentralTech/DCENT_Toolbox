# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_quote_evidence as quote_evidence,
)


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_case = _PACKAGE_TEST["_case"]


def _context(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item, _controller, profile, _envelope, payloads, built = _case(tmp_path, monkeypatch)
    measured_image = image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
        profile_bytes=payloads["image_profile"],
        expected_authority_id=profile.authority_id,
        expected_journal_generation_id=profile.journal_generation_id,
    )
    manifest_sha = hashlib.sha256(built.envelope.record_bytes).hexdigest()
    pcr_values = quote_evidence.expected_nano3_fixture_k230_monotonic_authority_pcr_values(
        image_profile=measured_image,
        package_manifest_sha256=manifest_sha,
    )
    return item, profile, built, measured_image, manifest_sha, pcr_values


def _evidence(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item, profile, built, measured_image, manifest_sha, pcr_values = _context(
        tmp_path, monkeypatch
    )
    nonce = b"n" * 32
    artifacts = quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteArtifacts(
        quote_message=b"synthetic-tpms-attest",
        quote_signature=b"synthetic-tpmt-signature",
        pcr_values=pcr_values,
    )
    raw = quote_evidence.build_nano3_fixture_k230_monotonic_authority_quote_evidence(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        evidence_id="00000000-0000-4000-8000-000000000811",
        collected_at_utc=1_787_465_700,
        nonce=nonce,
        quote_artifacts=artifacts,
    )
    return item, profile, built, measured_image, manifest_sha, pcr_values, nonce, raw


def test_quote_evidence_replays_exact_pcrs_and_requires_external_checker(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, profile, built, measured_image, manifest_sha, pcr_values, nonce, raw = _evidence(
        tmp_path, monkeypatch
    )
    requests = []

    def checker(request):
        requests.append(request)
        assert request.image_profile == measured_image
        assert request.nonce == nonce
        assert request.pcr_values == pcr_values
        return b"pinned-checkquote-success\n"

    verified = quote_evidence.verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
        evidence_bytes=raw,
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        expected_nonce=nonce,
        quote_checker=checker,
    )
    value = json.loads(raw)

    assert len(requests) == 1
    assert verified.evidence.quote_verified is False
    assert verified.quote_verified is True
    assert verified.freshness_verified is True
    assert verified.pcr_replay_verified is True
    assert verified.pcr_policy_match_proven is True
    assert verified.post_baseline_measurements_proven is True
    assert verified.baseline_event_log_replay_proven is False
    assert verified.measured_boot_proven is False
    assert verified.deployed_authority_proven is False
    assert verified.authorizes_device_contact is False
    assert verified.authorizes_mutation is False
    assert value["quote"]["pcr_selection"] == [0, 2, 4, 7, 11, 15]
    assert not any(value["claims"].values())
    baselines = {entry.index: entry.sha256 for entry in measured_image.baseline_pcrs}
    assert pcr_values[: 4 * 32] == b"".join(
        bytes.fromhex(baselines[index]) for index in (0, 2, 4, 7)
    )
    assert pcr_values[4 * 32 : 5 * 32] != bytes.fromhex(baselines[11])
    assert pcr_values[5 * 32 :] != bytes.fromhex(baselines[15])
    assert manifest_sha == value["package"]["manifest_sha256"]
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_quote_evidence_refuses_wrong_nonce_pcrs_and_checker_failure(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, built, _image, _manifest, pcr_values, nonce, raw = _evidence(
        tmp_path, monkeypatch
    )
    with pytest.raises(
        quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError,
        match="external challenge",
    ):
        quote_evidence.verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
            evidence_bytes=raw,
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            expected_nonce=b"x" * 32,
            quote_checker=lambda _request: b"success",
        )

    value = json.loads(raw)
    changed = bytearray(pcr_values)
    changed[-1] ^= 1
    value["quote"]["pcr_values_b64"] = __import__("base64").b64encode(changed).decode("ascii")
    changed_raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )
    with pytest.raises(
        quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError,
        match="replayed image policy",
    ):
        quote_evidence.verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
            evidence_bytes=changed_raw,
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            expected_nonce=nonce,
            quote_checker=lambda _request: b"success",
        )

    def failed(_request):
        raise RuntimeError("rejected")

    with pytest.raises(
        quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteEvidenceError,
        match="checker failed",
    ):
        quote_evidence.verify_nano3_fixture_k230_monotonic_authority_quote_evidence(
            evidence_bytes=raw,
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            expected_nonce=nonce,
            quote_checker=failed,
        )


def test_pinned_offline_checker_uses_exact_binary_nonce_selection_and_files(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, measured_image, _manifest, pcr_values = _context(
        tmp_path, monkeypatch
    )
    binary = b"pinned-tpm2-checkquote-5.8"
    measured_image = replace(
        measured_image, tpm2_checkquote_sha256=hashlib.sha256(binary).hexdigest()
    )
    request = quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteVerificationRequest(
        image_profile=measured_image,
        nonce=b"q" * 32,
        quote_message=b"quote-message",
        quote_signature=b"quote-signature",
        pcr_values=pcr_values,
    )
    calls = []

    def runner(arguments, cwd, environment, timeout):
        calls.append((arguments, cwd, dict(environment), timeout))
        if arguments[-1] == "--version":
            return quote_evidence.Nano3FixtureK230MonotonicAuthorityCommandResult(
                0, b'tool="tpm2" version="5.8" tctis="none"\n', b""
            )
        values = {arguments[index]: arguments[index + 1] for index in range(1, len(arguments), 2)}
        assert Path(values["--public"]).read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")
        assert Path(values["--message"]).read_bytes() == request.quote_message
        assert Path(values["--signature"]).read_bytes() == request.quote_signature
        assert Path(values["--pcr"]).read_bytes() == pcr_values
        assert values["--pcr-list"] == "sha256:0,2,4,7,11,15"
        assert values["--qualification"] == request.nonce.hex()
        assert values["--hash-algorithm"] == "sha256"
        assert environment["TPM2TOOLS_TCTI"] == "none"
        return quote_evidence.Nano3FixtureK230MonotonicAuthorityCommandResult(
            0, b"verified\n", b""
        )

    transcript = quote_evidence.verify_nano3_fixture_k230_monotonic_authority_quote_with_pinned_tool(
        request,
        filesystem_root=tmp_path / "synthetic-root",
        command_runner=runner,
        executable_reader=lambda _path, _maximum: binary,
    )

    assert len(calls) == 2
    assert json.loads(transcript)["tool_version"] == "5.8"


def test_live_collector_uses_values_format_and_refuses_unexpected_pcrs(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, measured_image, manifest_sha, pcr_values = _context(
        tmp_path, monkeypatch
    )
    binary = b"pinned-tpm2-quote-5.8"
    measured_image = replace(
        measured_image, tpm2_quote_sha256=hashlib.sha256(binary).hexdigest()
    )
    calls = []

    def runner(arguments, cwd, environment, timeout):
        calls.append((arguments, cwd, dict(environment), timeout))
        if arguments[-1] == "--version":
            return quote_evidence.Nano3FixtureK230MonotonicAuthorityCommandResult(
                0, b'tool="tpm2" version="5.8" tctis="device"\n', b""
            )
        values = {arguments[index]: arguments[index + 1] for index in range(1, len(arguments), 2)}
        Path(values["--message"]).write_bytes(b"live-quote-message")
        Path(values["--signature"]).write_bytes(b"live-quote-signature")
        Path(values["--pcr"]).write_bytes(pcr_values)
        assert values["--pcrs_format"] == "values"
        assert values["--pcr-list"] == "sha256:0,2,4,7,11,15"
        assert values["--key-context"] == "0x81010002"
        assert values["--scheme"] == "ecdsa"
        assert environment["TPM2TOOLS_TCTI"] == "device:/dev/tpmrm0"
        return quote_evidence.Nano3FixtureK230MonotonicAuthorityCommandResult(0, b"", b"")

    artifacts = quote_evidence.collect_nano3_fixture_k230_monotonic_authority_quote(
        image_profile=measured_image,
        package_manifest_sha256=manifest_sha,
        nonce=b"r" * 32,
        filesystem_root=tmp_path / "synthetic-root",
        command_runner=runner,
        executable_reader=lambda _path, _maximum: binary,
    )

    assert artifacts.quote_message == b"live-quote-message"
    assert artifacts.quote_signature == b"live-quote-signature"
    assert artifacts.pcr_values == pcr_values
    assert len(calls) == 2


def test_quote_evidence_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _image, _manifest, _pcrs, _nonce, raw = _evidence(
        tmp_path, monkeypatch
    )
    value = json.loads(raw)
    assert not any(value["claims"].values())
    guarded = {
        item.name: item
        for item in fields(quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteEvidence)
        if item.name.endswith("_verified")
        or item.name.endswith("_proven")
        or item.name.startswith("authorizes_")
    }
    assert guarded and all(not item.init for item in guarded.values())
