# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import json
import os
import runpy
import shutil
import sys
import time
from dataclasses import fields
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_adapter_protocol as adapter
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_adapter_stdio as stdio
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_time_protocol as timep


_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src"
_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]
_REQUEST_IDS = tuple(f"00000000-0000-4000-8000-{value:012d}" for value in range(1001, 1040))

_SERVER_CODE = r"""
import hashlib
import json
import sys
sys.path.insert(0, sys.argv[1])
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA, Nano3FixtureK230MonotonicAuthorityProfile
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import Nano3FixtureK230MonotonicAuthorityAdapterProfile
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_stdio import serve_nano3_fixture_k230_monotonic_authority_adapter_stdio_forever
with open(sys.argv[2], "r", encoding="ascii") as handle:
    config = json.load(handle)
private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["private_seed_hex"]))
public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
controller_private = Ed25519PrivateKey.from_private_bytes(b"c" * 32)
controller_public = controller_private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
authority = Nano3FixtureK230MonotonicAuthorityProfile(
    schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
    authority_id=config["authority_id"],
    endpoint_url="https://counter.fixture.example:9443/v1/nano3/acquisition-checkpoints",
    authority_key_id="ed25519-sha256:" + hashlib.sha256(public).hexdigest(),
    authority_public_key=public,
    controller_key_id="ed25519-sha256:" + hashlib.sha256(controller_public).hexdigest(),
    controller_public_key=controller_public,
    tls_server_spki_sha256="a" * 64,
    controller_tls_client_spki_sha256="b" * 64,
)
profile = Nano3FixtureK230MonotonicAuthorityAdapterProfile(
    authority_profile=authority,
    journal_generation_id=config["journal_generation_id"],
    counter_resource_id=config["counter_resource_id"],
    signer_resource_id=config["signer_resource_id"],
)
state = {"counter": 0}
def read(generation):
    if generation != profile.journal_generation_id:
        raise RuntimeError("generation mismatch")
    return state["counter"]
def advance(generation, expected, request_sha256):
    if generation != profile.journal_generation_id or state["counter"] != expected or len(request_sha256) != 64:
        raise RuntimeError("advance mismatch")
    state["counter"] += 1
    return state["counter"]
serve_nano3_fixture_k230_monotonic_authority_adapter_stdio_forever(
    profile=profile,
    counter_reader=read,
    counter_advancer=advance,
    signer=private.sign,
    clock=lambda: 100,
    input_stream=sys.stdin.buffer,
    output_stream=sys.stdout.buffer,
)
"""

_MULTIPLEX_SERVER_CODE = r"""
import hashlib
import json
import sys
sys.path.insert(0, sys.argv[1])
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA, Nano3FixtureK230MonotonicAuthorityProfile
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import Nano3FixtureK230MonotonicAuthorityAdapterProfile
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_stdio import serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_time_protocol import Nano3FixtureK230MonotonicAuthorityTimeProfile
with open(sys.argv[2], "r", encoding="ascii") as handle:
    config = json.load(handle)
private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config["private_seed_hex"]))
public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
controller_private = Ed25519PrivateKey.from_private_bytes(b"c" * 32)
controller_public = controller_private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
authority = Nano3FixtureK230MonotonicAuthorityProfile(
    schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
    authority_id=config["authority_id"],
    endpoint_url="https://counter.fixture.example:9443/v1/nano3/acquisition-checkpoints",
    authority_key_id="ed25519-sha256:" + hashlib.sha256(public).hexdigest(),
    authority_public_key=public,
    controller_key_id="ed25519-sha256:" + hashlib.sha256(controller_public).hexdigest(),
    controller_public_key=controller_public,
    tls_server_spki_sha256="a" * 64,
    controller_tls_client_spki_sha256="b" * 64,
)
adapter_profile = Nano3FixtureK230MonotonicAuthorityAdapterProfile(
    authority_profile=authority,
    journal_generation_id=config["journal_generation_id"],
    counter_resource_id=config["counter_resource_id"],
    signer_resource_id=config["signer_resource_id"],
)
time_profile = Nano3FixtureK230MonotonicAuthorityTimeProfile(
    time_source_id=config["time_source_id"],
    time_source_key_id=authority.authority_key_id,
    time_source_public_key=authority.authority_public_key,
    maximum_uncertainty_ms=100,
    maximum_round_trip_ms=1000,
)
state = {"counter": 0}
def read(generation):
    if generation != adapter_profile.journal_generation_id:
        raise RuntimeError("generation mismatch")
    return state["counter"]
def advance(generation, expected, request_sha256):
    if generation != adapter_profile.journal_generation_id or state["counter"] != expected or len(request_sha256) != 64:
        raise RuntimeError("advance mismatch")
    state["counter"] += 1
    return state["counter"]
serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever(
    adapter_profile=adapter_profile,
    time_profile=time_profile,
    counter_reader=read,
    counter_advancer=advance,
    signer=private.sign,
    trusted_time_clock=lambda: 100,
    trusted_time_uncertainty=lambda: 10,
    input_stream=sys.stdin.buffer,
    output_stream=sys.stdout.buffer,
)
"""


def _canonical(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _write_runtime_files(
    tmp_path: Path,
    *,
    code: str = _SERVER_CODE,
    protocol_profile: adapter.Nano3FixtureK230MonotonicAuthorityAdapterProfile | None = None,
    private_seed: bytes = b"a" * 32,
):
    tmp_path.mkdir(parents=True, exist_ok=True)
    protocol_profile = _adapter_profile() if protocol_profile is None else protocol_profile
    executable = Path(sys.executable).resolve()
    if os.name != "nt":
        copied = tmp_path / "adapter-python"
        shutil.copyfile(executable, copied)
        copied.chmod(0o555)
        executable = copied.resolve()
    config = tmp_path / "adapter.json"
    config.write_bytes(
        _canonical(
            {
                "authority_id": protocol_profile.authority_profile.authority_id,
                "counter_resource_id": protocol_profile.counter_resource_id,
                "journal_generation_id": protocol_profile.journal_generation_id,
                "private_seed_hex": private_seed.hex(),
                "signer_resource_id": protocol_profile.signer_resource_id,
                "time_source_id": "ptp:authority-clock-1",
            }
        )
    )
    if os.name != "nt":
        config.chmod(0o440)
    executable_bytes = executable.read_bytes()
    config_bytes = config.read_bytes()
    profile = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        schema=stdio.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_SCHEMA,
        executable_path=executable,
        executable_sha256=hashlib.sha256(executable_bytes).hexdigest(),
        config_path=config.resolve(),
        config_sha256=hashlib.sha256(config_bytes).hexdigest(),
        owner_uid=getattr(os, "getuid", lambda: 0)(),
        owner_gid=getattr(os, "getgid", lambda: 0)(),
        arguments=("-I", "-u", "-c", code, str(_SOURCE_ROOT), str(config.resolve())),
        response_timeout_seconds=2,
    )
    return profile


def _adapter_profile():
    deployment_test = runpy.run_path(
        str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_hardware.py"))
    )
    private = deployment_test["Ed25519PrivateKey"].from_private_bytes(b"a" * 32)
    authority = deployment_test["_profile"](private)
    return adapter.Nano3FixtureK230MonotonicAuthorityAdapterProfile(
        authority_profile=authority,
        journal_generation_id="00000000-0000-4000-8000-000000000901",
        counter_resource_id="tpm2-nv:0x01800100",
        signer_resource_id="hsm:ed25519:nano3-authority-1",
    )


def test_private_stdio_process_roundtrip_and_clean_shutdown(tmp_path) -> None:
    transport_profile = _write_runtime_files(tmp_path)
    ids = iter(_REQUEST_IDS)
    with stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(
        transport_profile
    ) as exchange:
        client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
            profile=_adapter_profile(),
            exchange=exchange,
            clock=lambda: 100,
            request_id=lambda: next(ids),
        )
        digest = hashlib.sha256(b"transition").hexdigest()
        assert client.current() == 0
        assert client.advance(expected_counter=0, request_sha256=digest) == 1
        signature = client.sign(b"payload")
        Ed25519PublicKey.from_public_bytes(
            _adapter_profile().authority_profile.authority_public_key
        ).verify(signature, b"payload")
        posture = exchange.posture
        assert posture.process_started is True
        assert posture.shell_used is False
        assert posture.private_pipes_used is True
        assert posture.inherited_handles_allowed is False
        assert posture.executable_identity_proven is False
        assert posture.process_exclusive_proven is False
        assert posture.protected_hardware_proven is False
        assert posture.authorizes_device_contact is False
        assert posture.authorizes_mutation is False

    assert exchange.posture.process_started is False


def test_one_private_child_multiplexes_signed_time_counter_and_signing(tmp_path) -> None:
    protocol_profile = _adapter_profile()
    transport_profile = _write_runtime_files(
        tmp_path,
        code=_MULTIPLEX_SERVER_CODE,
        protocol_profile=protocol_profile,
    )
    time_profile = timep.Nano3FixtureK230MonotonicAuthorityTimeProfile(
        time_source_id="ptp:authority-clock-1",
        time_source_key_id=protocol_profile.authority_profile.authority_key_id,
        time_source_public_key=protocol_profile.authority_profile.authority_public_key,
        maximum_uncertainty_ms=100,
        maximum_round_trip_ms=1_000,
    )
    time_ids = iter(_REQUEST_IDS[:8])
    adapter_ids = iter(_REQUEST_IDS[8:])
    challenges = iter((bytes([value]) * 32 for value in range(1, 9)))
    with stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(
        transport_profile
    ) as exchange:
        trusted_clock = timep.Nano3FixtureK230MonotonicAuthorityTrustedUtcClock(
            profile=time_profile,
            exchange=exchange,
            request_id=lambda: next(time_ids),
            challenge=lambda: next(challenges),
            monotonic_ns=time.monotonic_ns,
        )
        client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
            profile=protocol_profile,
            exchange=exchange,
            clock=trusted_clock,
            request_id=lambda: next(adapter_ids),
        )
        assert trusted_clock() == 100
        assert client.current() == 0
        assert client.advance(
            expected_counter=0,
            request_sha256=hashlib.sha256(b"transition").hexdigest(),
        ) == 1
        signature = client.sign(b"payload")
        Ed25519PublicKey.from_public_bytes(
            protocol_profile.authority_profile.authority_public_key
        ).verify(signature, b"payload")

    assert exchange.posture.process_started is False


def test_frame_codec_is_exact_and_bounded() -> None:
    stream = io.BytesIO()
    stdio.write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
        stream, b"payload", maximum_bytes=16
    )
    assert stream.getvalue() == b"\x00\x00\x00\x07payload"
    stream.seek(0)
    assert (
        stdio.read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            stream, maximum_bytes=16
        )
        == b"payload"
    )
    assert (
        stdio.read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            io.BytesIO(), maximum_bytes=16, allow_clean_eof=True
        )
        is None
    )
    with pytest.raises(stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError):
        stdio.read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            io.BytesIO(b"\x00\x00\x00\x11"), maximum_bytes=16
        )
    with pytest.raises(stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError):
        stdio.write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            io.BytesIO(), b"", maximum_bytes=16
        )


def test_timeout_terminates_unresponsive_child(tmp_path) -> None:
    code = "import sys,time; sys.stdin.buffer.read(4); time.sleep(60)"
    profile = _write_runtime_files(tmp_path, code=code)
    profile = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        **{
            item.name: getattr(profile, item.name)
            for item in fields(profile)
            if item.init and item.name != "response_timeout_seconds"
        },
        response_timeout_seconds=1,
    )
    exchange = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(profile)
    with pytest.raises(
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
        match="deadline expired",
    ):
        exchange(b"request")
    assert exchange.posture.process_started is False


def test_deadline_covers_blocked_large_pipe_write(tmp_path) -> None:
    code = "import time; time.sleep(60)"
    profile = _write_runtime_files(tmp_path, code=code)
    profile = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        **{
            item.name: getattr(profile, item.name)
            for item in fields(profile)
            if item.init and item.name != "response_timeout_seconds"
        },
        response_timeout_seconds=1,
    )
    exchange = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(profile)
    with pytest.raises(
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
        match="deadline expired",
    ):
        exchange(b"x" * (256 * 1024))
    assert exchange.posture.process_started is False


@pytest.mark.parametrize(
    ("code", "match"),
    [
        (
            "import sys; h=sys.stdin.buffer.read(4); n=int.from_bytes(h,'big'); sys.stdin.buffer.read(n); sys.stdout.buffer.write((9999999).to_bytes(4,'big')); sys.stdout.buffer.flush()",
            "length is invalid",
        ),
        ("import sys; sys.exit(73)", "truncated|ended|not live|exited"),
    ],
)
def test_malformed_output_or_child_crash_refuses(tmp_path, code: str, match: str) -> None:
    profile = _write_runtime_files(tmp_path, code=code)
    exchange = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(profile)
    try:
        with pytest.raises(
            stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
            match=match,
        ):
            exchange(b"request")
    finally:
        exchange.close()
    assert exchange.posture.process_started is False


def test_hash_path_mode_and_requirement_drift_refuse_before_launch(tmp_path) -> None:
    profile = _write_runtime_files(tmp_path)
    wrong_hash = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        schema=profile.schema,
        executable_path=profile.executable_path,
        executable_sha256="f" * 64,
        config_path=profile.config_path,
        config_sha256=profile.config_sha256,
        owner_uid=profile.owner_uid,
        owner_gid=profile.owner_gid,
        arguments=profile.arguments,
        response_timeout_seconds=profile.response_timeout_seconds,
    )
    with pytest.raises(
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
        match="signed hash",
    ):
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(wrong_hash)

    object.__setattr__(profile, "shell_forbidden", False)
    with pytest.raises(
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
        match="weakens",
    ):
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(profile)

    if os.name != "nt":
        repaired = _write_runtime_files(tmp_path / "mode-case")
        repaired.config_path.chmod(0o644)
        with pytest.raises(
            stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
            match="mode differs",
        ):
            stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(repaired)


def test_package_derives_fixed_production_launch_identity(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, _profile, _envelope, _payloads, built = _package_case(tmp_path, monkeypatch)
    launch = stdio.load_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile_from_package(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
    )
    artifacts = {artifact.purpose: artifact for artifact in built.envelope.profile.artifacts}

    assert launch.executable_path == Path(artifacts["hardware_adapter_artifact"].install_path)
    assert launch.executable_sha256 == artifacts["hardware_adapter_artifact"].sha256
    assert launch.config_path == Path(artifacts["hardware_adapter_config"].install_path)
    assert launch.config_sha256 == artifacts["hardware_adapter_config"].sha256
    assert launch.owner_uid == 0
    assert launch.owner_gid == 0
    assert launch.arguments == stdio.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_ARGUMENTS
    assert launch.response_timeout_seconds == 4
    assert launch.shell_forbidden is True
    assert launch.private_pipes_required is True
    assert launch.executable_identity_proven is False
    assert launch.process_exclusive_proven is False
    assert launch.protected_hardware_proven is False
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []

    weakened_deadline = stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        schema=launch.schema,
        executable_path=launch.executable_path,
        executable_sha256=launch.executable_sha256,
        config_path=launch.config_path,
        config_sha256=launch.config_sha256,
        owner_uid=launch.owner_uid,
        owner_gid=launch.owner_gid,
        arguments=launch.arguments,
        response_timeout_seconds=5,
    )
    with pytest.raises(
        stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioError,
        match="timeout is invalid",
    ):
        stdio.validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile(
            weakened_deadline
        )


def test_package_bound_profile_runs_through_private_child_transport(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, _profile, _envelope, _payloads, built = _package_case(tmp_path, monkeypatch)
    protocol_profile = (
        adapter.load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=(item.profile.deployment_authority_public_key),
        )
    )
    private_seed = item.authority_private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    transport_profile = _write_runtime_files(
        tmp_path / "package-child",
        protocol_profile=protocol_profile,
        private_seed=private_seed,
    )
    ids = iter(_REQUEST_IDS)

    with stdio.Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(
        transport_profile
    ) as exchange:
        client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
            profile=protocol_profile,
            exchange=exchange,
            clock=lambda: 100,
            request_id=lambda: next(ids),
        )
        hardware = adapter.build_nano3_fixture_k230_monotonic_authority_remote_hardware(client)
        assert hardware.current() == 0
        signature = hardware.sign(b"package-bound-payload")
        Ed25519PublicKey.from_public_bytes(
            protocol_profile.authority_profile.authority_public_key
        ).verify(signature, b"package-bound-payload")

    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []
