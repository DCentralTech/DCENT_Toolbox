# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from pathlib import Path, PurePosixPath

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_adapter_protocol as adapter
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_protocol as audit
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_package as package
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_runtime as runtime
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_time_protocol as timep
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_journal import (
    provision_nano3_fixture_k230_monotonic_authority_audit_journal,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    provision_nano3_fixture_k230_monotonic_authority_journal,
)


_CREDENTIAL_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_credentials.py"))
)
_stage = _CREDENTIAL_TEST["_stage"]
_SINK_PRIVATE = Ed25519PrivateKey.from_private_bytes(b"u" * 32)
_NOW = 1_787_465_602


def _mapped(root: Path, absolute: str) -> Path:
    return root.joinpath(*PurePosixPath(absolute).parts[1:])


def _preflight_case(tmp_path, monkeypatch: pytest.MonkeyPatch, *, journals: bool = True):
    item, package_profile, built, material, root, credential_directory = _stage(
        tmp_path, monkeypatch
    )
    if journals:
        authority_root = _mapped(
            root,
            runtime.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_ROOT,
        )
        authority_root.parent.mkdir(parents=True, exist_ok=True)
        deployment = built.envelope.profile
        controller = item.profile
        assert deployment.journal_generation_id == controller.journal_generation_id
        loaded = package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        controller_deployment = loaded.bootstrap.controller_deployment
        provision_nano3_fixture_k230_monotonic_authority_journal(
            root=authority_root,
            deployment_profile_sha256=hashlib.sha256(
                controller_deployment.record_bytes
            ).hexdigest(),
            journal_generation_id=controller_deployment.profile.journal_generation_id,
        )
        audit_profile = (
            audit.load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
                package_bytes=built.package_bytes,
                pinned_deployment_authority_public_key=(
                    package_profile.deployment_authority_public_key
                ),
            )
        )
        audit_root = _mapped(
            root,
            runtime.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_ROOT,
        )
        provision_nano3_fixture_k230_monotonic_authority_audit_journal(
            root=audit_root,
            profile=audit_profile,
        )
    return item, package_profile, built, material, root, credential_directory


class _Ids:
    def __init__(self, start: int):
        self.value = start

    def __call__(self) -> str:
        self.value += 1
        return f"00000000-0000-4000-8000-{self.value:012d}"


class _AdapterExchange:
    def __init__(self, profile, private_key):
        self.profile = profile
        self.private_key = private_key
        self.counter = 0
        self.calls: list[str] = []
        self.closed = False

    def __call__(self, request_bytes: bytes) -> bytes:
        self.calls.append(hashlib.sha256(request_bytes).hexdigest())

        def advance(_generation: str, expected: int, _request_sha256: str) -> int:
            assert expected == self.counter
            self.counter += 1
            return self.counter

        return adapter.handle_nano3_fixture_k230_monotonic_authority_adapter_request(
            request_bytes=request_bytes,
            profile=self.profile,
            counter_reader=lambda _generation: self.counter,
            counter_advancer=advance,
            signer=self.private_key.sign,
            clock=lambda: _NOW,
        )

    def close(self) -> None:
        self.closed = True


class _MultiplexExchange(_AdapterExchange):
    def __init__(self, profile, time_profile, private_key):
        super().__init__(profile, private_key)
        self.time_profile = time_profile
        self.schemas: list[str] = []

    def __call__(self, request_bytes: bytes) -> bytes:
        schema = json.loads(request_bytes)["schema"]
        self.schemas.append(schema)
        if schema == timep.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA:
            self.calls.append(hashlib.sha256(request_bytes).hexdigest())
            return timep.handle_nano3_fixture_k230_monotonic_authority_time_request(
                request_bytes=request_bytes,
                profile=self.time_profile,
                clock=lambda: _NOW,
                uncertainty=lambda: 10,
                signer=self.private_key.sign,
            )
        return super().__call__(request_bytes)


class _AuditSink:
    def __init__(self, profile, *, fail: bool = False):
        self.profile = profile
        self.fail = fail
        self.sequence = 0
        self.head = audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256
        self.events = []
        self.acks: dict[bytes, bytes] = {}

    def __call__(self, envelope: bytes) -> bytes:
        if self.fail:
            raise RuntimeError("synthetic external audit outage")
        if envelope in self.acks:
            return self.acks[envelope]
        event = audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
            envelope_bytes=envelope,
            profile=self.profile,
            verification_time_utc=_NOW,
        )
        acknowledgement = audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
            event_envelope_bytes=envelope,
            profile=self.profile,
            accepted_at_utc=_NOW,
            expected_sequence=self.sequence + 1,
            expected_predecessor_ack_sha256=self.head,
            sink_signer=_SINK_PRIVATE.sign,
        )
        self.sequence = event.sequence
        self.head = hashlib.sha256(acknowledgement.envelope_bytes).hexdigest()
        self.events.append(event)
        self.acks[envelope] = acknowledgement.envelope_bytes
        return acknowledgement.envelope_bytes


def test_preflight_reopens_exact_journals_and_builds_both_tls_contexts_without_contact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )

    assert preflight.credentials.installed_artifacts_verified is True
    assert preflight.adapter_profile.counter_resource_id == profile.counter_resource_id
    assert preflight.adapter_profile.signer_resource_id == profile.signer_resource_id
    assert preflight.time_profile.time_source_id == profile.trusted_time_source_id
    assert preflight.image_profile.authority_image_sha256 == profile.authority_image_sha256
    assert (
        preflight.image_profile.authority_boot_chain_sha256
        == profile.authority_boot_chain_sha256
    )
    assert preflight.physical_qualification.authority_id == profile.authority_id
    assert (
        preflight.physical_qualification.image_profile_id
        == preflight.image_profile.image_profile_id
    )
    assert (
        preflight.time_profile.time_source_public_key
        == item.profile.monotonic_authority.authority_public_key
    )
    assert (
        preflight.adapter_stdio_profile.executable_path
        == dict(preflight.credentials.installed_artifact_paths)["hardware_adapter_artifact"]
    )
    assert preflight.authority_journal.snapshot.phase == "empty"
    assert preflight.audit_journal.snapshot.phase == "empty"
    assert preflight.https_profile.listen_ip == "10.40.0.2"
    assert preflight.posture.authority_tls_context_built is True
    assert preflight.posture.audit_tls_context_built is True
    assert preflight.posture.signed_time_profile_verified is True
    assert preflight.posture.image_profile_verified is True
    assert preflight.posture.physical_qualification_verified is True
    assert preflight.posture.hardware_process_started is False
    assert preflight.posture.audit_sink_contacted is False
    assert preflight.posture.listener_bound is False
    assert preflight.posture.authorizes_device_contact is False
    assert preflight.posture.authorizes_mutation is False
    assert preflight.posture.trusted_time_source_proven is False
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_default_activation_bootstraps_only_from_signed_time_on_same_private_child(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(
        tmp_path, monkeypatch
    )
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    exchange = _MultiplexExchange(
        preflight.adapter_profile,
        preflight.time_profile,
        item.authority_private,
    )
    sink = _AuditSink(preflight.audit_profile)
    activated = runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
        preflight=preflight,
        adapter_request_id=_Ids(20_000),
        audit_event_id=_Ids(21_000),
        _adapter_factory=lambda _profile: exchange,
        _audit_factory=lambda _credentials, _clock: sink,
    )
    try:
        assert (
            timep.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA
            in exchange.schemas
        )
        assert adapter.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA in (
            exchange.schemas
        )
        assert activated.posture.startup_state_join_acknowledged is True
        assert activated.posture.listener_bound is False
    finally:
        activated.close()

    assert exchange.closed is True
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_missing_preprovisioned_journals_refuses_preflight(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(
        tmp_path,
        monkeypatch,
        journals=False,
    )
    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityRuntimeError,
        match="preflight failed closed",
    ):
        runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(filesystem_root=root)
    assert item.base.bootrom_device.ctrl_count == 0


def test_activation_composes_adapter_hardware_audit_and_service_before_bind(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    values: dict[str, object] = {}

    def adapter_factory(_stdio_profile):
        exchange = _AdapterExchange(preflight.adapter_profile, item.authority_private)
        values["adapter"] = exchange
        return exchange

    def audit_factory(_credentials, _clock):
        sink = _AuditSink(preflight.audit_profile)
        values["sink"] = sink
        return sink

    activated = runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
        preflight=preflight,
        _time_factory=lambda _profile, _exchange: lambda: _NOW,
        adapter_request_id=_Ids(1000),
        audit_event_id=_Ids(2000),
        _adapter_factory=adapter_factory,
        _audit_factory=audit_factory,
    )
    try:
        assert activated.posture.hardware_process_started is True
        assert activated.posture.startup_state_join_acknowledged is True
        assert activated.posture.listener_bound is False
        assert activated.posture.deployed_authority_proven is False
        assert activated.posture.protected_hardware_proven is False
        assert activated.posture.production_key_custody_proven is False
        assert activated.posture.signed_time_samples_required is True
        assert activated.posture.trusted_time_source_proven is False
        assert activated.posture.authorizes_device_contact is False
        assert activated.posture.authorizes_mutation is False
        assert [event.event_type for event in values["sink"].events] == ["startup_state_join"]
        assert values["adapter"].calls
        assert preflight.audit_journal.snapshot.committed_sequence == 1
    finally:
        activated.close()

    assert values["adapter"].closed is True
    assert [event.event_type for event in values["sink"].events] == [
        "startup_state_join",
        "shutdown",
    ]
    assert preflight.audit_journal.snapshot.committed_sequence == 2
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_audit_outage_aborts_activation_closes_adapter_and_never_binds(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    exchange = _AdapterExchange(preflight.adapter_profile, item.authority_private)
    sink = _AuditSink(preflight.audit_profile, fail=True)

    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityRuntimeError,
        match="before listener bind",
    ):
        runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
            preflight=preflight,
            _time_factory=lambda _profile, _exchange: lambda: _NOW,
            adapter_request_id=_Ids(3000),
            audit_event_id=_Ids(4000),
            _adapter_factory=lambda _profile: exchange,
            _audit_factory=lambda _credentials, _clock: sink,
        )

    assert exchange.closed is True
    assert preflight.audit_journal.snapshot.phase == "pending"
    assert preflight.authority_journal.snapshot.phase == "empty"
    assert item.base.bootrom_device.ctrl_count == 0


def test_process_lock_refuses_second_activation_before_second_child_start(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    first_adapter = _AdapterExchange(preflight.adapter_profile, item.authority_private)
    sink = _AuditSink(preflight.audit_profile)
    activated = runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
        preflight=preflight,
        _time_factory=lambda _profile, _exchange: lambda: _NOW,
        adapter_request_id=_Ids(7000),
        audit_event_id=_Ids(8000),
        _adapter_factory=lambda _profile: first_adapter,
        _audit_factory=lambda _credentials, _clock: sink,
    )
    second_factory_calls: list[str] = []
    try:
        with pytest.raises(
            runtime.Nano3FixtureK230MonotonicAuthorityRuntimeError,
            match="already exclusively active",
        ) as failure:
            runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
                preflight=preflight,
                _time_factory=lambda _profile, _exchange: lambda: _NOW,
                adapter_request_id=_Ids(9000),
                audit_event_id=_Ids(10_000),
                _adapter_factory=lambda _profile: second_factory_calls.append("adapter"),
                _audit_factory=lambda _credentials, _clock: second_factory_calls.append("audit"),
            )
        assert "already exclusively active" in str(failure.value)
        assert second_factory_calls == []
    finally:
        activated.close()


def test_bind_failure_audits_shutdown_closes_adapter_and_runtime_lock(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    exchange = _AdapterExchange(preflight.adapter_profile, item.authority_private)
    sink = _AuditSink(preflight.audit_profile)
    activated = runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
        preflight=preflight,
        _time_factory=lambda _profile, _exchange: lambda: _NOW,
        adapter_request_id=_Ids(11_000),
        audit_event_id=_Ids(12_000),
        _adapter_factory=lambda _profile: exchange,
        _audit_factory=lambda _credentials, _clock: sink,
    )
    monkeypatch.setattr(
        runtime,
        "build_nano3_fixture_k230_monotonic_authority_https_server",
        lambda **_kwargs: (_ for _ in ()).throw(OSError("synthetic bind refusal")),
    )

    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityRuntimeError,
        match="listener bind failed closed",
    ):
        activated.bind()

    assert exchange.closed is True
    assert [event.event_type for event in sink.events] == [
        "startup_state_join",
        "shutdown",
    ]
    assert activated.posture.hardware_process_started is False
    assert activated.posture.listener_bound is False


def test_expired_credentials_close_time_adapter_before_audit_factory(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material, root, _directory = _preflight_case(tmp_path, monkeypatch)
    preflight = runtime.preflight_nano3_fixture_k230_monotonic_authority_runtime(
        filesystem_root=root
    )
    calls: list[str] = []
    exchange = _AdapterExchange(preflight.adapter_profile, item.authority_private)

    def adapter_factory(_profile):
        calls.append("adapter")
        return exchange

    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityRuntimeError,
        match="not valid at trusted startup time",
    ):
        runtime.activate_nano3_fixture_k230_monotonic_authority_runtime(
            preflight=preflight,
            _time_factory=lambda _profile, _exchange: lambda: 2_100_000_000,
            adapter_request_id=_Ids(5000),
            audit_event_id=_Ids(6000),
            _adapter_factory=adapter_factory,
            _audit_factory=lambda _credentials, _clock: calls.append("audit"),
        )
    assert calls == ["adapter"]
    assert exchange.closed is True


def test_runtime_module_has_no_device_or_generic_transport_import() -> None:
    source = Path(runtime.__file__).read_text(encoding="utf-8")
    assert "dcent_toolbox.transport" not in source
    assert "nano3_fixture_k230_session" not in source
    assert "usb" not in source.lower()
    assert "authorizes_device_contact: bool = field(default=False, init=False)" in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
