# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_session as session_module
from dcent_toolbox.core.nano3_fixture_agent import Nano3FixtureAgent
from dcent_toolbox.core.nano3_fixture_first_usb import (
    Nano3FirstUsbSession,
    compute_nano3_fixture_label_correlation_sha256,
    parse_nano3_fixture_first_usb_observation,
)
from dcent_toolbox.core.nano3_fixture_k230_executor import (
    Nano3FixtureK230Executor,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA,
    Nano3FixtureK230AcquiredSession,
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionTicket,
    Nano3FixtureK230SessionAcquirer,
    Nano3FixtureK230SessionError,
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
    nano3_fixture_k230_acquisition_profile_sha256,
    parse_nano3_fixture_k230_acquisition_ticket,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
)
from dcent_toolbox.transport import k230_kburn
from dcent_toolbox.transport.k230_kburn import (
    DEV_BROM,
    DEV_UBOOT,
    KBurnMockDevice,
    K230Kburn,
    K230UsbTopology,
    LOADER_ADDRESS,
)


_BOUNDARY_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_boundary_bundle.py"))
)
_make_boundary_bundle = _BOUNDARY_TEST["_make_boundary_bundle"]
_adapter_case = _BOUNDARY_TEST["_adapter_case"]

_EXECUTOR_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_executor.py"))
)
_fingerprint_result = _EXECUTOR_TEST["_fingerprint_result"]

_FIRST_USB_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_first_usb.py")))
_first_usb_expected = _FIRST_USB_TEST["_expected"]


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _transport(mode: str) -> tuple[K230Kburn, KBurnMockDevice]:
    device = KBurnMockDevice(
        mode=mode,
        out_chunk=256 * 1024,
        in_chunk=32 * 1024,
        capacity=0x08000000,
        block_size=0x800,
        erase_size=0x20000,
    )
    device.bus = 1
    device.port_numbers = (2, 3)
    transport = K230Kburn(dev=device)
    transport.open()
    return transport, device


def _selected_transport(
    mode: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    open_transport: bool = True,
    port_numbers: tuple[int, ...] = (2, 3),
) -> tuple[K230Kburn, KBurnMockDevice]:
    _unused, device = _transport(mode)
    device.port_numbers = port_numbers

    def find(*, find_all=False, **_kwargs):
        return [device] if find_all else device

    monkeypatch.setattr(k230_kburn, "HAVE_PYUSB", True)
    monkeypatch.setattr(k230_kburn, "_usb_core", SimpleNamespace(find=find))
    transport = K230Kburn()
    assert transport.find(require_unique=True, require_topology=True) is device
    if open_transport:
        transport.open()
    return transport, device


def _clock(*values: int):
    sequence = iter(values)
    return lambda: next(sequence)


def _environment(tmp_path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    boundary = _make_boundary_bundle()
    case = _adapter_case(boundary)
    case.boundary = boundary
    fingerprint = _fingerprint_result(case)
    monkeypatch.setattr(
        session_module,
        "fingerprint_device",
        lambda _transport_value, _model: fingerprint,
    )

    private_key = Ed25519PrivateKey.generate()
    requester_private_key = Ed25519PrivateKey.generate()
    public_key = _raw_public_key(private_key)
    requester_public_key = _raw_public_key(requester_private_key)
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    base = _first_usb_expected()
    fixture = replace(
        base.fixture,
        fixture_id=case.adapter.profile.fixture_asset_id,
        controller_firmware_sha256=(case.adapter.profile.controller_firmware_sha256),
        fixture_key_id=key_id,
    )
    target = replace(
        base.target,
        profile_revision=case.adapter.profile.fingerprint_profile_revision,
        hardware_revision=case.adapter.profile.hardware_revision,
        manufacturer=case.adapter.profile.manufacturer,
        device_identity_digest="0" * 64,
    )
    target = replace(
        target,
        device_identity_digest=compute_nano3_fixture_label_correlation_sha256(
            fixture,
            target,
        ),
    )
    endpoint_profile = Nano3FixtureMutationEndpointProfile(
        endpoint_url="https://fixture-17.production.dcent.test:9443/v1/nano3/mutations",
        fixture_asset_id=fixture.fixture_id,
        fixture_key_id=key_id,
        fixture_public_key=public_key,
        tls_server_spki_sha256="a" * 64,
        controller_firmware_sha256=fixture.controller_firmware_sha256,
        requester_key_id=("ed25519-sha256:" + hashlib.sha256(requester_public_key).hexdigest()),
        requester_public_key=requester_public_key,
    )
    store = SimpleNamespace(profile=SimpleNamespace(fixture_asset_id=fixture.fixture_id))
    state = SimpleNamespace(fixture_asset_id=fixture.fixture_id)
    agent = Nano3FixtureAgent(
        profile=endpoint_profile,
        content_store=store,
        state_store=state,
        signer=private_key.sign,
        clock=lambda: 103,
    )
    profile = Nano3FixtureK230AcquisitionProfile(
        schema=NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA,
        usb_bus=1,
        usb_port_numbers=(2, 3),
        loader_sha256=hashlib.sha256(case.artifacts["loader"]).hexdigest(),
        fixture=fixture,
        target=target,
        fixture_public_key=public_key,
    )
    ticket = Nano3FixtureK230AcquisitionTicket(
        schema=NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA,
        profile_sha256=nano3_fixture_k230_acquisition_profile_sha256(profile),
        observation_id="00000000-0000-4000-8000-000000000301",
        session=Nano3FirstUsbSession(
            session_id="00000000-0000-4000-8000-000000000302",
            host_challenge="c" * 64,
        ),
        bindings=base.bindings,
        counter=base.counter,
        global_consumption_receipt_sha256=(case.facts.global_consumption_receipt_sha256),
        issued_at_utc=90,
        expires_at_utc=120,
        requester_key_id=endpoint_profile.requester_key_id,
    )
    ticket_signature = requester_private_key.sign(
        canonical_nano3_fixture_k230_acquisition_ticket_bytes(ticket)
    )
    bootrom, bootrom_device = _selected_transport("brom", monkeypatch)
    fresh, fresh_device = _transport("loader")
    reenum_calls = []

    def wait_for_reenum(**kwargs):
        reenum_calls.append(kwargs)
        return fresh

    bootrom.wait_for_reenum = wait_for_reenum
    return SimpleNamespace(
        agent=agent,
        boundary=boundary,
        boundary_adapter=case.adapter,
        bootrom=bootrom,
        bootrom_device=bootrom_device,
        case=case,
        fresh=fresh,
        fresh_device=fresh_device,
        fingerprint=fingerprint,
        loader=case.artifacts["loader"],
        private_key=private_key,
        profile=profile,
        public_key=public_key,
        reenum_calls=reenum_calls,
        requester_private_key=requester_private_key,
        ticket=ticket,
        ticket_signature=ticket_signature,
    )


def _acquirer(case: SimpleNamespace, *, clock=None, signer=None, transport=None):
    return Nano3FixtureK230SessionAcquirer(
        profile=case.profile,
        agent=case.agent,
        boundary_adapter=case.boundary_adapter,
        bootrom_transport=case.bootrom if transport is None else transport,
        signer=case.private_key.sign if signer is None else signer,
        clock=_clock(100, 102, 103) if clock is None else clock,
    )


def test_acquirer_uploads_pinned_loader_and_registers_exact_private_session(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    acquirer = _acquirer(case)

    result = acquirer.acquire(
        ticket=case.ticket,
        ticket_signature=case.ticket_signature,
        loader=case.loader,
    )

    assert type(result) is Nano3FixtureK230AcquiredSession
    assert acquirer.consumed
    assert case.bootrom_device.set_data_address_value == LOADER_ADDRESS
    assert case.bootrom_device.prog_start_value == LOADER_ADDRESS
    assert b"".join(case.bootrom_device.raw_writes) == case.loader
    assert case.reenum_calls == [
        {
            "timeout_s": session_module.NANO3_FIXTURE_K230_REENUMERATION_TIMEOUT_SECONDS,
            "poll_s": session_module.NANO3_FIXTURE_K230_REENUMERATION_POLL_SECONDS,
            "expected_topology": K230UsbTopology(bus=1, port_numbers=(2, 3)),
            "require_unique": True,
        }
    ]
    observation = parse_nano3_fixture_first_usb_observation(result.first_usb_record_bytes)
    assert observation.session == case.ticket.session
    assert observation.usb.bus == 1
    assert observation.usb.port_numbers == (2, 3)
    assert observation.fingerprint.fingerprint_sha256 == case.fingerprint.fingerprint_sha256
    assert result.first_usb_facts.observation == observation
    assert result.held_session_facts.session_id == case.ticket.session.session_id
    assert (
        result.held_session_facts.live_fingerprint_sha256
        == hashlib.sha256(result.live_fingerprint_bytes).hexdigest()
    )
    assert (
        result.held_session_facts.first_usb_observation_sha256
        == hashlib.sha256(result.first_usb_record_bytes).hexdigest()
    )
    held = case.agent._sessions[case.ticket.session.session_id]
    assert held.facts == result.held_session_facts
    assert held.boundary_verifier is case.boundary_adapter
    assert type(held.executor) is Nano3FixtureK230Executor
    assert held.executor.profile.usb_port_numbers == (2, 3)
    assert result.session_registered
    assert result.host_usb_transport is None
    for device in (case.bootrom_device, case.fresh_device):
        assert device.erases == []
        assert device.nand_writes == []
        assert device.reboot_mark is None

    with pytest.raises(Nano3FixtureK230SessionError, match="already consumed"):
        acquirer.acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )


def test_acquisition_authority_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    profile_authority = {
        item.name: item
        for item in fields(Nano3FixtureK230AcquisitionProfile)
        if item.name.startswith("authorizes_") or item.name.endswith("_proven")
    }
    result_authority = {
        item.name: item
        for item in fields(Nano3FixtureK230AcquiredSession)
        if item.name.startswith("authorizes_") or item.name.endswith("_proven")
    }
    assert profile_authority and result_authority
    assert all(not item.init for item in profile_authority.values())
    assert all(not item.init for item in result_authority.values())
    result = _acquirer(case).acquire(
        ticket=case.ticket,
        ticket_signature=case.ticket_signature,
        loader=case.loader,
    )
    assert all(not getattr(case.profile, name) for name in profile_authority)
    assert all(not getattr(result, name) for name in result_authority)
    assert result.host_usb_transport is None


@pytest.mark.parametrize(
    ("field_name", "replacement", "match"),
    [
        ("schema", "wrong", "schema mismatch"),
        ("usb_bus", 0, "USB bus"),
        ("usb_port_numbers", (), "USB port path"),
        ("loader_sha256", "a" * 64, "reviewed READ_LBA loader"),
        ("fixture_public_key", b"x" * 31, "32 raw bytes"),
        ("fixture_public_key", b"x" * 32, "key ID differs"),
    ],
)
def test_acquirer_rejects_invalid_deployment_profile_before_contact(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    replacement: object,
    match: str,
) -> None:
    case = _environment(tmp_path, monkeypatch)
    case.profile = replace(case.profile, **{field_name: replacement})
    before = case.bootrom_device.ctrl_count
    with pytest.raises(Nano3FixtureK230SessionError, match=match):
        _acquirer(case)
    assert case.bootrom_device.ctrl_count == before


def test_acquirer_rejects_agent_boundary_and_identity_pin_drift_before_contact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    wrong_fixture = replace(case.profile.fixture, fixture_id="wrong-fixture")
    wrong_target = replace(case.profile.target, hardware_revision="wrong-hardware")
    for profile in (
        replace(case.profile, fixture=wrong_fixture),
        replace(case.profile, target=wrong_target),
    ):
        before = case.bootrom_device.ctrl_count
        with pytest.raises(Nano3FixtureK230SessionError, match="identities differ"):
            Nano3FixtureK230SessionAcquirer(
                profile=profile,
                agent=case.agent,
                boundary_adapter=case.boundary_adapter,
                bootrom_transport=case.bootrom,
                signer=case.private_key.sign,
                clock=_clock(100, 102, 103),
            )
        assert case.bootrom_device.ctrl_count == before

    with pytest.raises(Nano3FixtureK230SessionError, match="exact fixture agent"):
        Nano3FixtureK230SessionAcquirer(
            profile=case.profile,
            agent=object(),
            boundary_adapter=case.boundary_adapter,
            bootrom_transport=case.bootrom,
            signer=case.private_key.sign,
            clock=_clock(100, 102, 103),
        )

    with pytest.raises(Nano3FixtureK230SessionError, match="exact boundary adapter"):
        Nano3FixtureK230SessionAcquirer(
            profile=case.profile,
            agent=case.agent,
            boundary_adapter=object(),
            bootrom_transport=case.bootrom,
            signer=case.private_key.sign,
            clock=_clock(100, 102, 103),
        )

    case.agent._profile = replace(
        case.agent.endpoint_profile,
        requester_key_id="ed25519-sha256:" + "f" * 64,
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="requester key differs"):
        _acquirer(case)
    assert case.bootrom_device.ctrl_count == 0


def test_bad_ticket_and_loader_refuse_before_usb_io(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    bad_ticket = replace(case.ticket, observation_id="not-a-uuid")
    acquirer = _acquirer(case)
    with pytest.raises(Nano3FixtureK230SessionError, match="ticket is invalid"):
        acquirer.acquire(
            ticket=bad_ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0
    assert case.bootrom_device.raw_writes == []

    case = _environment(tmp_path, monkeypatch)
    bad_ticket = replace(case.ticket, global_consumption_receipt_sha256="bad")
    with pytest.raises(Nano3FixtureK230SessionError, match="lowercase SHA-256"):
        _acquirer(case).acquire(
            ticket=bad_ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0
    assert case.bootrom_device.raw_writes == []

    case = _environment(tmp_path, monkeypatch)
    acquirer = _acquirer(case)
    with pytest.raises(Nano3FixtureK230SessionError, match="loader bytes"):
        acquirer.acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader[:-1],
        )
    assert case.bootrom_device.ctrl_count == 0
    assert case.bootrom_device.raw_writes == []


def test_acquisition_ticket_is_requester_signed_profile_bound_and_live_before_contact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    canonical = canonical_nano3_fixture_k230_acquisition_ticket_bytes(case.ticket)
    assert canonical == canonical_nano3_fixture_k230_acquisition_ticket_bytes(case.ticket)
    assert parse_nano3_fixture_k230_acquisition_ticket(canonical) == case.ticket
    assert case.ticket.profile_sha256 == nano3_fixture_k230_acquisition_profile_sha256(case.profile)

    with pytest.raises(Nano3FixtureK230SessionError, match="signature.*64"):
        acquirer = _acquirer(case)
        acquirer.acquire(
            ticket=case.ticket,
            ticket_signature=b"short",
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0
    assert not acquirer.consumed
    assert acquirer.acquire(
        ticket=case.ticket,
        ticket_signature=case.ticket_signature,
        loader=case.loader,
    ).session_registered

    case = _environment(tmp_path, monkeypatch)
    with pytest.raises(Nano3FixtureK230SessionError, match="signature is invalid"):
        _acquirer(case).acquire(
            ticket=case.ticket,
            ticket_signature=Ed25519PrivateKey.generate().sign(
                canonical_nano3_fixture_k230_acquisition_ticket_bytes(case.ticket)
            ),
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0

    for updates, match in (
        ({"profile_sha256": "f" * 64}, "deployment profile"),
        ({"requester_key_id": "wrong-requester"}, "pinned requester"),
    ):
        fresh_case = _environment(tmp_path, monkeypatch)
        fresh_case.ticket = replace(fresh_case.ticket, **updates)
        with pytest.raises(Nano3FixtureK230SessionError, match=match):
            _acquirer(fresh_case).acquire(
                ticket=fresh_case.ticket,
                ticket_signature=fresh_case.ticket_signature,
                loader=fresh_case.loader,
            )
        assert fresh_case.bootrom_device.ctrl_count == 0

    case = _environment(tmp_path, monkeypatch)
    expired = replace(case.ticket, issued_at_utc=60, expires_at_utc=90)
    expired_signature = case.requester_private_key.sign(
        canonical_nano3_fixture_k230_acquisition_ticket_bytes(expired)
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="not live"):
        _acquirer(case).acquire(
            ticket=expired,
            ticket_signature=expired_signature,
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0

    case = _environment(tmp_path, monkeypatch)
    overlong = replace(case.ticket, expires_at_utc=121)
    overlong_signature = case.requester_private_key.sign(
        canonical_nano3_fixture_k230_acquisition_ticket_bytes(overlong)
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="lifetime"):
        _acquirer(case).acquire(
            ticket=overlong,
            ticket_signature=overlong_signature,
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0


@pytest.mark.parametrize(
    ("record", "match"),
    [
        (b'{"schema":"one","schema":"two"}\n', "duplicate"),
        (b'{"schema":"one"}\n', "unknown or missing"),
        (b"not-json", "invalid JSON"),
        (b"", "bounded immutable"),
    ],
)
def test_acquisition_ticket_parser_rejects_ambiguous_or_incomplete_bytes(
    record: bytes, match: str
) -> None:
    with pytest.raises(Nano3FixtureK230SessionError, match=match):
        parse_nano3_fixture_k230_acquisition_ticket(record)


def test_acquirer_requires_exact_open_pinned_bootrom_transport(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    with pytest.raises(Nano3FixtureK230SessionError, match="exact held"):
        _acquirer(case, transport=object())

    injected, _injected_device = _transport("brom")
    with pytest.raises(Nano3FixtureK230SessionError, match="strict unique"):
        _acquirer(case, transport=injected)

    closed, _closed_device = _selected_transport(
        "brom",
        monkeypatch,
        open_transport=False,
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="not open"):
        _acquirer(case, transport=closed)

    wrong, _wrong_device = _selected_transport(
        "brom",
        monkeypatch,
        port_numbers=(2, 4),
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="physical USB path"):
        _acquirer(case, transport=wrong)


def test_acquirer_revalidates_unique_live_selection_before_contact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    foreign = KBurnMockDevice(mode="brom")
    foreign.bus = 1
    foreign.port_numbers = (2, 4)
    monkeypatch.setattr(
        k230_kburn,
        "_usb_core",
        SimpleNamespace(find=lambda **_kwargs: [case.bootrom_device, foreign]),
    )
    before = case.bootrom_device.ctrl_count
    with pytest.raises(Nano3FixtureK230SessionError, match="exactly one attached"):
        _acquirer(case)
    assert case.bootrom_device.ctrl_count == before

    monkeypatch.setattr(
        k230_kburn,
        "_usb_core",
        SimpleNamespace(find=lambda **_kwargs: [foreign]),
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="changed physical USB topology"):
        _acquirer(case)
    assert case.bootrom_device.ctrl_count == before


@pytest.mark.parametrize("mode", ["loader", "invalid"])
def test_acquirer_refuses_non_bootrom_initial_mode_without_loader_upload(
    tmp_path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    case = _environment(tmp_path, monkeypatch)
    transport, device = _selected_transport(mode, monkeypatch)
    acquirer = _acquirer(case, transport=transport)
    with pytest.raises(Nano3FixtureK230SessionError, match="freshly observed BootROM"):
        acquirer.acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert device.raw_writes == []
    assert case.agent._sessions == {}


@pytest.mark.parametrize("failure", ["same-transport", "same-device", "wrong-path"])
def test_acquirer_refuses_unfresh_or_swapped_reenumeration(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    case = _environment(tmp_path, monkeypatch)
    if failure == "same-transport":
        returned = case.bootrom
    elif failure == "same-device":
        returned = K230Kburn(dev=case.bootrom.dev)
        returned.open()
    else:
        returned, device = _transport("loader")
        device.port_numbers = (2, 4)
    case.bootrom.wait_for_reenum = lambda **_kwargs: returned
    acquirer = _acquirer(case)
    with pytest.raises(
        Nano3FixtureK230SessionError,
        match="fresh exact|physical USB path",
    ):
        acquirer.acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}


def test_acquirer_refuses_reenumerated_non_loader_and_fingerprint_drift(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    case.fresh_device.mode = "brom"
    with pytest.raises(Nano3FixtureK230SessionError, match="not in loader mode"):
        _acquirer(case).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}

    case = _environment(tmp_path, monkeypatch)
    unknown = replace(
        case.fingerprint,
        verdict="unknown_nand_fingerprint",
        accepted_revision=None,
    )
    monkeypatch.setattr(
        session_module,
        "fingerprint_device",
        lambda _transport_value, _model: unknown,
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="accepted immutable"):
        _acquirer(case).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}

    case = _environment(tmp_path, monkeypatch)
    drifted = replace(case.fingerprint, fingerprint_sha256="d" * 64)
    monkeypatch.setattr(
        session_module,
        "fingerprint_device",
        lambda _transport_value, _model: drifted,
    )
    with pytest.raises(Nano3FixtureK230SessionError, match="digest differs"):
        _acquirer(case).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}


def test_acquirer_refuses_expired_observation_and_signer_failure_without_registration(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    with pytest.raises(Nano3FixtureK230SessionError, match="30-second lifetime"):
        _acquirer(case, clock=_clock(100, 130)).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}

    case = _environment(tmp_path, monkeypatch)

    def clock_failure() -> int:
        raise RuntimeError("RTC unavailable")

    with pytest.raises(Nano3FixtureK230SessionError, match="clock read failed"):
        _acquirer(case, clock=clock_failure).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.bootrom_device.ctrl_count == 0
    assert case.agent._sessions == {}

    case = _environment(tmp_path, monkeypatch)

    def signer_failure(_record: bytes) -> bytes:
        raise RuntimeError("HSM unavailable")

    with pytest.raises(Nano3FixtureK230SessionError, match="signing failed"):
        _acquirer(case, signer=signer_failure).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}


def test_acquirer_refuses_bad_signature_and_duplicate_held_session(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _environment(tmp_path, monkeypatch)
    with pytest.raises(Nano3FixtureK230SessionError, match="self-verification"):
        _acquirer(case, signer=lambda _record: b"x" * 64).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert case.agent._sessions == {}

    case = _environment(tmp_path, monkeypatch)
    first = _acquirer(case).acquire(
        ticket=case.ticket,
        ticket_signature=case.ticket_signature,
        loader=case.loader,
    )
    assert first.session_registered
    second_bootrom, _device = _selected_transport("brom", monkeypatch)
    second_fresh, _fresh_device = _transport("loader")
    second_bootrom.wait_for_reenum = lambda **_kwargs: second_fresh
    with pytest.raises(Nano3FixtureK230SessionError, match="already active"):
        _acquirer(case, transport=second_bootrom).acquire(
            ticket=case.ticket,
            ticket_signature=case.ticket_signature,
            loader=case.loader,
        )
    assert tuple(case.agent._sessions) == (case.ticket.session.session_id,)


def test_mode_constants_are_the_exact_bootrom_to_loader_transition() -> None:
    assert DEV_BROM != DEV_UBOOT
