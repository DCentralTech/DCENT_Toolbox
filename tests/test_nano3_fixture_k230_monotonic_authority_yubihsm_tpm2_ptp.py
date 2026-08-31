# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import json
import runpy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_yubihsm_tpm2_ptp as provider,
)


_BACKEND_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_backend_profile.py"))
)
_base_profile = _BACKEND_TEST["_profile"]

_YUBI_PATH = Path(
    "/run/credentials/dcent-nano3-k230-monotonic-authority.service/"
    "yubihsm-asymmetric-auth-private-key"
)
_TPM_PATH = Path(
    "/run/credentials/dcent-nano3-k230-monotonic-authority.service/tpm2-nv-auth-value"
)


class _Hsm:
    def __init__(self, private: Ed25519PrivateKey):
        self.private = private
        self.closed = False
        self.payloads: list[bytes] = []

    def sign(self, payload: bytes) -> bytes:
        self.payloads.append(payload)
        return self.private.sign(payload)

    def close(self) -> None:
        self.closed = True


class _Monotonic:
    def __init__(self):
        self.value = 0

    def __call__(self) -> int:
        self.value += 10_000_000
        return self.value


def _p256_material() -> tuple[bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return raw, hashlib.sha256(spki).hexdigest()


def _fixed() -> bytes:
    return (
        "TPM2_PT_MANUFACTURER:\n"
        "  raw: 0x49465800\n"
        "TPM2_PT_FIRMWARE_VERSION_1:\n"
        "  raw: 0x00070002\n"
        "TPM2_PT_FIRMWARE_VERSION_2:\n"
        "  raw: 0x00190000\n"
    ).encode("ascii")


def _public(profile_value) -> bytes:
    return (
        f"0x{profile_value.tpm2_nv_index:x}:\n"
        f"name: {profile_value.tpm2_nv_name_hex}\n"
        "hash algorithm:\n"
        "  friendly: sha256\n"
        "  value: 0xB\n"
        "attributes:\n"
        "  friendly: authread|authwrite|no_da|nt=counter\n"
        "  value: 0x2040404\n"
        "size: 8\n"
        "authorization policy:\n"
    ).encode("ascii")


def _ptp() -> bytes:
    return (
        "sending: GET TIME_STATUS_NP\n"
        "  master_offset 1200\n"
        "  gmPresent true\n"
        "  gmIdentity 001122.fffe.334455\n"
        "sending: GET GRANDMASTER_SETTINGS_NP\n"
        "  currentUtcOffset 37\n"
        "  leap61 0\n"
        "  leap59 0\n"
        "  currentUtcOffsetValid 1\n"
        "  ptpTimescale 1\n"
        "  timeTraceable 1\n"
        "  frequencyTraceable 1\n"
        "  timeSource 0x20\n"
    ).encode("ascii")


def _ptp_identity() -> bytes:
    return (
        json.dumps(
            {
                "clock_name": "dcent-gnss-phc",
                "device_realpath": "/sys/devices/pci0000:00/0000:00:01.0/ptp/ptp0",
                "major_minor": "246:0",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")


def _case(*, ptp_output: bytes | None = None, command_stderr: bytes = b""):
    authority_private = Ed25519PrivateKey.from_private_bytes(b"q" * 32)
    authority_public = authority_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    yubi_private, yubi_spki_sha = _p256_material()
    tpm_auth = b"t" * 32
    tools = {
        "/usr/bin/tpm2_getcap": b"tpm2_getcap executable",
        "/usr/bin/tpm2_nvreadpublic": b"tpm2_nvreadpublic executable",
        "/usr/bin/tpm2_nvread": b"tpm2_nvread executable",
        "/usr/bin/tpm2_nvincrement": b"tpm2_nvincrement executable",
        "/usr/sbin/pmc": b"pmc executable",
    }
    identity = _ptp_identity()
    initial = replace(
        _base_profile(),
        authority_public_key=authority_public,
        yubihsm_auth_private_key_spki_sha256=yubi_spki_sha,
        tpm2_nv_auth_value_sha256=hashlib.sha256(tpm_auth).hexdigest(),
        tpm2_properties_fixed_sha256=hashlib.sha256(_fixed()).hexdigest(),
        ptp_sysfs_identity_sha256=hashlib.sha256(identity).hexdigest(),
        tpm2_getcap_sha256=hashlib.sha256(tools["/usr/bin/tpm2_getcap"]).hexdigest(),
        tpm2_nvreadpublic_sha256=hashlib.sha256(
            tools["/usr/bin/tpm2_nvreadpublic"]
        ).hexdigest(),
        tpm2_nvread_sha256=hashlib.sha256(tools["/usr/bin/tpm2_nvread"]).hexdigest(),
        tpm2_nvincrement_sha256=hashlib.sha256(
            tools["/usr/bin/tpm2_nvincrement"]
        ).hexdigest(),
        pmc_sha256=hashlib.sha256(tools["/usr/sbin/pmc"]).hexdigest(),
    )
    profile_value = replace(
        initial,
        tpm2_nv_public_sha256=hashlib.sha256(_public(initial)).hexdigest(),
    )
    counter = {"value": 41}
    commands: list[tuple[str, ...]] = []

    def byte_reader(path: str, _maximum: int) -> bytes:
        if path == str(_YUBI_PATH):
            return yubi_private
        if path == str(_TPM_PATH):
            return tpm_auth
        return tools[path]

    selected_ptp = _ptp() if ptp_output is None else ptp_output

    def runner(arguments: tuple[str, ...], _timeout: int):
        commands.append(arguments)
        if arguments[0] == profile_value.tpm2_getcap_path:
            output = _fixed()
        elif arguments[0] == profile_value.tpm2_nvreadpublic_path:
            output = _public(profile_value)
        elif arguments[0] == profile_value.tpm2_nvread_path:
            output = f"counter: {counter['value']}\n".encode("ascii")
        elif arguments[0] == profile_value.tpm2_nvincrement_path:
            counter["value"] += 1
            output = b""
        elif arguments[0] == profile_value.pmc_path:
            output = selected_ptp
        else:
            raise AssertionError(arguments)
        return provider.Nano3FixtureK230MonotonicAuthorityCommandResult(
            returncode=0,
            stdout=output,
            stderr=command_stderr,
        )

    hsm = _Hsm(authority_private)
    checked_devices: list[str] = []
    instance = provider.Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp(
        profile=profile_value,
        yubihsm_auth_private_key_path=_YUBI_PATH,
        tpm2_nv_auth_value_path=_TPM_PATH,
        _byte_reader=byte_reader,
        _device_checker=checked_devices.append,
        _command_runner=runner,
        _ptp_identity_reader=lambda: identity,
        _phc_reader=lambda path: (1_800_000_000 + 37) * 1_000_000_000 + 123,
        _hsm_opener=lambda _profile, _private: hsm,
        _monotonic_ns=_Monotonic(),
    )
    return instance, profile_value, authority_private, hsm, counter, commands, checked_devices


def test_provider_preflights_exact_resources_and_serves_all_callbacks() -> None:
    instance, profile_value, authority_private, hsm, counter, commands, checked = _case()
    assert checked == ["/dev/tpmrm0", "/dev/ptp0"]
    assert instance.current(profile_value.journal_generation_id) == 41
    assert (
        instance.advance(profile_value.journal_generation_id, 41, "d" * 64) == 42
    )
    assert counter["value"] == 42
    signature = instance.sign(b"immutable checkpoint")
    authority_private.public_key().verify(signature, b"immutable checkpoint")
    assert instance.trusted_time_clock() == 1_800_000_000
    assert instance.trusted_time_uncertainty() == 26
    assert any(command[0] == "/usr/bin/tpm2_getcap" for command in commands)
    assert any(command[0] == "/usr/sbin/pmc" and command[-2:] == (
        "GET TIME_STATUS_NP",
        "GET GRANDMASTER_SETTINGS_NP",
    ) for command in commands)
    increment = next(command for command in commands if command[0].endswith("nvincrement"))
    assert "file:" + str(_TPM_PATH) in increment
    assert all("shell" not in item for command in commands for item in command)
    instance.close()
    assert hsm.closed is True
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="closed"):
        instance.current(profile_value.journal_generation_id)


def test_provider_refuses_generation_counter_payload_and_time_substitution() -> None:
    instance, profile_value, _private, _hsm, _counter, _commands, _checked = _case()
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="generation"):
        instance.current("other")
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="differs"):
        instance.advance(profile_value.journal_generation_id, 40, "d" * 64)
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="device buffer"):
        instance.sign(
            b"x"
            * (
                provider.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_MAX_SIGNING_BYTES
                + 1
            )
        )
    instance.close()
    wrong_gm = _ptp().replace(
        b"001122.fffe.334455", b"001122.fffe.334456"
    )
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="grandmaster"):
        _case(ptp_output=wrong_gm)


def test_provider_refuses_any_tool_diagnostic_output() -> None:
    with pytest.raises(provider.Nano3FixtureK230MonotonicAuthorityProviderError, match="diagnostics"):
        _case(command_stderr=b"warning: fallback TCTI selected\n")


def test_real_yubihsm_api_path_pins_device_object_origin_and_public_key() -> None:
    authority_private = Ed25519PrivateKey.from_private_bytes(b"r" * 32)
    authority_public = authority_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    auth_private, auth_spki_sha = _p256_material()
    device_private = ec.generate_private_key(ec.SECP256R1())
    device_public = device_private.public_key()
    device_spki = device_public.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    profile_value = replace(
        _base_profile(),
        authority_public_key=authority_public,
        yubihsm_auth_private_key_spki_sha256=auth_spki_sha,
        yubihsm_device_public_key_spki_sha256=hashlib.sha256(device_spki).hexdigest(),
    )
    closed: list[str] = []
    defs = SimpleNamespace(
        OBJECT=SimpleNamespace(ASYMMETRIC_KEY=3),
        ALGORITHM=SimpleNamespace(EC_ED25519=46),
        CAPABILITY=SimpleNamespace(SIGN_EDDSA=256, NONE=0),
        ORIGIN=SimpleNamespace(GENERATED=1),
    )
    info = SimpleNamespace(
        id=profile_value.yubihsm_signing_key_id,
        sequence=profile_value.yubihsm_signing_key_sequence,
        label=profile_value.yubihsm_signing_key_label,
        domains=profile_value.yubihsm_signing_key_domains,
        object_type=defs.OBJECT.ASYMMETRIC_KEY,
        algorithm=defs.ALGORITHM.EC_ED25519,
        capabilities=defs.CAPABILITY.SIGN_EDDSA,
        origin=defs.ORIGIN.GENERATED,
        delegated_capabilities=defs.CAPABILITY.NONE,
    )

    class Key:
        def __init__(self, session, object_id, sequence):
            assert session is fake_session
            assert object_id == profile_value.yubihsm_signing_key_id
            assert sequence == profile_value.yubihsm_signing_key_sequence

        def get_info(self):
            return info

        def get_public_key(self):
            return authority_private.public_key()

        def sign_eddsa(self, payload: bytes):
            return authority_private.sign(payload)

    fake_session = SimpleNamespace(close=lambda: closed.append("session"))

    class Hsm:
        def get_device_info(self):
            return SimpleNamespace(
                serial=profile_value.yubihsm_serial,
                version=profile_value.yubihsm_firmware_version,
            )

        def get_device_public_key(self):
            return device_public

        def create_session_asymmetric(self, key_id, private, public):
            assert key_id == profile_value.yubihsm_authentication_key_id
            assert isinstance(private, ec.EllipticCurvePrivateKey)
            assert public is device_public
            return fake_session

        def close(self):
            closed.append("hsm")

    modules = {
        "yubihsm": SimpleNamespace(YubiHsm=SimpleNamespace(connect=lambda _url: Hsm())),
        "yubihsm.objects": SimpleNamespace(AsymmetricKey=Key),
        "yubihsm.defs": defs,
    }
    handle = provider._open_real_yubihsm(
        profile_value,
        auth_private,
        module_importer=modules.__getitem__,
        distribution_version=lambda name: "3.1.2" if name == "yubihsm" else "wrong",
    )
    authority_private.public_key().verify(handle.sign(b"record"), b"record")
    handle.close()
    assert closed == ["session", "hsm"]


def test_default_command_runner_is_shell_free_bounded_and_environment_fixed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: dict[str, object] = {}

    def fake_run(arguments, **kwargs):
        observed["arguments"] = arguments
        observed.update(kwargs)
        return SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")

    monkeypatch.setattr(provider.subprocess, "run", fake_run)
    result = provider._run_command(("/usr/bin/tool", "--fixed"), 1)
    assert result.stdout == b"ok"
    assert observed["arguments"] == ["/usr/bin/tool", "--fixed"]
    assert observed["shell"] is False
    assert observed["close_fds"] is True
    assert observed["stdin"] == provider.subprocess.DEVNULL
    assert observed["cwd"] == "/"
    assert observed["env"] == {
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/usr/sbin",
        "TZ": "UTC",
    }
    assert "PRIVATE KEY" not in io.StringIO(str(observed)).getvalue()
