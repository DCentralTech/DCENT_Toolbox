"""Offline tests for BitAxe OTA completion: AxeOS web-UI OTA (``OTAWWW``)
and the config.cvs / NVS manufacturing-data generator + validator.

All tests are offline: the OTAWWW upload path is exercised by monkeypatching
``httpx.AsyncClient`` (no socket is ever opened), and the config.cvs helpers
are pure local text transforms (``device_contact: none``). No live miner is
contacted.

Coverage:
* OTAWWW upload happy-path (HTTP 200 -> ``upload_accepted``) and the
  fail-closed branches (rejected / timeout-unknown / connection-error /
  missing-file / empty-file).
* The proof-ladder honesty contract: a 200 is ``upload_accepted``, NOT a
  verified served-version proof; ambiguous outcomes never report success.
* config.cvs generation (good) + the strict generator rejections.
* config.cvs validation (good + the full malformed matrix).
* The esptool<=4.9.0 pin is surfaced.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from dcent_toolbox.backends import bitaxe as bitaxe_mod
from dcent_toolbox.backends.bitaxe import (
    CONFIG_CVS_HEADER,
    ESPTOOL_NVS_PIN,
    OTAWWW_ENDPOINT,
    OTAWWW_FAILED_BEFORE_UPLOAD,
    OTAWWW_UNKNOWN_AFTER_UPLOAD,
    OTAWWW_UPLOAD_ACCEPTED,
    OTAWWW_UPLOAD_REJECTED,
    BitAxeBackend,
    ConfigCvsValidation,
    generate_config_cvs,
    validate_config_cvs,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake


# ---------------------------------------------------------------------------
# Fake httpx client — records the POST and returns a scripted response or
# raises a scripted transport error. NEVER opens a socket.
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, text: str = "OK"):
        self.status_code = status_code
        self.text = text


class _FakeClient:
    """Stand-in for ``httpx.AsyncClient`` used as an async context manager."""

    instances: list["_FakeClient"] = []

    def __init__(self, *, response=None, raises=None, **kwargs):
        self.kwargs = kwargs
        self._response = response
        self._raises = raises
        self.posts: list[dict[str, Any]] = []
        _FakeClient.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def post(self, url, *, content=None, headers=None, **kwargs):
        self.posts.append({"url": url, "content": content, "headers": headers})
        if self._raises is not None:
            raise self._raises
        return self._response


def _install_fake_client(monkeypatch, *, response=None, raises=None):
    _FakeClient.instances.clear()

    def factory(*args, **kwargs):
        return _FakeClient(response=response, raises=raises, **kwargs)

    monkeypatch.setattr(bitaxe_mod.httpx, "AsyncClient", factory)


def _no_auth(monkeypatch):
    """Make ``_auth_headers`` deterministic + offline (no password set)."""
    async def fake_auth(self, miner):
        return {"X-Requested-With": "XMLHttpRequest"}

    monkeypatch.setattr(BitAxeBackend, "_auth_headers", fake_auth)


def _bitaxe_miner(ip: str = "192.168.1.42") -> Miner:
    return Miner(ip=ip, make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)


# ---------------------------------------------------------------------------
# OTAWWW — happy path
# ---------------------------------------------------------------------------


def test_otawww_upload_accepted_on_http_200(monkeypatch, tmp_path):
    www = tmp_path / "www.bin"
    www.write_bytes(b"WWWPACKED" * 64)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    backend = BitAxeBackend()
    state, msg = asyncio.run(backend.update_web_ui_ota(_bitaxe_miner(), str(www)))

    assert state == OTAWWW_UPLOAD_ACCEPTED
    # Honesty: a 200 is "accepted", explicitly NOT a verified served version.
    assert "not yet verified" in msg
    # The bytes went to the OTAWWW endpoint, octet-stream, with the body.
    assert len(_FakeClient.instances) == 1
    post = _FakeClient.instances[0].posts[0]
    assert post["url"].endswith(OTAWWW_ENDPOINT)
    assert post["url"] == f"http://192.168.1.42{OTAWWW_ENDPOINT}"
    assert post["headers"]["Content-Type"] == "application/octet-stream"
    assert post["content"] == www.read_bytes()


def test_otawww_proof_state_distinct_from_verified(monkeypatch, tmp_path):
    """upload_accepted must never claim served-version / boot proof."""
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    state, _ = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    # The token is the ladder rung "upload_accepted" — there is no
    # "served_version_observed" / "verified" rung emitted here by design.
    assert state == OTAWWW_UPLOAD_ACCEPTED
    assert state not in ("served_version_observed", "verified", "completed")


# ---------------------------------------------------------------------------
# OTAWWW — fail-closed branches
# ---------------------------------------------------------------------------


def test_otawww_non_200_is_rejected(monkeypatch, tmp_path):
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(413, "Payload Too Large"))

    state, msg = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_UPLOAD_REJECTED
    assert "413" in msg


def test_otawww_read_timeout_is_unknown_after_upload(monkeypatch, tmp_path):
    """Bytes left the wire, no response -> unknown, NEVER success."""
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, raises=httpx.ReadTimeout("timed out"))

    state, msg = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_UNKNOWN_AFTER_UPLOAD
    assert state != OTAWWW_UPLOAD_ACCEPTED
    assert "not verified" in msg


def test_otawww_read_error_is_unknown_after_upload(monkeypatch, tmp_path):
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, raises=httpx.ReadError("connection lost"))

    state, _ = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_UNKNOWN_AFTER_UPLOAD


def test_otawww_connect_error_fails_before_upload(monkeypatch, tmp_path):
    """A connect error means nothing was sent -> failed_before_upload."""
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, raises=httpx.ConnectError("refused"))

    state, _ = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_FAILED_BEFORE_UPLOAD


def test_otawww_missing_file_fails_before_upload(monkeypatch, tmp_path):
    _no_auth(monkeypatch)
    # No fake client installed: a real POST attempt would be a bug; if the
    # guard works we never reach httpx at all.
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    state, msg = asyncio.run(
        BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(tmp_path / "nope.bin"))
    )
    assert state == OTAWWW_FAILED_BEFORE_UPLOAD
    assert "not found" in msg
    # Critically: no POST happened.
    assert _FakeClient.instances == [] or all(
        not c.posts for c in _FakeClient.instances
    )


def test_otawww_empty_file_fails_before_upload(monkeypatch, tmp_path):
    www = tmp_path / "www.bin"
    www.write_bytes(b"")
    _no_auth(monkeypatch)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    state, msg = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_FAILED_BEFORE_UPLOAD
    assert "zero bytes" in msg or "empty" in msg


def test_otawww_auth_failure_fails_before_upload(monkeypatch, tmp_path):
    """If a password is required but missing, fail closed before any POST."""
    www = tmp_path / "www.bin"
    www.write_bytes(b"x" * 4096)

    async def fake_auth(self, miner):
        raise RuntimeError("Owner password required for protected BitAxe actions.")

    monkeypatch.setattr(BitAxeBackend, "_auth_headers", fake_auth)
    _install_fake_client(monkeypatch, response=_FakeResponse(200))

    state, msg = asyncio.run(BitAxeBackend().update_web_ui_ota(_bitaxe_miner(), str(www)))
    assert state == OTAWWW_FAILED_BEFORE_UPLOAD
    assert "password" in msg.lower()
    assert all(not c.posts for c in _FakeClient.instances)


def test_backend_advertises_otawww_capability():
    from dcent_toolbox.backends import get_backend_metadata

    meta = get_backend_metadata(FirmwareType.BITAXE)
    assert "flash-otawww" in meta.capabilities
    assert "nvs-gen" in meta.capabilities


# ---------------------------------------------------------------------------
# config.cvs / NVS generation — happy path
# ---------------------------------------------------------------------------


def test_generate_config_cvs_from_mapping_emits_header_and_namespace():
    csv_text = generate_config_cvs(
        {"hostname": "bitaxe-001", "asicfreq": 485, "coreVoltage": 1200},
        encodings={"asicfreq": "u16", "coreVoltage": "u16"},
    )
    lines = csv_text.splitlines()
    assert lines[0] == ",".join(CONFIG_CVS_HEADER)
    assert lines[1] == "main,namespace,,"
    # Mapping order preserved; string default for hostname, u16 for the rest.
    assert "hostname,data,string,bitaxe-001" in lines
    assert "asicfreq,data,u16,485" in lines
    assert "coreVoltage,data,u16,1200" in lines
    # The emitted CSV must validate cleanly (round-trip).
    result = validate_config_cvs(csv_text)
    assert result.valid is True
    assert result.namespace == "main"
    assert result.key_count == 3


def test_generate_config_cvs_from_tuple_list_full_control():
    csv_text = generate_config_cvs(
        [
            ("board_version", "string", "204"),
            ("serial", "string", "DCX-0001"),
            ("flip_screen", "u8", 1),
        ],
        namespace="main",
    )
    result = validate_config_cvs(csv_text)
    assert result.valid is True
    assert result.keys == ("board_version", "serial", "flip_screen")


def test_generate_config_cvs_rejects_unknown_encoding():
    with pytest.raises(ValueError, match="unknown NVS encoding"):
        generate_config_cvs([("k", "u9", 1)])


def test_generate_config_cvs_rejects_oversized_key():
    with pytest.raises(ValueError, match="char limit"):
        generate_config_cvs({"this_key_is_way_too_long": "v"})


def test_generate_config_cvs_rejects_out_of_range_int():
    with pytest.raises(ValueError, match="out of range"):
        generate_config_cvs([("asicfreq", "u8", 485)])  # 485 > u8 max 255


def test_generate_config_cvs_rejects_duplicate_key():
    with pytest.raises(ValueError, match="duplicate"):
        generate_config_cvs([("k", "string", "a"), ("k", "string", "b")])


def test_generate_config_cvs_rejects_non_int_for_int_encoding():
    with pytest.raises(ValueError, match="not a valid integer"):
        generate_config_cvs([("freq", "u16", "fast")])


# ---------------------------------------------------------------------------
# config.cvs / NVS validation — good
# ---------------------------------------------------------------------------


GOOD_CSV = (
    "key,type,encoding,value\n"
    "main,namespace,,\n"
    "hostname,data,string,bitaxe\n"
    "asicfreq,data,u16,485\n"
)


def test_validate_config_cvs_accepts_well_formed_text():
    result = validate_config_cvs(GOOD_CSV)
    assert isinstance(result, ConfigCvsValidation)
    assert result.valid is True
    assert result.namespace == "main"
    assert result.key_count == 2
    assert result.keys == ("hostname", "asicfreq")
    # The esptool pin is surfaced to the operator on success.
    assert ESPTOOL_NVS_PIN in result.message
    assert ESPTOOL_NVS_PIN == "esptool<=4.9.0"


def test_validate_config_cvs_accepts_comments_and_blank_lines():
    text = (
        "# AxeOS factory manufacturing data\n"
        "\n"
        "key,type,encoding,value\n"
        "main,namespace,,\n"
        "  \n"
        "serial,data,string,DCX-0002\n"
    )
    result = validate_config_cvs(text)
    assert result.valid is True
    assert result.keys == ("serial",)


def test_validate_config_cvs_reads_from_file(tmp_path):
    path = tmp_path / "config.cvs"
    path.write_text(GOOD_CSV, encoding="utf-8")
    result = validate_config_cvs(path)
    assert result.valid is True
    assert result.key_count == 2


def test_validate_config_cvs_accepts_file_type_rows():
    text = (
        "key,type,encoding,value\n"
        "main,namespace,,\n"
        "cert,file,base64,certs/ca.pem\n"
    )
    result = validate_config_cvs(text)
    assert result.valid is True
    assert result.keys == ("cert",)


# ---------------------------------------------------------------------------
# config.cvs / NVS validation — malformed (all fail closed, never raise)
# ---------------------------------------------------------------------------


def test_validate_config_cvs_rejects_empty():
    assert validate_config_cvs("").valid is False
    assert validate_config_cvs("   \n  \n").valid is False


def test_validate_config_cvs_rejects_bad_header():
    text = "name,kind,enc,val\nmain,namespace,,\nk,data,string,v\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "header" in result.message


def test_validate_config_cvs_rejects_missing_namespace_first_row():
    text = "key,type,encoding,value\nhostname,data,string,bitaxe\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "namespace" in result.message


def test_validate_config_cvs_rejects_empty_namespace_name():
    text = "key,type,encoding,value\n,namespace,,\nk,data,string,v\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "namespace name" in result.message


def test_validate_config_cvs_rejects_second_namespace():
    text = (
        "key,type,encoding,value\n"
        "main,namespace,,\n"
        "k,data,string,v\n"
        "other,namespace,,\n"
    )
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "namespace" in result.message


def test_validate_config_cvs_rejects_unknown_encoding():
    text = "key,type,encoding,value\nmain,namespace,,\nfreq,data,u9,485\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "encoding" in result.message


def test_validate_config_cvs_rejects_bad_type():
    text = "key,type,encoding,value\nmain,namespace,,\nk,blob,string,v\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "type" in result.message


def test_validate_config_cvs_rejects_out_of_range_value():
    text = "key,type,encoding,value\nmain,namespace,,\nfreq,data,u8,485\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "out of range" in result.message


def test_validate_config_cvs_rejects_duplicate_key():
    text = (
        "key,type,encoding,value\n"
        "main,namespace,,\n"
        "k,data,string,a\n"
        "k,data,string,b\n"
    )
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "duplicate" in result.message


def test_validate_config_cvs_rejects_oversized_key():
    text = (
        "key,type,encoding,value\n"
        "main,namespace,,\n"
        "this_key_is_way_too_long,data,string,v\n"
    )
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "char limit" in result.message


def test_validate_config_cvs_rejects_namespace_only():
    text = "key,type,encoding,value\nmain,namespace,,\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "no data keys" in result.message


def test_validate_config_cvs_rejects_too_few_columns():
    text = "key,type,encoding,value\nmain,namespace,,\nk,data\n"
    result = validate_config_cvs(text)
    assert result.valid is False
    assert "too few columns" in result.message
