# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Proof-ladder classifier tests for :mod:`dcent_toolbox.transport.web_upload`.

These pin the load-bearing honesty contract on the Bitmain CGI upload surface
(the OTA/flash over-claim surface): a generic HTTP 200 with no firmware-specific
marker must classify as ``unknown_after_upload`` — NOT ``accepted``. Only an
explicit success marker in the body is allowed to reach ``accepted``.

``_firmware_upload_result`` is pure (fake ``.status_code`` + ``.text``
objects, no socket). ``web_upload_config_restore_detailed`` is async; its
``httpx.AsyncClient`` is monkeypatched so no socket is opened.
"""

from __future__ import annotations

import asyncio

import httpx

from dcent_toolbox.transport import web_upload as web_upload_mod
from dcent_toolbox.transport.web_upload import (
    WEB_UPLOAD_ACCEPTED,
    WEB_UPLOAD_REJECTED,
    WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
    _firmware_upload_result,
    web_upload_config_restore_detailed,
)


def _run(coro):
    return asyncio.run(coro)


class _FakeResp:
    """Minimal stand-in for an ``httpx.Response`` (status_code + text)."""

    def __init__(self, status_code: int, text: str = "OK"):
        self.status_code = status_code
        self.text = text


# ---------------------------------------------------------------------------
# _firmware_upload_result — marker → state mapping (pure)
# ---------------------------------------------------------------------------

def test_firmware_upload_system_upgrade_success_is_accepted():
    res = _firmware_upload_result(
        _FakeResp(200, "System Upgrade Successful, rebooting..."),
        incorrect_firmware_message="n/a",
    )
    assert res.state == WEB_UPLOAD_ACCEPTED
    assert res.accepted is True
    assert res.http_status == 200


def test_firmware_upload_incorrect_firmware_is_accepted():
    # "Incorrect firmware" means the CGI replacement was accepted (the marker
    # the sig-bypass path looks for) — still ACCEPTED, with a guarded message.
    res = _firmware_upload_result(
        _FakeResp(200, "Incorrect firmware version"),
        incorrect_firmware_message="CGI replacement accepted - effect not verified",
    )
    assert res.state == WEB_UPLOAD_ACCEPTED
    assert res.message == "CGI replacement accepted - effect not verified"


def test_firmware_upload_cannot_find_signature_is_rejected():
    res = _firmware_upload_result(
        _FakeResp(200, "Cannot Find Signature in the firmware"),
        incorrect_firmware_message="n/a",
    )
    assert res.state == WEB_UPLOAD_REJECTED
    assert res.accepted is False


def test_firmware_upload_filelist_check_failed_is_rejected():
    res = _firmware_upload_result(
        _FakeResp(200, "FileList Check Failed"),
        incorrect_firmware_message="n/a",
    )
    assert res.state == WEB_UPLOAD_REJECTED


def test_firmware_upload_generic_200_is_unknown_after_upload():
    # The load-bearing honesty fallback: a generic 200 with NO marker is NOT
    # accepted — it is unknown (install/reboot not verified).
    res = _firmware_upload_result(
        _FakeResp(200, "<html><body>some unrelated page</body></html>"),
        incorrect_firmware_message="n/a",
    )
    assert res.state == WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD
    assert res.accepted is False


def test_firmware_upload_non_200_is_rejected():
    res = _firmware_upload_result(
        _FakeResp(500, "Internal Server Error"),
        incorrect_firmware_message="n/a",
    )
    assert res.state == WEB_UPLOAD_REJECTED
    assert res.http_status == 500


# ---------------------------------------------------------------------------
# web_upload_config_restore_detailed — status/marker → state mapping (async)
# ---------------------------------------------------------------------------

def _patch_client(monkeypatch, response: _FakeResp):
    """Patch httpx.AsyncClient with a fake that never opens a socket and whose
    ``post`` returns ``response``."""

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, *args, **kwargs):
            return response

    monkeypatch.setattr(web_upload_mod.httpx, "AsyncClient", _FakeClient)


def test_config_restore_200_success_marker_is_accepted(monkeypatch):
    _patch_client(monkeypatch, _FakeResp(200, "Configuration Restore Successed"))
    res = _run(web_upload_config_restore_detailed("10.0.0.5", b"\x00" * 32))
    assert res.state == WEB_UPLOAD_ACCEPTED
    assert res.accepted is True
    assert res.http_status == 200


def test_config_restore_200_failed_marker_is_rejected(monkeypatch):
    _patch_client(monkeypatch, _FakeResp(200, "Configuration Restore Failed"))
    res = _run(web_upload_config_restore_detailed("10.0.0.5", b"\x00" * 32))
    assert res.state == WEB_UPLOAD_REJECTED


def test_config_restore_generic_200_is_unknown_after_upload(monkeypatch):
    # Generic 200, no marker → command execution NOT verified.
    _patch_client(monkeypatch, _FakeResp(200, "<html>ok</html>"))
    res = _run(web_upload_config_restore_detailed("10.0.0.5", b"\x00" * 32))
    assert res.state == WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD
    assert res.accepted is False


def test_config_restore_401_is_rejected(monkeypatch):
    _patch_client(monkeypatch, _FakeResp(401, "Unauthorized"))
    res = _run(web_upload_config_restore_detailed("10.0.0.5", b"\x00" * 32))
    assert res.state == WEB_UPLOAD_REJECTED
    assert res.http_status == 401
    assert "Authentication failed" in res.message


def test_config_restore_404_is_rejected(monkeypatch):
    _patch_client(monkeypatch, _FakeResp(404, "Not Found"))
    res = _run(web_upload_config_restore_detailed("10.0.0.5", b"\x00" * 32))
    assert res.state == WEB_UPLOAD_REJECTED
    assert res.http_status == 404
    assert "upload_conf.cgi" in res.message
