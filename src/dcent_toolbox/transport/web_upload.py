# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Multipart firmware upload via HTTP digest auth.

Supports two upload endpoints:
  - /cgi-bin/upgrade.cgi      - Firmware upgrade (tar.gz, runme.sh)
  - /cgi-bin/upload_conf.cgi  - Config restore (tar, restoreConfig.sh)

The config restore endpoint appears signature-free in the generic Bitmain
source tree, making it a potential bypass for locked stock miners. Live proof
is still required before treating it as universal on July 2019+ or Amlogic
targets.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from dcent_toolbox.utils.logging import log


WEB_UPLOAD_ACCEPTED = "accepted"
WEB_UPLOAD_REJECTED = "rejected"
WEB_UPLOAD_FAILED_BEFORE_UPLOAD = "failed_before_upload"
WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"


@dataclass(frozen=True)
class WebUploadResult:
    """Structured upload evidence from a Bitmain-style web endpoint."""

    state: str
    message: str
    http_status: int | None = None

    @property
    def accepted(self) -> bool:
        return self.state == WEB_UPLOAD_ACCEPTED


def _firmware_upload_result(resp: httpx.Response, *, incorrect_firmware_message: str) -> WebUploadResult:
    if resp.status_code == 200:
        text = resp.text
        if "System Upgrade Succes" in text:
            return WebUploadResult(
                WEB_UPLOAD_ACCEPTED,
                "System upgrade accepted by web UI - install/reboot not verified",
                resp.status_code,
            )
        if "Incorrect firmware" in text:
            return WebUploadResult(
                WEB_UPLOAD_ACCEPTED,
                incorrect_firmware_message,
                resp.status_code,
            )
        if "Cannot Find Signature" in text:
            return WebUploadResult(
                WEB_UPLOAD_REJECTED,
                "Signature verification active - bypass needed first",
                resp.status_code,
            )
        if "FileList Check Failed" in text:
            return WebUploadResult(
                WEB_UPLOAD_REJECTED,
                "Firmware version/downgrade check failed",
                resp.status_code,
            )
        return WebUploadResult(
            WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            f"Upload response was generic HTTP {resp.status_code}; install/reboot not verified",
            resp.status_code,
        )

    return WebUploadResult(
        WEB_UPLOAD_REJECTED,
        f"Upload failed: HTTP {resp.status_code}",
        resp.status_code,
    )


def _connect_error(ip: str) -> WebUploadResult:
    return WebUploadResult(WEB_UPLOAD_FAILED_BEFORE_UPLOAD, f"Cannot connect to {ip}:80")


async def web_upload(
    ip: str,
    tar_path: str | Path,
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Upload a tar.gz file to a miner's web firmware upgrade page.

    Returns ``(accepted, message)``. Ambiguous outcomes such as generic HTTP
    200 responses or timeouts are not accepted.
    """
    result = await web_upload_detailed(
        ip,
        tar_path,
        password=password,
        username=username,
        timeout=timeout,
    )
    return result.accepted, result.message


async def web_upload_detailed(
    ip: str,
    tar_path: str | Path,
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> WebUploadResult:
    """Upload a tar.gz file and return the exact evidence state."""
    url = f"http://{ip}/cgi-bin/upgrade.cgi"
    tar_path = Path(tar_path)

    log.info(f"Uploading {tar_path.name} to {url}")

    try:
        with open(tar_path, "rb") as f:
            files = {"datafile": (tar_path.name, f, "application/octet-stream")}
            async with httpx.AsyncClient(timeout=timeout) as client:
                resp = await client.post(
                    url,
                    files=files,
                    auth=httpx.DigestAuth(username, password),
                )
        return _firmware_upload_result(
            resp,
            incorrect_firmware_message=(
                "CGI replacement accepted (expected 'Incorrect firmware') - effect not verified"
            ),
        )

    except httpx.ConnectError:
        return _connect_error(ip)
    except httpx.TimeoutException:
        return WebUploadResult(
            WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "Connection timed out after upload attempt; install/reboot state is unknown",
        )
    except Exception as e:
        return WebUploadResult(WEB_UPLOAD_FAILED_BEFORE_UPLOAD, f"Upload failed: {e}")


async def web_upload_bytes(
    ip: str,
    data: bytes,
    filename: str = "firmware.tar.gz",
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Upload firmware bytes directly.

    Returns ``(accepted, message)``. Ambiguous outcomes such as generic HTTP
    200 responses or timeouts are not accepted.
    """
    result = await web_upload_bytes_detailed(
        ip,
        data,
        filename=filename,
        password=password,
        username=username,
        timeout=timeout,
    )
    return result.accepted, result.message


async def web_upload_bytes_detailed(
    ip: str,
    data: bytes,
    filename: str = "firmware.tar.gz",
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> WebUploadResult:
    """Upload firmware bytes and return the exact evidence state."""
    url = f"http://{ip}/cgi-bin/upgrade.cgi"

    log.info(f"Uploading {filename} ({len(data)} bytes) to {url}")

    try:
        files = {"datafile": (filename, data, "application/octet-stream")}
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                url,
                files=files,
                auth=httpx.DigestAuth(username, password),
            )
        return _firmware_upload_result(
            resp,
            incorrect_firmware_message="CGI replacement accepted - effect not verified",
        )

    except httpx.ConnectError:
        return _connect_error(ip)
    except httpx.TimeoutException:
        return WebUploadResult(
            WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "Connection timed out after upload attempt; effect state is unknown",
        )
    except Exception as e:
        return WebUploadResult(WEB_UPLOAD_FAILED_BEFORE_UPLOAD, f"Upload failed: {e}")


async def web_upload_config_restore(
    ip: str,
    data: bytes,
    filename: str = "backup.tar",
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Upload a tar file to the config restore endpoint (upload_conf.cgi).

    This endpoint executes restoreConfig.sh from the tar in the generic stock
    Bitmain source path and is a candidate route where upgrade.cgi is locked.
    Keep July 2019+ and Amlogic support claims guarded until lab validation.

    Returns ``(accepted, message)``. Ambiguous outcomes such as generic HTTP
    200 responses or timeouts are not accepted.
    """
    result = await web_upload_config_restore_detailed(
        ip,
        data,
        filename=filename,
        password=password,
        username=username,
        timeout=timeout,
    )
    return result.accepted, result.message


async def web_upload_config_restore_detailed(
    ip: str,
    data: bytes,
    filename: str = "backup.tar",
    password: str = "root",
    username: str = "root",
    timeout: float = 30.0,
) -> WebUploadResult:
    """Upload config-restore bytes and return the exact evidence state."""
    url = f"http://{ip}/cgi-bin/upload_conf.cgi"

    log.info(f"Config restore upload: {filename} ({len(data)} bytes) -> {url}")

    try:
        files = {"datafile": (filename, data, "application/octet-stream")}
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                url,
                files=files,
                auth=httpx.DigestAuth(username, password),
            )

        if resp.status_code == 200:
            text = resp.text
            if "Configuration Restore Successed" in text:
                return WebUploadResult(
                    WEB_UPLOAD_ACCEPTED,
                    "Config restore succeeded - command executed",
                    resp.status_code,
                )
            if "Configuration Restore Failed" in text:
                return WebUploadResult(
                    WEB_UPLOAD_REJECTED,
                    "Config restore reported failure",
                    resp.status_code,
                )
            return WebUploadResult(
                WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
                "Config restore response was generic HTTP 200; command execution not verified",
                resp.status_code,
            )
        if resp.status_code == 401:
            return WebUploadResult(WEB_UPLOAD_REJECTED, "Authentication failed", resp.status_code)
        if resp.status_code == 404:
            return WebUploadResult(
                WEB_UPLOAD_REJECTED,
                "upload_conf.cgi not found on this firmware",
                resp.status_code,
            )
        return WebUploadResult(
            WEB_UPLOAD_REJECTED,
            f"Upload failed: HTTP {resp.status_code}",
            resp.status_code,
        )

    except httpx.ConnectError:
        return _connect_error(ip)
    except httpx.TimeoutException:
        return WebUploadResult(
            WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "Connection timed out after config restore upload attempt; command execution state is unknown",
        )
    except Exception as e:
        return WebUploadResult(
            WEB_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"Config restore upload failed: {e}",
        )
