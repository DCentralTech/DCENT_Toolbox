# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""OTA (Over-The-Air) firmware update transport for ESP32 devices."""

from __future__ import annotations

import asyncio
import http.client
import logging
from hashlib import sha256
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Callable

try:
    import httpx
except ImportError:  # pragma: no cover - optional in stdlib-only environments
    httpx = None  # type: ignore[assignment]

try:
    from dcent_toolbox.core.firmware_validator import (
        discover_dcentaxe_manifest_for_image,
        validate_dcentaxe_esp_flash,
        validate_dcentaxe_package_proof,
        validate_esp32_binary,
    )
except ImportError:  # pragma: no cover - optional in stdlib-only environments
    discover_dcentaxe_manifest_for_image = None  # type: ignore[assignment]
    validate_dcentaxe_esp_flash = None  # type: ignore[assignment]
    validate_dcentaxe_package_proof = None  # type: ignore[assignment]
    validate_esp32_binary = None  # type: ignore[assignment]

try:
    from dcent_toolbox.transport.http import (
        auth_status_password_set,
        http_get_json,
        issue_bearer_session,
    )
except ImportError:  # pragma: no cover - optional in stdlib-only environments
    auth_status_password_set = None  # type: ignore[assignment]
    http_get_json = None  # type: ignore[assignment]
    issue_bearer_session = None  # type: ignore[assignment]


OTA_UPLOAD_ACCEPTED = "accepted"
OTA_UPLOAD_REJECTED = "rejected"
OTA_UPLOAD_CONFLICT_LOCKED = "conflict_upload_in_progress"
OTA_UPLOAD_FAILED_BEFORE_UPLOAD = "failed_before_upload"
OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"

OTA_STREAM_CHUNK_BYTES = 65536
VALID_POST_INSTALL_POSTURES = ("mining", "idle")


def isolated_http11_ota_limits():
    """Return non-pooled HTTP/1.1 connection limits (pool_max_idle_per_host=0 equivalent).

    Prevents stale keep-alive sockets across rebooting miners (ESP32, K230,
    Antminer dcentrald) where the peer drops TCP state during/after OTA.
    """
    return httpx.Limits(max_keepalive_connections=0, max_connections=1)


def isolated_http11_ota_client(timeout: float):
    """Build an isolated HTTP/1.1 non-pooled async client (clean close per upload)."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        http2=False,
        limits=isolated_http11_ota_limits(),
        follow_redirects=False,
        trust_env=False,
    )


async def _stream_firmware_chunks(
    data: bytes,
    *,
    chunk_size: int = OTA_STREAM_CHUNK_BYTES,
    on_progress: Callable[[int, str], None] | None = None,
    start_pct: int = 12,
    end_pct: int = 88,
    label: str = "Streaming OTA payload",
) -> AsyncIterator[bytes]:
    """Yield fixed-size payload chunks while reporting live streaming progress."""
    total = len(data)
    sent = 0
    for offset in range(0, total, chunk_size):
        chunk = data[offset : offset + chunk_size]
        sent += len(chunk)
        if on_progress and total > 0:
            pct = start_pct + int((sent / total) * (end_pct - start_pct))
            on_progress(min(end_pct, pct), f"{label}: {sent}/{total} bytes")
        yield chunk


def http11_streaming_ota_upload(
    host: str,
    path: str,
    payload: bytes,
    *,
    port: int = 80,
    headers: dict[str, str] | None = None,
    timeout: float = 120.0,
    chunk_size: int = OTA_STREAM_CHUNK_BYTES,
    on_progress: Callable[[int, str], None] | None = None,
    connection_factory: Callable[[str, int, float], Any] | None = None,
) -> OtaUploadResult:
    """Isolated HTTP/1.1 non-pooled streaming OTA uploader (pure stdlib).

    Opens a fresh HTTP/1.1 connection with ``Connection: close`` and explicit
    ``Content-Length``, streams ``payload`` in fixed chunks, handles ``409
    Conflict`` upload locks cleanly, and unconditionally closes the socket in
    ``finally`` so no idle connection is ever pooled across uploads.
    """
    if not payload:
        return OtaUploadResult(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, "OTA payload is empty")

    req_headers: dict[str, str] = {
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(payload)),
        "Connection": "close",
        "X-Requested-With": "XMLHttpRequest",
    }
    if headers:
        req_headers.update(headers)
        req_headers["Content-Length"] = str(len(payload))
        req_headers["Connection"] = "close"

    factory = connection_factory or (
        lambda h, p, t: http.client.HTTPConnection(h, p, timeout=t)
    )
    conn = factory(host, port, timeout)
    sent = 0
    try:
        conn.putrequest("POST", path, skip_accept_encoding=True)
        for key, value in req_headers.items():
            conn.putheader(key, value)
        conn.endheaders()

        total = len(payload)
        for offset in range(0, total, chunk_size):
            chunk = payload[offset : offset + chunk_size]
            conn.send(chunk)
            sent += len(chunk)
            if on_progress:
                pct = 10 + int((sent / total) * 80)
                on_progress(min(90, pct), f"Streaming HTTP/1.1 OTA: {sent}/{total} bytes")

        resp = conn.getresponse()
        body = resp.read(512).decode("utf-8", errors="replace").strip()
        status = int(resp.status)
        if status == 200:
            if on_progress:
                on_progress(95, "HTTP/1.1 streaming OTA accepted; verification pending...")
            return OtaUploadResult(
                OTA_UPLOAD_ACCEPTED,
                "OTA upload accepted - reboot/update not yet verified",
                status,
            )
        if status == 409:
            return OtaUploadResult(
                OTA_UPLOAD_CONFLICT_LOCKED,
                f"OTA upload locked (HTTP 409 Conflict): {body[:200]}",
                status,
            )
        return OtaUploadResult(
            OTA_UPLOAD_REJECTED,
            f"OTA upload failed: HTTP {status} - {body[:200]}",
            status,
        )
    except (TimeoutError, ConnectionResetError, http.client.RemoteDisconnected) as exc:
        if sent >= len(payload):
            return OtaUploadResult(
                OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
                f"OTA upload state unknown after connection close/timeout: {exc}",
            )
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"OTA upload failed during transfer ({sent}/{len(payload)} bytes): {exc}",
        )
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"OTA upload failed before accepted response: {exc}",
        )
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


@dataclass(frozen=True)
class OtaPrintPlan:
    """Deterministic pre-flight ``--print-plan`` dry-run record (zero device writes)."""

    ip: str
    endpoint: str
    firmware_path: str
    payload_size: int
    payload_sha256: str
    transport: str = "http/1.1-isolated-non-pooled-streaming"
    board_target: str | None = None
    device_model: str | None = None
    manifest_verified: bool = False
    post_install_posture: str = "mining"
    risk_fields: dict[str, Any] | None = None
    write_attempted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "endpoint": self.endpoint,
            "firmware_path": self.firmware_path,
            "payload_size": self.payload_size,
            "payload_sha256": self.payload_sha256,
            "transport": self.transport,
            "board_target": self.board_target,
            "device_model": self.device_model,
            "manifest_verified": self.manifest_verified,
            "post_install_posture": self.post_install_posture,
            "risk_fields": self.risk_fields,
            "write_attempted": self.write_attempted,
        }

    def format_text(self) -> str:
        lines = [
            f"DCENT_OS OTA Plan (--print-plan, zero device writes):",
            f"  Target:      http://{self.ip}{self.endpoint}",
            f"  Transport:   {self.transport} (Connection: close, max_keepalive=0)",
            f"  Firmware:    {self.firmware_path}",
            f"  Size:        {self.payload_size} bytes",
            f"  SHA-256:     {self.payload_sha256}",
            f"  Board/Model: {self.board_target or 'auto-detect'} / {self.device_model or 'auto-detect'}",
            f"  Signature:   {'Ed25519 manifest verified' if self.manifest_verified else 'unverified / lab-only'}",
            f"  Posture:     {self.post_install_posture}",
        ]
        if self.risk_fields:
            lines.append(f"  Risk Notice: {self.risk_fields}")
        return "\n".join(lines)


def build_ota_print_plan(
    ip: str,
    firmware_path: str | Path,
    *,
    endpoint: str = "/api/system/OTA",
    board_target: str | None = None,
    device_model: str | None = None,
    manifest_verified: bool = False,
    post_install_posture: str = "mining",
    risk_fields: dict[str, Any] | None = None,
) -> OtaPrintPlan:
    """Build a pre-flight ``--print-plan`` summary without touching the network."""
    if post_install_posture not in VALID_POST_INSTALL_POSTURES:
        raise ValueError(
            f"Invalid post-install posture {post_install_posture!r}; expected one of {VALID_POST_INSTALL_POSTURES}"
        )
    fp = Path(firmware_path)
    data = fp.read_bytes()
    return OtaPrintPlan(
        ip=ip,
        endpoint=endpoint,
        firmware_path=str(fp),
        payload_size=len(data),
        payload_sha256=sha256(data).hexdigest(),
        board_target=board_target,
        device_model=device_model,
        manifest_verified=manifest_verified,
        post_install_posture=post_install_posture,
        risk_fields=risk_fields,
        write_attempted=False,
    )

REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"
REBOOT_WAIT_TIMEOUT = "timeout"


@dataclass(frozen=True)
class OtaUploadResult:
    """Structured OTA upload evidence."""

    state: str
    message: str
    http_status: int | None = None
    risk_fields: dict | None = None

    @property
    def accepted(self) -> bool:
        return self.state == OTA_UPLOAD_ACCEPTED

    @property
    def unknown_after_upload(self) -> bool:
        return self.state == OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD


@dataclass(frozen=True)
class RebootWaitResult:
    """Structured post-upload reachability evidence."""

    state: str
    message: str
    version: str | None = None
    model: str | None = None
    board_target: str | None = None
    device_model: str | None = None

    @property
    def online(self) -> bool:
        return self.state == REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD


def _candidate_manifest_path(firmware_path: Path) -> Path | None:
    # Content-triggered discovery (suffix candidate OR a manifest that
    # references this image by payload basename) so signed headers are still
    # loaded for a co-located, renamed-but-referenced bundle.
    return discover_dcentaxe_manifest_for_image(firmware_path)


def _string_value(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _dict_value(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _load_signed_manifest_headers(
    firmware_path: Path,
    *,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
) -> dict[str, str]:
    manifest_path = _candidate_manifest_path(firmware_path)
    if not manifest_path or not manifest_path.exists():
        return {}

    valid, msg, proof = validate_dcentaxe_package_proof(
        manifest_path,
        selected_payload_path=firmware_path,
        required_payload_name="update",
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
        require_payload_files=True,
        require_factory_flash_map=True,
        require_signatures=True,
    )
    if not valid or proof is None:
        raise ValueError(msg)

    manifest = proof.manifest
    update_payload = manifest.update_payload
    sha256 = update_payload.get("sha256")
    size = update_payload.get("size")
    version = manifest.version
    key_id = manifest.data.get("otaKeyId") or manifest.data.get("keyId")
    signature = manifest.data.get("otaSignature") or manifest.data.get("signature")
    if not all([sha256, size, version]):
        raise ValueError("Manifest update payload is missing required size, sha256, or version")
    if bool(key_id) != bool(signature):
        raise ValueError("Manifest OTA signature metadata is missing key/signature pairing")
    if not key_id and not signature:
        return {}

    return {
        "X-DCENT-Payload-SHA256": str(sha256),
        "X-DCENT-Payload-Size": str(size),
        "X-DCENT-Version": str(version),
        "X-DCENT-Key-Id": str(key_id),
        "X-DCENT-Signature": str(signature),
    }


async def ota_update(
    ip: str,
    firmware_path: str | Path,
    password: str | None = None,
    timeout: int = 120,
    on_progress: Callable[[int, str], None] | None = None,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
    accept_unsigned_esp_lab_only: bool = False,
    accept_ds4432u_risk: tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Upload firmware to an ESP32 device via WiFi OTA.

    Returns ``(accepted, message)``. Ambiguous outcomes such as timeouts and
    connection loss are not accepted, because they do not prove that the device
    accepted, booted, or selected the new firmware.
    """
    result = await ota_update_detailed(
        ip,
        firmware_path,
        password=password,
        timeout=timeout,
        on_progress=on_progress,
        accept_ds4432u_risk=accept_ds4432u_risk,
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
        accept_unsigned_esp_lab_only=accept_unsigned_esp_lab_only,
    )
    return result.accepted, result.message


async def ota_update_detailed(
    ip: str,
    firmware_path: str | Path,
    password: str | None = None,
    timeout: int = 120,
    on_progress: Callable[[int, str], None] | None = None,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
    accept_unsigned_esp_lab_only: bool = False,
    accept_ds4432u_risk: tuple[str, ...] = (),
) -> OtaUploadResult:
    """Upload firmware to an ESP32 device and return upload evidence.

    This function proves only local validation and upload response facts. It
    does not prove boot, expected version, rollback acceptance, miner health,
    or mining/share flow.

    This is the LAST line of defense before any device contact: it routes
    through the SHARED fail-closed ESP gate
    (:func:`firmware_validator.validate_dcentaxe_esp_flash`). The gate is
    content-triggered, so a renamed official image cannot bypass the
    signed-manifest requirement. ``accept_unsigned_esp_lab_only`` is fail-closed
    by default and is threaded from the CLI/TUI operator override.
    """
    firmware_path = Path(firmware_path)

    valid, msg = validate_esp32_binary(firmware_path)
    if not valid:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"Validation failed: {msg}",
        )

    gate = validate_dcentaxe_esp_flash(
        firmware_path,
        required_payload_name="update",
        accept_unsigned_esp_lab_only=accept_unsigned_esp_lab_only,
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
    )
    if not gate.ok:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"Manifest validation failed: {gate.detail}",
        )
    if gate.manifest_verified:
        msg = f"{msg}; {gate.detail}"

    if on_progress:
        on_progress(5, f"Validated: {msg}")

    try:
        firmware_data = firmware_path.read_bytes()
    except OSError as e:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"Cannot read firmware: {e}",
        )

    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    digest = sha256(firmware_data).hexdigest()
    if gate.manifest_verified and digest != gate.manifest.update_payload["sha256"]:
        return OtaUploadResult(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, "Update payload changed after validation")

    if on_progress:
        on_progress(10, f"Uploading {len(firmware_data)} bytes...")

    metadata = await http_get_json(
        f"http://{ip}/api/system/update/metadata",
        timeout=5.0,
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    info = await http_get_json(
        f"http://{ip}/api/system/info",
        timeout=5.0,
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    upload_endpoint = "/api/system/OTA"
    headers = {
        "Content-Type": "application/octet-stream",
        "X-Requested-With": "XMLHttpRequest",
    }

    if metadata:
        upload_endpoint = metadata.get("uploadEndpoint") or upload_endpoint
        board_target_header = metadata.get("boardTargetHeader")
        board_target = metadata.get("boardTarget")
        device_model_header = metadata.get("deviceModelHeader")
        device_model = metadata.get("deviceModel")
        if board_target_header and board_target:
            headers[str(board_target_header)] = str(board_target)
        if device_model_header and device_model:
            headers[str(device_model_header)] = str(device_model).lower()
    elif info and info.get("boardTarget"):
        headers["X-DCENT-Board-Target"] = str(info["boardTarget"])
        runtime = info.get("dcentaxe") or {}
        runtime_model = runtime.get("runtimeDeviceModel")
        if runtime_model:
            headers["X-DCENT-Device-Model"] = str(runtime_model).lower()

    board_target = headers.get("X-DCENT-Board-Target")
    device_model = headers.get("X-DCENT-Device-Model")
    try:
        headers.update(
            _load_signed_manifest_headers(
                firmware_path,
                expected_board_target=board_target or expected_board_target,
                expected_device_model=device_model or expected_device_model,
            )
        )
    except ValueError as exc:
        return OtaUploadResult(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, str(exc))

    warning = electrical_warning(gate, "update", ip, accepted=accept_ds4432u_risk,
                                 payload_digest=digest, runtime_target=board_target,
                                 board_version=(info or {}).get("boardVersion"),
                              verified_tps_revision=(info or {}).get("tpsVerifiedRevision"))
    def result(state, message, http_status=None):
        return OtaUploadResult(state, message, http_status, warning.fields() if warning else None)

    if warning:
        logging.getLogger(__name__).warning("%s", warning.detail())
        if warning.pending:
            return result(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, warning.detail())

    auth_status = await http_get_json(
        f"http://{ip}/api/auth/status",
        timeout=5.0,
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    if auth_status_password_set(auth_status):
        if not password:
            return result(
                OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
                "Owner password required for OTA. Pass --password.",
            )
        token = await issue_bearer_session(ip, password, label="toolbox-ota")
        if not token:
            return result(
                OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
                "Failed to create bearer session for OTA",
            )
        headers["Authorization"] = f"Bearer {token}"

    url = f"http://{ip}{upload_endpoint}"
    headers["Connection"] = "close"
    headers["Content-Length"] = str(len(firmware_data))

    try:
        async with isolated_http11_ota_client(timeout) as client:
            resp = await client.post(
                url,
                content=_stream_firmware_chunks(
                    firmware_data,
                    on_progress=on_progress,
                    label="Streaming OTA firmware",
                ),
                headers=headers,
            )

        if resp.status_code == 200:
            if on_progress:
                on_progress(90, "Upload accepted; verification pending...")
            return result(
                OTA_UPLOAD_ACCEPTED,
                "OTA upload accepted - reboot/update not yet verified",
                resp.status_code,
            )
        if resp.status_code == 409:
            return result(
                OTA_UPLOAD_CONFLICT_LOCKED,
                f"OTA upload locked (HTTP 409 Conflict): {resp.text[:200]}",
                resp.status_code,
            )
        return result(
            OTA_UPLOAD_REJECTED,
            f"OTA upload failed: HTTP {resp.status_code} - {resp.text[:200]}",
            resp.status_code,
        )

    except httpx.ReadError:
        if on_progress:
            on_progress(90, "Connection lost after upload attempt; state unknown")
        return result(
            OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "OTA upload state unknown after connection loss; reboot/update not verified",
        )

    except httpx.ReadTimeout:
        if on_progress:
            on_progress(90, "Timeout after upload attempt; state unknown")
        return result(
            OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "OTA upload state unknown after timeout; reboot/update not verified",
        )

    except (httpx.WriteError, httpx.WriteTimeout, httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
        return result(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"OTA upload failed before accepted response: {e}",
        )

    except (httpx.HTTPError, OSError, ValueError) as e:
        return result(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, f"OTA upload failed: {e}")


async def otawww_update_detailed(
    ip: str,
    www_path: str | Path,
    password: str | None = None,
    timeout: int = 120,
    on_progress: Callable[[int, str], None] | None = None,
) -> OtaUploadResult:
    """Upload an AxeOS web UI bundle (``www.bin``) via the OTAWWW endpoint.

    AxeOS serves its web UI from a separate ``www`` partition; ``www.bin`` is
    pushed to ``/api/system/OTAWWW`` (distinct from firmware ``/api/system/OTA``).
    Like :func:`ota_update_detailed`, this proves ONLY upload-response facts —
    it does not prove the web UI booted, rendered, or matches a version.
    Ambiguous outcomes (timeout / connection loss) are ``unknown_after_upload``,
    never accepted.
    """
    www_path = Path(www_path)
    try:
        www_data = www_path.read_bytes()
    except OSError as e:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"Cannot read www bundle: {e}",
        )
    if not www_data:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            "www bundle is empty",
        )

    if on_progress:
        on_progress(10, f"Uploading {len(www_data)} bytes to OTAWWW...")

    headers = {
        "Content-Type": "application/octet-stream",
        "X-Requested-With": "XMLHttpRequest",
    }

    auth_status = await http_get_json(
        f"http://{ip}/api/auth/status",
        timeout=5.0,
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    if auth_status_password_set(auth_status):
        if not password:
            return OtaUploadResult(
                OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
                "Owner password required for OTAWWW. Pass --password.",
            )
        token = await issue_bearer_session(ip, password, label="toolbox-otawww")
        if not token:
            return OtaUploadResult(
                OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
                "Failed to create bearer session for OTAWWW",
            )
        headers["Authorization"] = f"Bearer {token}"

    url = f"http://{ip}/api/system/OTAWWW"
    headers["Connection"] = "close"
    headers["Content-Length"] = str(len(www_data))
    try:
        async with isolated_http11_ota_client(timeout) as client:
            resp = await client.post(
                url,
                content=_stream_firmware_chunks(
                    www_data,
                    on_progress=on_progress,
                    label="Streaming OTAWWW bundle",
                ),
                headers=headers,
            )
        if resp.status_code == 200:
            if on_progress:
                on_progress(90, "OTAWWW upload accepted; verification pending...")
            return OtaUploadResult(
                OTA_UPLOAD_ACCEPTED,
                "OTAWWW upload accepted - web UI swap not yet verified",
                resp.status_code,
            )
        return OtaUploadResult(
            OTA_UPLOAD_REJECTED,
            f"OTAWWW upload failed: HTTP {resp.status_code} - {resp.text[:200]}",
            resp.status_code,
        )
    except (httpx.ReadError, httpx.ReadTimeout):
        return OtaUploadResult(
            OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            "OTAWWW upload state unknown after connection loss/timeout; not verified",
        )
    except (httpx.WriteError, httpx.WriteTimeout, httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
        return OtaUploadResult(
            OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
            f"OTAWWW upload failed before accepted response: {e}",
        )
    except (httpx.HTTPError, OSError, ValueError) as e:
        return OtaUploadResult(OTA_UPLOAD_FAILED_BEFORE_UPLOAD, f"OTAWWW upload failed: {e}")


async def wait_for_reboot(
    ip: str,
    timeout: int = 60,
    on_progress: Callable[[int, str], None] | None = None,
) -> tuple[bool, str]:
    """Wait for a device to come back online after OTA update.

    Returns ``(online, message)``. Online reachability is not expected-version,
    rollback, miner-health, or mining proof.
    """
    result = await wait_for_reboot_detailed(ip, timeout=timeout, on_progress=on_progress)
    return result.online, result.message


async def wait_for_reboot_detailed(
    ip: str,
    timeout: int = 60,
    on_progress: Callable[[int, str], None] | None = None,
) -> RebootWaitResult:
    """Wait for /api/system/info and return post-upload reachability evidence."""
    url = f"http://{ip}/api/system/info"
    # Wave-9 perf: get_event_loop() is deprecated in 3.12+. This is an
    # async function so a running loop is guaranteed.
    start = asyncio.get_running_loop().time()

    if on_progress:
        on_progress(0, f"Waiting for {ip} to reboot...")

    await asyncio.sleep(5)

    while (asyncio.get_running_loop().time() - start) < timeout:
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(5.0)) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                    except ValueError:
                        if on_progress:
                            on_progress(100, "Online, but status JSON could not be parsed")
                        return RebootWaitResult(
                            REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD,
                            (
                                "Device online after upload, but status JSON could not be parsed; "
                                "expected version not observed"
                            ),
                        )

                    metadata: dict[str, Any] = {}
                    try:
                        metadata_resp = await client.get(
                            f"http://{ip}/api/system/update/metadata",
                            headers={"X-Requested-With": "XMLHttpRequest"},
                        )
                        if metadata_resp.status_code == 200:
                            metadata_json = metadata_resp.json()
                            metadata = _dict_value(metadata_json)
                    except (httpx.HTTPError, ValueError, OSError):
                        metadata = {}

                    runtime = _dict_value(data.get("dcentaxe"))
                    version = (
                        _string_value(metadata.get("currentVersion"))
                        or _string_value(data.get("version"))
                        or "unknown"
                    )
                    model = (
                        _string_value(data.get("ASICModel"))
                        or _string_value(metadata.get("deviceModel"))
                        or "unknown"
                    )
                    board_target = (
                        _string_value(metadata.get("boardTarget"))
                        or _string_value(data.get("boardTarget"))
                        or _string_value(data.get("board_target"))
                    )
                    device_model = (
                        _string_value(metadata.get("deviceModel"))
                        or _string_value(runtime.get("runtimeDeviceModel"))
                        or _string_value(data.get("deviceModel"))
                        or _string_value(data.get("device_model"))
                    )
                    observed_parts = [f"version: {version}", f"model: {model}"]
                    if board_target:
                        observed_parts.append(f"board: {board_target}")
                    if device_model:
                        observed_parts.append(f"device_model: {device_model}")
                    if on_progress:
                        on_progress(100, f"Online. Version: {version}, Model: {model}")
                    return RebootWaitResult(
                        REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD,
                        (
                            f"Device online after upload - {', '.join(observed_parts)}; "
                            "expected version not observed"
                        ),
                        version=version,
                        model=model,
                        board_target=board_target,
                        device_model=device_model,
                    )
        except (httpx.ConnectError, httpx.ReadError, httpx.TimeoutException, OSError):
            pass

        elapsed = asyncio.get_running_loop().time() - start
        pct = min(95, int(elapsed / timeout * 100))
        if on_progress:
            on_progress(pct, f"Waiting... ({int(elapsed)}s/{timeout}s)")

        await asyncio.sleep(3)

    return RebootWaitResult(
        REBOOT_WAIT_TIMEOUT,
        f"Device did not come back online within {timeout}s",
    )
