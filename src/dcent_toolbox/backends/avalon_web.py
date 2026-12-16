# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canaan/Avalon stock-web transports recovered from HiveON ASIC Hub.

This is a clean-room implementation of the two web configuration surfaces
documented by the held HiveON Hub 1.11.0 corpus:

* direct Avalon: URL-encoded ``POST /cgconf.cgi`` followed by the exact raw
  17-byte CGMiner reboot command;
* Avalon LuCI: cookie login, multipart CBI apply, service-status polling,
  miner restart, and control-board reboot.

The CLI owns operator confirmation.  This module performs no discovery or
subnet scanning and only acts on the single host supplied by its caller.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
import ipaddress
import os
from pathlib import Path
import ssl
from typing import AsyncIterator, Awaitable, Callable, Mapping
from urllib.parse import urlencode

import httpx

from dcent_toolbox.core.miner import PoolConfig


RFC1918_REJECTION = "Rejected request from RFC1918 IP to public server address "
LUCI_API_ALLOW = "W:127.0.0.1,R:0/0"
RAW_REBOOT = b"ascset|0,reboot,0"
AVALON_SDK_HTTPS_PORT = 8443
AVALON_SDK_OTA_ENDPOINT = "/api/v1/system/ota"
AVALON_SDK_AUP_MAX_BYTES = 128 * 1024 * 1024
AVALON_SDK_STREAM_CHUNK_BYTES = 256 * 1024


@dataclass(frozen=True)
class AvalonWebResult:
    """Structured result for a web-backed Avalon mutation."""

    ok: bool
    contacted: bool
    message: str
    warnings: tuple[str, ...] = ()
    auth_denied: bool = False


def is_sdk_nano3s_version(version: Mapping[str, object]) -> bool:
    """Match the SDK's Nano 3S identity and its distinct version fields."""
    return (
        version.get("MODEL") == "Nano3s"
        and version.get("HWTYPE") == "N_MM1v1_X1"
        and version.get("SWTYPE") == "MM319"
        and bool(version.get("AvalonMiner"))
        and bool(version.get("FWVERSION"))
        and str(version.get("UPAPI")) == "2"
    )


def _sdk_tls_context(pem: str) -> ssl.SSLContext:
    """Validate the chain and the exact peer certificate before HTTP on every connection."""
    if pem.count("-----BEGIN CERTIFICATE-----") != 1 or "PRIVATE KEY" in pem:
        raise ValueError("expected one certificate")
    pinned = ssl.PEM_cert_to_DER_cert(pem.strip())

    def confirm(peer: bytes) -> None:
        if peer != pinned:
            raise ssl.SSLCertVerificationError("peer differs from the pinned Nano 3S certificate")

    class PinnedObject(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()
            confirm(self.getpeercert(binary_form=True))

    class PinnedSocket(ssl.SSLSocket):
        def do_handshake(self, block: bool = False) -> None:
            super().do_handshake(block)
            confirm(self.getpeercert(binary_form=True))

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.load_verify_locations(cadata=pinned)
    context.sslobject_class = PinnedObject
    context.sslsocket_class = PinnedSocket
    return context


def _pool_save_message(note: object) -> str:
    if note == "saved; waiting for usable pool work":
        return "Pools saved. Waiting for usable work and confirmation from the safety controller."
    if note == "saved; takes effect after the device restarts":
        return "Pools saved. They take effect when the miner restarts."
    return "Pools saved."


async def sdk_post(
    host: str,
    path: str,
    credentials: tuple[str, str] | None,
    fields: dict[str, str],
    *,
    form: bool = False,
) -> AvalonWebResult:
    """Send one authorized management request using the miner's pinned PEM."""
    if credentials is None or not all(credentials):
        return AvalonWebResult(False, False, "Nano 3S SDK web credentials are required.",
                               auth_denied=True)
    pem_path = os.environ.get("DCENT_AVALON_SDK_CERT")
    if not pem_path:
        return AvalonWebResult(False, False, "Set DCENT_AVALON_SDK_CERT to the miner's PEM certificate.")
    try:
        pem = Path(pem_path).read_text(encoding="ascii")
        context = _sdk_tls_context(pem)
    except (OSError, ValueError):
        return AvalonWebResult(False, False, "Cannot load the pinned Nano 3S certificate.")

    try:
        base_url = httpx.URL(scheme="https", host=host, port=8443)
        async with httpx.AsyncClient(
            base_url=base_url, verify=context, timeout=8.0, follow_redirects=False, trust_env=False,
        ) as client:
            response = await client.post("/api/v1/token", json={
                "command": "token", "user": credentials[0], "password": credentials[1],
            })
            if response.status_code in (401, 403, 429):
                return AvalonWebResult(False, True, "Nano 3S token request refused.", auth_denied=True)
            response.raise_for_status()
            try:
                token = response.json()["Token"][0]["Token"]
                if not isinstance(token, str) or not token:
                    raise ValueError("empty token")
            except (KeyError, IndexError, TypeError, ValueError):
                return AvalonWebResult(False, True, "Nano 3S returned an invalid token reply.",
                                       auth_denied=True)
            body = {"data": fields} if form else {"json": fields}
            try:
                response = await client.post(f"/api/v1/{path}", headers={"Token": token}, **body)
            except httpx.RequestError:
                return AvalonWebResult(False, True, "Nano 3S request outcome is unknown.")
            if response.status_code in (401, 403, 429):
                return AvalonWebResult(False, True, "Nano 3S authorization refused.", auth_denied=True)
            if response.is_success:
                try:
                    result = response.json()
                    ok = result["result"] == "ok" if form else result["STATUS"][0]["STATUS"] == "S"
                except (KeyError, IndexError, TypeError, ValueError):
                    return AvalonWebResult(False, True, "Nano 3S returned an invalid management reply.")
                if ok:
                    message = (_pool_save_message(result.get("note")) if form
                               else "Nano 3S command acknowledged.")
                    return AvalonWebResult(True, True, message)
            return AvalonWebResult(False, True, f"Nano 3S request refused (HTTP {response.status_code}).")
    except httpx.HTTPStatusError as exc:
        return AvalonWebResult(False, True, f"Nano 3S token request returned HTTP {exc.response.status_code}.")
    except (httpx.RequestError, httpx.InvalidURL):
        return AvalonWebResult(False, False, "Could not reach Nano 3S over pinned HTTPS.")


async def _stream_aup_chunks(
    source: Path | bytes,
    *,
    chunk_size: int = AVALON_SDK_STREAM_CHUNK_BYTES,
) -> AsyncIterator[bytes]:
    """Yield bounded chunks for streaming HTTPS .aup OTA uploads."""
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        for pos in range(0, len(raw), chunk_size):
            yield raw[pos : pos + chunk_size]
        return
    with Path(source).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _sha256_aup_source(source: Path | bytes) -> tuple[str, int]:
    """Compute (sha256_hex, size_bytes) for a local .aup path or bytes buffer."""
    digest = hashlib.sha256()
    if isinstance(source, (bytes, bytearray, memoryview)):
        raw = bytes(source)
        if not raw or len(raw) > AVALON_SDK_AUP_MAX_BYTES:
            raise ValueError(
                f"AUP payload size {len(raw)} is outside 1..{AVALON_SDK_AUP_MAX_BYTES} bytes"
            )
        digest.update(raw)
        return digest.hexdigest(), len(raw)
    path = Path(source)
    size = path.stat().st_size
    if size <= 0 or size > AVALON_SDK_AUP_MAX_BYTES:
        raise ValueError(
            f"AUP file {path} size {size} is outside 1..{AVALON_SDK_AUP_MAX_BYTES} bytes"
        )
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest(), size


async def sdk_upload_aup(
    host: str,
    aup_source: str | Path | bytes,
    credentials: tuple[str, str] | None,
    *,
    filename: str = "update.aup",
    port: int = AVALON_SDK_HTTPS_PORT,
    endpoint: str = AVALON_SDK_OTA_ENDPOINT,
    pem_path: str | Path | None = None,
    timeout: float = 180.0,
    client: httpx.AsyncClient | None = None,
) -> AvalonWebResult:
    """Stream an ``.aup`` OTA image to a resident Nano 3S SDK over pinned HTTPS :8443.

    Uses the same pinned-leaf TLS context (:func:`_sdk_tls_context`) and
    ``/api/v1/token`` bearer flow as :func:`sdk_post`, then streams the ``.aup``
    body in 256 KiB chunks with ``Content-Length``, ``X-Content-SHA256``, and
    ``X-Filename`` headers so large firmware blobs never double-buffer in RAM.
    """
    if credentials is None or not all(credentials):
        return AvalonWebResult(
            False,
            False,
            "Nano 3S SDK web credentials are required for HTTPS .aup OTA.",
            auth_denied=True,
        )

    source_obj: Path | bytes = (
        aup_source if isinstance(aup_source, (bytes, bytearray, memoryview)) else Path(aup_source)
    )
    if isinstance(source_obj, Path):
        filename = source_obj.name or filename
    try:
        aup_sha256, aup_size = _sha256_aup_source(source_obj)
    except (OSError, ValueError) as exc:
        return AvalonWebResult(False, False, f"Invalid .aup payload: {exc}")

    context: ssl.SSLContext | None = None
    if client is None:
        resolved_pem = str(pem_path) if pem_path else os.environ.get("DCENT_AVALON_SDK_CERT", "")
        if not resolved_pem:
            return AvalonWebResult(
                False,
                False,
                "Set DCENT_AVALON_SDK_CERT (or pass --avalon-sdk-cert) to the miner's pinned PEM certificate.",
            )
        try:
            pem = Path(resolved_pem).read_text(encoding="ascii")
            context = _sdk_tls_context(pem)
        except (OSError, ValueError):
            return AvalonWebResult(False, False, "Cannot load the pinned Nano 3S certificate.")

    owned = client is None
    session = client or httpx.AsyncClient(
        base_url=httpx.URL(scheme="https", host=host, port=port),
        verify=context,
        timeout=httpx.Timeout(connect=10.0, read=timeout, write=timeout, pool=10.0),
        follow_redirects=False,
        trust_env=False,
    )
    try:
        try:
            token_resp = await session.post(
                "/api/v1/token",
                json={
                    "command": "token",
                    "user": credentials[0],
                    "password": credentials[1],
                },
            )
        except (httpx.RequestError, httpx.InvalidURL):
            return AvalonWebResult(
                False,
                False,
                f"Could not reach Nano 3S SDK HTTPS OTA endpoint on :{_http_host(host)}:{port}.",
            )
        if token_resp.status_code in (401, 403, 429):
            return AvalonWebResult(
                False, True, "Nano 3S token request refused.", auth_denied=True
            )
        if token_resp.status_code >= 400:
            return AvalonWebResult(
                False,
                True,
                f"Nano 3S token request returned HTTP {token_resp.status_code}.",
            )
        try:
            token = token_resp.json()["Token"][0]["Token"]
            if not isinstance(token, str) or not token:
                raise ValueError("empty token")
        except (KeyError, IndexError, TypeError, ValueError):
            return AvalonWebResult(
                False,
                True,
                "Nano 3S returned an invalid token reply.",
                auth_denied=True,
            )

        headers = {
            "Token": token,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(aup_size),
            "X-Content-SHA256": aup_sha256,
            "X-Filename": filename,
        }
        try:
            upload_resp = await session.post(
                endpoint,
                headers=headers,
                content=_stream_aup_chunks(source_obj),
            )
        except httpx.RequestError:
            return AvalonWebResult(
                False,
                True,
                "Nano 3S .aup upload outcome is unknown (connection interrupted during or after stream).",
                warnings=("unknown_after_upload",),
            )

        if upload_resp.status_code in (401, 403, 429):
            return AvalonWebResult(
                False, True, "Nano 3S OTA authorization refused.", auth_denied=True
            )
        if upload_resp.is_success:
            try:
                body = upload_resp.json()
            except ValueError:
                body = {}
            ok = (
                body.get("result") == "ok"
                or (
                    isinstance(body.get("STATUS"), list)
                    and body["STATUS"]
                    and body["STATUS"][0].get("STATUS") == "S"
                )
                or not body
            )
            if ok:
                return AvalonWebResult(
                    True,
                    True,
                    f"Nano 3S SDK HTTPS .aup OTA accepted ({aup_size} bytes, sha256={aup_sha256[:16]}…).",
                )
            return AvalonWebResult(
                False,
                True,
                f"Nano 3S SDK rejected .aup OTA payload: {body}",
            )
        return AvalonWebResult(
            False,
            True,
            f"Nano 3S SDK .aup OTA returned HTTP {upload_resp.status_code}.",
        )
    finally:
        if owned:
            await session.aclose()


@dataclass(frozen=True)
class LuciMinerConfig:
    """LuCI values preserved around a pool update."""

    voltage: str = "0"
    min_fan: str = ""
    extra_config: str = ""
    ntp: str = ""
    power_mode: str = ""


class _InputParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.values: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.casefold() != "input":
            return
        values = {key.casefold(): (value or "") for key, value in attrs}
        name = values.get("name")
        if not name:
            return
        kind = values.get("type", "text").casefold()
        if kind in {"radio", "checkbox"} and "checked" not in values:
            return
        self.values[name] = values.get("value", "")


def _http_host(host: str) -> str:
    """Bracket a literal IPv6 address for use in an HTTP URL."""

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    return f"[{host}]" if address.version == 6 else host


def _three_pools(pools: list[PoolConfig]) -> list[PoolConfig]:
    selected = list(pools[:3])
    selected.extend(PoolConfig() for _ in range(3 - len(selected)))
    return selected


def direct_credentials(
    credentials: tuple[str, str] | None,
) -> tuple[str, str]:
    """HiveON direct default: root/root only when both fields are empty."""

    if credentials is None or (not credentials[0] and not credentials[1]):
        return ("root", "root")
    return credentials


def luci_credentials(
    credentials: tuple[str, str] | None,
) -> tuple[str, str]:
    """HiveON LuCI default: root with an empty password."""

    if credentials is None or (not credentials[0] and not credentials[1]):
        return ("root", "")
    return credentials


def direct_work_mode(value: int | str | None) -> str | None:
    """Normalize the direct backend's 0/1/-1 work-mode contract."""

    if value is None or str(value).strip() in {"", "-1"}:
        return None
    normalized = str(value).strip()
    if normalized not in {"0", "1"}:
        raise ValueError("direct Avalon work mode must be 0, 1, or -1")
    return normalized


def luci_work_mode(value: int | str | None) -> str | None:
    """Map Hub's internal LuCI modes to the exact CBI strings."""

    if value is None:
        return None
    normalized = str(value).strip().casefold()
    if normalized in {"", "-1"}:
        return None
    modes = {
        "0": "balance",
        "1": "high",
        "254": "low",
        "balance": "balance",
        "high": "high",
        "low": "low",
    }
    try:
        return modes[normalized]
    except KeyError as exc:
        raise ValueError("LuCI Avalon work mode must be 0, 1, 254, or -1") from exc


def build_direct_pool_form(
    pools: list[PoolConfig],
    credentials: tuple[str, str] | None,
    work_mode: int | str | None = None,
) -> dict[str, str]:
    """Build the exact three-pool ``/cgconf.cgi`` form."""

    username, password = direct_credentials(credentials)
    fields: dict[str, str] = {}
    for index, pool in enumerate(_three_pools(pools), 1):
        fields[f"pool{index}"] = pool.url
        fields[f"worker{index}"] = pool.worker
        fields[f"passwd{index}"] = pool.password
    mode = direct_work_mode(work_mode)
    if mode is not None:
        fields["mode"] = mode
    fields["username"] = username
    fields["passwd"] = password
    return fields


def parse_luci_config(html: str) -> LuciMinerConfig:
    """Read the unrelated CBI fields that HiveON preserves during writes."""

    parser = _InputParser()
    parser.feed(html)
    values = parser.values
    return LuciMinerConfig(
        voltage=values.get("cbid.cgminer.default.voltage_level_offset", "0"),
        min_fan=values.get("cbid.cgminer.default.fan", ""),
        extra_config=values.get("cbid.cgminer.default.more_options", ""),
        ntp=values.get("cbid.cgminer.default.ntp_enable", ""),
        power_mode=values.get("cbid.cgminer.default.power_mode", ""),
    )


def build_luci_pool_fields(
    pools: list[PoolConfig],
    current: LuciMinerConfig,
    work_mode: int | str | None = None,
) -> dict[str, str]:
    """Build the recovered multipart CBI pool/configuration form."""

    fields = {
        "cbi.submit": "1",
        "cbi.apply": "Save & Apply",
        "cbid.cgminer.default.ntp_enable": current.ntp,
        "cbid.cgminer.default.voltage_level_offset": current.voltage,
        "cbid.cgminer.default.fan": current.min_fan,
        "cbid.cgminer.default.more_options": current.extra_config,
        "cbid.cgminer.default.api_allow": LUCI_API_ALLOW,
    }
    mode = luci_work_mode(work_mode)
    if mode is not None:
        fields["cbid.cgminer.default.power_mode"] = mode
    elif current.power_mode:
        fields["cbid.cgminer.default.power_mode"] = current.power_mode
    for index, pool in enumerate(_three_pools(pools), 1):
        prefix = f"cbid.cgminer.default.pool{index}"
        fields[f"{prefix}url"] = pool.url
        fields[f"{prefix}user"] = pool.worker
        fields[f"{prefix}pw"] = pool.password
    return fields


def build_luci_led_fields(enabled: bool) -> dict[str, str]:
    """Build the exact 20-indicator LuCI LED form."""

    value = "LED ON" if enabled else "LED OFF"
    fields = {"cbi.submit": "1"}
    fields.update({f"cbid.table.{index}._indicator": value for index in range(20)})
    return fields


async def send_raw_reboot(
    host: str,
    *,
    port: int = 4028,
    timeout: float = 5.0,
) -> bool:
    """Send HiveON's exact raw 17-byte direct-Avalon reboot command."""

    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return False
    try:
        writer.write(RAW_REBOOT)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except OSError:
        try:
            writer.close()
        except Exception:
            pass
        return False


async def probe_luci(
    host: str,
    *,
    timeout: float = 5.0,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """Identify the recovered Avalon LuCI page without mutating it."""

    owned = client is None
    session = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    try:
        response = await session.get(f"http://{_http_host(host)}/cgi-bin/luci/")
        body = response.text
        return (
            response.status_code == 200
            and RFC1918_REJECTION not in body
            and "avalon" in body.casefold()
        )
    except (httpx.HTTPError, OSError):
        return False
    finally:
        if owned:
            await session.aclose()


RawReboot = Callable[..., Awaitable[bool]]


async def set_direct_pools(
    host: str,
    pools: list[PoolConfig],
    *,
    credentials: tuple[str, str] | None = None,
    work_mode: int | str | None = None,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
    reboot: RawReboot = send_raw_reboot,
) -> AvalonWebResult:
    """Apply three direct-Avalon pools and issue the raw reboot."""

    form = build_direct_pool_form(pools, credentials, work_mode)
    body = urlencode(form).encode("utf-8")
    owned = client is None
    session = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    try:
        # The recovered method URL-encodes the bytes but does not explicitly
        # add Content-Type.  ``content=`` preserves that wire-level detail.
        response = await session.post(f"http://{_http_host(host)}/cgconf.cgi", content=body)
    except (httpx.HTTPError, OSError) as exc:
        return AvalonWebResult(False, False, f"/cgconf.cgi failed: {exc}")
    finally:
        if owned:
            await session.aclose()
    if response.status_code != 200:
        return AvalonWebResult(
            False,
            True,
            f"/cgconf.cgi returned HTTP {response.status_code}; reboot not sent",
        )
    if not await reboot(host, port=4028, timeout=timeout):
        return AvalonWebResult(
            False,
            True,
            "pool form returned HTTP 200, but raw reboot transport failed",
        )
    return AvalonWebResult(
        True,
        True,
        "three-pool /cgconf.cgi form accepted and raw reboot command sent",
    )


def _multipart(fields: Mapping[str, str]) -> dict[str, tuple[None, str]]:
    return {name: (None, str(value)) for name, value in fields.items()}


async def _luci_login(
    session: httpx.AsyncClient,
    base: str,
    credentials: tuple[str, str] | None,
) -> httpx.Response:
    username, password = luci_credentials(credentials)
    return await session.post(
        base,
        data={"luci_username": username, "luci_password": password},
        headers={"Accept-Language": "en"},
    )


async def set_luci_pools(
    host: str,
    pools: list[PoolConfig],
    *,
    credentials: tuple[str, str] | None = None,
    work_mode: int | str | None = None,
    timeout: float = 10.0,
    poll_attempts: int = 3,
    poll_interval: float = 0.0,
    client: httpx.AsyncClient | None = None,
) -> AvalonWebResult:
    """Reproduce Hub's LuCI apply/poll/double-reboot sequence.

    Final restart/reboot failures are returned as warnings while the operation
    remains successful, matching the recovered manager.  Failures before the
    exact ``finish`` status are terminal and never reported as success.
    """

    base = f"http://{_http_host(host)}/cgi-bin/luci/"
    owned = client is None
    session = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    warnings: list[str] = []
    try:
        login = await _luci_login(session, base, credentials)
        if login.status_code >= 400:
            return AvalonWebResult(False, True, f"LuCI login returned HTTP {login.status_code}")

        config_response = await session.get(base + "admin/status/cgminer")
        if config_response.status_code != 200:
            return AvalonWebResult(
                False,
                True,
                f"LuCI config read returned HTTP {config_response.status_code}",
            )
        current = parse_luci_config(config_response.text)
        fields = build_luci_pool_fields(pools, current, work_mode)
        apply_response = await session.post(base + "admin/status/cgminer", files=_multipart(fields))
        if apply_response.status_code >= 400:
            return AvalonWebResult(
                False,
                True,
                f"LuCI config apply returned HTTP {apply_response.status_code}",
            )

        try:
            first_restart = await session.get(base + "admin/status/cgminerstatus/ctrl/restart")
            if first_restart.status_code >= 400:
                warnings.append(f"immediate miner restart HTTP {first_restart.status_code}")
        except (httpx.HTTPError, OSError) as exc:
            warnings.append(f"immediate miner restart: {exc}")

        finished = False
        for attempt in range(poll_attempts):
            status = await session.get(base + "servicectl/status")
            if status.content == b"finish":
                finished = True
                break
            if poll_interval and attempt + 1 < poll_attempts:
                await asyncio.sleep(poll_interval)
        if not finished:
            return AvalonWebResult(
                False,
                True,
                "LuCI servicectl/status did not return exact 'finish'",
                tuple(warnings),
            )

        try:
            restart = await session.get(base + "admin/status/cgminerstatus/ctrl/restart")
            if restart.status_code >= 400:
                warnings.append(f"final miner restart HTTP {restart.status_code}")
        except (httpx.HTTPError, OSError) as exc:
            warnings.append(f"final miner restart: {exc}")
        try:
            reboot = await session.post(base + "admin/system/reboot", data={"reboot": "1"})
            if reboot.status_code >= 400:
                warnings.append(f"control-board reboot HTTP {reboot.status_code}")
        except (httpx.HTTPError, OSError) as exc:
            warnings.append(f"control-board reboot: {exc}")

        return AvalonWebResult(
            True,
            True,
            "LuCI pool form applied; service finished; restart/reboot requested",
            tuple(warnings),
        )
    except (httpx.HTTPError, OSError) as exc:
        return AvalonWebResult(False, False, f"LuCI transport failed: {exc}")
    finally:
        if owned:
            await session.aclose()


async def set_luci_led(
    host: str,
    enabled: bool,
    *,
    credentials: tuple[str, str] | None = None,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
) -> AvalonWebResult:
    """Apply the recovered 20-indicator LuCI LED form."""

    base = f"http://{_http_host(host)}/cgi-bin/luci/"
    owned = client is None
    session = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    try:
        login = await _luci_login(session, base, credentials)
        if login.status_code >= 400:
            return AvalonWebResult(False, True, f"LuCI login returned HTTP {login.status_code}")
        # The leading slash is intentional: this is the exact suffix recovered
        # from Hub.  Keep it isolated here until a physical packet capture can
        # adjudicate LuCI's double-slash resolution behavior.
        response = await session.post(
            base + "/admin/status/cgminerstatus",
            files=_multipart(build_luci_led_fields(enabled)),
        )
        if response.status_code >= 400:
            return AvalonWebResult(
                False, True, f"LuCI LED form returned HTTP {response.status_code}"
            )
        return AvalonWebResult(True, True, "LuCI 20-indicator LED form accepted")
    except (httpx.HTTPError, OSError) as exc:
        return AvalonWebResult(False, False, f"LuCI LED transport failed: {exc}")
    finally:
        if owned:
            await session.aclose()


async def reboot_luci(
    host: str,
    *,
    credentials: tuple[str, str] | None = None,
    timeout: float = 10.0,
    client: httpx.AsyncClient | None = None,
) -> AvalonWebResult:
    """Request the LuCI control-board reboot form recovered from Hub."""

    base = f"http://{_http_host(host)}/cgi-bin/luci/"
    owned = client is None
    session = client or httpx.AsyncClient(timeout=timeout, follow_redirects=True)
    try:
        login = await _luci_login(session, base, credentials)
        if login.status_code >= 400:
            return AvalonWebResult(False, True, f"LuCI login returned HTTP {login.status_code}")
        response = await session.post(base + "admin/system/reboot", data={"reboot": "1"})
        if response.status_code >= 400:
            return AvalonWebResult(
                False,
                True,
                f"LuCI control-board reboot returned HTTP {response.status_code}",
            )
        return AvalonWebResult(True, True, "LuCI control-board reboot requested")
    except (httpx.HTTPError, OSError) as exc:
        return AvalonWebResult(False, False, f"LuCI reboot transport failed: {exc}")
    finally:
        if owned:
            await session.aclose()
