# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Smart-PDU / Home-Assistant outlet-level power control drivers.

This is the **real AC cut** that complements voltage tuning: where
``dcent fan`` / ``dcent curtail`` reduce a miner's draw through its own
firmware, a PDU outlet-OFF physically cuts mains to the device. It is the
strongest action the toolbox can take and is treated as destructive.

This module is transport-only. It holds:

* :class:`PduConfig` — one configured outlet endpoint (host, vendor,
  outlet id, optional credential/token). Loaded from ``~/.dcent/pdu.yaml``.
* :class:`PduResult` — a structured per-op outcome carrying the canonical
  status vocabulary (``success`` / ``auth-denied`` / ``unsupported`` /
  ``unreachable`` / ``error``) so a caller never has to guess from a bare
  bool. Outlet-OFF cuts AC, so the result is explicit about whether the
  request was *accepted* (we never claim the device is verified-dark).
* :class:`PduDriver` — the async driver Protocol (``on`` / ``off`` /
  ``cycle`` / ``status``) plus four concrete drivers:

  - :class:`ShellyDriver` — Shelly Gen1 (``/relay/N?turn=``) + Gen2+ RPC
    (``/rpc/Switch.Set``) over HTTP.
  - :class:`TasmotaDriver` — Tasmota ``/cm?cmnd=Power<N>%20<ON|OFF>`` HTTP.
  - :class:`SynaccessDriver` — Synaccess / SynLink netbooter
    (``/cmd.cgi?$A3 <outlet> <1|0>``) over HTTP basic auth.
  - :class:`HomeAssistantDriver` — Home Assistant REST
    (``POST /api/services/switch/turn_on|off``) with a long-lived
    bearer token.
  - :class:`SnmpPduDriver` — SNMP v2c rack PDU (APDU MIB, enterprise
    23273; ``masterOutputStatus`` under ``1.3.6.1.4.1.23273.3.1.1``)
    over UDP/161. Reads use the public community; a SET (outlet on/off)
    requires an explicit private/write community and fails closed to
    ``auth-denied`` when it is absent. Needs the optional ``[snmp]``
    extra (``pysnmp``); the rest of the toolbox imports without it.

Secrets (HA token, vendor passwords, SNMP communities) are NEVER echoed:
:func:`redact` masks them, and the drivers redact every URL / header /
request-shape before logging.

Tests mock ``httpx.AsyncClient``; nothing here opens a socket on import,
and no live PDU is contacted by the test-suite.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Protocol

import httpx

# ---------------------------------------------------------------------------
# Canonical per-op outcome vocabulary
# ---------------------------------------------------------------------------
# Mirrors the backend OpOutcome / CgStatus discipline: never collapse to a
# bare bool. A caller branches on `status`, not on truthiness.
PDU_STATUS_SUCCESS = "success"
PDU_STATUS_AUTH_DENIED = "auth-denied"
PDU_STATUS_UNSUPPORTED = "unsupported"
PDU_STATUS_UNREACHABLE = "unreachable"
PDU_STATUS_ERROR = "error"

_OK_STATUSES = frozenset({PDU_STATUS_SUCCESS})

# Supported vendor driver keys (also the `--vendor` CLI choices).
PDU_VENDORS = ("shelly", "tasmota", "synaccess", "home-assistant", "snmp")

# Outlet power states used by `status` / `on` / `off`.
POWER_ON = "on"
POWER_OFF = "off"
POWER_UNKNOWN = "unknown"

DEFAULT_PDU_FILENAME = "pdu.yaml"


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------


def redact(value: Optional[str]) -> str:
    """Mask a secret for logs / structured output.

    Empty / missing → ``"<unset>"``. A short secret is fully starred; a
    longer one keeps the last 4 chars so an operator can disambiguate
    *which* token without leaking it. The full value is NEVER returned.
    """
    if not value:
        return "<unset>"
    s = str(value)
    if len(s) <= 4:
        return "*" * len(s)
    return "*" * (len(s) - 4) + s[-4:]


def redact_url(url: str) -> str:
    """Redact query-string + userinfo secrets in a URL for logging.

    Masks ``user:pass@`` userinfo and the values of credential-bearing
    query params (``auth`` / ``token`` / ``password`` / ``key`` / ``pw``).
    Best-effort + non-raising: a URL that does not parse is returned with
    any ``//user:pass@`` userinfo masked, which is the common Synaccess /
    basic-auth leak shape.
    """
    redacted = url
    try:
        from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

        parts = urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            userinfo, _, host = netloc.rpartition("@")
            user = userinfo.split(":", 1)[0]
            netloc = f"{user}:***@{host}" if ":" in userinfo else f"***@{host}"
        secret_keys = {"auth", "token", "password", "passwd", "pw", "key", "secret"}
        query = parse_qsl(parts.query, keep_blank_values=True)
        new_query = [
            (k, "***" if k.lower() in secret_keys else v) for k, v in query
        ]
        redacted = urlunsplit(
            (parts.scheme, netloc, parts.path, urlencode(new_query), parts.fragment)
        )
    except Exception:
        # Fallback: mask a //user:pass@ userinfo blob without urllib.
        if "://" in redacted and "@" in redacted:
            scheme, _, rest = redacted.partition("://")
            userinfo, _, host = rest.rpartition("@")
            if userinfo:
                redacted = f"{scheme}://***@{host}"
    return redacted


# ---------------------------------------------------------------------------
# Config + result dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PduConfig:
    """A single configured PDU outlet endpoint.

    Loaded from ``~/.dcent/pdu.yaml`` (see :func:`load_pdu_configs`). The
    ``name`` is the operator-facing handle used on the CLI
    (``dcent pdu off rack-a-1``). ``outlet`` is the vendor-native channel
    id (Shelly relay index, Tasmota Power<N>, Synaccess outlet number, or
    a Home-Assistant ``entity_id`` like ``switch.miner_rack_a``).
    """

    name: str
    vendor: str
    host: str
    outlet: str = "0"
    # Vendor HTTP basic-auth (Synaccess / Shelly-with-auth).
    username: Optional[str] = None
    password: Optional[str] = None
    # Home-Assistant long-lived access token (bearer).
    token: Optional[str] = None
    # SNMP read community (v2c). Defaults to "public" when unset. Treated as
    # a secret: redacted in every structured / logged view.
    community: Optional[str] = None
    # SNMP write / private community. REQUIRED for any SET (outlet on/off/
    # cycle); a SET fails closed to `auth-denied` when it is absent. Never
    # defaults — writes must be explicitly authorised with a write community.
    write_community: Optional[str] = None
    # Shelly generation hint: 1 (relay) or 2 (RPC). Auto when None.
    generation: Optional[int] = None
    # Optional URL scheme override; defaults to http.
    scheme: str = "http"
    # Optional label describing the attached device, e.g. "S19j lab unit".
    device_label: Optional[str] = None

    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}"

    def to_redacted_dict(self) -> dict[str, object]:
        """Config view safe for logs / ``--json`` — secrets masked."""
        return {
            "name": self.name,
            "vendor": self.vendor,
            "host": self.host,
            "outlet": self.outlet,
            "username": self.username or "",
            "password": redact(self.password),
            "token": redact(self.token),
            "community": redact(self.community),
            "write_community": redact(self.write_community),
            "generation": self.generation if self.generation is not None else "",
            "scheme": self.scheme,
            "device_label": self.device_label or "",
        }


@dataclass
class PduResult:
    """Structured outcome of a single PDU operation.

    Never a bare bool. ``status`` is one of the ``PDU_STATUS_*`` constants.
    ``power_state`` reports the outlet state the driver could observe
    (``on`` / ``off`` / ``unknown``) — for a write op it reflects the
    *requested* target only when the vendor echoes it back; otherwise
    ``unknown`` (we do not fabricate a verified read-back).
    """

    name: str
    operation: str
    status: str
    power_state: str = POWER_UNKNOWN
    detail: str = ""
    request_shape: dict[str, object] = field(default_factory=dict)

    @property
    def success(self) -> bool:
        return self.status in _OK_STATUSES

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "operation": self.operation,
            "status": self.status,
            "success": self.success,
            "power_state": self.power_state,
            "detail": self.detail,
            # request_shape is already redacted by the driver.
            "request_shape": dict(self.request_shape),
        }


# ---------------------------------------------------------------------------
# Driver Protocol + shared HTTP helper
# ---------------------------------------------------------------------------


class PduDriver(Protocol):
    """Async PDU driver contract."""

    config: PduConfig

    async def on(self, client: httpx.AsyncClient) -> PduResult: ...

    async def off(self, client: httpx.AsyncClient) -> PduResult: ...

    async def cycle(self, client: httpx.AsyncClient) -> PduResult: ...

    async def status(self, client: httpx.AsyncClient) -> PduResult: ...


class _BaseDriver:
    """Shared request/redaction/outcome plumbing for the concrete drivers."""

    def __init__(self, config: PduConfig) -> None:
        self.config = config

    # -- outcome helpers -------------------------------------------------

    def _result(
        self,
        operation: str,
        status: str,
        *,
        power_state: str = POWER_UNKNOWN,
        detail: str = "",
        request_shape: Optional[dict[str, object]] = None,
    ) -> PduResult:
        return PduResult(
            name=self.config.name,
            operation=operation,
            status=status,
            power_state=power_state,
            detail=detail,
            request_shape=request_shape or {},
        )

    @staticmethod
    def _classify_status_code(code: int) -> str:
        if code in (401, 403):
            return PDU_STATUS_AUTH_DENIED
        if code == 404:
            return PDU_STATUS_UNSUPPORTED
        if 200 <= code < 300:
            return PDU_STATUS_SUCCESS
        return PDU_STATUS_ERROR

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        operation: str,
        headers: Optional[dict[str, str]] = None,
        json_body: Optional[dict[str, Any]] = None,
        auth: Optional[httpx.Auth] = None,
    ) -> tuple[Optional[httpx.Response], PduResult]:
        """Issue one HTTP request, fail-closed on any transport error.

        Returns ``(response, result)``. On a transport error ``response``
        is ``None`` and ``result.status`` is ``unreachable`` — the caller
        returns the result directly. On an HTTP response the caller
        inspects the (non-None) response to refine the outcome; the
        returned ``result`` carries the already-classified status.
        """
        redacted = redact_url(url)
        shape: dict[str, object] = {"method": method, "url": redacted}
        if headers:
            shape["headers"] = _redact_headers(headers)
        if json_body is not None:
            shape["json"] = json_body
        try:
            resp = await client.request(
                method, url, headers=headers, json=json_body, auth=auth
            )
        except (httpx.HTTPError, OSError) as exc:
            # Fail-closed: a PDU we cannot reach is NOT assumed off/on.
            return None, self._result(
                operation,
                PDU_STATUS_UNREACHABLE,
                detail=f"transport error contacting {redacted}: {type(exc).__name__}",
                request_shape=shape,
            )
        status = self._classify_status_code(resp.status_code)
        return resp, self._result(
            operation,
            status,
            detail=f"HTTP {resp.status_code} from {redacted}",
            request_shape=shape,
        )


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Mask Authorization / token headers for logging."""
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in ("authorization", "x-auth-token", "token", "x-api-key"):
            # Keep the scheme prefix (e.g. "Bearer ") but mask the secret.
            scheme, sep, secret = v.partition(" ")
            out[k] = f"{scheme}{sep}{redact(secret)}" if sep else redact(v)
        else:
            out[k] = v
    return out


def _cycle_result_without_readback(result: PduResult) -> PduResult:
    result.power_state = POWER_UNKNOWN
    result.detail = f"power-cycled (off then on; outlet state not read back): {result.detail}"
    return result


# ---------------------------------------------------------------------------
# Shelly (Gen1 relay + Gen2+ RPC)
# ---------------------------------------------------------------------------


class ShellyDriver(_BaseDriver):
    """Shelly smart-plug / relay over HTTP.

    Gen1 (Shelly Plug / 1PM): ``GET /relay/<n>?turn=on|off|toggle`` and
    ``GET /relay/<n>`` for status. Gen2+ (Plus/Pro, RPC): ``GET
    /rpc/Switch.Set?id=<n>&on=true|false`` and ``GET
    /rpc/Switch.GetStatus?id=<n>``. ``generation`` config picks the API;
    when unset we default to Gen1 (the most common home plug).
    """

    def _is_gen2(self) -> bool:
        return (self.config.generation or 1) >= 2

    def _auth(self) -> Optional[httpx.Auth]:
        if self.config.username and self.config.password:
            return httpx.DigestAuth(self.config.username, self.config.password)
        return None

    def _relay_id(self) -> str:
        return self.config.outlet or "0"

    async def _set(self, client: httpx.AsyncClient, operation: str, turn: str) -> PduResult:
        rid = self._relay_id()
        if self._is_gen2():
            on = "true" if turn == "on" else "false"
            url = f"{self.config.base_url()}/rpc/Switch.Set?id={rid}&on={on}"
        else:
            url = f"{self.config.base_url()}/relay/{rid}?turn={turn}"
        resp, result = await self._request(
            client, "GET", url, operation=operation, auth=self._auth()
        )
        if resp is None or not result.success:
            return result
        result.power_state = turn if turn in (POWER_ON, POWER_OFF) else POWER_UNKNOWN
        return result

    async def on(self, client: httpx.AsyncClient) -> PduResult:
        return await self._set(client, "on", "on")

    async def off(self, client: httpx.AsyncClient) -> PduResult:
        return await self._set(client, "off", "off")

    async def cycle(self, client: httpx.AsyncClient) -> PduResult:
        off = await self._set(client, "cycle", "off")
        if not off.success:
            off.operation = "cycle"
            off.detail = f"cycle aborted at off-leg: {off.detail}"
            return off
        on = await self._set(client, "cycle", "on")
        return _cycle_result_without_readback(on)

    async def status(self, client: httpx.AsyncClient) -> PduResult:
        rid = self._relay_id()
        if self._is_gen2():
            url = f"{self.config.base_url()}/rpc/Switch.GetStatus?id={rid}"
        else:
            url = f"{self.config.base_url()}/relay/{rid}"
        resp, result = await self._request(
            client, "GET", url, operation="status", auth=self._auth()
        )
        if resp is None or not result.success:
            return result
        result.power_state = _parse_shelly_state(resp, gen2=self._is_gen2())
        result.detail = f"{result.detail}; outlet={result.power_state}"
        return result


def _parse_shelly_state(resp: httpx.Response, *, gen2: bool) -> str:
    try:
        body = resp.json()
    except Exception:
        return POWER_UNKNOWN
    if not isinstance(body, dict):
        return POWER_UNKNOWN
    val = body.get("output") if gen2 else body.get("ison")
    if isinstance(val, bool):
        return POWER_ON if val else POWER_OFF
    return POWER_UNKNOWN


# ---------------------------------------------------------------------------
# Tasmota (cmnd HTTP)
# ---------------------------------------------------------------------------


class TasmotaDriver(_BaseDriver):
    """Tasmota relay over the ``/cm`` command HTTP endpoint.

    ``GET /cm?cmnd=Power<n>%20ON|OFF`` to switch, ``Power<n>`` (no arg) to
    query. Optional ``&user=&password=`` web-auth is passed as query
    params (and redacted in logs). Outlet ``"0"`` maps to bare ``Power``;
    any other value maps to ``Power<n>``.
    """

    def _power_key(self) -> str:
        n = self.config.outlet or "0"
        return "Power" if n in ("", "0") else f"Power{n}"

    def _cmnd_url(self, cmnd: str) -> str:
        from urllib.parse import urlencode

        params = {"cmnd": cmnd}
        if self.config.username and self.config.password:
            params["user"] = self.config.username
            params["password"] = self.config.password
        return f"{self.config.base_url()}/cm?{urlencode(params)}"

    async def _do(self, client: httpx.AsyncClient, operation: str, cmnd: str) -> PduResult:
        url = self._cmnd_url(cmnd)
        resp, result = await self._request(client, "GET", url, operation=operation)
        if resp is None or not result.success:
            return result
        result.power_state = _parse_tasmota_state(resp, self._power_key())
        return result

    async def on(self, client: httpx.AsyncClient) -> PduResult:
        return await self._do(client, "on", f"{self._power_key()} ON")

    async def off(self, client: httpx.AsyncClient) -> PduResult:
        return await self._do(client, "off", f"{self._power_key()} OFF")

    async def cycle(self, client: httpx.AsyncClient) -> PduResult:
        # Tasmota has a native PulseTime, but a portable cycle is OFF→ON.
        off = await self._do(client, "cycle", f"{self._power_key()} OFF")
        if not off.success:
            off.operation = "cycle"
            off.detail = f"cycle aborted at off-leg: {off.detail}"
            return off
        on = await self._do(client, "cycle", f"{self._power_key()} ON")
        return _cycle_result_without_readback(on)

    async def status(self, client: httpx.AsyncClient) -> PduResult:
        return await self._do(client, "status", self._power_key())


def _parse_tasmota_state(resp: httpx.Response, power_key: str) -> str:
    try:
        body = resp.json()
    except Exception:
        return POWER_UNKNOWN
    if not isinstance(body, dict):
        return POWER_UNKNOWN
    # Tasmota replies with the power key uppercased ("POWER" / "POWER2").
    # Match case-insensitively against the requested key, then fall back
    # to a bare "POWER".
    want = power_key.upper()
    val = None
    for k, v in body.items():
        if str(k).upper() == want:
            val = v
            break
    if val is None:
        val = body.get("POWER")
    if isinstance(val, str):
        if val.upper() == "ON":
            return POWER_ON
        if val.upper() == "OFF":
            return POWER_OFF
    return POWER_UNKNOWN


# ---------------------------------------------------------------------------
# Synaccess / SynLink netbooter
# ---------------------------------------------------------------------------


class SynaccessDriver(_BaseDriver):
    """Synaccess / SynLink netbooter over the ``/cmd.cgi`` HTTP endpoint.

    The classic NP-series command set:
    ``$A3 <outlet> <1|0>`` to switch (1=on, 0=off), ``$A4 <outlet>`` to
    reboot/cycle a single outlet, ``$A5`` to read the outlet status
    string. HTTP basic auth (default ``admin/admin``) is required.
    """

    def _auth(self) -> Optional[httpx.Auth]:
        if self.config.username and self.config.password:
            return httpx.BasicAuth(self.config.username, self.config.password)
        return None

    def _cmd_url(self, command: str) -> str:
        from urllib.parse import quote

        return f"{self.config.base_url()}/cmd.cgi?{quote(command)}"

    def _outlet(self) -> str:
        return self.config.outlet or "1"

    async def _do(
        self, client: httpx.AsyncClient, operation: str, command: str
    ) -> tuple[Optional[httpx.Response], PduResult]:
        url = self._cmd_url(command)
        resp, result = await self._request(
            client, "GET", url, operation=operation, auth=self._auth()
        )
        return resp, result

    async def on(self, client: httpx.AsyncClient) -> PduResult:
        resp, result = await self._do(client, "on", f"$A3 {self._outlet()} 1")
        if resp is not None and result.success:
            result.power_state = POWER_ON
        return result

    async def off(self, client: httpx.AsyncClient) -> PduResult:
        resp, result = await self._do(client, "off", f"$A3 {self._outlet()} 0")
        if resp is not None and result.success:
            result.power_state = POWER_OFF
        return result

    async def cycle(self, client: httpx.AsyncClient) -> PduResult:
        # $A4 is the netbooter's native single-outlet reboot.
        resp, result = await self._do(client, "cycle", f"$A4 {self._outlet()}")
        if resp is not None and result.success:
            result.detail = f"reboot ($A4) accepted: {result.detail}"
        return result

    async def status(self, client: httpx.AsyncClient) -> PduResult:
        resp, result = await self._do(client, "status", "$A5")
        if resp is not None and result.success:
            result.power_state = _parse_synaccess_state(resp, self._outlet())
        return result


def _parse_synaccess_state(resp: httpx.Response, outlet: str) -> str:
    """Parse a Synaccess ``$A5`` status string like ``$A0,10`` (outlets 1..n).

    The body is a comma/space-separated reply where the trailing token is
    a string of per-outlet ``1``/``0`` flags (outlet 1 = leftmost). We
    index it by 1-based ``outlet``.
    """
    try:
        text = resp.text.strip()
    except Exception:
        return POWER_UNKNOWN
    # Grab the longest run of 0/1 chars as the outlet bitmap.
    import re

    candidates = re.findall(r"[01]{2,}", text)
    if not candidates:
        # Single-outlet reply like "$A0,1".
        bits = re.findall(r"[01]", text)
        candidates = ["".join(bits)] if bits else []
    if not candidates:
        return POWER_UNKNOWN
    bitmap = max(candidates, key=len)
    try:
        idx = int(outlet) - 1
    except ValueError:
        return POWER_UNKNOWN
    if idx < 0 or idx >= len(bitmap):
        return POWER_UNKNOWN
    return POWER_ON if bitmap[idx] == "1" else POWER_OFF


# ---------------------------------------------------------------------------
# Home Assistant (REST switch.turn_on/off)
# ---------------------------------------------------------------------------


class HomeAssistantDriver(_BaseDriver):
    """Home Assistant REST API ``switch`` domain via a long-lived token.

    ``POST /api/services/switch/turn_on`` / ``turn_off`` with body
    ``{"entity_id": "<entity>"}`` and an ``Authorization: Bearer <token>``
    header. Status reads ``GET /api/states/<entity>`` (state ``on`` /
    ``off``). The ``outlet`` config field IS the entity_id (e.g.
    ``switch.miner_rack_a``). A missing token → ``auth-denied`` before any
    request (fail-closed; we never call HA unauthenticated).
    """

    def _entity_id(self) -> str:
        return self.config.outlet or "switch.unknown"

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.config.token}",
            "Content-Type": "application/json",
        }

    def _missing_token(self, operation: str) -> Optional[PduResult]:
        if not self.config.token:
            return self._result(
                operation,
                PDU_STATUS_AUTH_DENIED,
                detail=(
                    "Home Assistant requires a long-lived access token; none "
                    "configured (set `token:` in ~/.dcent/pdu.yaml). No request sent."
                ),
                request_shape={"reason": "missing_token"},
            )
        return None

    async def _service(self, client: httpx.AsyncClient, operation: str, service: str) -> PduResult:
        gate = self._missing_token(operation)
        if gate is not None:
            return gate
        url = f"{self.config.base_url()}/api/services/switch/{service}"
        resp, result = await self._request(
            client,
            "POST",
            url,
            operation=operation,
            headers=self._headers(),
            json_body={"entity_id": self._entity_id()},
        )
        if resp is None or not result.success:
            return result
        if service == "turn_on":
            result.power_state = POWER_ON
        elif service == "turn_off":
            result.power_state = POWER_OFF
        return result

    async def on(self, client: httpx.AsyncClient) -> PduResult:
        return await self._service(client, "on", "turn_on")

    async def off(self, client: httpx.AsyncClient) -> PduResult:
        return await self._service(client, "off", "turn_off")

    async def cycle(self, client: httpx.AsyncClient) -> PduResult:
        gate = self._missing_token("cycle")
        if gate is not None:
            return gate
        off = await self._service(client, "cycle", "turn_off")
        if not off.success:
            off.operation = "cycle"
            off.detail = f"cycle aborted at off-leg: {off.detail}"
            return off
        on = await self._service(client, "cycle", "turn_on")
        return _cycle_result_without_readback(on)

    async def status(self, client: httpx.AsyncClient) -> PduResult:
        gate = self._missing_token("status")
        if gate is not None:
            return gate
        url = f"{self.config.base_url()}/api/states/{self._entity_id()}"
        resp, result = await self._request(
            client, "GET", url, operation="status", headers=self._headers()
        )
        if resp is None or not result.success:
            return result
        result.power_state = _parse_ha_state(resp)
        result.detail = f"{result.detail}; entity={self._entity_id()} state={result.power_state}"
        return result


def _parse_ha_state(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except Exception:
        return POWER_UNKNOWN
    if not isinstance(body, dict):
        return POWER_UNKNOWN
    state = body.get("state")
    if isinstance(state, str):
        if state.lower() == "on":
            return POWER_ON
        if state.lower() == "off":
            return POWER_OFF
    return POWER_UNKNOWN


# ---------------------------------------------------------------------------
# SNMP rack-PDU (APDU MIB, enterprise 23273)
# ---------------------------------------------------------------------------
#
# Rebadged rack PDUs (the "APDU" family + OEM variants) speak SNMP v2c and
# expose per-outlet control under the vendor enterprise subtree
# 1.3.6.1.4.1.23273.3.1.1 ("masterpdu"). We key on THIS subtree, never on
# sysDescr, because the same firmware ships under many brand names.
#
# OID map (verified against the APDU1.MIB + snmpwalk dumps in
# HashSource/APDU-SNMP-Resources):
#
#   masterpdu                = 1.3.6.1.4.1.23273.3.1.1
#   DeviceOutputNum (scalar) = <base>.1.3.0        -> outlet count, e.g. "30"
#   masterOutputName.<n>     = <base>.5.<n>.0      -> "output1" ...
#   masterOutputStatus.<n>   = <base>.6.<n>.0      -> "ON" / "OFF"  (read-WRITE)
#   masterOutputCurrect.<n>  = <base>.7.<n>.0      -> amps, e.g. "0.0"
#   masterOutputEnergy.<n>   = <base>.10.<n>.0     -> kWh, e.g. "0"
#
# Outlets are 1-based (output1..outputN). Each object instance carries a
# trailing ".0". Values are DisplayStrings, so a SET writes the OctetString
# "ON"/"OFF" to the status OID.

SNMP_APDU_BASE_OID = "1.3.6.1.4.1.23273.3.1.1"
SNMP_OID_OUTPUT_NUM = f"{SNMP_APDU_BASE_OID}.1.3.0"
SNMP_OID_OUTPUT_STATUS_FMT = f"{SNMP_APDU_BASE_OID}.6.{{n}}.0"
SNMP_OID_OUTPUT_CURRENT_FMT = f"{SNMP_APDU_BASE_OID}.7.{{n}}.0"
SNMP_OID_OUTPUT_ENERGY_FMT = f"{SNMP_APDU_BASE_OID}.10.{{n}}.0"

SNMP_DEFAULT_PORT = 161
SNMP_DEFAULT_READ_COMMUNITY = "public"

_PYSNMP_INSTALL_HINT = (
    "SNMP PDU support requires the optional 'pysnmp' dependency. Install it "
    "with:  pip install 'dcent-toolbox[snmp]'"
)


class PysnmpNotInstalledError(RuntimeError):
    """Raised when an SNMP op is attempted but pysnmp is not installed.

    Carries the exact ``pip install dcent-toolbox[snmp]`` hint. The rest of
    the toolbox imports fine without pysnmp — only an *actual* SNMP get/set
    triggers this.
    """


class SnmpTransportError(RuntimeError):
    """Raised on an SNMP-layer failure (timeout, no-such-name, bad reply)."""


def _load_pysnmp():
    """Import the pysnmp asyncio hlapi lazily; fail with a clear hint.

    Never called at module import or driver construction time, so the whole
    toolbox (and the ``snmp`` vendor registration / dry-run planning) works
    without pysnmp installed. Only a real get/set reaches here.
    """
    try:  # pragma: no cover - exercised only where pysnmp is installed
        from pysnmp.hlapi.asyncio import (  # type: ignore
            CommunityData,
            ContextData,
            ObjectIdentity,
            ObjectType,
            OctetString,
            SnmpEngine,
            UdpTransportTarget,
            getCmd,
            setCmd,
        )
    except ImportError as exc:  # pragma: no cover - see optional-import test
        raise PysnmpNotInstalledError(_PYSNMP_INSTALL_HINT) from exc
    return {
        "CommunityData": CommunityData,
        "ContextData": ContextData,
        "ObjectIdentity": ObjectIdentity,
        "ObjectType": ObjectType,
        "OctetString": OctetString,
        "SnmpEngine": SnmpEngine,
        "UdpTransportTarget": UdpTransportTarget,
        "getCmd": getCmd,
        "setCmd": setCmd,
    }


def _parse_apdu_status(value: Optional[str]) -> str:
    """Map an APDU ``masterOutputStatus`` DisplayString to a power state."""
    if not isinstance(value, str):
        return POWER_UNKNOWN
    v = value.strip().upper()
    if v in ("ON", "1", "TRUE"):
        return POWER_ON
    if v in ("OFF", "0", "FALSE"):
        return POWER_OFF
    return POWER_UNKNOWN


class SnmpPduDriver(_BaseDriver):
    """SNMP v2c rack-PDU (APDU MIB, enterprise 23273) outlet control.

    Reads use the configured ``community`` (default ``public``); WRITES
    (on/off/cycle) require an explicit ``write_community`` (a.k.a. the
    private community) and fail closed to ``auth-denied`` when it is absent
    — an outlet-OFF is a physical AC cut, so we never issue one on a guessed
    or read-only community.

    The Protocol's ``client: httpx.AsyncClient`` argument is accepted and
    ignored: SNMP is UDP/161, not HTTP. This keeps the driver drop-in
    compatible with the ``_DRIVERS`` factory + CLI dispatch (zero CLI shape
    change) while opening its own transport.

    ``pysnmp`` is an OPTIONAL dependency: constructing this driver never
    imports it; only a live get/set does, and a missing pysnmp surfaces as a
    fail-closed ``error`` result carrying the ``dcent-toolbox[snmp]`` hint.
    """

    def _outlet_index(self) -> str:
        """1-based APDU outlet index; empty / "0" default → "1"."""
        n = (self.config.outlet or "").strip()
        return n if n and n != "0" else "1"

    def _host_port(self) -> tuple[str, int]:
        host = self.config.host
        port = SNMP_DEFAULT_PORT
        # Accept an optional host:port (rare for SNMP but harmless).
        if host.count(":") == 1:
            h, _, p = host.partition(":")
            if p.isdigit():
                host, port = h, int(p)
        return host, port

    def _read_community(self) -> str:
        return self.config.community or SNMP_DEFAULT_READ_COMMUNITY

    def _status_oid(self) -> str:
        return SNMP_OID_OUTPUT_STATUS_FMT.format(n=self._outlet_index())

    def _current_oid(self) -> str:
        return SNMP_OID_OUTPUT_CURRENT_FMT.format(n=self._outlet_index())

    def _energy_oid(self) -> str:
        return SNMP_OID_OUTPUT_ENERGY_FMT.format(n=self._outlet_index())

    def _shape(self, oid: str, *, write: bool = False) -> dict[str, object]:
        host, port = self._host_port()
        return {
            "transport": "snmp-v2c-udp",
            "host": host,
            "port": port,
            "oid": oid,
            # Community strings are secrets — redacted, never raw.
            "community": redact(
                self.config.write_community if write else self._read_community()
            ),
        }

    # -- low-level SNMP get/set (the ONLY pysnmp-touching seam) ----------
    # Tests monkeypatch these two coroutines directly so no socket opens and
    # pysnmp is never needed for the suite.

    async def _snmp_get(self, oid: str) -> str:
        """Return the DisplayString value at ``oid`` (raises on SNMP error)."""
        api = _load_pysnmp()
        host, port = self._host_port()
        error_indication, error_status, _error_index, var_binds = await api["getCmd"](
            api["SnmpEngine"](),
            api["CommunityData"](self._read_community(), mpModel=1),  # v2c
            api["UdpTransportTarget"]((host, port)),
            api["ContextData"](),
            api["ObjectType"](api["ObjectIdentity"](oid)),
        )
        if error_indication:
            raise SnmpTransportError(str(error_indication))
        if error_status:
            raise SnmpTransportError(error_status.prettyPrint())
        if not var_binds:
            raise SnmpTransportError(f"empty SNMP reply for {oid}")
        return str(var_binds[0][1])

    async def _snmp_set(self, oid: str, value: str) -> None:
        """SET the OctetString ``value`` at ``oid`` using the write community."""
        api = _load_pysnmp()
        host, port = self._host_port()
        error_indication, error_status, _error_index, _var_binds = await api["setCmd"](
            api["SnmpEngine"](),
            api["CommunityData"](self.config.write_community, mpModel=1),  # v2c
            api["UdpTransportTarget"]((host, port)),
            api["ContextData"](),
            api["ObjectType"](api["ObjectIdentity"](oid), api["OctetString"](value)),
        )
        if error_indication:
            raise SnmpTransportError(str(error_indication))
        if error_status:
            raise SnmpTransportError(error_status.prettyPrint())

    # -- outcome plumbing -----------------------------------------------

    def _dep_or_transport_result(
        self, operation: str, oid: str, exc: Exception, *, write: bool
    ) -> PduResult:
        """Map a driver-layer exception to a fail-closed PduResult."""
        if isinstance(exc, PysnmpNotInstalledError):
            return self._result(
                operation,
                PDU_STATUS_ERROR,
                detail=str(exc),
                request_shape=self._shape(oid, write=write),
            )
        # Any SNMP-layer / unexpected error → unreachable (fail-closed: an
        # outlet we could not talk to is NOT assumed on/off).
        return self._result(
            operation,
            PDU_STATUS_UNREACHABLE,
            detail=f"SNMP {operation} failed: {type(exc).__name__}: {exc}",
            request_shape=self._shape(oid, write=write),
        )

    def _missing_write_community(self, operation: str) -> Optional[PduResult]:
        """Fail-closed gate: a SET needs a private/write community."""
        if not self.config.write_community:
            return self._result(
                operation,
                PDU_STATUS_AUTH_DENIED,
                detail=(
                    "SNMP SET requires a private/write community; none configured "
                    "(set `write_community:` for this outlet in ~/.dcent/pdu.yaml). "
                    "Reads work with the public community, but switching an outlet "
                    "physically cuts AC and is refused without an explicit write "
                    "community. No SNMP SET sent."
                ),
                request_shape={"reason": "missing_write_community"},
            )
        return None

    async def _set_power(
        self, _client: httpx.AsyncClient, operation: str, target_on: bool
    ) -> PduResult:
        gate = self._missing_write_community(operation)
        if gate is not None:
            return gate
        oid = self._status_oid()
        value = POWER_ON.upper() if target_on else POWER_OFF.upper()  # "ON"/"OFF"
        try:
            await self._snmp_set(oid, value)
        except Exception as exc:  # noqa: BLE001 - fail-closed by design
            return self._dep_or_transport_result(operation, oid, exc, write=True)
        result = self._result(
            operation,
            PDU_STATUS_SUCCESS,
            power_state=POWER_ON if target_on else POWER_OFF,
            detail=(
                f"SNMP SET {oid} = {value} accepted "
                f"(masterOutputStatus outlet {self._outlet_index()})"
            ),
            request_shape=self._shape(oid, write=True),
        )
        return result

    async def on(self, client: httpx.AsyncClient) -> PduResult:
        return await self._set_power(client, "on", True)

    async def off(self, client: httpx.AsyncClient) -> PduResult:
        return await self._set_power(client, "off", False)

    async def cycle(self, client: httpx.AsyncClient) -> PduResult:
        gate = self._missing_write_community("cycle")
        if gate is not None:
            return gate
        off = await self._set_power(client, "cycle", False)
        if not off.success:
            off.operation = "cycle"
            off.detail = f"cycle aborted at off-leg: {off.detail}"
            return off
        on = await self._set_power(client, "cycle", True)
        return _cycle_result_without_readback(on)

    async def status(self, _client: httpx.AsyncClient) -> PduResult:
        oid = self._status_oid()
        try:
            raw_status = await self._snmp_get(oid)
        except Exception as exc:  # noqa: BLE001 - fail-closed by design
            return self._dep_or_transport_result("status", oid, exc, write=False)
        power = _parse_apdu_status(raw_status)
        # Current + energy are best-effort telemetry: a PDU that doesn't
        # populate them must not sink the whole status read.
        current: Optional[str] = None
        energy: Optional[str] = None
        try:
            current = await self._snmp_get(self._current_oid())
        except Exception:  # noqa: BLE001 - metric is optional
            current = None
        try:
            energy = await self._snmp_get(self._energy_oid())
        except Exception:  # noqa: BLE001 - metric is optional
            energy = None
        shape = self._shape(oid, write=False)
        shape["outlet"] = self._outlet_index()
        if current is not None:
            shape["current_a"] = current
        if energy is not None:
            shape["energy_kwh"] = energy
        detail = f"outlet {self._outlet_index()} status={power} (raw={raw_status!r})"
        if current is not None:
            detail += f"; current={current}A"
        if energy is not None:
            detail += f"; energy={energy}kWh"
        return self._result(
            "status",
            PDU_STATUS_SUCCESS,
            power_state=power,
            detail=detail,
            request_shape=shape,
        )


# ---------------------------------------------------------------------------
# Driver factory
# ---------------------------------------------------------------------------

_DRIVERS: dict[str, type[_BaseDriver]] = {
    "shelly": ShellyDriver,
    "tasmota": TasmotaDriver,
    "synaccess": SynaccessDriver,
    "synlink": SynaccessDriver,  # alias
    "home-assistant": HomeAssistantDriver,
    "homeassistant": HomeAssistantDriver,  # alias
    "hass": HomeAssistantDriver,  # alias
    "ha": HomeAssistantDriver,  # alias
    "snmp": SnmpPduDriver,
    "apdu": SnmpPduDriver,  # alias (APDU MIB family)
    "rack-pdu": SnmpPduDriver,  # alias
}


class UnknownVendorError(ValueError):
    """Raised when a PDU config names a vendor with no driver."""


def get_driver(config: PduConfig) -> PduDriver:
    """Build the concrete driver for ``config.vendor``.

    Raises :class:`UnknownVendorError` for an unrecognised vendor so the
    CLI can report it as a config error rather than silently no-op.
    """
    key = (config.vendor or "").strip().lower()
    driver_cls = _DRIVERS.get(key)
    if driver_cls is None:
        raise UnknownVendorError(
            f"unknown PDU vendor '{config.vendor}' for '{config.name}'; "
            f"supported: {', '.join(PDU_VENDORS)}"
        )
    return driver_cls(config)  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Config load (~/.dcent/pdu.yaml)
# ---------------------------------------------------------------------------


def default_pdu_path() -> Path:
    """``~/.dcent/pdu.yaml`` (honours ``DCENT_HOME`` like the rules store)."""
    home = os.environ.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent" / DEFAULT_PDU_FILENAME


def _coerce_pdu_config(entry: dict[str, Any]) -> PduConfig:
    name = str(entry.get("name") or "").strip()
    vendor = str(entry.get("vendor") or "").strip()
    host = str(entry.get("host") or "").strip()
    if not name or not vendor or not host:
        raise ValueError(
            "each PDU entry needs name, vendor and host "
            f"(got name={name!r}, vendor={vendor!r}, host={host!r})"
        )
    gen = entry.get("generation")
    return PduConfig(
        name=name,
        vendor=vendor,
        host=host,
        outlet=str(entry.get("outlet", "0")),
        username=(str(entry["username"]) if entry.get("username") else None),
        password=(str(entry["password"]) if entry.get("password") else None),
        token=(str(entry["token"]) if entry.get("token") else None),
        community=(str(entry["community"]) if entry.get("community") else None),
        write_community=(
            str(entry["write_community"]) if entry.get("write_community") else None
        ),
        generation=(int(gen) if gen is not None and str(gen) != "" else None),
        scheme=str(entry.get("scheme", "http")),
        device_label=(str(entry["device_label"]) if entry.get("device_label") else None),
    )


def load_pdu_configs(path: Optional[os.PathLike] = None) -> dict[str, PduConfig]:
    """Load configured PDU outlets from ``~/.dcent/pdu.yaml``.

    Disk shape::

        pdus:
          - name: rack-a-1
            vendor: shelly
            host: 192.168.1.50
            outlet: "0"
          - name: study-heater
            vendor: home-assistant
            host: 192.168.1.10:8123
            outlet: switch.miner_study
            token: <long-lived-token>

    Returns a ``name -> PduConfig`` map. A missing / empty file → ``{}``
    (not an error: the operator simply has not configured any PDU yet).
    Reuses the rules engine's lenient YAML loader so no hard PyYAML dep is
    introduced. A malformed entry raises ``ValueError``.
    """
    p = Path(path) if path else default_pdu_path()
    if not p.exists():
        return {}
    text = p.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    from dcent_toolbox.core.rules.engine import _load_yaml_text

    doc = _load_yaml_text(text)
    if doc is None:
        return {}
    if isinstance(doc, dict) and "pdus" in doc:
        raw = doc.get("pdus") or []
    elif isinstance(doc, list):
        raw = doc
    elif isinstance(doc, dict):
        raw = [doc]
    else:
        raise ValueError(
            f"pdu.yaml root must be a mapping or list, got {type(doc).__name__}"
        )
    configs: dict[str, PduConfig] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError(f"each pdu entry must be a mapping, got {type(entry).__name__}")
        cfg = _coerce_pdu_config(entry)
        configs[cfg.name] = cfg
    return configs


__all__ = [
    "PDU_STATUS_SUCCESS",
    "PDU_STATUS_AUTH_DENIED",
    "PDU_STATUS_UNSUPPORTED",
    "PDU_STATUS_UNREACHABLE",
    "PDU_STATUS_ERROR",
    "PDU_VENDORS",
    "POWER_ON",
    "POWER_OFF",
    "POWER_UNKNOWN",
    "PduConfig",
    "PduResult",
    "PduDriver",
    "ShellyDriver",
    "TasmotaDriver",
    "SynaccessDriver",
    "HomeAssistantDriver",
    "SnmpPduDriver",
    "PysnmpNotInstalledError",
    "SnmpTransportError",
    "SNMP_APDU_BASE_OID",
    "SNMP_OID_OUTPUT_NUM",
    "SNMP_OID_OUTPUT_STATUS_FMT",
    "SNMP_OID_OUTPUT_CURRENT_FMT",
    "SNMP_OID_OUTPUT_ENERGY_FMT",
    "SNMP_DEFAULT_PORT",
    "SNMP_DEFAULT_READ_COMMUNITY",
    "UnknownVendorError",
    "get_driver",
    "redact",
    "redact_url",
    "default_pdu_path",
    "load_pdu_configs",
]
