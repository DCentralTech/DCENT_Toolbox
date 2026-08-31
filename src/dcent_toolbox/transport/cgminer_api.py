# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Async CGMiner/BMMiner JSON-RPC over TCP.

Read path (``cgminer_command`` + the ``get_*`` wrappers) is the original
v2.0 surface and is kept byte-compatible — every existing backend
(``stock_antminer``, ``braiinsos``, ``vnish``) and the detector/scanner
rely on it returning ``dict | None``.

Write path (``cgminer_write`` + the ``addpool`` / ``switchpool`` /
``removepool`` / ``enablepool`` / ``disablepool`` / ``restart`` / ``ascset``
helpers) is the BT-2 addition: a *shared* privileged-write transport that
BraiinsOS / LuxOS / stock-Bitmain / Avalon-Canaan backends can route their
mutating operations through. Avalon ``setpool`` / ``reboot`` / ``led`` /
``workmode`` / ``hashpower`` writes go through the parameterized ``ascset``
helper (mirroring ``dcent-avalon-proto/src/ascset.rs``).

The CGMiner API is unauthenticated on the LAN (cgminer 4028 is
fire-and-forget; no nonce/HMAC), so for write operations the *outcome* is
derived from TCP reachability + the parsed CGMiner ``STATUS`` reply, not
from any auth handshake. ``STATUS`` letters map:

    S (success) / I (info) / W (warning)  -> success
    E (error) / F (fatal)                 -> error, sub-classified:
        access-denied  (Code 45 / "access denied" / "not allowed" /
                         "privileged" / "read-only")  -> CgPermission
        everything else (Code 120 ascset-err, 14 invalid command, ...)
                                                       -> CgApiError

Transport failures (refused / timeout / closed mid-write) are reported
distinctly as ``CgTransport`` so callers never confuse "the miner said no"
with "could not reach the miner".
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

API_PORT = 4028
MAX_RESPONSE_SIZE = 1_048_576  # 1 MB max response to prevent memory exhaustion
_READ_CHUNK_SIZE = 4096  # per-read chunk size (matches the historical inline loops)


# --------------------------------------------------------------------------- #
# Shared bounded read loop                                                     #
# --------------------------------------------------------------------------- #
async def read_cgminer_response(
    reader: asyncio.StreamReader,
    *,
    timeout: float,
    max_bytes: int = MAX_RESPONSE_SIZE,
) -> bytes:
    """Read a CGMiner/BTMiner reply off an already-open connection.

    Single shared read loop for the one-command-per-connection CGMiner-4028
    wire spoken by the Avalon/Canaan ascset path
    (``avalon._send_ascset_pipe``) and the WhatsMiner BTMiner path
    (``whatsminer._send_raw``). Those daemons close the socket after
    answering, so we read-until-EOF, capped at *max_bytes* so a misbehaving /
    hostile daemon that never closes the socket cannot exhaust memory.

    Semantics are preserved EXACTLY from the previous inline loops (do NOT
    tighten or loosen — a behavior change here can break a vendor):

    * reads in :data:`_READ_CHUNK_SIZE` (4096-byte) chunks;
    * stops on EOF (an empty chunk) or once ``len(data) >= max_bytes``. The
      cap is a *soft* one: the final chunk may push the total slightly past
      *max_bytes*, exactly as ``while len(data) < max_bytes`` always did;
    * a per-read :class:`asyncio.TimeoutError` is swallowed and the bytes
      accumulated so far are returned — a slow/partial reply is NOT an error
      at this layer; the caller decides what an empty/partial read means;
    * any OTHER exception (e.g. ``OSError`` from a broken socket) PROPAGATES
      to the caller, where the existing per-backend OSError handling lives.

    Returns the raw accumulated bytes (possibly empty). Decoding and the
    vendor-specific JSON / plain-STATUS parsing stay with each caller — they
    diverge, so this helper deliberately does neither.
    """
    data = b""
    try:
        while len(data) < max_bytes:
            chunk = await asyncio.wait_for(reader.read(_READ_CHUNK_SIZE), timeout=timeout)
            if not chunk:
                break
            data += chunk
    except asyncio.TimeoutError:
        pass
    return data


# --------------------------------------------------------------------------- #
# Read path (UNCHANGED — byte-compatible with the v2.0 surface)               #
# --------------------------------------------------------------------------- #
async def cgminer_command(
    ip: str,
    command: str,
    parameter: str | None = None,
    port: int = API_PORT,
    timeout: float = 5.0,
) -> dict[str, Any] | None:
    """Send a CGMiner API command and return parsed JSON response.

    The CGMiner API uses a simple JSON-over-TCP protocol:
    - Send: {"command": "summary"} or {"command": "pools", "parameter": "..."}
    - Recv: JSON response (may have trailing NUL bytes)
    """
    msg: dict[str, str] = {"command": command}
    if parameter:
        msg["parameter"] = parameter

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError):
        return None

    try:
        writer.write(json.dumps(msg).encode())
        await writer.drain()

        # Read response until connection closes (capped at MAX_RESPONSE_SIZE)
        data = b""
        try:
            while len(data) < MAX_RESPONSE_SIZE:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                data += chunk
        except asyncio.TimeoutError:
            pass

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        # Parse — CGMiner API sometimes has trailing NUL bytes
        text = data.decode("utf-8", errors="replace").rstrip("\x00")
        if text:
            return json.loads(text)
        return None
    except (json.JSONDecodeError, OSError):
        writer.close()
        return None


async def get_summary(ip: str, port: int = API_PORT, timeout: float = 5.0) -> dict | None:
    """Get mining summary (hashrate, accepted, rejected, etc.)."""
    return await cgminer_command(ip, "summary", port=port, timeout=timeout)


async def get_pools(ip: str, port: int = API_PORT, timeout: float = 5.0) -> dict | None:
    """Get pool configuration."""
    return await cgminer_command(ip, "pools", port=port, timeout=timeout)


async def get_devs(ip: str, port: int = API_PORT, timeout: float = 5.0) -> dict | None:
    """Get device (hash board) status."""
    return await cgminer_command(ip, "devs", port=port, timeout=timeout)


async def get_stats(ip: str, port: int = API_PORT, timeout: float = 5.0) -> dict | None:
    """Get detailed mining stats."""
    return await cgminer_command(ip, "stats", port=port, timeout=timeout)


async def get_version(ip: str, port: int = API_PORT, timeout: float = 5.0) -> dict | None:
    """Get miner version info."""
    return await cgminer_command(ip, "version", port=port, timeout=timeout)


# --------------------------------------------------------------------------- #
# Write path (BT-2 — structured privileged-write transport)                   #
# --------------------------------------------------------------------------- #
class CgStatus(str, Enum):
    """Structured outcome of a CGMiner privileged-write command.

    Values are stable strings so they can be surfaced verbatim in
    proof-ladder envelopes / JSON output without re-mapping.
    """

    SUCCESS = "success"
    """The miner accepted and applied the command (STATUS S/I/W)."""

    PERMISSION_DENIED = "permission-denied"
    """The command was rejected for auth/privilege reasons (API not allowed,
    privileged firmware required, read-only API). cgminer Code 45 /
    'access denied' family. Distinct from a generic API error."""

    API_ERROR = "api-error"
    """The miner answered but rejected the command (bad parameter, unknown
    command, ascset error Code 120, ...). The miner is reachable; the
    request was understood and refused/failed on the device side."""

    TRANSPORT_ERROR = "transport-error"
    """Could not complete the exchange at the socket layer — connection
    refused, timeout, or the peer closed before replying. We do NOT know
    whether the command took effect; never treat this as success."""

    BAD_RESPONSE = "bad-response"
    """The miner replied but the payload could not be parsed as a CGMiner
    STATUS reply (truncated / non-JSON / no STATUS object)."""


# cgminer api.c MSG_ACCDENY == 45 ("Access denied to '%s' command").
_ACCESS_DENIED_CODE = 45
# cgminer api.c MSG_ASCSETERR / Canaan Code 120 == ascset error.
_ASCSET_ERROR_CODE = 120
_PERMISSION_PHRASES = (
    "access denied",
    "not allowed",
    "permission denied",
    "privileged",
    "read-only",
    "read only",
    "must be privileged",
    "denied access",
)


@dataclass(frozen=True)
class CgResult:
    """Structured result of a privileged CGMiner write.

    Never a bare bool — callers can branch on ``status`` to tell a device
    refusal apart from an unreachable miner. ``ok`` is provided as a
    convenience for the common "did it work?" check, but the *why* lives in
    ``status`` / ``message`` / ``code``.
    """

    status: CgStatus
    message: str = ""
    code: int | None = None
    """cgminer ``Code`` field from the STATUS reply, when present."""
    status_letter: str | None = None
    """The raw S/I/W/E/F status letter from the STATUS reply, when present."""
    command: str = ""
    """The command verb that was sent (for diagnostics)."""
    raw: dict[str, Any] | None = None
    """The full parsed reply, when one was received."""
    descriptions: list[str] = field(default_factory=list)
    """All STATUS ``Msg``/``Description`` strings (some miners return several)."""

    @property
    def ok(self) -> bool:
        return self.status is CgStatus.SUCCESS


def _iter_status_objects(reply: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the list of STATUS objects from a parsed reply.

    Accepts both the canonical ``{"STATUS": [ {...} ]}`` list shape and the
    occasional single-object ``{"STATUS": {...}}`` shape some forks emit.
    """
    status = reply.get("STATUS")
    if status is None:
        return []
    if isinstance(status, dict):
        return [status]
    if isinstance(status, list):
        return [s for s in status if isinstance(s, dict)]
    return []


def _classify_error(code: int | None, text: str) -> CgStatus:
    """Map an error STATUS to permission-denied vs generic api-error."""
    if code == _ACCESS_DENIED_CODE:
        return CgStatus.PERMISSION_DENIED
    lowered = text.lower()
    if any(phrase in lowered for phrase in _PERMISSION_PHRASES):
        return CgStatus.PERMISSION_DENIED
    return CgStatus.API_ERROR


def parse_status_reply(
    reply: dict[str, Any] | None,
    *,
    command: str = "",
) -> CgResult:
    """Turn a parsed CGMiner reply into a structured :class:`CgResult`.

    Exposed separately so backends (and tests) can reuse the STATUS-letter
    classification without going over a socket.
    """
    if reply is None:
        return CgResult(
            status=CgStatus.BAD_RESPONSE,
            message="no response from miner",
            command=command,
        )

    statuses = _iter_status_objects(reply)
    if not statuses:
        return CgResult(
            status=CgStatus.BAD_RESPONSE,
            message="reply did not contain a STATUS object",
            command=command,
            raw=reply,
        )

    # Collect every STATUS object's letter / code / message.
    letters: list[str] = []
    descriptions: list[str] = []
    error_letters: list[str] = []
    error_descriptions: list[str] = []
    error_code: int | None = None
    last_code: int | None = None
    for s in statuses:
        letter = str(s.get("STATUS", "")).strip().upper()
        if letter:
            letters.append(letter)
        msg = s.get("Msg")
        if msg:
            descriptions.append(str(msg))
        desc = s.get("Description")
        if desc and str(desc) not in descriptions:
            descriptions.append(str(desc))
        raw_code = s.get("Code")
        if isinstance(raw_code, int):
            last_code = raw_code
        elif isinstance(raw_code, str) and raw_code.lstrip("-").isdigit():
            last_code = int(raw_code)
        if letter in ("E", "F"):
            error_letters.append(letter)
            if msg:
                error_descriptions.append(str(msg))
            if desc and str(desc) not in error_descriptions:
                error_descriptions.append(str(desc))
            if last_code is not None:
                error_code = last_code

    joined_msg = " | ".join(descriptions)

    # Error wins if ANY status object reports E/F — that is how cgminer
    # signals a failed sub-command in a multi-status reply.
    if error_letters:
        error_msg = " | ".join(error_descriptions) or joined_msg
        err_status = _classify_error(error_code, error_msg)
        return CgResult(
            status=err_status,
            message=error_msg or "command rejected by miner",
            code=error_code,
            status_letter=error_letters[0],
            command=command,
            raw=reply,
            descriptions=descriptions,
        )

    # No error letter present.
    if letters and all(letter in ("S", "I", "W") for letter in letters):
        return CgResult(
            status=CgStatus.SUCCESS,
            message=joined_msg or "command accepted",
            code=last_code,
            status_letter=letters[0],
            command=command,
            raw=reply,
            descriptions=descriptions,
        )

    # Unknown / empty status letters — reply was malformed.
    return CgResult(
        status=CgStatus.BAD_RESPONSE,
        message=joined_msg or "unrecognised STATUS letter",
        code=last_code,
        status_letter=letters[0] if letters else None,
        command=command,
        raw=reply,
        descriptions=descriptions,
    )


async def cgminer_write(
    ip: str,
    command: str,
    parameter: str | None = None,
    port: int = API_PORT,
    timeout: float = 5.0,
) -> CgResult:
    """Send a privileged CGMiner write command and return a structured result.

    Uses the same JSON-over-TCP wire as :func:`cgminer_command`
    (``{"command": ..., "parameter": ...}``) but classifies the STATUS reply
    into success / permission-denied / api-error / transport-error so callers
    get the *why*, not a bare bool. Transport failures are reported as
    :attr:`CgStatus.TRANSPORT_ERROR` (never silently mapped to success).
    """
    msg: dict[str, str] = {"command": command}
    if parameter is not None:
        msg["parameter"] = parameter

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError) as exc:
        return CgResult(
            status=CgStatus.TRANSPORT_ERROR,
            message=f"could not connect to {ip}:{port}: {exc!r}",
            command=command,
        )

    try:
        writer.write(json.dumps(msg).encode())
        await writer.drain()

        data = b""
        try:
            while len(data) < MAX_RESPONSE_SIZE:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                data += chunk
        except asyncio.TimeoutError:
            # Some firmwares apply the write but never reply / hold the socket.
            # We cannot prove the command took effect, so this is a transport
            # error — never a success.
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return CgResult(
                status=CgStatus.TRANSPORT_ERROR,
                message="timed out waiting for STATUS reply",
                command=command,
            )

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except OSError as exc:
        try:
            writer.close()
        except Exception:
            pass
        return CgResult(
            status=CgStatus.TRANSPORT_ERROR,
            message=f"socket error during write: {exc!r}",
            command=command,
        )

    text = data.decode("utf-8", errors="replace").rstrip("\x00")
    if not text:
        return CgResult(
            status=CgStatus.TRANSPORT_ERROR,
            message="connection closed before any reply",
            command=command,
        )

    try:
        reply = json.loads(text)
    except json.JSONDecodeError:
        return CgResult(
            status=CgStatus.BAD_RESPONSE,
            message=f"non-JSON reply: {text[:200]!r}",
            command=command,
        )

    if not isinstance(reply, dict):
        return CgResult(
            status=CgStatus.BAD_RESPONSE,
            message="reply was not a JSON object",
            command=command,
        )

    return parse_status_reply(reply, command=command)


# --------------------------------------------------------------------------- #
# Standard CGMiner pool-management writes                                       #
# (BraiinsOS / LuxOS / stock-Bitmain all speak these)                          #
# --------------------------------------------------------------------------- #
async def add_pool(
    ip: str,
    url: str,
    worker: str,
    password: str,
    port: int = API_PORT,
    timeout: float = 5.0,
) -> CgResult:
    """``addpool|<url>,<worker>,<password>`` — append a pool to the pool list."""
    parameter = f"{url},{worker},{password}"
    return await cgminer_write(ip, "addpool", parameter, port=port, timeout=timeout)


async def switch_pool(
    ip: str, pool_id: int, port: int = API_PORT, timeout: float = 5.0
) -> CgResult:
    """``switchpool|<id>`` — make the given pool the active (top-priority) pool."""
    return await cgminer_write(ip, "switchpool", str(pool_id), port=port, timeout=timeout)


async def remove_pool(
    ip: str, pool_id: int, port: int = API_PORT, timeout: float = 5.0
) -> CgResult:
    """``removepool|<id>`` — delete a pool from the pool list."""
    return await cgminer_write(ip, "removepool", str(pool_id), port=port, timeout=timeout)


async def enable_pool(
    ip: str, pool_id: int, port: int = API_PORT, timeout: float = 5.0
) -> CgResult:
    """``enablepool|<id>`` — re-enable a previously disabled pool."""
    return await cgminer_write(ip, "enablepool", str(pool_id), port=port, timeout=timeout)


async def disable_pool(
    ip: str, pool_id: int, port: int = API_PORT, timeout: float = 5.0
) -> CgResult:
    """``disablepool|<id>`` — disable a pool without removing it."""
    return await cgminer_write(ip, "disablepool", str(pool_id), port=port, timeout=timeout)


async def restart(ip: str, port: int = API_PORT, timeout: float = 5.0) -> CgResult:
    """``restart`` — restart the mining process (cgminer/bmminer).

    Note: many firmwares drop the socket as part of restarting, which can
    surface as ``TRANSPORT_ERROR`` even when the restart succeeds. Callers
    that want a reboot of the *control board* should use the vendor reboot
    path, not this.
    """
    return await cgminer_write(ip, "restart", None, port=port, timeout=timeout)


# --------------------------------------------------------------------------- #
# Avalon / Canaan ascset writes                                                 #
# Wire format mirrors dcent-avalon-proto/src/ascset.rs:                         #
#   pipe form  : ascset|0,<cmd>[,<args>]                                        #
#   JSON form  : {"command":"ascset","parameter":"0,<cmd>[,<args>]"}            #
# CGMiner accepts ascset as a command whose pipe-tail is the `parameter`.       #
# --------------------------------------------------------------------------- #
def ascset_parameter(cmd: str, *args: str, board: int = 0) -> str:
    """Build the ``parameter`` string for an ascset command.

    Returns ``"<board>,<cmd>[,<arg1>,<arg2>...]"`` — i.e. the tail of the
    ``ascset|0,...`` pipe form, which is exactly what cgminer expects as the
    JSON ``parameter`` field. Mirrors ``AscsetCommand::encode()`` in
    ``dcent-avalon-proto`` (minus the leading ``ascset|`` token).
    """
    parts = [str(board), cmd, *[str(a) for a in args]]
    return ",".join(parts)


async def ascset(
    ip: str,
    cmd: str,
    *args: str,
    board: int = 0,
    port: int = API_PORT,
    timeout: float = 5.0,
) -> CgResult:
    """Send a parameterized ``ascset`` write to an Avalon/Canaan miner.

    Examples (mirroring ``ascset.rs``)::

        await ascset(
            ip, "setpool", username, web_password, url, worker, pool_password
        )  # ascset|0,setpool,<u>,<p>,<url>,<worker>,<poolpass>
        await ascset(ip, "reboot", "0")                     # ascset|0,reboot,0
        await ascset(ip, "led", "1-1")                      # ascset|0,led,1-1
        await ascset(ip, "workmode", "1")                   # ascset|0,workmode,1
        await ascset(ip, "hashpower", "0")                  # ascset|0,hashpower,0

    The reply is classified the same way as any other write: a
    ``Code=119`` ASC-set-OK STATUS is ``SUCCESS``; ``Code=120`` ASC-set-err
    is ``API_ERROR``; an access-denied (privileged-firmware) refusal is
    ``PERMISSION_DENIED``.
    """
    parameter = ascset_parameter(cmd, *args, board=board)
    return await cgminer_write(ip, "ascset", parameter, port=port, timeout=timeout)
