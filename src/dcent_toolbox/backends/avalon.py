# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canaan Avalon management over CGMiner, legacy web forms and SDK HTTPS.

This backend speaks the AvalonMiner CGMiner-API surface documented in
research/avalon/CANAAN_ECOSYSTEM_RE.md §1 and mirrors the
authoritative D-Central command vocabulary in
dcent-avalon-proto/src/ascset.rs (AscsetCommand).

Transport facts (CANAAN_ECOSYSTEM_RE.md §1 "API transport semantics"):

- TCP port 4028, short-lived connection (one command per connection),
  single-threaded — no concurrency on a single miner.
- Two wire encodings both accepted: PIPE form ``ascset|0,reboot,0\\n`` and
  JSON form ``{"command":"version","parameter":""}``. Reads reuse the existing
  read-only :mod:`dcent_toolbox.transport.cgminer_api` JSON path; writes send
  the raw pipe line because that is the form the Avalon manual + the Rust
  ``AscsetCommand.encode()`` reference both document.
- Replies are a CGMiner STATUS envelope. ``Code=119`` = ascset OK,
  ``Code=120`` = ascset error; connection refused/timeout = unreachable.

The Nano 3S Linux SDK serves read-only commands on port 4028 and uses a
token over HTTPS for management writes. Legacy ascset outcomes derive from
TCP reachability and the STATUS reply. State changes return an OpOutcome.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import struct
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Awaitable, Callable, Optional

from dcent_toolbox.backends import register_backend
from dcent_toolbox.backends.avalon_web import (
    AvalonWebResult,
    direct_credentials,
    is_sdk_nano3s_version,
    probe_luci,
    reboot_luci,
    sdk_post,
    sdk_upload_aup,
    send_raw_reboot,
    set_direct_pools,
    set_luci_led,
    set_luci_pools,
)
from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)
from dcent_toolbox.transport.cgminer_api import (
    cgminer_command,
    get_pools as api_get_pools,
    get_stats,
    get_summary,
    get_version,
    read_cgminer_response,
)

AVALON_API_PORT = 4028

# ---------------------------------------------------------------------------
# Structured per-op outcome vocabulary.
#
# Mirrors the established repo precedent of a small fixed status vocabulary
# (cf. bitaxe.py's OTAWWW_* proof-ladder constants). A bare bool from a write
# "hides why"; OpOutcome surfaces it. The status strings are exactly the five
# the W7/W8 task names so every vendor backend can converge on them.
# ---------------------------------------------------------------------------
OP_SUCCESS = "success"
OP_AUTH_DENIED = "auth-denied"
OP_API_NOT_ALLOWED = "api-not-allowed"
OP_UNREACHABLE = "unreachable"
OP_UNSUPPORTED = "unsupported"

OP_STATUSES = (
    OP_SUCCESS,
    OP_AUTH_DENIED,
    OP_API_NOT_ALLOWED,
    OP_UNREACHABLE,
    OP_UNSUPPORTED,
)


@dataclass(frozen=True)
class OpOutcome:
    """Structured result of a single state-changing miner operation.

    ``status`` is one of :data:`OP_STATUSES`. ``device_contact`` records
    whether the miner was actually reached (so a caller can tell an
    ``unreachable`` from a refused write). ``raw`` carries the parsed STATUS
    envelope (or any vendor reply) for diagnostics.
    """

    status: str
    message: str = ""
    op: str = ""
    vendor: str = "canaan"
    device_contact: bool = False
    raw: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.status == OP_SUCCESS

    def __bool__(self) -> bool:
        # So existing bool-consuming Protocol call sites (set_pools/reboot/
        # set_config) keep working without a regression: truthy iff success.
        return self.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "message": self.message,
            "op": self.op,
            "vendor": self.vendor,
            "device_contact": self.device_contact,
        }


# CGMiner STATUS codes relevant to ascset (CANAAN_ECOSYSTEM_RE.md §1
# "Status codes" / fms-core CGMinerStatusCode):
ASCSET_INFO_CODE = 118  # ASC set info
ASCSET_OK_CODE = 119  # ASC set OK
ASCSET_ERR_CODE = 120  # Ascset error
INVALID_JSON_CODE = 23


def _extract_status(reply: dict[str, Any] | None) -> dict[str, Any] | None:
    """Pull the first STATUS object out of a CGMiner reply, if present."""
    if not isinstance(reply, dict):
        return None
    status = reply.get("STATUS")
    if isinstance(status, list) and status:
        first = status[0]
        return first if isinstance(first, dict) else None
    if isinstance(status, dict):
        return status
    return None


def _outcome_from_reply(
    op: str,
    reply: dict[str, Any] | None,
    *,
    contacted: bool,
) -> OpOutcome:
    """Map a parsed ascset reply (or ``None``) to a structured outcome."""
    if reply is None:
        # We never got a usable reply. If we never even opened the socket the
        # caller passes contacted=False -> unreachable; otherwise the miner
        # answered with something unparseable.
        if not contacted:
            return OpOutcome(
                status=OP_UNREACHABLE,
                message="No CGMiner reply on port 4028 (connection failed/timeout).",
                op=op,
                device_contact=False,
            )
        return OpOutcome(
            status=OP_API_NOT_ALLOWED,
            message="Miner reachable but returned no parseable STATUS envelope.",
            op=op,
            device_contact=True,
        )

    status = _extract_status(reply)
    if status is None:
        return OpOutcome(
            status=OP_API_NOT_ALLOWED,
            message="Reply had no STATUS envelope.",
            op=op,
            device_contact=True,
            raw=reply,
        )

    code = status.get("Code")
    try:
        code = int(code) if code is not None else None
    except (TypeError, ValueError):
        code = None
    msg = str(status.get("Msg", status.get("Description", "")))
    letter = str(status.get("STATUS", "")).upper()

    if code in (ASCSET_OK_CODE, ASCSET_INFO_CODE):
        return OpOutcome(
            status=OP_SUCCESS,
            message=msg or "ascset accepted",
            op=op,
            device_contact=True,
            raw=reply,
        )
    if code == ASCSET_ERR_CODE:
        return OpOutcome(
            status=OP_API_NOT_ALLOWED,
            message=msg or "ascset error (Code=120)",
            op=op,
            device_contact=True,
            raw=reply,
        )
    if code == INVALID_JSON_CODE:
        return OpOutcome(
            status=OP_UNSUPPORTED,
            message=msg or "Miner rejected request as invalid (Code=23).",
            op=op,
            device_contact=True,
            raw=reply,
        )

    # Fall back on the S/I/W/E/F status letter when there's no recognised code.
    if letter in ("S", "I"):
        return OpOutcome(
            status=OP_SUCCESS,
            message=msg or "accepted",
            op=op,
            device_contact=True,
            raw=reply,
        )
    return OpOutcome(
        status=OP_API_NOT_ALLOWED,
        message=msg or f"Unexpected STATUS (letter={letter!r}, code={code}).",
        op=op,
        device_contact=True,
        raw=reply,
    )


def _outcome_from_web(op: str, result: AvalonWebResult) -> OpOutcome:
    """Map the clean-room web transport result into backend vocabulary."""

    if result.ok:
        status = OP_SUCCESS
    elif result.auth_denied:
        status = OP_AUTH_DENIED
    elif result.contacted:
        status = OP_API_NOT_ALLOWED
    else:
        status = OP_UNREACHABLE
    message = result.message
    if result.warnings:
        message += "; warnings: " + " | ".join(result.warnings)
    return OpOutcome(
        status=status,
        message=message,
        op=op,
        device_contact=result.contacted,
    )


async def _send_ascset_pipe(
    ip: str,
    line: str,
    *,
    port: int = AVALON_API_PORT,
    timeout: float = 10.0,
) -> tuple[bool, dict[str, Any] | None]:
    """Send a raw ``ascset|0,...`` pipe line and parse the STATUS reply.

    Returns ``(contacted, parsed_reply)``. ``contacted`` is True once the TCP
    connection opened (so the caller can distinguish unreachable from a
    refused/garbled write). The pipe form is documented in
    CANAAN_ECOSYSTEM_RE.md §1 and matches the Rust ``AscsetCommand.encode()``
    output exactly.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError):
        return (False, None)

    try:
        payload = line if line.endswith("\n") else line + "\n"
        writer.write(payload.encode())
        await writer.drain()

        # Shared bounded read loop (default cap == MAX_RESPONSE_SIZE, the same
        # 1_048_576 the inline loop used). An OSError from the socket still
        # propagates to the outer `except OSError` below, unchanged.
        data = await read_cgminer_response(reader, timeout=timeout)

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        text = data.decode("utf-8", errors="replace").rstrip("\x00").strip()
        if not text:
            return (True, None)
        # Avalon replies JSON when the request is JSON; ascset pipe requests
        # usually return the plain STATUS=...| envelope. Parse JSON if we can,
        # else convert the plain envelope into the same shape.
        try:
            return (True, json.loads(text))
        except json.JSONDecodeError:
            return (True, _parse_plain_status_envelope(text))
    except OSError:
        try:
            writer.close()
        except Exception:
            pass
        return (True, None)


def _parse_plain_status_envelope(text: str) -> dict[str, Any] | None:
    """Convert a plain ``STATUS=S,When=..,Code=119,Msg=..|<payload>`` reply
    into the JSON-shaped ``{"STATUS": [{...}]}`` dict the rest of the code
    expects. Returns ``None`` if there's no recognisable STATUS section."""
    head = text.split("|", 1)[0]
    if "STATUS=" not in head and not head.startswith("STATUS"):
        return None
    fields: dict[str, Any] = {}
    for part in head.split(","):
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        fields[key.strip()] = value.strip()
    if not fields:
        return None
    return {"STATUS": [fields]}


# ascset|0,... encoders — mirror dcent-avalon-proto/src/ascset.rs.
def encode_reboot() -> str:
    return "ascset|0,reboot,0"


def encode_led(on: bool) -> str:
    return f"ascset|0,led,1-{1 if on else 0}"


def encode_workmode(mode: int) -> str:
    return f"ascset|0,workmode,{int(mode)}"


def encode_worklevel(level: int) -> str:
    return f"ascset|0,worklevel,{int(level)}"


def encode_setpool(
    username: str,
    web_password: str,
    url: str,
    worker: str,
    pool_password: str,
) -> str:
    """Encode Canaan's five-field authenticated ``setpool`` command."""

    return f"ascset|0,setpool,{username},{web_password},{url},{worker},{pool_password}"


def encode_hashpower(value: int) -> str:
    return f"ascset|0,hashpower,{int(value)}"


# ===========================================================================
# AvalonMiner MM3 firmware upgrade (OTA) — `ascset|0,upgrade,<hex>`
#
# Desk port of HashSource `fmsc/cgminerapi.py::_prepare_upgrade_param`
# (Apache-2.0 fms-core) + the transfer loop in `fmsc/aioupgrade.py`. The Rust
# frame codec (the single authoritative encoder) lives in
# dcent-avalon-proto/src/ascset.rs (UpgradeFrame); this mirrors
# it byte-for-byte so the toolbox can drive the flow without the daemon.
#
# LIVE FLASHING IS OPERATOR-GATED. Nothing in this module contacts a miner
# unless a caller both passes ``confirm=True`` AND supplies a real ``send``
# transport; the default surface is plan-only / desk-validated.
#
# Wire layout (little-endian) — validated byte-for-byte against the HashSource
# ``Canaan_Peek`` captures (``Avalon-Upgrade-Wireshark.pcapng`` 608 frames,
# ``fms_send_upgrade_file.pcapng`` 825 frames):
#   byte0 = (endian_flag<<7)|api_ver ; header_len=30 ; cmd_id(2) ; sub_cmd=0 ;
#   reserved1(3)=0 ; uid(4) ; version[8] (version[:8].zfill(8), latin1) ;
#   file_size(4) ; offset(4) ; payload_len(2) ; reserved2(2)=0 ; payload
# ===========================================================================

UPGRADE_PAGE_LEN = 888  # fms-core default page size (transport policy, not a wire max)
UPGRADE_HEADER_LEN_FIELD = 30  # value of the on-wire header_len byte
UPGRADE_HEADER_SIZE = 32  # real header bytes before payload
UPGRADE_VERSION_LEN = 8
UPGRADE_MAX_PAYLOAD = 0xFFFF  # payload_len is a 2-byte field
_AUP_MAGIC = b"AUP format"
_AUP_V0_HEADER_LEN = 92  # fms-core fallback when the AUP header isn't legal


class UpgradeErrCode(IntEnum):
    """MM3 upgrade failure reasons (fms-core ``cgminerapi.py`` L55-64)."""

    UPGRADE_ERR_APIVER = 1
    UPGRADE_ERR_HEADER = 2
    UPGRADE_ERR_FILESIZE = 3
    UPGRADE_ERR_OFFSET = 4
    UPGRADE_ERR_PAYLOAD = 5
    UPGRADE_ERR_MALLOC = 6
    UPGRADE_ERR_HARDWARE = 7
    UPGRADE_ERR_AUP = 8
    UPGRADE_ERR_UNKNOWN = 0xFF


# Human-readable reasons (mirrors fms-core ``upgrade_result_display``).
_UPGRADE_ERR_MESSAGES = {
    UpgradeErrCode.UPGRADE_ERR_APIVER: "API version mismatch",
    UpgradeErrCode.UPGRADE_ERR_HEADER: "invalid upgrade header",
    UpgradeErrCode.UPGRADE_ERR_FILESIZE: "file size mismatch",
    UpgradeErrCode.UPGRADE_ERR_OFFSET: "unexpected offset (resync required)",
    UpgradeErrCode.UPGRADE_ERR_PAYLOAD: "payload error",
    UpgradeErrCode.UPGRADE_ERR_MALLOC: "miner out of memory",
    UpgradeErrCode.UPGRADE_ERR_HARDWARE: "hardware type mismatch",
    UpgradeErrCode.UPGRADE_ERR_AUP: "AUP format error",
    UpgradeErrCode.UPGRADE_ERR_UNKNOWN: "unknown upgrade error",
}

# Response parsers. fms-core ``aioupgrade.py`` L31-35 uses `.match` with a
# `.*\s+Err` prefix; we use `.search` for `Err<NN>:` so a bare-prefixed message
# (`Err04: ...`, as seen verbatim in the Canaan_Peek captures) still matches.
_UPGRADE_ERR_RE = re.compile(r"Err(\d+):")
# e.g. "Err04: offset (28f14) is not expected (0)" — values are HEX.
_UPGRADE_OFFSET_ERR_RE = re.compile(
    r"Err(\d+):\s*offset\s*\(([0-9a-zA-Z]+)\)\s+is\s+not\s+expected\s*\(([0-9a-zA-Z]+)\)"
)


def _encode_upgrade_version(version: str) -> bytes:
    """8-byte version field: ``version[:8].zfill(8).encode('latin1')`` — exactly
    fms-core. Avalon versions are ASCII so this is byte-identical for real inputs."""
    return version[:UPGRADE_VERSION_LEN].zfill(UPGRADE_VERSION_LEN).encode("latin1")


def build_upgrade_frame(
    *,
    api_ver: int,
    cmd_id: int,
    uid: int,
    version: str,
    file_size: int,
    offset: int,
    payload: bytes,
    endian_flag: int = 0,
) -> bytes:
    """Build one raw little-endian upgrade frame (32-byte header + payload).

    Mirrors ``UpgradeFrame::build`` in ``ascset.rs`` byte-for-byte.
    """
    if not 0 <= api_ver <= 0x7F:
        raise ValueError(f"api_ver {api_ver} out of range (0..127)")
    if len(payload) > UPGRADE_MAX_PAYLOAD:
        raise ValueError(
            f"payload {len(payload)} bytes exceeds one page (max {UPGRADE_MAX_PAYLOAD})"
        )
    frame = bytearray()
    frame.append(((endian_flag & 1) << 7) | (api_ver & 0x7F))  # byte0
    frame.append(UPGRADE_HEADER_LEN_FIELD)  # header_len = 30
    frame += struct.pack("<H", cmd_id & 0xFFFF)  # cmd_id (2)
    frame.append(0)  # sub_cmd
    frame += b"\x00\x00\x00"  # reserved1 (3)
    frame += struct.pack("<I", uid & 0xFFFFFFFF)  # uid (4)
    frame += _encode_upgrade_version(version)  # version (8)
    frame += struct.pack("<I", file_size & 0xFFFFFFFF)  # file_size (4)
    frame += struct.pack("<I", offset & 0xFFFFFFFF)  # offset (4)
    frame += struct.pack("<H", len(payload))  # payload_len (2)
    frame += b"\x00\x00"  # reserved2 (2)
    assert len(frame) == UPGRADE_HEADER_SIZE, len(frame)
    frame += bytes(payload)
    return bytes(frame)


def encode_upgrade(**kwargs: Any) -> str:
    """Full ``ascset|0,upgrade,<hex>`` line (lowercase hex, no newline)."""
    return "ascset|0,upgrade," + build_upgrade_frame(**kwargs).hex()


def aup_header_total_len(payload: bytes) -> int:
    """Length of the AUP header at the front of ``payload``, or the fms-core
    fallback (92) when the buffer isn't a legal AUP image.

    Mirrors ``AUPHeaderInfo.total_len`` (fms-core ``aupfile.py``): magic(16) +
    fmt_ver(4) then v0=92 / v1=224 / v2=100+32*(hw+sw)+4.
    """
    if len(payload) < 20:
        return _AUP_V0_HEADER_LEN
    magic = payload[:16]
    if magic.rstrip(b"\x00").strip() != _AUP_MAGIC:
        return _AUP_V0_HEADER_LEN
    fmt_ver = struct.unpack_from("<I", payload, 16)[0]
    if fmt_ver == 0:
        return 92
    if fmt_ver == 1:
        return 224
    if fmt_ver == 2:
        if len(payload) < 100:
            return _AUP_V0_HEADER_LEN
        hw_count = struct.unpack_from("<I", payload, 92)[0]
        sw_count = struct.unpack_from("<I", payload, 96)[0]
        return 100 + 32 * (hw_count + sw_count) + 4
    return _AUP_V0_HEADER_LEN


def strip_aup_header_for_api(payload: bytes, api_ver: int) -> bytes:
    """``UPAPI<2`` → strip the AUP header and stream the raw payload; else keep
    the (compatible) header. fms-core ``aioupgrade.py`` L139-142.

    NOTE: the fms-core ``UPAPI>=2`` branch can *regenerate* a cross-version AUP
    header for the special MM3v1_X3 (Avalon 1066) firmware-date boundary. That
    1066-only remux is out of scope for this desk port (the common path keeps the
    payload unchanged); the full v0/v1/v2 header codec is campaign item W1-A in
    ``dcent-avalon-proto/src/aup.rs``.
    """
    if api_ver < 2:
        return payload[aup_header_total_len(payload) :]
    return payload


def decode_upgrade_err(msg: str | None) -> Optional[UpgradeErrCode]:
    """Decode ``Err<NN>:`` from a STATUS Msg into an :class:`UpgradeErrCode`."""
    m = _UPGRADE_ERR_RE.search(msg or "")
    if not m:
        return None
    try:
        return UpgradeErrCode(int(m.group(1)))
    except ValueError:
        return UpgradeErrCode.UPGRADE_ERR_UNKNOWN


def upgrade_err_message(code: UpgradeErrCode | None) -> str:
    if code is None:
        return ""
    return _UPGRADE_ERR_MESSAGES.get(code, f"upgrade error {int(code)}")


def resolve_offset_resync(msg: str | None) -> Optional[tuple[int, bool]]:
    """Parse an ``Err04: offset (X) is not expected (Y)`` message.

    Returns ``(reset_offset, rotate_uid)`` where ``reset_offset`` is the offset
    the miner *expects next* (the second parenthesised value) and ``rotate_uid``
    is True when that is 0 (a fresh session — fms-core rotates the uid on offset
    reset to 0). Returns ``None`` when the message isn't an offset-resync error.

    The parenthesised values are HEX on the wire (e.g. ``28f14`` in the
    ``Canaan_Peek`` captures = 0x28f14 = 167700 = 129*1300). fms-core parses them
    base-10 via ``str2int`` and reads the *first* group, which mis-handles hex and
    resets to the rejected offset rather than the expected one; we parse base-16
    and reset to the expected offset (group 3) — the correct, documented behavior.
    """
    m = _UPGRADE_OFFSET_ERR_RE.search(msg or "")
    if not m:
        return None
    try:
        expected = int(m.group(3), 16)
    except ValueError:
        expected = 0
    return (expected, expected == 0)


@dataclass(frozen=True)
class UpgradeSendResult:
    """Result of sending one upgrade page (injected transport → loop)."""

    ok: bool
    err_code: Optional[UpgradeErrCode] = None
    status_msg: str = ""
    contacted: bool = True


@dataclass(frozen=True)
class UpgradeTransferOutcome:
    """Terminal result of a full (desk or live) MM3 transfer."""

    ok: bool
    pages_sent: int
    final_offset: int
    err_code: Optional[UpgradeErrCode] = None
    message: str = ""
    resyncs: int = 0


UpgradeSender = Callable[[str, int, int], Awaitable[UpgradeSendResult]]


async def run_upgrade_transfer(
    send: UpgradeSender,
    payload: bytes,
    version: str,
    *,
    api_ver: int,
    page_len: int = UPGRADE_PAGE_LEN,
    uid: int | None = None,
    uid_factory: Callable[[], int] | None = None,
    cmd_id_start: int = 1,
    max_pages: int = 1_000_000,
) -> UpgradeTransferOutcome:
    """MM3 firmware-transfer loop (fms-core ``aioupgrade.py`` L156-228).

    ``send(line, offset, payload_len) -> UpgradeSendResult`` is INJECTED so this
    is fully unit-testable offline — the live path passes a socket-backed sender,
    tests pass a fake one (including simulated ``Err04`` resync). Honors the
    offset-resync (reset offset, rotate uid on reset-to-0) and returns a decoded
    :class:`UpgradeErrCode` on any other error.
    """
    if uid is None:
        uid = int(time.time())
    if uid_factory is None:
        uid_factory = lambda: int(time.time())  # noqa: E731
    file_size = len(payload)
    offset = 0
    cmd_id = cmd_id_start & 0xFFFF
    pages_sent = 0
    resyncs = 0
    while offset < file_size:
        end = min(offset + page_len, file_size)
        part = payload[offset:end]
        line = encode_upgrade(
            api_ver=api_ver,
            cmd_id=cmd_id,
            uid=uid,
            version=version,
            file_size=file_size,
            offset=offset,
            payload=part,
        )
        res = await send(line, offset, len(part))
        pages_sent += 1
        cmd_id = (cmd_id + 1) & 0xFFFF
        if res.ok:
            offset = end
        elif res.err_code == UpgradeErrCode.UPGRADE_ERR_OFFSET:
            resyncs += 1
            resync = resolve_offset_resync(res.status_msg)
            reset_to, rotate = resync if resync is not None else (0, True)
            # The resync target is MINER-SUPPLIED (parsed from the Err04 status
            # message). A value past EOF would make `while offset < file_size`
            # exit and falsely report ok=True on an INCOMPLETE flash — a phantom
            # "transfer complete" on a destructive OTA. Fail closed instead.
            if reset_to > file_size:
                return UpgradeTransferOutcome(
                    ok=False,
                    pages_sent=pages_sent,
                    final_offset=offset,
                    err_code=UpgradeErrCode.UPGRADE_ERR_OFFSET,
                    message=(
                        f"miner requested resync offset {reset_to} beyond file "
                        f"size {file_size} — aborting to avoid a false-complete flash"
                    ),
                    resyncs=resyncs,
                )
            offset = reset_to
            if rotate:
                uid = uid_factory()
        elif res.err_code is not None:
            return UpgradeTransferOutcome(
                ok=False,
                pages_sent=pages_sent,
                final_offset=offset,
                err_code=res.err_code,
                message=upgrade_err_message(res.err_code),
                resyncs=resyncs,
            )
        else:
            # Unparseable / transport failure — bail rather than spin offline.
            return UpgradeTransferOutcome(
                ok=False,
                pages_sent=pages_sent,
                final_offset=offset,
                err_code=None,
                message=res.status_msg or "upgrade page send failed",
                resyncs=resyncs,
            )
        if pages_sent > max_pages:
            return UpgradeTransferOutcome(
                ok=False,
                pages_sent=pages_sent,
                final_offset=offset,
                err_code=None,
                message="exceeded max pages (offset resync loop?)",
                resyncs=resyncs,
            )
    return UpgradeTransferOutcome(
        ok=True,
        pages_sent=pages_sent,
        final_offset=offset,
        err_code=None,
        message="all pages accepted",
        resyncs=resyncs,
    )


def plan_upgrade_frames(
    payload: bytes,
    *,
    api_ver: int,
    version: str,
    uid: int,
    page_len: int = UPGRADE_PAGE_LEN,
    cmd_id_start: int = 1,
) -> list[dict[str, Any]]:
    """Desk-only: enumerate the ascset lines a transfer would send, no network.

    Returns one dict per page: ``{offset, payload_len, cmd_id, line}``.
    """
    file_size = len(payload)
    frames: list[dict[str, Any]] = []
    offset = 0
    cmd_id = cmd_id_start & 0xFFFF
    while offset < file_size:
        end = min(offset + page_len, file_size)
        part = payload[offset:end]
        frames.append(
            {
                "offset": offset,
                "payload_len": len(part),
                "cmd_id": cmd_id,
                "line": encode_upgrade(
                    api_ver=api_ver,
                    cmd_id=cmd_id,
                    uid=uid,
                    version=version,
                    file_size=file_size,
                    offset=offset,
                    payload=part,
                ),
            }
        )
        offset = end
        cmd_id = (cmd_id + 1) & 0xFFFF
    return frames


@dataclass(frozen=True)
class AvalonVersionInfo:
    """Upgrade-relevant fields pulled from the CGMiner VERSION reply.

    ``upapi`` feeds the ``UPAPI<2`` header-strip decision; ``hwtype``/``swtype``
    feed the AUP compatibility gate (campaign W1-A)."""

    hwtype: str = ""
    swtype: str = ""
    dna: str = ""
    upapi: int = 1
    version: str = ""
    prod: str = ""


def parse_avalon_version_fields(version_obj: dict[str, Any] | None) -> AvalonVersionInfo:
    """Extract HWTYPE / SWTYPE / DNA / UPAPI from a VERSION object.

    Mirrors fms-core ``mm3_hardware_type`` / ``mm3_software_type`` / ``mm3_dna`` /
    ``mm3_upgrade_api_version`` (which defaults UPAPI to 1 when absent)."""
    if not isinstance(version_obj, dict):
        return AvalonVersionInfo()
    upapi_raw = version_obj.get("UPAPI")
    try:
        upapi = int(upapi_raw) if upapi_raw is not None else 1
    except (TypeError, ValueError):
        upapi = 1
    return AvalonVersionInfo(
        hwtype=str(version_obj.get("HWTYPE", "")).strip(),
        swtype=str(version_obj.get("SWTYPE", "")).strip(),
        dna=str(version_obj.get("DNA", "")).strip(),
        upapi=upapi,
        version=str(
            version_obj.get("FWVERSION") or version_obj.get("VERSION")
            or version_obj.get("VERION") or version_obj.get("CGVERSION")
            or version_obj.get("LVERSION") or ""
        ).strip(),
        prod=str(version_obj.get("PROD", "")).strip(),
    )


@register_backend(
    FirmwareType.STOCK_CANAAN,
    backend_id="canaan",
    transports=("cgminer-rpc", "http-form", "luci", "https-sdk"),
    capabilities=(
        "detect",
        "inventory",
        "monitoring",
        "pools-read",
        "pools-rw",
        "config-read",
        "config-rw",
        "reboot",
    ),
)
class AvalonBackend:
    """Backend for Canaan AvalonMiner stock firmware.

    Reads use the JSON CGMiner verbs (``version``/``summary``/``stats``/
    ``pools``/``devs``). Current direct stock configuration uses
    ``/cgconf.cgi`` plus a raw CGMiner reboot; older OpenWrt generations use
    the recovered LuCI CBI forms. API-only units retain an explicit legacy
    ``ascset setpool`` fallback. Every write returns a structured
    :class:`OpOutcome`. The CLI write layer gates mutation with
    ``--yes``/proof-ladder; this backend reports the *why*.
    """

    vendor = "canaan"

    @staticmethod
    def _uses_sdk(miner: Miner) -> bool:
        return getattr(miner, "avalon_management_backend", None) == "sdk-nano3s"

    async def _sdk_write(
        self, miner: Miner, op: str, path: str, fields: dict[str, str], *, form: bool = False,
    ) -> OpOutcome:
        credentials = miner.http_credentials
        if credentials is None and miner.owner_password:
            credentials = ("admin", miner.owner_password)
        return _outcome_from_web(op, await sdk_post(
            miner.ip, path, credentials, fields, form=form,
        ))

    # -- reads --------------------------------------------------------------

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.CANAAN

        version = await get_version(miner.ip, port=AVALON_API_PORT)
        v = self._first(version, "VERSION")
        if isinstance(v, dict):
            # PROD looks like "AvalonMiner 1066" — use it for the model.
            prod = v.get("PROD", "")
            model = v.get("MODEL", "")
            miner.model = (str(prod) or str(model) or miner.model).strip()
            mac = str(v.get("MAC", "")).strip()
            if mac:
                miner.mac = mac
            # Capture the upgrade-relevant identity fields (HWTYPE/SWTYPE/DNA/
            # UPAPI). These drive the OTA header-strip decision + the AUP
            # compatibility gate. Stashed as dynamic attrs (non-breaking; the
            # shared Miner dataclass has no slots) and surfaced structurally via
            # get_upgrade_info().
            info = parse_avalon_version_fields(v)
            miner.firmware_version = info.version or info.swtype
            miner.avalon_hwtype = info.hwtype
            miner.avalon_swtype = info.swtype
            miner.avalon_dna = info.dna
            miner.avalon_upapi = info.upapi
            if is_sdk_nano3s_version(v):
                miner.avalon_management_backend = "sdk-nano3s"
            elif self._uses_sdk(miner):
                miner.avalon_management_backend = ""
        if miner.has_http and not self._uses_sdk(miner):
            # Read-only management-surface classification.  HiveON carries two
            # independent Avalon drivers; retaining the result prevents a
            # later write from guessing between incompatible form contracts.
            miner.avalon_management_backend = "luci" if await probe_luci(miner.ip) else "direct"
        return miner

    async def get_upgrade_info(self, miner: Miner) -> AvalonVersionInfo:
        """Read HWTYPE / SWTYPE / DNA / UPAPI from the CGMiner VERSION reply.

        Feeds the OTA ``UPAPI<2`` header-strip and the AUP hw/sw compatibility
        gate. Read-only; never writes."""
        version = await get_version(miner.ip, port=AVALON_API_PORT)
        return parse_avalon_version_fields(self._first(version, "VERSION"))

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        summary = await get_summary(miner.ip, port=AVALON_API_PORT)
        s = self._first(summary, "SUMMARY")
        if isinstance(s, dict):
            # Avalon summary reports MHS averages — convert to GH/s.
            mhs = self._num(s, "MHS av", self._num(s, "MHS 5s", 0.0))
            ghs5 = self._num(s, "GHS 5s", 0.0)
            status.hashrate_ghs = ghs5 if ghs5 else mhs / 1000.0
            status.accepted = int(self._num(s, "Accepted", 0))
            status.rejected = int(self._num(s, "Rejected", 0))
            status.hw_errors = int(self._num(s, "Hardware Errors", 0))
            status.uptime = int(self._num(s, "Elapsed", 0))

        stats = None
        if miner.model.strip().casefold() in {"avalon q", "avalon mini3", "avalon mini 3"}:
            # Canaan documents estats as the Q and Mini 3 device telemetry verb.
            stats = await cgminer_command(miner.ip, "estats", port=AVALON_API_PORT)
        if not isinstance(stats, dict) or not stats.get("STATS"):
            stats = await get_stats(miner.ip, port=AVALON_API_PORT)
        self._fill_stats_telemetry(stats, status)
        return status

    def _fill_stats_telemetry(self, stats: dict | None, status: MinerStatus) -> None:
        """Extract temps / fans / power / per-board from the STATS payload.

        Avalon packs per-MM telemetry into a bracketed string in the STATS
        object's ``MM ID0``/``MM ID1`` keys, e.g.
        ``... TMax[78] Temp[42] Fan1[3120] Fan2[3180] ...``. We pull the
        common scalars defensively (any missing field is just skipped).
        """
        if not isinstance(stats, dict):
            return
        stat_list = stats.get("STATS")
        if isinstance(stat_list, dict):
            stat_list = [stat_list]
        if not isinstance(stat_list, list):
            return

        boards: list[dict[str, Any]] = []
        for entry in stat_list:
            if not isinstance(entry, dict):
                continue
            summary = entry.get("MMID0Summary")
            if isinstance(summary, dict) and self._fill_sdk_telemetry(summary, status):
                return
            for key, value in entry.items():
                if not (isinstance(key, str) and key.startswith("MM ID")):
                    continue
                if not isinstance(value, str):
                    continue
                bracketed = self._parse_bracketed(value)
                tmax = self._bracket_number(bracketed, "TMax")
                if tmax is not None and tmax > -273:
                    status.temps.append(tmax)
                for fan_key in ("Fan1", "Fan2", "Fan3", "Fan4"):
                    fan = self._bracket_number(bracketed, fan_key)
                    if fan is not None and fan >= 1:
                        status.fan_speeds.append(int(fan))
                # PS[err v_ctrl v_hash i_out p_out ...] reports PSU output power.
                power = self._bracket_number(bracketed, "PS", index=4)
                if power is not None and power >= 0:
                    status.power_w = power
                mghs = self._bracket_number(bracketed, "MGHS")
                board = {"id": key.removesuffix(":Summary")}
                if mghs is not None and mghs >= 0:
                    board["hashrate_ghs"] = mghs
                if tmax is not None and tmax > -273:
                    board["temp"] = tmax
                boards.append(board)

        if boards:
            # Stored on the status object so callers that inspect per-board
            # data see it; Miner.boards is populated by the caller from get_info.
            status.boards = boards

    @staticmethod
    def _bracket_number(fields: dict[str, list[str]], key: str, index: int = 0) -> float | None:
        values = fields.get(key)
        if values is None or index >= len(values):
            return None
        try:
            value = float(values[index])
        except ValueError:
            return None
        return value if math.isfinite(value) else None

    @staticmethod
    def _fill_sdk_telemetry(summary: dict[str, Any], status: MinerStatus) -> bool:
        """Read Canaan SDK's nested Sysinfo/Hashinfo response."""
        sysinfo = summary.get("Sysinfo")
        hashinfo = summary.get("Hashinfo")
        if not isinstance(sysinfo, dict) or not isinstance(hashinfo, dict):
            return False

        def number(value: Any) -> float | None:
            if type(value) not in (int, float):
                return None
            try:
                normalized = float(value)
            except OverflowError:
                return None
            return normalized if math.isfinite(normalized) else None

        def sensor_temp(value: Any) -> float | None:
            temp = number(value)
            # The SDK reports -273 when ASIC temperature is unavailable.
            return temp if temp is not None and temp > -273 else None

        temp = sensor_temp(hashinfo.get("TMax"))
        if temp is not None:
            status.temps.append(temp)
        for key in ("Fan1", "Fan2", "Fan3", "Fan4"):
            fan = number(sysinfo.get(key))
            if fan is not None and fan > 0:
                status.fan_speeds.append(int(fan))
        ps = sysinfo.get("PS")
        if isinstance(ps, list) and len(ps) >= 5:
            power = number(ps[4])
            if power is not None and power >= 0:
                status.power_w = power
        rates = hashinfo.get("MGHS")
        temps = hashinfo.get("MTmax")
        hb_info = summary.get("HBinfo")
        boards = []
        if isinstance(hb_info, dict):
            for index in range(4):
                key = f"HB_{index}_Info"
                if key not in hb_info:
                    continue
                board = {"id": key}
                if isinstance(rates, list) and index < len(rates):
                    rate = number(rates[index])
                    if rate is not None and rate >= 0:
                        board["hashrate_ghs"] = rate
                if isinstance(temps, list) and index < len(temps):
                    board_temp = sensor_temp(temps[index])
                    if board_temp is not None:
                        board["temp"] = board_temp
                boards.append(board)
        if boards:
            status.boards = boards
        return True

    @staticmethod
    def _parse_bracketed(text: str) -> dict[str, list[str]]:
        """Parse Avalon's ``KEY[a b c] KEY2[d]`` bracket format into a dict of
        whitespace-split token lists."""
        out: dict[str, list[str]] = {}
        i = 0
        n = len(text)
        while i < n:
            # Find the next "name["
            open_idx = text.find("[", i)
            if open_idx == -1:
                break
            close_idx = text.find("]", open_idx)
            if close_idx == -1:
                break
            # The key is the run of non-space chars immediately before "[".
            key_start = open_idx
            while key_start > i and not text[key_start - 1].isspace():
                key_start -= 1
            key = text[key_start:open_idx].strip()
            body = text[open_idx + 1 : close_idx].strip()
            if key:
                out[key] = body.split() if body else []
            i = close_idx + 1
        return out

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await api_get_pools(miner.ip, port=AVALON_API_PORT)
        if not data:
            return []
        pool_list = data.get("POOLS", [])
        if isinstance(pool_list, dict):
            pool_list = [pool_list]
        return [
            PoolConfig(
                url=str(p.get("URL", "")),
                worker=str(p.get("User", "")),
                password=str(p.get("Pass", "")),
            )
            for p in pool_list
            if isinstance(p, dict)
        ]

    async def get_logs(self, miner: Miner) -> str:
        # Avalon stock has no CGMiner-API log dump and no default SSH — be
        # honest rather than returning a misleading empty success.
        raise NotImplementedError(
            "AvalonMiner stock firmware does not expose logs over the CGMiner "
            "API (port 4028). Logs require LuCI/SSH which stock does not enable."
        )

    async def get_config(self, miner: Miner, key: str) -> str | None:
        """Read a small set of CGMiner-API-derivable config values.

        Only keys backed by a real read verb are answerable; anything else
        returns ``None`` (unknown), never a fabricated value.
        """
        normalized = key.lower().strip()
        if normalized in ("workmode", "work_mode", "mode"):
            if self._uses_sdk(miner):
                reply = await cgminer_command(miner.ip, "ascset", "0,workmode,get")
                status = _extract_status(reply)
                if status and status.get("Code") == ASCSET_INFO_CODE:
                    match = re.fullmatch(
                        r"ASC 0 set info: workmode ([0-2])", str(status.get("Msg", "")),
                    )
                    return match.group(1) if match else None
                return None
            _, reply = await _send_ascset_pipe(
                miner.ip,
                "ascset|0,workmode,255",
            )
            status = _extract_status(reply) if reply else None
            if status:
                # Reply Msg often carries "workmode[N]".
                bracketed = self._parse_bracketed(str(status.get("Msg", "")))
                wm = bracketed.get("workmode") or bracketed.get("WorkMode")
                if wm:
                    return wm[0]
            return None
        if normalized in ("led",):
            if self._uses_sdk(miner):
                return None
            _, reply = await _send_ascset_pipe(miner.ip, "ascset|0,led,255")
            status = _extract_status(reply) if reply else None
            if status:
                bracketed = self._parse_bracketed(str(status.get("Msg", "")))
                led = bracketed.get("LED")
                if led:
                    return led[0]
            return None
        if normalized in ("version", "firmware_version", "model", "mac"):
            version = await get_version(miner.ip, port=AVALON_API_PORT)
            v = self._first(version, "VERSION")
            if isinstance(v, dict):
                field_map = {
                    "model": "PROD",
                    "mac": "MAC",
                }
                if normalized in ("version", "firmware_version"):
                    return parse_avalon_version_fields(v).version or None
                return str(v.get(field_map[normalized], "")) or None
            return None
        return None

    # -- writes (structured) -----------------------------------------------

    async def set_primary_pool_ascset_op(self, miner: Miner, pools: list[PoolConfig]) -> OpOutcome:
        """Legacy API-only primary-pool setter.

        Current HiveON direct-Avalon management does not use this path; it is
        retained for units exposing :4028 without either supported web surface.
        """

        if not pools:
            return OpOutcome(
                status=OP_UNSUPPORTED,
                message="No pool supplied.",
                op="set_pools",
            )
        primary = pools[0]
        username, web_password = direct_credentials(miner.credentials)
        line = encode_setpool(
            username,
            web_password,
            primary.url,
            primary.worker,
            primary.password,
        )
        contacted, reply = await _send_ascset_pipe(miner.ip, line)
        outcome = _outcome_from_reply("set_pools", reply, contacted=contacted)
        return outcome

    async def set_pools_direct_op(
        self,
        miner: Miner,
        pools: list[PoolConfig],
        *,
        work_mode: int | str | None = None,
    ) -> OpOutcome:
        """Apply HiveON's three-pool direct ``/cgconf.cgi`` contract."""

        if not pools:
            return OpOutcome(
                status=OP_UNSUPPORTED,
                message="No pool supplied.",
                op="set_pools",
            )
        result = await set_direct_pools(
            miner.ip,
            pools,
            credentials=miner.credentials,
            work_mode=work_mode,
        )
        return _outcome_from_web("set_pools", result)

    async def set_pools_luci_op(
        self,
        miner: Miner,
        pools: list[PoolConfig],
        *,
        work_mode: int | str | None = None,
    ) -> OpOutcome:
        """Apply HiveON's LuCI CBI pool/update/reboot contract."""

        if not pools:
            return OpOutcome(
                status=OP_UNSUPPORTED,
                message="No pool supplied.",
                op="set_pools",
            )
        result = await set_luci_pools(
            miner.ip,
            pools,
            credentials=miner.credentials,
            work_mode=work_mode,
        )
        return _outcome_from_web("set_pools", result)

    async def set_pools_op(self, miner: Miner, pools: list[PoolConfig]) -> OpOutcome:
        """Select the evidence-backed web path, or the API-only fallback."""

        if self._uses_sdk(miner):
            if not 1 <= len(pools) <= 3 or any(not (pool.url and pool.worker) for pool in pools):
                return OpOutcome(OP_UNSUPPORTED, "Provide one to three pools with URL and worker.",
                                 op="set_pools")
            fields = {}
            slots = pools + [PoolConfig()] * (3 - len(pools))
            for index, pool in enumerate(slots, 1):
                fields.update({
                    f"pool{index}": pool.url, f"worker{index}": pool.worker,
                    f"passwd{index}": pool.password,
                })
            return await self._sdk_write(miner, "set_pools", "pools", fields, form=True)

        management = str(getattr(miner, "avalon_management_backend", "")).casefold()
        if not management and miner.has_http:
            management = "luci" if await probe_luci(miner.ip) else "direct"
            miner.avalon_management_backend = management
        if management == "luci":
            return await self.set_pools_luci_op(miner, pools)
        if management == "direct" or miner.has_http:
            return await self.set_pools_direct_op(miner, pools)
        return await self.set_primary_pool_ascset_op(miner, pools)

    async def reboot_op(self, miner: Miner) -> OpOutcome:
        if self._uses_sdk(miner):
            return await self._sdk_write(miner, "reboot", "system/reboot", {
                "command": "reboot", "parameter": "0",
            })
        management = str(getattr(miner, "avalon_management_backend", "")).casefold()
        if not management and miner.has_http:
            management = "luci" if await probe_luci(miner.ip) else "direct"
            miner.avalon_management_backend = management
        if management == "luci":
            return _outcome_from_web(
                "reboot",
                await reboot_luci(miner.ip, credentials=miner.credentials),
            )
        if management == "direct":
            sent = await send_raw_reboot(miner.ip)
            return OpOutcome(
                status=OP_SUCCESS if sent else OP_UNREACHABLE,
                message=(
                    "Raw 17-byte Avalon reboot command sent."
                    if sent
                    else "Could not send raw Avalon reboot command."
                ),
                op="reboot",
                device_contact=sent,
            )
        contacted, reply = await _send_ascset_pipe(miner.ip, encode_reboot())
        # A reboot frequently drops the connection before a STATUS comes back;
        # treat "contacted but no parseable reply" as success for reboot only,
        # because the command is fire-and-forget by design (manual §2.2).
        if contacted and reply is None:
            return OpOutcome(
                status=OP_SUCCESS,
                message="Reboot command sent; miner dropped the connection (expected).",
                op="reboot",
                device_contact=True,
            )
        return _outcome_from_reply("reboot", reply, contacted=contacted)

    async def set_led_op(self, miner: Miner, on: bool) -> OpOutcome:
        if self._uses_sdk(miner):
            return OpOutcome(OP_UNSUPPORTED, "Use the Nano 3S SDK web UI for LED settings.",
                             op="set_led")
        management = str(getattr(miner, "avalon_management_backend", "")).casefold()
        if not management and miner.has_http:
            management = "luci" if await probe_luci(miner.ip) else "direct"
            miner.avalon_management_backend = management
        if management == "luci":
            return _outcome_from_web(
                "set_led",
                await set_luci_led(miner.ip, on, credentials=miner.credentials),
            )
        contacted, reply = await _send_ascset_pipe(miner.ip, encode_led(on))
        return _outcome_from_reply("set_led", reply, contacted=contacted)

    async def set_workmode_op(self, miner: Miner, mode: int) -> OpOutcome:
        if self._uses_sdk(miner):
            if mode not in (0, 1, 2):
                return OpOutcome(OP_UNSUPPORTED, "Nano 3S work mode must be 0, 1, or 2.",
                                 op="set_workmode")
            return await self._sdk_write(miner, "set_workmode", "mode", {
                "command": "workmode", "parameter": str(mode),
            })
        contacted, reply = await _send_ascset_pipe(miner.ip, encode_workmode(mode))
        return _outcome_from_reply("set_workmode", reply, contacted=contacted)

    async def set_frequency_op(self, miner: Miner, freq_mhz: int) -> OpOutcome:
        return OpOutcome(
            status=OP_UNSUPPORTED,
            message=(
                "AvalonMiner exposes no direct per-MHz frequency ascset. "
                "Use set_workmode_op or set config key 'worklevel' with a "
                "documented Avalon level index instead."
            ),
            op="set_frequency",
        )

    async def set_voltage_op(self, miner: Miner, voltage_mv: int) -> OpOutcome:
        # The Universal/Privileged Avalon API has no direct per-mV voltage
        # ascset — voltage is bundled into workmode/worklevel. Be explicit
        # rather than silently doing nothing.
        return OpOutcome(
            status=OP_UNSUPPORTED,
            message=(
                "AvalonMiner exposes no direct voltage ascset; voltage is "
                "controlled implicitly via workmode/worklevel. "
                "Use set_workmode_op or set config key 'worklevel' instead."
            ),
            op="set_voltage",
        )

    async def set_fan_op(self, miner: Miner, percent: int) -> OpOutcome:
        # Avalon stock has no public fan-set ascset (fans are firmware-managed
        # by the thermal loop). Surface this honestly.
        return OpOutcome(
            status=OP_UNSUPPORTED,
            message=(
                "AvalonMiner stock firmware manages fans automatically; there "
                "is no public fan-set command on the CGMiner API."
            ),
            op="set_fan",
        )

    async def set_hashpower_op(self, miner: Miner, value: int) -> OpOutcome:
        if self._uses_sdk(miner):
            return OpOutcome(OP_UNSUPPORTED, "Use a Nano 3S work mode to control hash power.",
                             op="set_hashpower")
        contacted, reply = await _send_ascset_pipe(miner.ip, encode_hashpower(value))
        return _outcome_from_reply("set_hashpower", reply, contacted=contacted)

    async def _upgrade_send_live(
        self,
        ip: str,
        line: str,
        offset: int,
        payload_len: int,
    ) -> UpgradeSendResult:
        """Socket-backed upgrade-page sender for :func:`run_upgrade_transfer`.

        Only reached from :meth:`firmware_upgrade_op` when ``confirm=True`` — the
        operator-gated live path."""
        contacted, reply = await _send_ascset_pipe(ip, line, timeout=90.0)
        if not contacted:
            return UpgradeSendResult(
                ok=False,
                err_code=None,
                status_msg="unreachable",
                contacted=False,
            )
        status = _extract_status(reply) if reply else None
        msg = str(status.get("Msg", "")) if status else ""
        letter = str(status.get("STATUS", "")).upper() if status else ""
        code = status.get("Code") if status else None
        try:
            code = int(code) if code is not None else None
        except (TypeError, ValueError):
            code = None
        # Success = ascset OK/info code or S/I status letter.
        if code in (ASCSET_OK_CODE, ASCSET_INFO_CODE) or letter in ("S", "I"):
            return UpgradeSendResult(ok=True, status_msg=msg)
        return UpgradeSendResult(
            ok=False,
            err_code=decode_upgrade_err(msg),
            status_msg=msg,
        )

    async def firmware_upgrade_op(
        self,
        miner: Miner,
        payload: bytes,
        version: str,
        *,
        api_ver: int = 0,
        page_len: int = UPGRADE_PAGE_LEN,
        upapi_ver: int | None = None,
        confirm: bool = False,
    ) -> OpOutcome:
        """AvalonMiner MM3 firmware upgrade (OTA) over ``ascset|0,upgrade``.

        DESTRUCTIVE + OPERATOR-GATED. Without ``confirm=True`` this is plan-only:
        it resolves the effective ``api_ver`` (from ``upapi_ver`` when ``<=0``),
        applies the ``UPAPI<2`` AUP header strip, and reports how many pages a
        transfer would send — contacting nothing. With ``confirm=True`` it runs
        the real transfer loop via the socket sender (still requires explicit
        per-action operator authorization at the CLI layer, like every other
        flash path in this toolbox).
        """
        if self._uses_sdk(miner):
            if not confirm:
                return OpOutcome(
                    status=OP_UNSUPPORTED,
                    message=(
                        f"Nano 3S SDK HTTPS .aup OTA is a destructive operator-gated "
                        f"upload to https://{miner.ip}:8443/api/v1/system/ota "
                        f"({len(payload)} bytes, version={version}); pass confirm=True "
                        f"with explicit operator authorization and pinned DCENT_AVALON_SDK_CERT."
                    ),
                    op="firmware_upgrade",
                    device_contact=False,
                )
            web_res = await sdk_upload_aup(
                miner.ip,
                payload,
                miner.credentials,
                filename=f"nano3s-{version or 'update'}.aup",
            )
            return _outcome_from_web("firmware_upgrade", web_res)
        eff_api = api_ver
        if eff_api <= 0:
            eff_api = upapi_ver if upapi_ver else 1
        body = strip_aup_header_for_api(payload, eff_api)
        pages = plan_upgrade_frames(
            body,
            api_ver=eff_api,
            version=version,
            uid=int(time.time()),
            page_len=page_len,
        )
        if not confirm:
            return OpOutcome(
                status=OP_UNSUPPORTED,
                message=(
                    f"Avalon firmware upgrade is a destructive operator-gated flash "
                    f"(effective api_ver={eff_api}). Desk plan built {len(pages)} "
                    f"page(s) of {len(body)} bytes; pass confirm=True with explicit "
                    f"operator authorization to execute."
                ),
                op="firmware_upgrade",
                device_contact=False,
            )

        async def _send(line: str, offset: int, payload_len: int) -> UpgradeSendResult:
            return await self._upgrade_send_live(miner.ip, line, offset, payload_len)

        outcome = await run_upgrade_transfer(
            _send,
            body,
            version,
            api_ver=eff_api,
            page_len=page_len,
        )
        status = OP_SUCCESS if outcome.ok else OP_API_NOT_ALLOWED
        if not outcome.ok and outcome.message == "unreachable":
            status = OP_UNREACHABLE
        return OpOutcome(
            status=status,
            message=(
                f"{outcome.message} (pages={outcome.pages_sent}, "
                f"resyncs={outcome.resyncs}, final_offset={outcome.final_offset})"
            ),
            op="firmware_upgrade",
            device_contact=outcome.pages_sent > 0,
        )

    async def set_config_op(self, miner: Miner, key: str, value: str) -> OpOutcome:
        """Structured config write — dispatch known keys to their ascset op."""
        normalized = key.lower().strip()
        if normalized in ("workmode", "work_mode", "mode"):
            return await self.set_workmode_op(miner, self._as_int(value))
        if normalized in ("worklevel", "work_level"):
            if self._uses_sdk(miner):
                return OpOutcome(OP_UNSUPPORTED, "Use a Nano 3S work mode.",
                                 op="set_config")
            contacted, reply = await _send_ascset_pipe(
                miner.ip,
                encode_worklevel(self._as_int(value)),
            )
            return _outcome_from_reply("set_config", reply, contacted=contacted)
        if normalized in ("led",):
            return await self.set_led_op(miner, self._as_bool(value))
        if normalized in ("frequency", "frequency_mhz", "freq"):
            return await self.set_frequency_op(miner, self._as_int(value))
        if normalized in ("voltage", "voltage_mv"):
            return await self.set_voltage_op(miner, self._as_int(value))
        if normalized in ("fan", "fan_speed", "fan_pct", "manual_fan_speed_pct"):
            return await self.set_fan_op(miner, self._as_int(value))
        if normalized in ("hashpower", "hash_power"):
            return await self.set_hashpower_op(miner, self._as_int(value))
        return OpOutcome(
            status=OP_UNSUPPORTED,
            message=f"AvalonMiner backend does not support config key {key!r}.",
            op="set_config",
        )

    # -- Protocol bool-returning shims (no regression for bool call sites) --

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        return bool(await self.set_pools_op(miner, pools))

    async def reboot(self, miner: Miner) -> bool:
        return bool(await self.reboot_op(miner))

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        return bool(await self.set_config_op(miner, key, value))

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _first(reply: dict | None, section: str):
        """Return the first object of a named CGMiner reply section."""
        if not isinstance(reply, dict):
            return None
        body = reply.get(section)
        if isinstance(body, list) and body:
            return body[0]
        if isinstance(body, dict):
            return body
        return None

    @staticmethod
    def _num(obj: dict, key: str, default: float) -> float:
        try:
            return float(obj.get(key, default))
        except (TypeError, ValueError):
            return float(default)

    @staticmethod
    def _as_int(value: str) -> int:
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _as_bool(value: str) -> bool:
        return str(value).strip().lower() in ("1", "true", "on", "yes")
