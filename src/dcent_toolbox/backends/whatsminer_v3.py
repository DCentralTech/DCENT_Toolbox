# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""WhatsMiner (MicroBT) BTMiner **V3** backend — length-prefixed TCP :4433.

WhatsMiner firmware released after ~Dec 2024 (``fw_ver[:6] > "202412"``) speaks a
new BTMiner **V3** API on TCP port **4433** instead of the V2 plaintext/AES
scheme on 4028. The wire format is a 4-byte little-endian length prefix followed
by a JSON body, in BOTH directions:

    send:  struct.pack("<I", len(body)) + body            (body = utf-8 JSON)
    recv:  struct.pack("<I", rsp_len)   + body            (rsp_len capped 8192)

Command families (clean-room from the MicroBT manual; no vendor code copied):

* **Reads** — no auth. ``{"cmd": "get.device.info", "param": null}`` returns a
  ``{"code":0,"when":..,"msg":{...},"desc":..}`` envelope whose ``msg`` carries a
  per-session ``salt`` plus ``system`` / ``miner`` / ``network`` / ``power``
  objects. ``{"cmd":"get.miner.status","param":"summary"}`` returns live status.
* **Writes** (``set.*``) — authenticated per request with a token derived from
  the account password + the session salt + a unix timestamp:

      token = base64(sha256(f"{cmd}{password}{salt}{ts}").digest())[:8]

  and appended as ``{ts, token, account}``. A privileged request whose ``param``
  is sensitive (``set.miner.pools`` / ``set.user.change_passwd``) additionally
  encrypts the param JSON with AES-256-ECB under
  ``key = sha256(f"{cmd}{password}{salt}{ts}")`` (PKCS-style padding, base64).

Accounts: ``super`` / ``user1`` / ``user2`` / ``user3``. Factory default is
``super`` / ``super``.

────────────────────────────────────────────────────────────────────────────
‼️  WRITE-API PRECONDITION — FAIL CLOSED  ‼️
────────────────────────────────────────────────────────────────────────────
Exactly like the V2 backend, this backend refuses to send any ``set.*`` write on
the factory-default password. A token derived from ``super``/``super`` is
computable, but the daemon only honours privileged commands once the operator
has changed the account password away from the factory default (the WhatsMiner
Tool enablement step). On a default / absent password every write returns the
structured :data:`OUTCOME_API_NOT_ALLOWED` outcome and is NEVER reported as
success.

This module reuses the V2 backend's structured :class:`OpOutcome` vocabulary
verbatim (imported, not re-declared) so V2 and V3 speak one outcome contract.

Registry note: the toolbox backend registry keys on a single
:data:`FirmwareType.STOCK_WHATSMINER` slot occupied by the V2 backend. V3 is a
transport upgrade of the same firmware, not a distinct firmware, so this backend
is intentionally NOT decorated with ``@register_backend`` (that would clobber the
V2 slot on import). Selection is by transport tag: the detector marks a V3-class
unit with the :data:`WHATSMINER_V3_TRANSPORT` transport, and
:func:`select_whatsminer_backend` returns this backend for such a unit and the V2
backend otherwise.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
from typing import Any

from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.utils.logging import log

# Reuse the V2 structured-outcome vocabulary verbatim (one contract for both).
from dcent_toolbox.backends.whatsminer import (
    OpOutcome,
    OUTCOME_SUCCESS,
    OUTCOME_AUTH_DENIED,
    OUTCOME_API_NOT_ALLOWED,
    OUTCOME_UNREACHABLE,
    OUTCOME_UNSUPPORTED,
)

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------
WHATSMINER_V3_PORT = 4433
WHATSMINER_V3_TRANSPORT = "btminer-v3"

#: Max V3 response body the client will read (the daemon's own cap).
V3_MAX_RESPONSE_SIZE = 8192

#: fw_ver prefix threshold: a WhatsMiner whose fw_ver date-prefix is strictly
#: greater than this speaks V3. fw_ver looks like "20241130.19.REL..." so the
#: first 6 chars are the YYYYMM date.
V3_FW_DATE_THRESHOLD = "202412"

#: BTMiner V3 accounts + factory-default password.
V3_ACCOUNTS = ("super", "user1", "user2", "user3")
V3_DEFAULT_ACCOUNT = "super"
V3_DEFAULT_PASSWORD = "super"

#: Commands whose ``param`` must be AES-256-ECB encrypted (sensitive payloads).
V3_ENCRYPTED_PARAM_COMMANDS = frozenset({
    "set.miner.pools",
    "set.user.change_passwd",
})

#: Operator-facing precondition string, mirroring the V2 backend's contract.
WRITE_API_PRECONDITION_V3 = (
    "WhatsMiner V3 write API requires the account password changed away from the "
    "factory default ('super') and enabled via the WhatsMiner Tool; pass "
    "--password with the non-default account password."
)


# ===========================================================================
# Pure crypto/token math (no I/O — directly unit-testable)
# ===========================================================================
def compute_v3_token(cmd: str, password: str, salt: str, ts: int) -> str:
    """Compute the BTMiner V3 privileged-request token.

    ``token = base64(sha256(f"{cmd}{password}{salt}{ts}").digest())[:8]``.

    This is the exact scheme the daemon validates; the same ``src`` string is
    also the AES key material for encrypted-param commands.
    """
    src = f"{cmd}{password}{salt}{ts}".encode("utf-8")
    digest = hashlib.sha256(src).digest()
    return base64.b64encode(digest).decode("ascii")[:8]


def _v3_aes_key(cmd: str, password: str, salt: str, ts: int) -> bytes:
    """AES-256 key = ``sha256(f"{cmd}{password}{salt}{ts}")`` (32 raw bytes)."""
    src = f"{cmd}{password}{salt}{ts}".encode("utf-8")
    return hashlib.sha256(src).digest()


def encrypt_v3_param(cmd: str, password: str, salt: str, ts: int, param_str: str) -> str:
    """AES-256-ECB encrypt ``param_str`` and base64-encode it.

    Uses PKCS-style padding (``pad_len = 16 - len % 16`` in 1..16, each pad byte
    equal to ``pad_len``) exactly as the daemon expects. Requires the
    ``cryptography`` package (a hard core dependency of dcent-toolbox).
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = _v3_aes_key(cmd, password, salt, ts)
    raw = param_str.encode("utf-8")
    pad_len = 16 - (len(raw) % 16)
    padded = raw + bytes([pad_len]) * pad_len
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_v3_param(cmd: str, password: str, salt: str, ts: int, b64_ciphertext: str) -> str:
    """Symmetric AES-256-ECB + PKCS7 decryptor for BTMiner V3 params."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    ciphertext = base64.b64decode(b64_ciphertext, validate=True)
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("invalid V3 ciphertext block alignment")
    key = _v3_aes_key(cmd, password, salt, ts)
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    pad_len = padded[-1]
    if not (1 <= pad_len <= 16) or padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("invalid PKCS7 padding on V3 param")
    return padded[:-pad_len].decode("utf-8")


def fw_ver_is_v3(fw_ver: str | None) -> bool:
    """True when a WhatsMiner fw_ver date-prefix is strictly > "202412".

    fw_ver is a date-led string (e.g. ``"20250115.22.REL"``). We compare only the
    6-char YYYYMM prefix, and only when it is all-digits — a non-date fw string
    (unknown format) is treated as NOT-V3 so we never mis-upgrade on garbage.
    """
    if not fw_ver:
        return False
    prefix = str(fw_ver).strip()[:6]
    if len(prefix) < 6 or not prefix.isdigit():
        return False
    return prefix > V3_FW_DATE_THRESHOLD


# ===========================================================================
# Response helpers
# ===========================================================================
def v3_extract_fw_ver(msg: Any) -> str:
    """Best-effort fw_ver pull from a ``get.device.info`` ``msg`` object.

    Real firmware and the two reference clients disagree on the exact path
    (``version.fw_ver`` vs ``system.fwversion``), so we try the known shapes.
    """
    if not isinstance(msg, dict):
        return ""
    version = msg.get("version")
    if isinstance(version, dict):
        val = version.get("fw_ver") or version.get("fwversion")
        if val:
            return str(val)
    system = msg.get("system")
    if isinstance(system, dict):
        val = system.get("fwversion") or system.get("fw_ver")
        if val:
            return str(val)
    val = msg.get("fw_ver") or msg.get("fwversion")
    return str(val) if val else ""


def v3_extract_model(msg: Any) -> str:
    """Best-effort model/type pull from a ``get.device.info`` ``msg`` object."""
    if not isinstance(msg, dict):
        return ""
    miner = msg.get("miner")
    if isinstance(miner, dict):
        val = miner.get("type") or miner.get("miner_type")
        if val:
            return str(val)
    val = msg.get("miner_type") or msg.get("type") or msg.get("model")
    return str(val) if val else ""


def v3_extract_salt(msg: Any) -> str:
    """Pull the session ``salt`` from a ``get.device.info`` ``msg`` object."""
    if isinstance(msg, dict):
        salt = msg.get("salt")
        if isinstance(salt, str) and salt:
            return salt
    return ""


class WhatsMinerV3Backend:
    """Backend for WhatsMiner BTMiner **V3** firmware — length-prefixed :4433.

    Reads (``get.device.info`` / ``get.miner.status``) are the discovery and
    monitoring path and need no auth. Writes (``set.*``) derive a per-request
    token and fail closed on the factory-default password, returning a structured
    :class:`OpOutcome` (imported from the V2 backend) whose ``status`` is the
    load-bearing "why". The Protocol bool methods delegate to those.
    """

    vendor = "microbt"
    backend_id = "whatsminer-v3"
    transport = WHATSMINER_V3_TRANSPORT

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------
    async def _send_framed(self, ip: str, payload: dict, timeout: float = 5.0) -> dict | None:
        """Open a one-shot TCP connection, send a length-prefixed JSON request.

        Returns the parsed JSON response dict, or ``None`` on any
        transport/framing/parse failure. Never raises for a wire fault.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, WHATSMINER_V3_PORT),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            body = json.dumps(payload).encode("utf-8")
            if len(body) > V3_MAX_RESPONSE_SIZE:
                return None
            writer.write(len(body).to_bytes(4, "little") + body)
            await writer.drain()

            # Length prefix (4 bytes LE), then exactly rsp_len bytes.
            header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
            rsp_len = int.from_bytes(header, "little")
            if rsp_len <= 0 or rsp_len > V3_MAX_RESPONSE_SIZE:
                return None
            data = await asyncio.wait_for(reader.readexactly(rsp_len), timeout=timeout)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            return None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        try:
            parsed = json.loads(data.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None

    @staticmethod
    def _read_command(cmd: str, param: Any = None) -> dict:
        return {"cmd": cmd, "param": param}

    # ------------------------------------------------------------------
    # Session salt + privileged exec
    # ------------------------------------------------------------------
    async def _get_salt(self, ip: str, timeout: float = 5.0) -> tuple[str, dict | None]:
        """Fetch the session salt via ``get.device.info`` (no auth).

        Returns ``(salt, raw_reply)``; salt is ``""`` when the reply is
        missing/malformed.
        """
        reply = await self._send_framed(ip, self._read_command("get.device.info"), timeout=timeout)
        if not isinstance(reply, dict):
            return "", reply
        msg = reply.get("msg")
        return v3_extract_salt(msg), reply

    @staticmethod
    def _resolve_account(miner: Miner) -> str:
        """Resolve the V3 account name, defaulting to ``super``."""
        if miner.credentials and len(miner.credentials) == 2:
            user = (miner.credentials[0] or "").strip().lower()
            if user in V3_ACCOUNTS:
                return user
        return V3_DEFAULT_ACCOUNT

    @staticmethod
    def _resolve_password(miner: Miner) -> str:
        """Resolve the account password (owner_password preferred)."""
        if miner.owner_password:
            return miner.owner_password
        if miner.credentials and len(miner.credentials) == 2:
            return miner.credentials[1] or ""
        return ""

    @staticmethod
    def _classify_reply(reply: dict | None, command: str) -> OpOutcome:
        """Map a V3 reply envelope into a structured :class:`OpOutcome`.

        The V3 envelope is ``{"code":int,"when":int,"msg":..,"desc":str}``:
        ``code == 0`` is success, non-zero is an error whose ``msg``/``desc``
        carries the reason. Token/permission/account errors classify as
        ``auth-denied``; everything else as ``api-not-allowed``.
        """
        if reply is None:
            return OpOutcome(
                status=OUTCOME_UNREACHABLE,
                message=f"No response from BTMiner V3 daemon for '{command}'",
                command=command,
                device_contact=True,
                vendor="microbt",
            )

        try:
            code = int(reply.get("code"))
        except (TypeError, ValueError):
            code = -1

        msg = reply.get("msg")
        desc = reply.get("desc")
        reason = " ".join(
            str(x) for x in (msg, desc)
            if x is not None and not isinstance(x, (dict, list))
        ).strip()

        if code == 0:
            return OpOutcome(
                status=OUTCOME_SUCCESS,
                message=reason or f"{command} accepted",
                command=command,
                device_contact=True,
                vendor="microbt",
                raw=reply,
            )

        low = reason.lower()
        if any(tok in low for tok in ("token", "sign", "permission", "account", "auth", "password")):
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message=reason or f"{command} rejected (code={code}, token/auth)",
                command=command,
                device_contact=True,
                vendor="microbt",
                raw=reply,
            )
        return OpOutcome(
            status=OUTCOME_API_NOT_ALLOWED,
            message=reason or f"{command} rejected (code={code})",
            command=command,
            device_contact=True,
            vendor="microbt",
            raw=reply,
        )

    async def _exec_privileged(
        self,
        miner: Miner,
        cmd: str,
        param: Any = None,
        *,
        encrypt_param: bool = False,
        timeout: float = 10.0,
    ) -> OpOutcome:
        """Run a token-authenticated ``set.*`` command, return an OpOutcome.

        Fails closed (never contacts the miner) when no non-default password is
        available. Mirrors the V2 backend's fail-closed precondition contract.
        """
        password = self._resolve_password(miner)
        account = self._resolve_account(miner)

        # FAIL CLOSED: no password, or still the factory default → refuse.
        if not password:
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message="No account password available for the WhatsMiner V3 write "
                        "API. " + WRITE_API_PRECONDITION_V3,
                command=cmd,
                device_contact=False,
                vendor="microbt",
            )
        if password == V3_DEFAULT_PASSWORD:
            return OpOutcome(
                status=OUTCOME_API_NOT_ALLOWED,
                message="Write API not enabled — password is the factory default. "
                        + WRITE_API_PRECONDITION_V3,
                command=cmd,
                device_contact=False,
                vendor="microbt",
            )

        # 1. Session salt (no auth).
        salt, salt_reply = await self._get_salt(miner.ip, timeout=timeout)
        if not salt:
            return OpOutcome(
                status=OUTCOME_UNREACHABLE,
                message="Could not obtain session salt from get.device.info",
                command=cmd,
                device_contact=True,
                vendor="microbt",
                raw=salt_reply if isinstance(salt_reply, dict) else None,
            )

        # 2. Build the privileged request.
        ts = int(time.time())
        token = compute_v3_token(cmd, password, salt, ts)

        out_param: Any = param
        if encrypt_param and param is not None:
            try:
                param_str = param if isinstance(param, str) else json.dumps(param)
                out_param = encrypt_v3_param(cmd, password, salt, ts, param_str)
            except ImportError:
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message="AES backend unavailable (install 'cryptography') — "
                            "cannot encrypt WhatsMiner V3 write param",
                    command=cmd,
                    device_contact=False,
                    vendor="microbt",
                )

        request = {
            "cmd": cmd,
            "param": out_param,
            "ts": ts,
            "token": token,
            "account": account,
        }

        # 3. Send + classify.
        reply = await self._send_framed(miner.ip, request, timeout=timeout)
        return self._classify_reply(reply, cmd)

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------
    async def get_device_info(self, miner: Miner) -> dict | None:
        """Raw ``get.device.info`` ``msg`` object (salt + system/miner/network)."""
        reply = await self._send_framed(miner.ip, self._read_command("get.device.info"))
        if isinstance(reply, dict):
            msg = reply.get("msg")
            return msg if isinstance(msg, dict) else None
        return None

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.MICROBT
        _add_transport(miner, WHATSMINER_V3_TRANSPORT)

        msg = await self.get_device_info(miner)
        if isinstance(msg, dict):
            model = v3_extract_model(msg)
            if model:
                miner.model = model
            fw = v3_extract_fw_ver(msg)
            if fw:
                miner.firmware_version = fw
            network = msg.get("network")
            if isinstance(network, dict):
                miner.mac = network.get("mac", miner.mac) or miner.mac
                miner.hostname = network.get("hostname", miner.hostname) or miner.hostname
        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        reply = await self._send_framed(
            miner.ip, self._read_command("get.miner.status", "summary"),
        )
        if not isinstance(reply, dict):
            return status
        msg = reply.get("msg")
        # The summary object may be msg directly or nested under "summary".
        summary = msg
        if isinstance(msg, dict) and isinstance(msg.get("summary"), dict):
            summary = msg["summary"]
        if not isinstance(summary, dict):
            return status

        from dcent_toolbox.backends._cgminer_shape import summary_hashrate_ghs

        status.hashrate_ghs = _v3_hashrate_ghs(summary, summary_hashrate_ghs)
        status.accepted = _coerce_int(summary.get("accepted", summary.get("Accepted")))
        status.rejected = _coerce_int(summary.get("rejected", summary.get("Rejected")))
        status.hw_errors = _coerce_int(
            summary.get("hw-errors", summary.get("Hardware Errors"))
        )
        status.uptime = _coerce_int(summary.get("elapsed", summary.get("Elapsed")))
        status.power_w = _coerce_float(summary.get("power", summary.get("Power")))

        for key in ("temperature", "Temperature", "env-temp", "chip-temp-max"):
            val = summary.get(key)
            if val is not None:
                t = _coerce_float(val)
                if t > 0:
                    status.temps.append(t)
        for key in ("fan-speed-in", "fan-speed-out", "Fan Speed In", "Fan Speed Out"):
            val = summary.get(key)
            if val is not None:
                f = _coerce_int(val)
                if f > 0:
                    status.fan_speeds.append(f)

        return status

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        reply = await self._send_framed(
            miner.ip, self._read_command("get.miner.status", "pools"),
        )
        if not isinstance(reply, dict):
            return []
        msg = reply.get("msg")
        pool_list = msg.get("pools") if isinstance(msg, dict) else msg
        if isinstance(pool_list, dict):
            pool_list = [pool_list]
        if not isinstance(pool_list, list):
            return []
        out: list[PoolConfig] = []
        for p in pool_list:
            if not isinstance(p, dict):
                continue
            out.append(PoolConfig(
                url=p.get("url", p.get("URL", "")),
                worker=p.get("account", p.get("worker", p.get("User", ""))),
                password=p.get("passwd", p.get("Pass", "")),
            ))
        return out

    async def get_psu(self, miner: Miner) -> dict | None:
        """Read PSU telemetry from ``get.device.info`` ``power`` section."""
        msg = await self.get_device_info(miner)
        if isinstance(msg, dict) and isinstance(msg.get("power"), dict):
            return msg["power"]
        return None

    async def get_error_code(self, miner: Miner) -> list[dict]:
        """Read active fault codes via ``get.miner.status`` (``error_code``)."""
        reply = await self._send_framed(
            miner.ip, self._read_command("get.miner.status", "error_code"),
        )
        if not isinstance(reply, dict):
            return []
        msg = reply.get("msg")
        if isinstance(msg, dict):
            codes = msg.get("error-code", msg.get("error_code"))
            if isinstance(codes, list):
                return [c for c in codes if isinstance(c, dict)]
        if isinstance(msg, list):
            return [c for c in msg if isinstance(c, dict)]
        return []

    async def get_edevs(self, miner: Miner) -> list[dict]:
        """Read per-hashboard slot telemetry via ``get.miner.status`` (``edevs``)."""
        reply = await self._send_framed(
            miner.ip, self._read_command("get.miner.status", "edevs"),
        )
        if not isinstance(reply, dict):
            return []
        msg = reply.get("msg")
        if isinstance(msg, dict):
            boards = msg.get("edevs", msg.get("boards"))
            if isinstance(boards, list):
                return [b for b in boards if isinstance(b, dict)]
        if isinstance(msg, list):
            return [b for b in msg if isinstance(b, dict)]
        return []

    async def get_logs(self, miner: Miner) -> str:
        # V3 exposes logs only through a privileged upload command; nothing to
        # read on the unauthenticated surface.
        return ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        msg = await self.get_device_info(miner)
        if not isinstance(msg, dict):
            return None
        if key in msg:
            return str(msg[key])
        for section in ("system", "miner", "network", "power"):
            sub = msg.get(section)
            if isinstance(sub, dict) and key in sub:
                return str(sub[key])
        return None

    # ------------------------------------------------------------------
    # Writes — structured (preferred) + bool Protocol shims
    # ------------------------------------------------------------------
    async def set_pools_op(self, miner: Miner, pools: list[PoolConfig]) -> OpOutcome:
        """Set pool configuration via ``set.miner.pools`` (encrypted param)."""
        if not pools:
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message="No pools supplied",
                command="set.miner.pools",
                vendor="microbt",
            )
        param = []
        for idx, p in enumerate(pools[:3], start=1):
            raw_url = p.url or ""
            raw_worker = p.worker or ""
            url = raw_url.strip()
            worker = raw_worker.strip()
            if not url or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url):
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message=f"Pool {idx} URL is empty or contains control characters",
                    command="set.miner.pools",
                    device_contact=False,
                    vendor="microbt",
                )
            if not worker or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_worker):
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message=f"Pool {idx} worker is empty or contains control characters",
                    command="set.miner.pools",
                    device_contact=False,
                    vendor="microbt",
                )
            param.append({"pool": url, "worker": worker, "passwd": p.password or "x"})
        return await self._exec_privileged(
            miner, "set.miner.pools", param, encrypt_param=True,
        )

    async def reboot_op(self, miner: Miner) -> OpOutcome:
        """Reboot via the privileged ``set.system.reboot`` command."""
        return await self._exec_privileged(miner, "set.system.reboot")

    async def power_off_op(self, miner: Miner) -> OpOutcome:
        """Stop hashing (``set.miner.power_mode`` -> low is NOT off; use service).

        BTMiner V3 stops hashing via the miner service; we route through
        ``set.miner.service`` with ``stop``. Cuts hash power; fans unchanged.
        """
        return await self._exec_privileged(miner, "set.miner.service", "stop")

    async def power_on_op(self, miner: Miner) -> OpOutcome:
        """Resume hashing (``set.miner.service`` -> start)."""
        return await self._exec_privileged(miner, "set.miner.service", "start")

    async def set_power_mode_op(self, miner: Miner, mode: str) -> OpOutcome:
        """Set a named power mode: ``low`` / ``normal`` / ``high``."""
        m = mode.strip().lower()
        if m not in ("low", "normal", "high"):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"Unknown power mode '{mode}' (expected low/normal/high)",
                command="set.miner.power_mode",
                vendor="microbt",
            )
        return await self._exec_privileged(miner, "set.miner.power_mode", m)

    async def set_power_watts_op(self, miner: Miner, watts: int) -> OpOutcome:
        """Set an absolute power target in watts (``set.miner.power``)."""
        if isinstance(watts, bool):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power watts must be an integer, got {watts!r}",
                command="set.miner.power",
                vendor="microbt",
            )
        try:
            w = int(watts)
        except (TypeError, ValueError):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power watts must be an integer, got {watts!r}",
                command="set.miner.power",
                vendor="microbt",
            )
        if w <= 0:
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power watts must be positive, got {w}",
                command="set.miner.power",
                vendor="microbt",
            )
        return await self._exec_privileged(miner, "set.miner.power", w)

    # -- Protocol bool shims (existing CLI write paths consume truthiness) --

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        outcome = await self.set_pools_op(miner, pools)
        if not outcome.ok:
            log.warning(
                "WhatsMiner V3 set_pools %s: %s (%s)",
                miner.ip, outcome.status, outcome.message,
            )
        return outcome.ok

    async def reboot(self, miner: Miner) -> bool:
        outcome = await self.reboot_op(miner)
        if not outcome.ok:
            log.warning(
                "WhatsMiner V3 reboot %s: %s (%s)",
                miner.ip, outcome.status, outcome.message,
            )
        return outcome.ok

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        outcome = await self.set_config_op(miner, key, value)
        if not outcome.ok:
            log.warning(
                "WhatsMiner V3 set_config %s %s=%s: %s (%s)",
                miner.ip, key, value, outcome.status, outcome.message,
            )
        return outcome.ok

    async def set_config_op(self, miner: Miner, key: str, value: str) -> OpOutcome:
        """Route a generic config write to the appropriate privileged RPC."""
        k = key.strip().lower()
        if k in ("power_mode", "mode"):
            return await self.set_power_mode_op(miner, value)
        if k in ("power", "power_watts", "power_target"):
            return await self.set_power_watts_op(miner, value)  # type: ignore[arg-type]
        return OpOutcome(
            status=OUTCOME_UNSUPPORTED,
            message=(
                f"WhatsMiner V3 config key '{key}' is not mapped to a BTMiner V3 "
                "RPC (supported: power_mode, power_watts)"
            ),
            command="set.config",
            vendor="microbt",
        )


# ===========================================================================
# Detection helper (imported by core.detector) + backend selection
# ===========================================================================
async def probe_v3_device_info(ip: str, timeout: float = 5.0) -> dict | None:
    """Probe TCP :4433 with ``get.device.info`` and return the parsed reply.

    Read-only, unauthenticated, length-prefixed. Returns the full envelope dict
    (``{"code","when","msg","desc"}``) or ``None`` on any failure. Used by the
    firmware detector to positively identify a V3 unit and read its fw_ver/salt.
    """
    return await WhatsMinerV3Backend()._send_framed(
        ip, {"cmd": "get.device.info", "param": None}, timeout=timeout,
    )


def is_v3_device_info_reply(reply: dict | None) -> bool:
    """True when a reply is a positive BTMiner V3 ``get.device.info`` envelope.

    A V3 reply carries the ``code``/``msg``/``desc`` envelope with a ``msg``
    object bearing V3 markers (salt / system / miner / version). The V2 4028
    ``{"STATUS","Msg"}`` shape never matches this.
    """
    if not isinstance(reply, dict) or "code" not in reply:
        return False
    msg = reply.get("msg")
    if not isinstance(msg, dict):
        return False
    return any(k in msg for k in ("salt", "system", "miner", "version", "network"))


def select_whatsminer_backend(miner: Miner):
    """Return the V3 backend for a V3-tagged WhatsMiner, else the V2 backend.

    A unit is V3 when its platform transports carry
    :data:`WHATSMINER_V3_TRANSPORT` (set by the detector on a fw>202412 unit),
    OR when its detected fw_ver crosses the V3 date threshold. This is the
    transport-based V2→V3 selection seam that keeps the single
    :data:`FirmwareType.STOCK_WHATSMINER` registry slot occupied by V2.
    """
    transports = getattr(miner.platform, "transports", []) or []
    if WHATSMINER_V3_TRANSPORT in transports or fw_ver_is_v3(miner.firmware_version):
        return WhatsMinerV3Backend()
    from dcent_toolbox.backends.whatsminer import WhatsMinerBackend
    return WhatsMinerBackend()


# ===========================================================================
# small local coercion + transport helpers (no cross-module edits)
# ===========================================================================
def _coerce_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return int(default)


def _coerce_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _v3_hashrate_ghs(summary: dict, cgminer_fallback) -> float:
    """Resolve GH/s from a V3 summary object.

    Prefers explicit unit-tagged CGMiner-family keys (``GHS 5s`` / ``MHS av`` /
    ``HS RT``) via the shared wire contract. Falls back to V3-native keys with
    an explicit unit suffix so we never guess a divisor: ``*-ths`` (TH/s → ×1000
    GH/s), ``*-ghs`` (GH/s), ``*-mhs`` (MH/s → ÷1000).
    """
    ghs = cgminer_fallback(summary)
    if ghs:
        return ghs
    for key, factor in (
        ("hash-realtime-ths", 1000.0),
        ("hash-average-ths", 1000.0),
        ("hash-realtime-ghs", 1.0),
        ("hash-average-ghs", 1.0),
        ("hash-realtime-mhs", 0.001),
        ("hash-average-mhs", 0.001),
    ):
        if key in summary:
            return _coerce_float(summary[key]) * factor
    return 0.0


def _add_transport(miner: Miner, transport: str) -> None:
    """Append a transport tag to the miner's platform profile if absent."""
    profile = getattr(miner, "platform", None)
    if profile is None:
        return
    transports = getattr(profile, "transports", None)
    if transports is None:
        return
    if transport not in transports:
        transports.append(transport)
