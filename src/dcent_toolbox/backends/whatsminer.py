# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""WhatsMiner (MicroBT) backend — BTMiner JSON API over TCP :4028.

This backend speaks the **BTMiner V2 API** the WhatsMiner BTMiner daemon
exposes on port 4028:

* **Read commands** (``get_version`` / ``summary`` / ``pools`` / ``get_psu`` /
  ``get_miner_info`` / ``status`` / ``get_error_code`` / ``devdetails``) are
  plaintext, no-auth: ``{"cmd": "<name>"}`` → JSON ``{"STATUS","Msg",...}``.
* **Write / privileged commands** (``update_pools`` / ``reboot`` /
  ``power_off`` / ``power_on`` / ``set_power_pct`` / ``set_low_power`` /
  ``set_normal_power`` / ``set_high_power`` / ``set_target_freq`` /
  ``factory_reset`` / ``net_config`` / ``set_led`` / ``update_pwd`` ...) are
  AES-256-ECB encrypted under a per-session token derived from the **admin
  password**, and are wrapped on the wire as ``{"enc": 1, "data": "<b64>"}``.

────────────────────────────────────────────────────────────────────────────
‼️  WRITE-API PRECONDITION — READ THIS ‼️
────────────────────────────────────────────────────────────────────────────
The BTMiner write API does **not** work on a factory-default admin password.
Before *any* write RPC below will be accepted the operator MUST:

1. Change the admin password **using the official WhatsMiner Tool** (the
   desktop utility). Changing the password via the LuCI web UI alone does
   **not** enable the write API — only the WhatsMiner Tool enablement step
   flips the daemon into "write API enabled" mode.
2. The admin password is capped at **8 bytes** (letters / numbers /
   underscore).

On a default / un-enabled password the daemon returns ``"can't access write
cmd"`` (or a ``STATUS=="E"`` envelope). This backend surfaces that as the
structured outcome :data:`OUTCOME_API_NOT_ALLOWED` / "write-api-not-enabled"
and **never reports it as success**.

────────────────────────────────────────────────────────────────────────────
Structured per-op outcomes
────────────────────────────────────────────────────────────────────────────
Every state-changing RPC returns an :class:`OpOutcome` (frozen dataclass)
carrying *why* an op did or did not happen — never a bare ``bool`` that hides
the reason. The status vocabulary is fixed:

* ``success``        — daemon accepted the write (STATUS=="S").
* ``auth-denied``    — token derivation needs an admin password we don't
                       have, or the daemon rejected the token.
* ``api-not-allowed``— write API disabled (default-pw precondition not met).
* ``unreachable``    — TCP connect / read failure, no daemon answer.
* ``unsupported``    — crypto unavailable, or the command isn't modelled.

The 8 :class:`MinerBackend` Protocol methods (``set_pools`` / ``reboot`` /
``set_config``) keep their ``bool`` return for the existing CLI write paths
(which consume truthiness) — they delegate to the structured methods and
return ``outcome.ok``. New callers should prefer the ``*_op`` methods.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from dcent_toolbox.backends import register_backend
from dcent_toolbox.core.miner import (
    FirmwareType, Miner, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.transport.cgminer_api import (
    MAX_RESPONSE_SIZE,
    read_cgminer_response,
)
from dcent_toolbox.utils.logging import log

WHATSMINER_API_PORT = 4028

# ---------------------------------------------------------------------------
# Structured per-op outcome vocabulary
# ---------------------------------------------------------------------------
OUTCOME_SUCCESS = "success"
OUTCOME_AUTH_DENIED = "auth-denied"
OUTCOME_API_NOT_ALLOWED = "api-not-allowed"
OUTCOME_UNREACHABLE = "unreachable"
OUTCOME_UNSUPPORTED = "unsupported"

# The default-pw / write-API-disabled marker BTMiner returns.
WRITE_API_DISABLED_MARKER = "can't access write cmd"

# Prominent, reusable precondition string for operator-facing messages.
WRITE_API_PRECONDITION = (
    "WhatsMiner write API requires a non-default admin password enabled via "
    "the WhatsMiner Tool (the LuCI web UI alone does NOT enable it); max "
    "password length is 8 bytes."
)


@dataclass(frozen=True)
class OpOutcome:
    """Structured result of a state-changing WhatsMiner operation.

    ``ok`` is ``True`` only for :data:`OUTCOME_SUCCESS`. Backends must never
    collapse ``auth-denied`` / ``api-not-allowed`` / ``unreachable`` /
    ``unsupported`` into a bare success bool — the ``status`` field is the
    load-bearing "why".
    """

    status: str
    message: str
    command: str = ""
    device_contact: bool = False
    vendor: str = "microbt"
    raw: dict[str, Any] | None = field(default=None, repr=False)

    @property
    def ok(self) -> bool:
        return self.status == OUTCOME_SUCCESS

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "ok": self.ok,
            "message": self.message,
            "command": self.command,
            "device_contact": self.device_contact,
            "vendor": self.vendor,
        }

    def __bool__(self) -> bool:  # so `if outcome:` matches `.ok`
        return self.ok


# ===========================================================================
# md5_crypt ($1$) — pure-Python.
#
# Pure-Python md5_crypt ($1$) implementation. The stdlib `crypt` module is
# absent on Windows (the primary dev platform), so we implement against
# hashlib.md5 only — no `crypt`, no passlib hard dependency. This is the
# canonical FreeBSD/Apache $1$ algorithm; the BTMiner V2 token derivation
# requires it. Returns the full `$1$<salt>$<hash>` string.
# ===========================================================================
_MD5_CRYPT_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _md5_crypt_to64(value: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_MD5_CRYPT_ITOA64[value & 0x3F])
        value >>= 6
    return "".join(out)


def md5_crypt(password: str, salt: str) -> str:
    """Compute md5_crypt (``$1$``) of *password* with *salt*.

    Returns the full ``$1$<salt>$<22-char-hash>`` modular crypt string.
    Pure-Python (``hashlib.md5`` only) so it works on Windows where the
    stdlib ``crypt`` module is missing.
    """
    magic = b"$1$"
    pw = password.encode("utf-8")
    # BTMiner uses the raw salt straight from get_token (already <= 8 chars).
    salt_b = salt.encode("utf-8")[:8]

    # Primary digest.
    ctx = hashlib.md5(pw + magic + salt_b)

    # Alternate digest: md5(pw + salt + pw).
    alt = hashlib.md5(pw + salt_b + pw).digest()
    pw_len = len(pw)
    i = pw_len
    while i > 0:
        ctx.update(alt[: min(i, 16)])
        i -= 16

    # Mix in the password length, bit by bit (0 byte for set bit, first pw
    # byte otherwise).
    i = pw_len
    while i:
        if i & 1:
            ctx.update(b"\x00")
        else:
            ctx.update(pw[:1])
        i >>= 1

    final = ctx.digest()

    # 1000 rounds of strengthening.
    for round_idx in range(1000):
        ctx2 = hashlib.md5()
        if round_idx & 1:
            ctx2.update(pw)
        else:
            ctx2.update(final)
        if round_idx % 3:
            ctx2.update(salt_b)
        if round_idx % 7:
            ctx2.update(pw)
        if round_idx & 1:
            ctx2.update(final)
        else:
            ctx2.update(pw)
        final = ctx2.digest()

    # Custom base64 of the 16-byte digest (md5_crypt permutation).
    out = magic.decode() + salt_b.decode("utf-8", "replace") + "$"
    out += _md5_crypt_to64((final[0] << 16) | (final[6] << 8) | final[12], 4)
    out += _md5_crypt_to64((final[1] << 16) | (final[7] << 8) | final[13], 4)
    out += _md5_crypt_to64((final[2] << 16) | (final[8] << 8) | final[14], 4)
    out += _md5_crypt_to64((final[3] << 16) | (final[9] << 8) | final[15], 4)
    out += _md5_crypt_to64((final[4] << 16) | (final[10] << 8) | final[5], 4)
    out += _md5_crypt_to64(final[11], 2)
    return out


def _aes_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-256-ECB encrypt with NULL-byte padding to a 16-byte boundary.

    Uses ``cryptography`` (a hard core dependency of dcent-toolbox). The
    BTMiner V2 scheme is NULL-padded ECB (NOT PKCS7 — that's the V3 path).
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if len(plaintext) % 16:
        plaintext = plaintext + b"\x00" * (16 - (len(plaintext) % 16))
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


@dataclass
class WhatsMinerToken:
    """Derived BTMiner V2 session token material.

    Holds the AES-256 key and the ``sign`` that privileged command payloads
    must carry. Built by :meth:`WhatsMinerBackend._derive_token`.
    """

    aes_key: bytes
    sign: str
    time: str
    salt: str
    newsalt: str


# Read commands that are safe / no-auth on a default unit.
_READ_COMMANDS = {
    "get_version", "summary", "pools", "get_psu", "get_miner_info",
    "status", "get_error_code", "devdetails", "get_token",
}


@register_backend(
    FirmwareType.STOCK_WHATSMINER,
    backend_id="whatsminer",
    transports=("btminer-v2",),
    capabilities=(
        "detect",
        "inventory",
        "monitoring",
        "pools-read",
        "pools-rw",
        "reboot",
        "power-control",
        "config-rw",
    ),
)
class WhatsMinerBackend:
    """Backend for WhatsMiner (MicroBT) firmware — BTMiner JSON API on :4028.

    Reads are plaintext/no-auth. Writes are AES-256-ECB encrypted under a
    token derived from the admin password and are subject to the WhatsMiner
    Tool write-API enablement precondition (see module docstring). Every
    write returns a structured :class:`OpOutcome`; the Protocol bool methods
    delegate to those.
    """

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------
    async def _send_raw(self, ip: str, payload: dict, timeout: float = 5.0) -> dict | None:
        """Open a one-shot TCP connection, send *payload* JSON, read reply.

        BTMiner closes the connection after answering, so we read-until-EOF.
        Returns the parsed JSON dict, or ``None`` on transport/parse failure.
        """
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, WHATSMINER_API_PORT),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError):
            return None

        try:
            writer.write(json.dumps(payload).encode())
            await writer.drain()

            # Bound the read at MAX_RESPONSE_SIZE (shared cgminer_api helper) so
            # a misbehaving / hostile daemon that never closes the socket can't
            # exhaust memory. A partial read on timeout is kept; an OSError from
            # the socket still surfaces to the `except OSError` below, unchanged.
            data = await read_cgminer_response(reader, timeout=timeout)
        except OSError:
            return None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        text = data.decode("utf-8", errors="replace").rstrip("\x00").strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            # BTMiner sometimes answers bare strings ("can't access write cmd").
            return {"STATUS": "E", "Msg": text}
        if not isinstance(parsed, dict):
            return {"STATUS": "E", "Msg": text}
        return parsed

    async def _api_command(self, ip: str, cmd: dict, timeout: float = 5.0) -> dict | None:
        """Send a plaintext read command (``{"cmd": ...}``)."""
        return await self._send_raw(ip, cmd, timeout=timeout)

    # ------------------------------------------------------------------
    # V2 token derivation + privileged exec
    # ------------------------------------------------------------------
    @staticmethod
    def _hash_part(crypt_str: str) -> str:
        """Extract the hash field ([3]) of a ``$1$salt$hash`` md5_crypt str."""
        return crypt_str.split("$")[3]

    def _derive_token(self, token_info: dict, admin_password: str) -> WhatsMinerToken:
        """Derive the AES key + sign from a ``get_token`` reply.

        Steps (BTMiner V2 token derivation, see the BTMiner API docs):
          1. ``pwd_hash = md5_crypt(admin_password, salt)[3]``
          2. ``aes_key = unhexlify(sha256(pwd_hash).hexdigest())``  (32 bytes)
          3. ``sign = md5_crypt(pwd_hash + time, newsalt)[3]``
        """
        salt = str(token_info["salt"])
        newsalt = str(token_info["newsalt"])
        time_val = str(token_info["time"])

        pwd_hash = self._hash_part(md5_crypt(admin_password, salt))

        aes_hex = hashlib.sha256(pwd_hash.encode()).hexdigest()
        aes_key = bytes.fromhex(aes_hex)  # 32 bytes — AES-256

        sign = self._hash_part(md5_crypt(pwd_hash + time_val, newsalt))

        return WhatsMinerToken(
            aes_key=aes_key, sign=sign, time=time_val, salt=salt, newsalt=newsalt,
        )

    @staticmethod
    def _build_enc_payload(token: WhatsMinerToken, command: dict) -> dict:
        """Wrap a command dict as ``{"enc":1,"data":b64(aes_ecb(json))}``.

        The ``sign`` and ``token`` (time) are injected into the command body
        before encryption, exactly as the daemon expects.
        """
        body = dict(command)
        body.setdefault("token", token.time)
        body["sign"] = token.sign
        plaintext = json.dumps(body).encode("utf-8")
        ciphertext = _aes_ecb_encrypt(token.aes_key, plaintext)
        return {"enc": 1, "data": base64.b64encode(ciphertext).decode("ascii")}

    @staticmethod
    def _classify_reply(reply: dict | None, command: str) -> OpOutcome:
        """Map a daemon reply into a structured :class:`OpOutcome`."""
        if reply is None:
            return OpOutcome(
                status=OUTCOME_UNREACHABLE,
                message=f"No response from BTMiner daemon for '{command}'",
                command=command,
                device_contact=True,
            )

        status = str(reply.get("STATUS", "")).upper()
        msg = reply.get("Msg")
        msg_str = msg if isinstance(msg, str) else json.dumps(msg) if msg is not None else ""

        # Write-API-disabled / default-pw precondition not met.
        if WRITE_API_DISABLED_MARKER in msg_str:
            return OpOutcome(
                status=OUTCOME_API_NOT_ALLOWED,
                message=f"Write API not enabled — {WRITE_API_PRECONDITION}",
                command=command,
                device_contact=True,
                raw=reply,
            )

        if status == "S":
            return OpOutcome(
                status=OUTCOME_SUCCESS,
                message=msg_str or f"{command} accepted",
                command=command,
                device_contact=True,
                raw=reply,
            )

        # STATUS == "E"/"F" or anything else → failure. Distinguish auth.
        low = msg_str.lower()
        if "token" in low or "sign" in low or "decrypt" in low or "auth" in low:
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message=msg_str or f"{command} rejected (token/auth)",
                command=command,
                device_contact=True,
                raw=reply,
            )
        return OpOutcome(
            status=OUTCOME_API_NOT_ALLOWED,
            message=msg_str or f"{command} rejected (STATUS={status or '?'})",
            command=command,
            device_contact=True,
            raw=reply,
        )

    async def _exec_privileged(
        self,
        miner: Miner,
        command: dict,
        *,
        timeout: float = 10.0,
    ) -> OpOutcome:
        """Run a token-authenticated privileged command, return an OpOutcome.

        Resolves the admin password from ``miner.owner_password`` (preferred)
        or ``miner.credentials``. Fails closed with ``auth-denied`` when no
        password is available, and ``unsupported`` when crypto isn't usable.
        """
        cmd_name = str(command.get("cmd", "unknown"))

        admin_password = self._resolve_admin_password(miner)
        if not admin_password:
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message=(
                    "No admin password available for the WhatsMiner write API. "
                    "Pass --password. " + WRITE_API_PRECONDITION
                ),
                command=cmd_name,
                device_contact=False,
            )
        if len(admin_password.encode("utf-8")) > 8:
            # The daemon caps the admin pw at 8 bytes; a longer one can't be
            # the real write-API password. Surface it rather than silently
            # deriving a token that will never match.
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message=(
                    "Admin password exceeds the WhatsMiner 8-byte limit; "
                    "the write API only accepts an <=8-byte password. "
                    + WRITE_API_PRECONDITION
                ),
                command=cmd_name,
                device_contact=False,
            )

        # 1. get_token (plaintext, no auth).
        token_reply = await self._api_command(miner.ip, {"cmd": "get_token"}, timeout=timeout)
        token_info = self._extract_token_info(token_reply)
        if token_info is None:
            if isinstance(token_reply, dict):
                classified = self._classify_reply(token_reply, cmd_name)
                if classified.status in (OUTCOME_API_NOT_ALLOWED, OUTCOME_AUTH_DENIED):
                    return classified
            return OpOutcome(
                status=OUTCOME_UNREACHABLE,
                message="Could not obtain get_token {time,salt,newsalt} from daemon",
                command=cmd_name,
                device_contact=True,
                raw=token_reply,
            )

        # 2. Derive + encrypt.
        try:
            token = self._derive_token(token_info, admin_password)
            enc_payload = self._build_enc_payload(token, command)
        except (KeyError, ValueError) as exc:
            return OpOutcome(
                status=OUTCOME_AUTH_DENIED,
                message=f"Token derivation failed: {exc}",
                command=cmd_name,
                device_contact=True,
            )
        except ImportError:
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=(
                    "AES backend unavailable (install the 'cryptography' "
                    "package) — cannot encrypt WhatsMiner write command"
                ),
                command=cmd_name,
                device_contact=False,
            )

        # 3. Send encrypted command.
        reply = await self._send_raw(miner.ip, enc_payload, timeout=timeout)
        return self._classify_reply(reply, cmd_name)

    @staticmethod
    def _resolve_admin_password(miner: Miner) -> str:
        if miner.owner_password:
            return miner.owner_password
        if miner.credentials and len(miner.credentials) == 2:
            # credentials is (user, password); WhatsMiner write API uses the
            # admin password regardless of the username field.
            return miner.credentials[1] or ""
        return ""

    @staticmethod
    def _extract_token_info(reply: dict | None) -> dict | None:
        """Pull {time,salt,newsalt} from a get_token reply (Msg or top-level)."""
        if not isinstance(reply, dict):
            return None
        candidate = reply.get("Msg", reply)
        if isinstance(candidate, list) and candidate:
            candidate = candidate[0]
        if not isinstance(candidate, dict):
            return None
        if all(k in candidate for k in ("time", "salt", "newsalt")):
            return candidate
        return None

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------
    @staticmethod
    def _unwrap_msg(data: dict | None, list_key: str | None = None) -> dict | list | None:
        """Return the meaningful body of a BTMiner reply.

        BTMiner puts the payload under ``Msg``; some commands mirror the
        CGMiner shape with an uppercase list key (e.g. ``SUMMARY``/``POOLS``).
        """
        if not isinstance(data, dict):
            return None
        if "Msg" in data:
            return data["Msg"]
        if list_key and list_key in data:
            return data[list_key]
        return data

    async def get_info(self, miner: Miner) -> Miner:
        miner.make = MinerMake.MICROBT

        data = await self._api_command(miner.ip, {"cmd": "get_version"})
        msg = self._unwrap_msg(data)
        if isinstance(msg, dict):
            miner.model = msg.get("miner_type", msg.get("model", miner.model)) or miner.model
            miner.firmware_version = msg.get("fw_ver", msg.get("FirmwareVersion", "")) or ""

        info = await self._api_command(miner.ip, {"cmd": "get_miner_info"})
        info_msg = self._unwrap_msg(info)
        if isinstance(info_msg, dict):
            miner.mac = info_msg.get("mac", miner.mac) or miner.mac
            miner.hostname = info_msg.get("hostname", miner.hostname) or miner.hostname

        return miner

    async def get_status(self, miner: Miner) -> MinerStatus:
        status = MinerStatus()

        data = await self._api_command(miner.ip, {"cmd": "summary"})
        msg = self._unwrap_msg(data, "SUMMARY")
        if isinstance(msg, list) and msg:
            msg = msg[0]
        if isinstance(msg, dict):
            status.hashrate_ghs = self._summary_hashrate_ghs(msg)
            status.accepted = int(float(msg.get("Accepted", 0) or 0))
            status.rejected = int(float(msg.get("Rejected", 0) or 0))
            status.hw_errors = int(float(msg.get("Hardware Errors", 0) or 0))
            # BTMiner uses "Uptime" (seconds) and sometimes "Elapsed".
            status.uptime = int(float(msg.get("Uptime", msg.get("Elapsed", 0)) or 0))
            status.power_w = float(msg.get("Power", 0) or 0)

            for key in ("Temperature", "Env Temp", "Chip Temp Max"):
                if key in msg:
                    try:
                        t = float(msg[key])
                    except (TypeError, ValueError):
                        continue
                    if t > 0:
                        status.temps.append(t)
            for key in ("Fan Speed In", "Fan Speed Out"):
                if key in msg:
                    try:
                        f = int(float(msg[key]))
                    except (TypeError, ValueError):
                        continue
                    if f > 0:
                        status.fan_speeds.append(f)

        return status

    @staticmethod
    def _summary_hashrate_ghs(msg: dict) -> float:
        """Resolve realtime hashrate (GH/s) from BTMiner summary keys.

        BTMiner reports MH/s under ``MHS av`` / ``MHS 5s`` / ``MHS 1m`` and
        a real-time hashrate under ``HS RT`` (also MH/s). Older keys use
        ``GHS 5s`` (already GH/s). Delegates to the shared CGMiner-family wire
        contract so the GH/s-vs-MH/s unit rule lives in one place.
        """
        from dcent_toolbox.backends._cgminer_shape import summary_hashrate_ghs

        return summary_hashrate_ghs(msg)

    async def get_pools(self, miner: Miner) -> list[PoolConfig]:
        data = await self._api_command(miner.ip, {"cmd": "pools"})
        pool_list = self._unwrap_msg(data, "POOLS")
        if isinstance(pool_list, dict):
            pool_list = [pool_list]
        if not isinstance(pool_list, list):
            return []
        out: list[PoolConfig] = []
        for p in pool_list:
            if not isinstance(p, dict):
                continue
            out.append(PoolConfig(
                url=p.get("URL", p.get("url", "")),
                worker=p.get("User", p.get("user", "")),
                password=p.get("Pass", p.get("pass", "")),
            ))
        return out

    async def get_psu(self, miner: Miner) -> dict | None:
        """Read PSU telemetry (``get_psu``) — model, voltages, fan, temp."""
        data = await self._api_command(miner.ip, {"cmd": "get_psu"})
        msg = self._unwrap_msg(data)
        return msg if isinstance(msg, dict) else None

    async def get_miner_info(self, miner: Miner) -> dict | None:
        """Read miner network + serial info (``get_miner_info``)."""
        data = await self._api_command(miner.ip, {"cmd": "get_miner_info"})
        msg = self._unwrap_msg(data)
        return msg if isinstance(msg, dict) else None

    async def get_error_code(self, miner: Miner) -> list[dict]:
        """Read active fault codes (``get_error_code``)."""
        data = await self._api_command(miner.ip, {"cmd": "get_error_code"})
        msg = self._unwrap_msg(data)
        if isinstance(msg, dict):
            codes = msg.get("error_code")
            if isinstance(codes, list):
                return [c for c in codes if isinstance(c, dict)]
        if isinstance(msg, list):
            return [c for c in msg if isinstance(c, dict)]
        return []

    async def get_devdetails(self, miner: Miner) -> list[dict] | str | None:
        """Read ``devdetails`` (per-device detail).

        Note: BTMiner reports this command as deprecated on some firmware
        ("This command is deprecated."); we surface whatever the daemon
        returns rather than pretending it's structured.
        """
        data = await self._api_command(miner.ip, {"cmd": "devdetails"})
        msg = self._unwrap_msg(data, "DEVDETAILS")
        if isinstance(msg, list):
            return [d for d in msg if isinstance(d, dict)]
        if isinstance(msg, str):
            return msg
        return None

    async def get_logs(self, miner: Miner) -> str:
        # WhatsMiner doesn't expose logs over the plaintext read API; the
        # privileged load_log / download_logs commands require the write
        # token (and SSH/dropbear is typically absent on stock units).
        return ""

    async def get_config(self, miner: Miner, key: str) -> str | None:
        """Best-effort config read across the plaintext read surface."""
        for cmd, list_key in (
            ("summary", "SUMMARY"),
            ("status", None),
            ("get_miner_info", None),
            ("get_psu", None),
        ):
            data = await self._api_command(miner.ip, {"cmd": cmd})
            msg = self._unwrap_msg(data, list_key)
            if isinstance(msg, list) and msg:
                msg = msg[0]
            if isinstance(msg, dict) and key in msg:
                return str(msg[key])
        return None

    # ------------------------------------------------------------------
    # Writes — structured (preferred) + bool Protocol shims
    # ------------------------------------------------------------------
    async def set_pools_op(self, miner: Miner, pools: list[PoolConfig]) -> OpOutcome:
        """Set pool configuration via ``update_pools`` (structured outcome)."""
        if not pools:
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message="No pools supplied",
                command="update_pools",
            )
        # BTMiner update_pools takes up to 3 pool triplets as positional
        # pool1/worker1/passwd1 ... pool3/worker3/passwd3 fields.
        command: dict[str, Any] = {"cmd": "update_pools"}
        for idx, pool in enumerate(pools[:3], start=1):
            raw_url = pool.url or ""
            raw_worker = pool.worker or ""
            url = raw_url.strip()
            worker = raw_worker.strip()
            if not url or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url):
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message=f"Pool {idx} URL is empty or contains control characters",
                    command="update_pools",
                    device_contact=False,
                )
            if not worker or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_worker):
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message=f"Pool {idx} worker is empty or contains control characters",
                    command="update_pools",
                    device_contact=False,
                )
            command[f"pool{idx}"] = url
            command[f"worker{idx}"] = worker
            command[f"passwd{idx}"] = pool.password or "x"
        return await self._exec_privileged(miner, command)

    async def reboot_op(self, miner: Miner) -> OpOutcome:
        """Reboot via the privileged ``reboot`` command (structured)."""
        return await self._exec_privileged(miner, {"cmd": "reboot"})

    async def restart_btminer_op(self, miner: Miner) -> OpOutcome:
        """Restart just the BTMiner mining process (``restart_btminer``)."""
        return await self._exec_privileged(miner, {"cmd": "restart_btminer"})

    async def power_off_op(self, miner: Miner, *, respbefore: bool = True) -> OpOutcome:
        """Stop hashing (``power_off``). Cuts hash power; fans unchanged."""
        cmd: dict[str, Any] = {"cmd": "power_off"}
        if respbefore:
            cmd["respbefore"] = "true"
        return await self._exec_privileged(miner, cmd)

    async def power_on_op(self, miner: Miner) -> OpOutcome:
        """Resume hashing (``power_on``)."""
        return await self._exec_privileged(miner, {"cmd": "power_on"})

    async def set_power_mode_op(self, miner: Miner, mode: str) -> OpOutcome:
        """Set a named power mode: ``low`` / ``normal`` / ``high``."""
        mode_map = {
            "low": "set_low_power",
            "normal": "set_normal_power",
            "high": "set_high_power",
        }
        cmd = mode_map.get(mode.strip().lower())
        if cmd is None:
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"Unknown power mode '{mode}' (expected low/normal/high)",
                command="set_power_mode",
            )
        return await self._exec_privileged(miner, {"cmd": cmd})

    async def set_power_pct_op(self, miner: Miner, percent: int) -> OpOutcome:
        """Set the power-limit percentage (``set_power_pct``), 0..100."""
        if isinstance(percent, bool):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power_pct must be an integer 0..100, got {percent!r}",
                command="set_power_pct",
            )
        try:
            pct = int(percent)
        except (TypeError, ValueError):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power_pct must be an integer 0..100, got {percent!r}",
                command="set_power_pct",
            )
        if not (0 <= pct <= 100):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"power_pct {pct} out of range (0..100)",
                command="set_power_pct",
            )
        return await self._exec_privileged(
            miner, {"cmd": "set_power_pct", "percent": str(pct)},
        )

    async def set_target_freq_op(self, miner: Miner, percent: int) -> OpOutcome:
        """Set the frequency target percentage (``set_target_freq``).

        BTMiner's ``set_target_freq`` takes a percentage offset in
        ``[-100, 100]`` (relative frequency trim), not an absolute MHz.
        """
        if isinstance(percent, bool):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"target_freq must be an integer -100..100, got {percent!r}",
                command="set_target_freq",
            )
        try:
            pct = int(percent)
        except (TypeError, ValueError):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"target_freq must be an integer -100..100, got {percent!r}",
                command="set_target_freq",
            )
        if not (-100 <= pct <= 100):
            return OpOutcome(
                status=OUTCOME_UNSUPPORTED,
                message=f"target_freq {pct} out of range (-100..100)",
                command="set_target_freq",
            )
        return await self._exec_privileged(
            miner, {"cmd": "set_target_freq", "percent": str(pct)},
        )

    async def set_led_op(self, miner: Miner, *, auto: bool = True,
                         color: str = "red", period: int = 2000,
                         duration: int = 1000, start: int = 0) -> OpOutcome:
        """Control the locate LED (``set_led``).

        ``auto=True`` restores firmware-managed LED behaviour; otherwise the
        color/period/duration/start define a manual blink.
        """
        if auto:
            cmd: dict[str, Any] = {"cmd": "set_led", "param": "auto"}
        else:
            cmd = {
                "cmd": "set_led",
                "color": color,
                "period": str(period),
                "duration": str(duration),
                "start": str(start),
            }
        return await self._exec_privileged(miner, cmd)

    async def net_config_op(
        self,
        miner: Miner,
        *,
        dhcp: bool = True,
        ip: str = "",
        mask: str = "",
        gate: str = "",
        dns: str = "",
        host: str = "",
    ) -> OpOutcome:
        """Reconfigure networking (``net_config``).

        ``dhcp=True`` requests DHCP; otherwise a static config from the
        ip/mask/gate/dns fields is sent. WARNING: a bad static config can
        make the miner unreachable — the CLI proof-ladder gates this.
        """
        if dhcp:
            cmd: dict[str, Any] = {"cmd": "net_config", "param": "dhcp"}
        else:
            if not (ip and mask and gate):
                return OpOutcome(
                    status=OUTCOME_UNSUPPORTED,
                    message="static net_config requires ip, mask and gate",
                    command="net_config",
                )
            cmd = {
                "cmd": "net_config",
                "ip": ip, "mask": mask, "gate": gate,
            }
            if dns:
                cmd["dns"] = dns
        if host:
            cmd["host"] = host
        return await self._exec_privileged(miner, cmd)

    async def factory_reset_op(self, miner: Miner) -> OpOutcome:
        """Restore factory configuration (``factory_reset``). Destructive."""
        return await self._exec_privileged(miner, {"cmd": "factory_reset"})

    # -- Protocol bool shims (existing CLI write paths consume truthiness) --

    async def set_pools(self, miner: Miner, pools: list[PoolConfig]) -> bool:
        outcome = await self.set_pools_op(miner, pools)
        if not outcome.ok:
            log.warning(
                "WhatsMiner set_pools %s: %s (%s)",
                miner.ip, outcome.status, outcome.message,
            )
        return outcome.ok

    async def reboot(self, miner: Miner) -> bool:
        outcome = await self.reboot_op(miner)
        if not outcome.ok:
            log.warning(
                "WhatsMiner reboot %s: %s (%s)",
                miner.ip, outcome.status, outcome.message,
            )
        return outcome.ok

    async def set_config(self, miner: Miner, key: str, value: str) -> bool:
        """Route a generic config write to the appropriate privileged RPC.

        Supported keys: ``power_pct``, ``power_mode`` (low/normal/high),
        ``target_freq``, ``led`` (auto|off). Unknown keys fail closed
        (return ``False``) rather than silently no-op.
        """
        outcome = await self.set_config_op(miner, key, value)
        if not outcome.ok:
            log.warning(
                "WhatsMiner set_config %s %s=%s: %s (%s)",
                miner.ip, key, value, outcome.status, outcome.message,
            )
        return outcome.ok

    async def set_config_op(self, miner: Miner, key: str, value: str) -> OpOutcome:
        """Structured variant of :meth:`set_config`."""
        k = key.strip().lower()
        if k in ("power_pct", "power_limit", "power"):
            return await self.set_power_pct_op(miner, value)  # type: ignore[arg-type]
        if k in ("power_mode", "mode"):
            return await self.set_power_mode_op(miner, value)
        if k in ("target_freq", "freq", "frequency"):
            return await self.set_target_freq_op(miner, value)  # type: ignore[arg-type]
        if k == "led":
            return await self.set_led_op(miner, auto=value.strip().lower() in ("auto", "on", "1", "true"))
        return OpOutcome(
            status=OUTCOME_UNSUPPORTED,
            message=(
                f"WhatsMiner config key '{key}' is not mapped to a BTMiner "
                "RPC (supported: power_pct, power_mode, target_freq, led)"
            ),
            command="set_config",
        )
