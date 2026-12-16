# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Simulated-device profiles — one coherent source of truth per fake miner.

A :class:`DeviceProfile` describes everything a simulated miner would answer
across every transport (CGMiner JSON-RPC, AxeOS HTTP, SSH GATHER_STATE). The
per-transport reply builders all DERIVE from the same profile fields, so a
simulated device cannot say "Antminer S9" over CGMiner while its SSH gather
claims an S19 — the incoherence that ad-hoc per-test doubles drift into.

Profiles are seeded from :mod:`dcent_toolbox.core.board_catalog` so "a new
simulated board" is one profile row keyed to an existing :class:`BoardDescriptor`
(the mission's "new miner = configuration" applied to the test substrate), plus
explicit health variants (over-temp, dead-fan, zero-hash) so the same board can
be exercised healthy AND degraded.

Nothing here contacts a network; a profile is pure data. The loopback servers
(:mod:`dcent_toolbox.simulators.cgminer` / ``.axeos_http`` / ``.btminer``)
turn a profile into a real socket a real transport connects to.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Optional


# CGMiner STATUS "S" (success) header every read reply carries.
def _status_ok(msg: str = "OK") -> list:
    return [{"STATUS": "S", "When": 0, "Code": 22, "Msg": msg, "Description": "dcent-sim"}]


def _status_denied(msg: str = "Access denied") -> list:
    return [{"STATUS": "E", "When": 0, "Code": 45, "Msg": msg, "Description": "dcent-sim"}]


# ── Avalon ascset STATUS helpers (NF-10) ────────────────────────────────────
# The Avalon backend keys OpOutcome on the ascset STATUS Code (119 accept /
# 120 refuse), NOT just the S/E letter — see backends/avalon.py::
# _outcome_from_reply. _status_ok/_status_denied above carry the generic
# CGMiner Code 22 / 45, so a dedicated pair is needed to exercise the backend's
# ascset code branch over a real loopback socket.
def _status_ascset_ok(msg: str = "ASC set OK") -> list:
    # Avalon ascset accept: letter "I", Code 119 (== avalon.py ASCSET_OK_CODE),
    # distinct from _status_ok's generic Code 22 so the backend's ascset code
    # branch runs, not just the S/I letter fallback.
    return [{"STATUS": "I", "When": 0, "Code": 119, "Msg": msg, "Description": "dcent-sim"}]


def _status_ascset_err(msg: str = "ASC set: API not allowed") -> list:
    # Avalon ascset refuse: Code 120 (== ASCSET_ERR_CODE) -> backend OP_API_NOT_ALLOWED.
    return [{"STATUS": "E", "When": 0, "Code": 120, "Msg": msg, "Description": "dcent-sim"}]


# ── BTMiner V3 (:4433 length-prefixed) envelope helpers (NF-09) ─────────────
#: Per-session salt the V3 simulator returns from get.device.info. Fixed so a
#: test can assert on it; a real unit rotates the salt per connection.
WHATSMINER_V3_SIM_SALT = "SIMV3SALT"


def _v3_ok(msg) -> dict:
    """BTMiner V3 success envelope (code 0)."""
    return {"code": 0, "when": 0, "msg": msg, "desc": "dcent-sim"}


def _v3_denied(reason: str) -> dict:
    """BTMiner V3 write-refused envelope (code 1), fail-closed.

    The ``msg`` is deliberately free of the token/auth/password/permission/
    account/sign words so the backend's ``_classify_reply`` maps it to
    OUTCOME_API_NOT_ALLOWED (write-api-not-enabled), NOT AUTH_DENIED.
    """
    return {
        "code": 1,
        "when": 0,
        "msg": "write-api-not-enabled: research-preview simulator is read-only",
        "desc": reason,
    }


@dataclass(frozen=True)
class PoolLine:
    url: str = "stratum+tcp://public-pool.io:21496"
    user: str = "bc1qexampleworker.sim"
    password: str = "x"
    status: str = "Alive"


@dataclass(frozen=True)
class DeviceProfile:
    """A fully-specified simulated miner. All transport answers derive from it."""

    key: str
    # identity
    hostname: str = "sim-miner"
    mac: str = "aa:bb:cc:dd:ee:ff"
    make: str = "bitmain"
    model: str = "Antminer S9"
    firmware: str = "stock"
    firmware_version: str = "stock"
    board_target: str = "am1-s9"
    board_family: str = "am1"
    asic: str = "BM1387"
    # which transports this device answers on
    speaks_cgminer: bool = True
    speaks_btminer: bool = False
    speaks_btminer_v3: bool = False  # WhatsMiner BTMiner V3 :4433 length-prefixed
    speaks_axeos: bool = False
    speaks_ssh: bool = True
    read_only_cgminer: bool = False  # writes -> permission-denied when True
    # CGMiner VERSION record. cgminer_type (the wire's ``Type`` field, which
    # real detection reads back as the model) is DERIVED from ``model`` when
    # left blank — see __post_init__ — so a profile cannot claim one model over
    # HTTP/SSH and a different one over CGMiner.
    cgminer_type: str = ""
    cgminer_prod: str = ""            # Avalon PROD field; empty for Bitmain
    avalon_model: str = ""
    avalon_hwtype: str = ""
    avalon_swtype: str = ""
    bmminer_version: str = "bmminer 1.0"
    api_version: str = "3.1"
    # live health
    hashrate_ghs: float = 13500.0
    accepted: int = 120
    rejected: int = 1
    hw_errors: int = 0
    elapsed: int = 3600
    board_count: int = 3
    temps: tuple = (62.0, 64.0, 63.0)
    fan_rpm: tuple = (4200, 4350)
    power_w: float = 1300.0
    pools: tuple = (PoolLine(),)
    # SSH GATHER_STATE facts (for preflight.parse_miner_state)
    soc: str = "zynq"
    uio_count: int = 12
    mtd_count: int = 3
    kernel_ver: str = "4.6.0-xilinx"
    arch: str = "armv7l"
    has_ubi: str = "no"
    ssh_user: str = "root"
    ssh_password: str = "root"
    # free-form extra gather KEY=value lines
    gather_extra: tuple = ()
    # simulator-only failure modes, never inferred from live hardware
    simulator_faults: tuple = ()

    def __post_init__(self) -> None:
        # Derive the CGMiner VERSION Type from the model so identity is coherent
        # across transports by construction (frozen dataclass → object.__setattr__).
        if not self.cgminer_type:
            object.__setattr__(self, "cgminer_type", self.model)

    # ── health variants ────────────────────────────────────────────────
    def degraded(self, kind: str) -> "DeviceProfile":
        """Return a copy in a named, SINGLE-SIGNAL degraded state.

        Each variant flips exactly one signal for failure-path testing; they are
        deliberately NOT coupled physical states (a ``dead-fan`` device does not
        also model rising temperatures over time). ``over-temp`` pushes every
        board past a thermal ceiling; ``dead-fan`` stops the fans; ``zero-hash``
        drops hashrate to 0 with rising hw errors; ``dead`` marks the device
        unreachable on every transport.
        """
        if kind == "over-temp":
            hot = tuple(105.0 for _ in (self.temps or (0.0,)))
            return replace(self, key=f"{self.key}-over-temp", temps=hot)
        if kind == "dead-fan":
            return replace(self, key=f"{self.key}-dead-fan", fan_rpm=tuple(0 for _ in (self.fan_rpm or (0,))))
        if kind == "zero-hash":
            return replace(
                self, key=f"{self.key}-zero-hash", hashrate_ghs=0.0,
                accepted=0, hw_errors=9999, temps=tuple(30.0 for _ in (self.temps or (0.0,))),
            )
        if kind == "dead":
            return replace(
                self, key=f"{self.key}-dead", speaks_cgminer=False,
                speaks_btminer=False, speaks_axeos=False, speaks_ssh=False,
            )
        raise ValueError(f"unknown degraded kind {kind!r}")

    # ── deterministic fault variants for offline install/recovery tests ────
    def faulted(self, kind: str) -> "DeviceProfile":
        """Return a copy with a named offline fault injected.

        These are simulator contract fixtures, not hardware claims. They expose
        the exact KEY=value evidence that planner/preflight tests consume while
        keeping each fault isolated and reproducible.
        """
        extra = tuple(self.gather_extra)
        faults = tuple(dict.fromkeys((*self.simulator_faults, kind)))
        key = f"{self.key}-{kind}"

        if kind == "bad-config":
            return replace(
                self,
                key=key,
                pools=(PoolLine(url="", user="", password="", status="Dead"),),
                simulator_faults=faults,
                gather_extra=extra + (
                    "SIM_FAULT=bad-config",
                    "CONFIG_VALID=no",
                    "CONFIG_ERROR=missing_pool_url",
                ),
            )
        if kind == "interrupted-install":
            return replace(
                self,
                key=key,
                simulator_faults=faults,
                gather_extra=extra + (
                    "SIM_FAULT=interrupted-install",
                    "INSTALL_WRITE_STATE=staged_write_failed",
                    "ROLLBACK_REQUIRED=yes",
                ),
            )
        if kind == "pic-nack":
            return replace(
                self,
                key=key,
                simulator_faults=faults,
                gather_extra=extra + (
                    "SIM_FAULT=pic-nack",
                    "DSPIC_ACK=0x21=nack",
                    "DSPIC_FRAMED=0x21=",
                ),
            )
        if kind == "pic-silent":
            return replace(
                self,
                key=key,
                simulator_faults=faults,
                gather_extra=extra + (
                    "SIM_FAULT=pic-silent",
                    "DSPIC_PROBE=0x22=0xff",
                    "DSPIC_ACK=0x22=silent",
                    "DSPIC_FRAMED=0x22=",
                ),
            )
        if kind == "eeprom-corrupt":
            return replace(
                self,
                key=key,
                simulator_faults=faults,
                gather_extra=extra + (
                    "SIM_FAULT=eeprom-corrupt",
                    "EEPROM_PROBE=0x51=99 00 ff 10",
                    "EEPROM_STATE=corrupt",
                ),
            )
        raise ValueError(f"unknown simulator fault {kind!r}")

    def install_lifecycle_dry_run(self) -> tuple:
        """Deterministic offline install lifecycle for one simulated target."""
        interrupted = "interrupted-install" in self.simulator_faults
        rows = [
            ("preflight", "ok", "profile accepted", False),
            ("backup", "ok", "backup manifest staged", False),
            (
                "write",
                "failed" if interrupted else "ok",
                "staged_write_failure" if interrupted else "inactive slot written",
                interrupted,
            ),
            (
                "reboot-marker",
                "blocked" if interrupted else "ok",
                "rollback required before reboot" if interrupted else "boot marker staged",
                interrupted,
            ),
            (
                "post-boot-verify",
                "skipped" if interrupted else "ok",
                "write failed before reboot" if interrupted else "post boot marker verified",
                interrupted,
            ),
            (
                "rollback",
                "triggered" if interrupted else "not_required",
                "rollback_triggered" if interrupted else "clean dry-run",
                False,
            ),
        ]
        return tuple(
            {
                "state": state,
                "status": status,
                "detail": detail,
                "rollback_required": rollback_required,
            }
            for state, status, detail, rollback_required in rows
        )

    # ── CGMiner reply builders (match transport/cgminer_api.py shapes) ──
    def _avg_temp(self) -> float:
        vals = [t for t in self.temps if t]
        return round(sum(vals) / len(vals), 1) if vals else 0.0

    def version_reply(self) -> dict:
        record = {
            "CGMiner": self.bmminer_version,
            "API": self.api_version,
        }
        if self.avalon_hwtype:
            record.update(
                PROD=self.cgminer_prod, MODEL=self.avalon_model,
                HWTYPE=self.avalon_hwtype, SWTYPE=self.avalon_swtype,
                CGVERSION=self.firmware_version, LVERSION=self.firmware_version,
                BVERSION=self.firmware_version,
            )
        else:
            record.update(BMMiner=self.bmminer_version, Type=self.cgminer_type,
                          Miner=self.firmware_version)
            if self.cgminer_prod:
                record["PROD"] = self.cgminer_prod
        return {"STATUS": _status_ok("versions"), "VERSION": [record], "id": 1}

    def summary_reply(self) -> dict:
        mhs = self.hashrate_ghs * 1000.0
        return {
            "STATUS": _status_ok("summary"),
            "SUMMARY": [{
                "GHS 5s": self.hashrate_ghs,
                "GHS av": self.hashrate_ghs,
                "MHS av": mhs,
                "Accepted": self.accepted,
                "Rejected": self.rejected,
                "Hardware Errors": self.hw_errors,
                "Elapsed": self.elapsed,
                "Temperature": self._avg_temp(),
            }],
            "id": 1,
        }

    def pools_reply(self) -> dict:
        pools = []
        for i, p in enumerate(self.pools):
            pools.append({
                "POOL": i, "URL": p.url, "Status": p.status,
                "Priority": i, "User": p.user, "Stratum Active": p.status == "Alive",
            })
        return {"STATUS": _status_ok("pools"), "POOLS": pools, "id": 1}

    def devs_reply(self) -> dict:
        per_board = (self.hashrate_ghs * 1000.0) / self.board_count if self.board_count else 0.0
        devs = []
        for i in range(self.board_count):
            temp = self.temps[i] if i < len(self.temps) else self._avg_temp()
            devs.append({
                "ASC": i, "Enabled": "Y",
                "Status": "Alive" if self.hashrate_ghs > 0 else "Sick",
                "MHS 5s": per_board, "MHS av": per_board,
                "Temperature": temp, "Accepted": self.accepted // max(self.board_count, 1),
                "Hardware Errors": self.hw_errors // max(self.board_count, 1),
            })
        return {"STATUS": _status_ok("devs"), "DEVS": devs, "id": 1}

    def stats_reply(self) -> dict:
        stats = {"STATS": 0, "Elapsed": self.elapsed, "GHS 5s": self.hashrate_ghs}
        for i, rpm in enumerate(self.fan_rpm):
            stats[f"fan{i + 1}"] = rpm
        for i, t in enumerate(self.temps):
            stats[f"temp{i + 1}"] = t
        if self.avalon_hwtype:
            temp = max((t for t in self.temps if t), default=-273)
            fields = [f"TMax[{temp}]", f"PS[0 0 0 0 {self.power_w} 0 0]",
                      f"MGHS[{self.hashrate_ghs}]"]
            fields.extend(f"Fan{index}[{rpm}]" for index, rpm in enumerate(self.fan_rpm, 1))
            summary = " ".join(fields)
            if self.avalon_model == "Q":
                stats["MM ID0:Summary"] = "'STATS':{" + summary + "}"
            else:
                stats["MM ID0"] = summary
        return {"STATUS": _status_ok("stats"), "STATS": [stats], "id": 1}

    def ascset_reply(self, parameter: Optional[str] = None) -> dict:
        """Reply to an Avalon ``ascset|<board>,<subverb>,<args...>`` pipe write.

        Emits the Avalon-specific STATUS codes the real backend keys on
        (``backends/avalon.py::_outcome_from_reply``): Code 119 (accept) when the
        profile is writable, Code 120 (refuse) when it is ``read_only_cgminer``
        — NOT the generic S/E Code 22/45 that ``cgminer_reply``'s write fallback
        uses, so the backend's ascset code branch (not just the S/I letter
        fallback) runs over a real loopback socket. Shipped Avalon profiles are
        read-only, so they exercise the fail-closed Code-120 path by default.
        """
        param = (parameter or "").strip()
        parts = param.split(",")            # "<board>,<subverb>,<args...>"
        subverb = parts[1] if len(parts) > 1 else (parts[0] or "ascset")
        if self.read_only_cgminer:
            return {"STATUS": _status_ascset_err(f"{subverb}: API not allowed"), "id": 1}
        return {"STATUS": _status_ascset_ok(f"ASC 0 set info: {subverb}"), "id": 1}

    def cgminer_reply(self, command: str, parameter: Optional[str] = None) -> dict:
        """Dispatch a CGMiner command verb to the matching reply.

        Reads (version/summary/pools/devs/stats) return the profile's data.
        The Avalon ``ascset`` write verb routes to :meth:`ascset_reply` (Avalon
        STATUS codes 119/120). Any other write (addpool/switchpool/…) returns a
        success STATUS unless the profile is ``read_only_cgminer`` (then
        permission-denied), so both the read and privileged-write transports can
        be exercised against the sim.
        """
        verb = (command or "").strip().lower()
        reads = {
            "version": self.version_reply, "summary": self.summary_reply,
            "pools": self.pools_reply, "devs": self.devs_reply,
            "stats": self.stats_reply,
        }
        if verb in reads:
            return reads[verb]()
        if verb == "estats" and self.avalon_hwtype:
            return self.stats_reply()
        if verb == "ascset":
            return self.ascset_reply(parameter)
        # any other verb is treated as a privileged write
        if self.read_only_cgminer:
            return {"STATUS": _status_denied(f"{verb}: API not allowed"), "id": 1}
        return {"STATUS": _status_ok(f"{verb} accepted"), "id": 1}

    def btminer_reply(self, command: str) -> dict:
        """Dispatch a BTMiner ``{"cmd": ...}`` verb to a read-only reply.

        Plaintext reads return profile data. Any privileged or unknown command
        returns a write-API-disabled envelope so research-preview Whatsminer
        profiles cannot be mistaken for a writable surface.
        """
        cmd = (command or "").strip().lower()
        if cmd == "get_version":
            return {"STATUS": "S", "Msg": {
                "api_ver": self.api_version,
                "fw_ver": self.firmware_version,
                "platform": self.soc.upper(),
                "miner_type": self.model,
                "model": self.model,
            }}
        if cmd in {"summary", "status"}:
            fan_in = self.fan_rpm[0] if self.fan_rpm else 0
            fan_out = self.fan_rpm[1] if len(self.fan_rpm) > 1 else fan_in
            return {"STATUS": "S", "Msg": {
                "MHS av": self.hashrate_ghs * 1000.0,
                "HS RT": self.hashrate_ghs * 1000.0,
                "Accepted": self.accepted,
                "Rejected": self.rejected,
                "Hardware Errors": self.hw_errors,
                "Elapsed": self.elapsed,
                "Uptime": self.elapsed,
                "Power": self.power_w,
                "Env Temp": self._avg_temp(),
                "Chip Temp Max": max(self.temps) if self.temps else 0.0,
                "Fan Speed In": fan_in,
                "Fan Speed Out": fan_out,
            }}
        if cmd == "pools":
            return {"STATUS": "S", "Msg": [
                {"URL": p.url, "User": p.user, "Pass": p.password, "Status": p.status}
                for p in self.pools
            ]}
        if cmd == "get_miner_info":
            return {"STATUS": "S", "Msg": {
                "mac": self.mac,
                "hostname": self.hostname,
                "model": self.model,
                "miner_type": self.model,
                "platform": self.soc.upper(),
                "board_target": self.board_target,
                "asic": self.asic,
            }}
        if cmd == "get_psu":
            return {"STATUS": "S", "Msg": {
                "name": "sim-readonly",
                "power": self.power_w,
                "vendor": self.make,
            }}
        if cmd == "get_error_code":
            return {"STATUS": "S", "Msg": {"error_code": []}}
        if cmd == "devdetails":
            per_board = (self.hashrate_ghs * 1000.0) / self.board_count if self.board_count else 0.0
            return {"STATUS": "S", "Msg": [
                {"ASC": i, "Chip": self.asic, "MHS av": per_board}
                for i in range(self.board_count)
            ]}
        return {
            "STATUS": "E",
            "Msg": "write-api-not-enabled: research-preview simulator is read-only",
        }

    # ── BTMiner V3 (:4433 length-prefixed) reply builder ───────────────
    def _v3_device_info_msg(self) -> dict:
        """The ``msg`` object a V3 ``get.device.info`` returns (salt + facts)."""
        return {
            "salt": WHATSMINER_V3_SIM_SALT,
            "version": {"fw_ver": self.firmware_version},
            "miner": {"type": self.model, "miner_type": self.model},
            "system": {"fwversion": self.firmware_version, "platform": self.soc.upper()},
            "network": {"mac": self.mac, "hostname": self.hostname},
            "power": {"power": self.power_w},
        }

    def _v3_summary_msg(self) -> dict:
        """The summary object a V3 ``get.miner.status`` returns.

        Carries the exact keys backends/whatsminer_v3.py::get_status reads
        (CGMiner-family unit-tagged ``GHS 5s`` / ``MHS av`` / ``HS RT`` plus the
        title-case status fields).
        """
        fan_in = self.fan_rpm[0] if self.fan_rpm else 0
        fan_out = self.fan_rpm[1] if len(self.fan_rpm) > 1 else fan_in
        return {
            "GHS 5s": self.hashrate_ghs,
            "MHS av": self.hashrate_ghs * 1000.0,
            "HS RT": self.hashrate_ghs * 1000.0,
            "Accepted": self.accepted,
            "Rejected": self.rejected,
            "Hardware Errors": self.hw_errors,
            "Elapsed": self.elapsed,
            "Power": self.power_w,
            "Temperature": self._avg_temp(),
            "Fan Speed In": fan_in,
            "Fan Speed Out": fan_out,
        }

    def btminer_v3_reply(self, request: dict) -> dict:
        """Dispatch a BTMiner **V3** length-prefixed request to a read-only envelope.

        The V3 wire is a ``{"cmd","param",...}`` object inside a 4-byte-LE length
        frame; the reply is a ``{"code","when","msg","desc"}`` envelope (``code
        0`` == success). Reads (``get.device.info`` / ``get.miner.status``) return
        coherent profile data. Every ``set.*`` write and any unknown verb fails
        closed with a write-api-not-enabled envelope so a research-preview V3
        profile can never be mistaken for a writable surface.
        """
        if not isinstance(request, dict):
            return _v3_denied("malformed request (non-dict)")
        cmd = str(request.get("cmd", "")).strip()
        param = request.get("param")
        if cmd == "get.device.info":
            return _v3_ok(self._v3_device_info_msg())
        if cmd == "get.miner.status":
            if param == "pools":
                return _v3_ok({"pools": [
                    {"url": p.url, "account": p.user, "passwd": p.password, "status": p.status}
                    for p in self.pools
                ]})
            return _v3_ok({"summary": self._v3_summary_msg()})
        if cmd.startswith("set."):
            return _v3_denied(f"{cmd}: write-api-not-enabled")
        return _v3_denied(f"{cmd}: unsupported read")

    # ── AxeOS HTTP body (/api/system/info) ─────────────────────────────
    def system_info(self) -> dict:
        return {
            "version": self.firmware_version,
            "model": self.model,
            "boardTarget": self.board_target,
            "ASICModel": self.asic,
            "hostname": self.hostname,
            "macAddr": self.mac,
            # AxeOS reports hashRate in GH/s on the wire (ESP-Miner
            # http_server.c current_hashrate, rendered "Gh/s"). Emit it faithful
            # to the wire, NOT the historical /1000 backend belief.
            "hashRate": self.hashrate_ghs,
            "temp": self._avg_temp(),
            "fanrpm": self.fan_rpm[0] if self.fan_rpm else 0,
            "power": self.power_w,
            "sharesAccepted": self.accepted,
            "sharesRejected": self.rejected,
            "uptimeSeconds": self.elapsed,
        }

    # ── SSH GATHER_STATE stdout (preflight.parse_miner_state input) ────
    def gather_stdout(self) -> str:
        """A GATHER_STATE_CMD-shaped stdout block (KEY=value + GATHER_DONE).

        Mirrors the shape ``core.preflight.parse_miner_state`` consumes, built
        from this profile so the SSH answer stays coherent with the CGMiner/HTTP
        identity.
        """
        lines = [
            f"KERNEL_VER={self.kernel_ver}",
            f"HOSTNAME={self.hostname}",
            f"ARCH={self.arch}",
            f"MAC={self.mac}",
            f"FW_TYPE={self.firmware}",
            f"FW_VER={self.firmware_version}",
            f"SOC={self.soc}",
            f"UIO_COUNT={self.uio_count}",
            f"MTD_COUNT={self.mtd_count}",
            f"HAS_UBI={self.has_ubi}",
            "HAS_FLASH_ERASE=yes",
            "HAS_NANDWRITE=yes",
            "HAS_UBIUPDATEVOL=yes",
            "HAS_UBIFORMAT=yes",
            "HAS_NANDDUMP=yes",
            "HAS_SHA256SUM=yes",
            "TMP_FREE_KB=180000",
            "RAM_MB=512",
            "NAND_BLOCK0=ok",
            f"HWID={self.board_target}",
            f"MODEL={self.model}",
            *self.gather_extra,
            "GATHER_DONE",
        ]
        return "\n".join(lines) + "\n"

    def to_dict(self) -> dict:
        return {
            "key": self.key, "model": self.model,
            "firmware": self.firmware, "board_target": self.board_target,
            "board_family": self.board_family, "asic": self.asic,
            "speaks_cgminer": self.speaks_cgminer, "speaks_btminer": self.speaks_btminer,
            "speaks_btminer_v3": self.speaks_btminer_v3,
            "speaks_axeos": self.speaks_axeos,
            "speaks_ssh": self.speaks_ssh, "hashrate_ghs": self.hashrate_ghs,
            "simulator_faults": self.simulator_faults,
            "install_lifecycle": self.install_lifecycle_dry_run(),
        }


# ── Catalog-seeded default profiles ────────────────────────────────────────
# Curated (board_target, firmware, model, asic, extra-kwargs) seeds. The ASIC
# is PINNED per target — NOT taken as chips[0] of the catalog's row-granularity
# ASIC set, which mixes a whole generation's chips (e.g. amlogic-s21 →
# {BM1368, BM1370}). board_family is filled from the catalog; both the family
# match and that the pinned ASIC is one of the target's catalog chips are
# enforced by tests/test_simulators.py.
_PROFILE_SEEDS: tuple = (
    ("am1-s9", "stock", "Antminer S9", "BM1387", dict(
        make="bitmain", soc="zynq", uio_count=12,
        mtd_count=3, hashrate_ghs=13500.0, board_count=3, speaks_cgminer=True)),
    ("am2-s19jpro-zynq", "braiinsos", "Antminer S19j Pro", "BM1362", dict(
        make="bitmain", firmware_version="22.08.1-plus",
        soc="zynq", uio_count=19, mtd_count=5, hashrate_ghs=104000.0, board_count=3,
        temps=(58.0, 61.0, 60.0), power_w=3100.0)),
    ("amlogic-s21", "stock", "Antminer S21", "BM1368", dict(
        make="bitmain", soc="amlogic", uio_count=0,
        mtd_count=0, hashrate_ghs=200000.0, board_count=3, temps=(52.0, 55.0, 54.0),
        power_w=3500.0, kernel_ver="5.4.0-amlogic")),
    ("bitaxe-gamma", "bitaxe", "Bitaxe Gamma", "BM1370", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=1200.0, board_count=1,
        temps=(55.0,), fan_rpm=(4800,), power_w=15.0)),
    # ── the rest of the mission-supported Antminer matrix (Zynq + Amlogic) ──
    # Hashrate/power figures are plausible per-SKU FIXTURES, not spec claims —
    # they make the simulated device coherent, not authoritative.
    ("am1-s15", "stock", "Antminer S15", "BM1391", dict(
        make="bitmain", soc="zynq", uio_count=12, mtd_count=3,
        hashrate_ghs=28000.0, board_count=3, temps=(66.0, 68.0, 67.0),
        fan_rpm=(4800, 4900), power_w=1650.0)),
    ("am2-s17", "stock", "Antminer S17", "BM1397", dict(
        make="bitmain", soc="zynq", uio_count=12, mtd_count=3,
        hashrate_ghs=56000.0, board_count=3, temps=(68.0, 70.0, 69.0),
        fan_rpm=(5000, 5100), power_w=2520.0)),
    ("am2-s19", "stock", "Antminer S19", "BM1398", dict(
        make="bitmain", soc="zynq", uio_count=12, mtd_count=3,
        hashrate_ghs=95000.0, board_count=3, temps=(62.0, 64.0, 63.0),
        fan_rpm=(5400, 5500), power_w=3250.0)),
    ("am2-s19pro", "stock", "Antminer S19 Pro", "BM1398", dict(
        make="bitmain", soc="zynq", uio_count=12, mtd_count=3,
        hashrate_ghs=110000.0, board_count=3, temps=(60.0, 63.0, 62.0),
        fan_rpm=(5400, 5500), power_w=3250.0)),
    ("amlogic-s21pro", "stock", "Antminer S21 Pro", "BM1370", dict(
        make="bitmain", soc="amlogic", uio_count=0, mtd_count=0,
        hashrate_ghs=234000.0, board_count=3, temps=(50.0, 53.0, 52.0),
        fan_rpm=(5800, 5900), power_w=3531.0, kernel_ver="5.4.0-amlogic")),
    # Amlogic-AXG (A113D, axg_s400, Platform:0x0811) BHB56xx control board — the
    # am3-aml install class (S19 XP / S19K(Pro) / S21 share this board). Modeled
    # after the lab unit-class LOCKED stock S19K Pro reference unit: it answers the
    # stock CGMiner API but has NO usable root SSH (speaks_ssh=False), which is
    # exactly why the vendor-SD-recovery route exists. The AXG hardware markers
    # (dtb / platform / control board / boot-slot) are carried as gather_extra so
    # `core.am3aml_install` can exercise the marker-corroborated ID path offline.
    ("amlogic-s19k", "stock", "Antminer S19K Pro", "BM1366", dict(
        make="bitmain", soc="amlogic", arch="aarch64", uio_count=0, mtd_count=7,
        speaks_ssh=False, hashrate_ghs=120000.0, board_count=3,
        temps=(56.0, 59.0, 58.0), fan_rpm=(5600, 5700), power_w=2900.0,
        kernel_ver="5.4.0-amlogic",
        gather_extra=(
            "DTB=axg_s400_antminer.dtb",
            "PLATFORM=0x0811",
            "CONTROL_BOARD=BHB56xx",
            "BOOT_SLOT_DEV=/dev/nand_env",
        ))),
    ("amlogic-s21xp", "stock", "Antminer S21 XP", "BM1370", dict(
        make="bitmain", soc="amlogic", uio_count=0, mtd_count=0,
        hashrate_ghs=270000.0, board_count=3, temps=(48.0, 51.0, 50.0),
        fan_rpm=(5900, 6000), power_w=3645.0, kernel_ver="5.4.0-amlogic")),
    # ── the mission-supported Bitaxe/ESP models (AxeOS only) ────────────────
    ("bitaxe-max", "bitaxe", "Bitaxe Max", "BM1397", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=450.0, board_count=1,
        temps=(58.0,), fan_rpm=(4000,), power_w=15.0)),
    ("bitaxe-ultra", "bitaxe", "Bitaxe Ultra", "BM1366", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=500.0, board_count=1,
        temps=(56.0,), fan_rpm=(4200,), power_w=15.0)),
    ("bitaxe-supra", "bitaxe", "Bitaxe Supra", "BM1368", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=700.0, board_count=1,
        temps=(57.0,), fan_rpm=(4400,), power_w=18.0)),
    ("bitaxe-hex-ultra", "bitaxe", "Bitaxe Hex Ultra", "BM1366", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=3000.0, board_count=6,
        temps=(55.0, 56.0, 57.0, 56.0, 55.0, 58.0), fan_rpm=(4600, 4700), power_w=90.0)),
    ("bitaxe-hex-supra", "bitaxe", "Bitaxe Hex Supra", "BM1368", dict(
        make="bitaxe", speaks_cgminer=False, speaks_axeos=True, speaks_ssh=False,
        firmware_version="v2.4.0", hashrate_ghs=4200.0, board_count=6,
        temps=(56.0, 57.0, 58.0, 57.0, 56.0, 59.0), fan_rpm=(4800, 4900), power_w=110.0)),
    # Research-preview family profiles prove host-side wire contracts only.
    # They intentionally report zero hashrate and zero accepted shares until
    # real accepted-share proof exists.
    ("whatsminer-m60s", "stock-whatsminer", "WhatsMiner M60S", "K-series", dict(
        make="microbt", speaks_cgminer=False, speaks_btminer=True, speaks_ssh=False,
        firmware_version="btminer-research-preview", api_version="2.2.2",
        soc="h616", arch="aarch64", kernel_ver="5.4.0-h616",
        uio_count=0, mtd_count=4, hashrate_ghs=0.0, accepted=0,
        rejected=0, hw_errors=0, board_count=3, temps=(0.0, 0.0, 0.0),
        fan_rpm=(0, 0), power_w=0.0)),
    ("avalon-q-k230", "stock-canaan", "Avalon Q", "A3197/A3198", dict(
        make="canaan", read_only_cgminer=True, speaks_ssh=False,
        firmware_version="25052801_14a19a2", soc="k230", arch="riscv64",
        kernel_ver="5.10.0-k230", cgminer_prod="Avalon Q",
        avalon_model="Q", avalon_hwtype="Q_MM1v1_X1", avalon_swtype="MM319",
        bmminer_version="4.11.1", api_version="3.7",
        hashrate_ghs=0.0, accepted=0, rejected=0, hw_errors=0,
        board_count=1, temps=(0.0,), fan_rpm=(0, 0, 0, 0), power_w=0.0)),
    ("avalon-mini3", "stock-canaan", "Avalon Mini 3", "A3197S", dict(
        make="canaan", read_only_cgminer=True, speaks_ssh=False,
        firmware_version="25061801_6cfb09a", soc="", arch="", kernel_ver="",
        cgminer_prod="Avalon Mini3", avalon_model="Mini3",
        avalon_hwtype="M_MM1v1_X1", avalon_swtype="MM319",
        bmminer_version="4.11.1", api_version="3.7",
        hashrate_ghs=0.0, accepted=0, rejected=0, hw_errors=0,
        board_count=1, temps=(0.0,), fan_rpm=(0,), power_w=0.0)),
    ("avalon-nano3", "stock-canaan", "Avalon Nano 3", "A319x", dict(
        make="canaan", read_only_cgminer=True, speaks_ssh=False,
        firmware_version="avalon-phase1-shim", soc="k230", arch="riscv64",
        kernel_ver="5.10.0-k230", cgminer_prod="Avalon Nano 3",
        hashrate_ghs=0.0, accepted=0, rejected=0, hw_errors=0,
        board_count=1, temps=(0.0,), fan_rpm=(0,), power_w=0.0)),
)


def build_default_profiles() -> tuple:
    """One healthy :class:`DeviceProfile` per curated catalog board.

    board_family is pulled from :mod:`board_catalog` (so the sim can never
    disagree with the spine about a board's family); the ASIC is the seed's
    PINNED per-target chip, cross-checked against the catalog's chip set.
    """
    from dcent_toolbox.core.board_catalog import lookup_board

    out = []
    for board_target, firmware, model, asic, extra in _PROFILE_SEEDS:
        descriptor = lookup_board(board_target)
        family = descriptor.board_family if descriptor else "unknown"
        chips = descriptor.asic_chips if descriptor else ()
        if chips and asic not in chips:
            raise ValueError(
                f"sim profile for {board_target} pins asic {asic!r} not in "
                f"catalog chips {chips!r}"
            )
        key = f"{board_target}-{firmware}-healthy"
        out.append(DeviceProfile(
            key=key, model=model, firmware=firmware,
            board_target=board_target, board_family=family, asic=asic, **extra,
        ))
    return tuple(out)


def default_profile(board_target: str) -> DeviceProfile:
    """Return the healthy default profile for ``board_target`` (KeyError if none)."""
    for profile in build_default_profiles():
        if profile.board_target == board_target:
            return profile
    raise KeyError(f"no default sim profile for board_target {board_target!r}")


def whatsminer_v3_profile() -> DeviceProfile:
    """Standalone factory: a WhatsMiner M60S running BTMiner **V3** firmware.

    Deliberately NOT seeded into :data:`_PROFILE_SEEDS` /
    :func:`build_default_profiles`. A V3-only profile speaks neither
    cgminer/axeos nor the V2 btminer dialect, so it has no ``dcent simulate``
    self-test path and would break the strict auto-parametrized default-profile
    tests (the hashrate-ghs-contract self-test, the ``cgminer/btminer/axeos``
    dialect whitelist, and the ``board_target`` collision with the shipped
    ``whatsminer-m60s`` seed). Constructing it via :func:`replace` from that
    shipped read-only seed inherits the catalog-coherent
    ``board_family``/``asic`` and the zero-hash research-preview posture; the
    date-prefixed ``firmware_version`` makes ``fw_ver_is_v3`` True so selection
    and detection route it to the V3 backend.
    """
    return replace(
        default_profile("whatsminer-m60s"),
        key="whatsminer-m60s-v3-healthy",
        firmware_version="20250115.22.REL",
        api_version="3.0.0",
        speaks_btminer=False,
        speaks_btminer_v3=True,
    )
