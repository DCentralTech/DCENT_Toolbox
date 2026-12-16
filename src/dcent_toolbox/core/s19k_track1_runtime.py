# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S19k Pro Track1 /tmp runtime — toolbox-driven, not a NAND writer.

Braiins A113D kernel may report aarch64. Userspace is armhf. Staging an
aarch64 ``dcentrald`` is a refuse. Generic ``execute_install`` runtime-only
stops bosminer — this module must never do that.

Host-key OpenSSH (BatchMode) is the tryable transport. Password dry-run
is never ready. flash_allowed=false. mining_claimed=false.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Optional


__all__ = [
    "ARMHF_TARGET",
    "AARCH64_TARGET",
    "BOARD_TARGET_MARKER",
    "LIVE_BOARD_TARGET_ALIASES",
    "extract_s19k_live_board_target",
    "inspect_s19k_track1_binary",
    "locate_s19k_track1_runtime_binary",
    "locate_s19k_track1_runtime_config",
    "config_is_track1_safe",
    "OpenSSHHostKeySession",
    "stage_s19k_track1_tmp",
]

ARMHF_TARGET = "armv7-unknown-linux-musleabihf"
AARCH64_TARGET = "aarch64-unknown-linux-musl"
BOARD_TARGET_MARKER = "am3-s19k"
PLATFORM_MARKER = "am3-aml-s19k"
BOARD_FAMILY_MARKER = "am3-aml-s19kpro"
# Same set as dcentos S19K_LIVE_IDENTITY_ALIASES / Wave 126 CFG_BT.
LIVE_BOARD_TARGET_ALIASES = ("am3-s19k", "am3-s19kpro", "am3-aml-s19kpro")
_BOARD_TARGET_RE = re.compile(
    r'(?m)^board_target\s*=\s*"(am3-s19k|am3-s19kpro|am3-aml-s19kpro)"'
)


def extract_s19k_live_board_target(text: str) -> Optional[str]:
    """Admit Wave 118 live aliases. Do not rewrite them to am3-s19k."""

    match = _BOARD_TARGET_RE.search(text)
    return match.group(1) if match else None
_EM_ARM = 40
_ELF_MAGIC = b"\x7fELF"


def _projects_root() -> Path:
    # .../src/dcent_toolbox/core/this.py → projects/
    return Path(__file__).resolve().parents[4]


def inspect_s19k_track1_binary(path: Path | str) -> dict[str, Any]:
    """Fail-closed ELF gate. Filename is not proof. aarch64 is refused."""

    p = Path(path)
    payload: dict[str, Any] = {
        "path": str(p),
        "present": p.is_file(),
        "ok": False,
        "elf32_arm_hf": False,
        "reason": "",
        "size": 0,
        "sha256": "",
    }
    if not p.is_file():
        payload["reason"] = "binary-missing"
        return payload
    data = p.read_bytes()
    payload["size"] = len(data)
    payload["sha256"] = hashlib.sha256(data).hexdigest()
    name = p.as_posix().lower()
    parts = [part.lower() for part in p.parts]
    if (
        AARCH64_TARGET in name
        or any(part.startswith("aarch64") for part in parts)
        or "aarch64" in p.name.lower()
    ):
        payload["reason"] = "refused-aarch64-path-s19k-userspace-is-armhf"
        return payload
    if len(data) < 20 or data[:4] != _ELF_MAGIC:
        payload["reason"] = "not-elf"
        return payload
    ei_class = data[4]
    if ei_class != 1:
        payload["reason"] = "refused-elf64-s19k-userspace-is-armhf"
        return payload
    e_machine = int.from_bytes(data[18:20], "little")
    if e_machine != _EM_ARM:
        payload["reason"] = f"refused-machine-{e_machine}-not-arm"
        return payload
    payload["elf32_arm_hf"] = True
    payload["ok"] = True
    payload["reason"] = "elf32-arm"
    return payload


def locate_s19k_track1_runtime_binary(
    extra: Optional[Path] = None,
) -> Optional[Path]:
    """Prefer DCENT_S19K_RUNTIME_BINARY, then sibling armv7 musleabihf."""

    candidates: list[Path] = []
    if extra is not None:
        candidates.append(Path(extra))
    env = (
        os.environ.get("DCENT_S19K_RUNTIME_BINARY", "").strip()
        or os.environ.get("DCENT_RUNTIME_BINARY", "").strip()
    )
    if env:
        candidates.append(Path(env).expanduser())
    root = _projects_root()
    candidates.append(
        root
        / "dcentos"
        / "dcentrald"
        / "target"
        / ARMHF_TARGET
        / "release"
        / "dcentrald"
    )
    for cand in candidates:
        info = inspect_s19k_track1_binary(cand)
        if info["ok"]:
            return Path(info["path"])
    return None


def _strip_bom(text: str) -> str:
    if text.startswith("\ufeff"):
        return text[1:]
    return text


def config_is_track1_safe(path: Path | str) -> dict[str, Any]:
    """Require mining-off + typed identity. Refuse flash verbs."""

    p = Path(path)
    out: dict[str, Any] = {
        "path": str(p),
        "present": p.is_file(),
        "ok": False,
        "reason": "",
        "http_port": 0,
        "board_target": "",
    }
    if not p.is_file():
        out["reason"] = "config-missing"
        return out
    text = _strip_bom(p.read_text(encoding="utf-8", errors="replace"))
    low = text.lower()
    if any(tok in low for tok in ("flash_erase", "nandwrite", "fw_setenv", "fw_printenv")):
        out["reason"] = "config-contains-flash-or-env-verb"
        return out
    if not re.search(r'(?m)^target\s*=\s*"am3-aml-s19k"', text):
        out["reason"] = "config-missing-platform-target"
        return out
    board_target = extract_s19k_live_board_target(text)
    if board_target is None:
        out["reason"] = "config-missing-board-target"
        return out
    out["board_target"] = board_target
    mining = re.search(r"(?ms)^\[mining\](.*?)(?:^\[|\Z)", text)
    if mining is None or not re.search(r"(?m)^enabled\s*=\s*false\b", mining.group(1)):
        out["reason"] = "config-mining-not-disabled"
        return out
    port_m = re.search(r"(?m)^\s*http_port\s*=\s*(\d+)\s*$", text)
    out["http_port"] = int(port_m.group(1)) if port_m else 80
    out["ok"] = True
    out["reason"] = "mining-off-identity-ok"
    return out


def locate_s19k_track1_runtime_config(
    extra: Optional[Path] = None,
) -> Optional[Path]:
    candidates: list[Path] = []
    if extra is not None:
        candidates.append(Path(extra))
    env = os.environ.get("DCENT_S19K_RUNTIME_CONFIG", "").strip()
    if env:
        candidates.append(Path(env).expanduser())
    dcentrald = _projects_root() / "dcentos" / "dcentrald"
    # Prefer Braiins companion ports so stock 80/4028 stay with bosminer.
    candidates.append(dcentrald / "dcentrald_s19k_braiins_http8080.toml")
    candidates.append(dcentrald / "dcentrald_s19k.toml")
    for cand in candidates:
        if config_is_track1_safe(cand)["ok"]:
            return cand
    return None


class OpenSSHHostKeySession:
    """Duck-typed SSHSession over host-key OpenSSH (no password prompt)."""

    def __init__(self, ip: str, user: str = "root", timeout: float = 20.0):
        self.ip = ip
        self.user = user
        self.timeout = timeout
        self.password = ""
        self._ok = False

    def _opts(self) -> list[str]:
        return [
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=10",
        ]

    async def connect(self) -> None:
        code, out, err = await self._ssh("echo OK_SSH", timeout=self.timeout)
        if code != 0 or "OK_SSH" not in out:
            raise RuntimeError(
                f"OpenSSH host-key auth failed for {self.user}@{self.ip}: "
                f"{err.strip() or out.strip() or f'exit {code}'}"
            )
        self._ok = True

    @property
    def is_connected(self) -> bool:
        return self._ok

    def close(self) -> None:
        self._ok = False

    async def exec_command(self, cmd: str, timeout: float | None = None) -> tuple[int, str]:
        code, out, _err = await self._ssh(cmd, timeout=timeout or self.timeout)
        return code, out

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644) -> None:
        ssh = shutil.which("ssh")
        scp = shutil.which("scp")
        if not ssh or not scp:
            raise RuntimeError("OpenSSH ssh/scp not on PATH")
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            argv = [scp, "-O", *self._opts(), tmp_path, f"{self.user}@{self.ip}:{remote_path}"]
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _out, err = await asyncio.wait_for(proc.communicate(), timeout=self.timeout + 30)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"scp -O failed: {err.decode('utf-8', 'replace').strip()}"
                )
            octal = f"{mode:o}"
            code, _out = await self.exec_command(f"chmod {octal} '{remote_path}'")
            if code != 0:
                raise RuntimeError(f"chmod {octal} {remote_path} failed")
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    async def _ssh(self, cmd: str, timeout: float) -> tuple[int, str, str]:
        ssh = shutil.which("ssh")
        if not ssh:
            return 127, "", "ssh not on PATH"
        argv = [ssh, *self._opts(), f"{self.user}@{self.ip}", cmd]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return (
            int(proc.returncode or 0),
            out_b.decode("utf-8", "replace"),
            err_b.decode("utf-8", "replace"),
        )


async def stage_s19k_track1_tmp(
    ip: str,
    *,
    binary: Path,
    config: Path,
    session: Any | None = None,
    remote_dir: str = "",
    start: bool = True,
) -> dict[str, Any]:
    """Stage armhf dcentrald under /tmp. Never stops bosminer. Never flashes."""

    bin_info = inspect_s19k_track1_binary(binary)
    cfg_info = config_is_track1_safe(config)
    result: dict[str, Any] = {
        "success": False,
        "ip": ip,
        "remote_dir": "",
        "pid": "",
        "admission": "",
        "http_port": cfg_info.get("http_port") or 8080,
        "flash_allowed": False,
        "execution_allowed": False,
        "mining_claimed": False,
        "bosminer_touched": False,
        "reason": "",
        "binary": bin_info,
        "config": cfg_info,
        "log_tail": "",
    }
    if not bin_info["ok"]:
        result["reason"] = bin_info["reason"]
        return result
    if not cfg_info["ok"]:
        result["reason"] = cfg_info["reason"]
        return result

    own_session = session is None
    sess = session
    if sess is None:
        sess = OpenSSHHostKeySession(ip)
        try:
            await sess.connect()
        except Exception as exc:
            result["reason"] = f"host-key-ssh-failed:{exc}"
            return result

    stamp = time.strftime("%Y%m%d%H%M%S")
    rdir = remote_dir or f"/tmp/dcentrald_bench_t1_{stamp}_{os.getpid()}"
    result["remote_dir"] = rdir
    remote_bin = f"{rdir}/dcentrald"
    remote_cfg = f"{rdir}/dcentrald_s19k.toml"
    remote_log = f"{rdir}/dcentrald.log"
    try:
        code, _ = await sess.exec_command(f"mkdir -p '{rdir}'")
        if code != 0:
            result["reason"] = "mkdir-tmp-failed"
            return result
        cfg_text = _strip_bom(Path(config).read_text(encoding="utf-8", errors="replace"))
        board_target = extract_s19k_live_board_target(cfg_text) or ""
        if board_target not in LIVE_BOARD_TARGET_ALIASES:
            result["reason"] = "config-missing-board-target"
            return result
        await sess.upload_bytes(cfg_text.encode("utf-8"), remote_cfg, mode=0o644)
        await sess.upload_bytes(Path(binary).read_bytes(), remote_bin, mode=0o755)
        # Stamp the admitted config name. /etc/dcentos is not NAND flash.
        ident = (
            f"printf '%s\\n' '{board_target}' > '{rdir}/board_target' && "
            f"printf '%s\\n' '{PLATFORM_MARKER}' > '{rdir}/platform' && "
            f"printf '%s\\n' '{PLATFORM_MARKER}' > '{rdir}/dcentos-platform' && "
            f"printf '%s\\n' '{BOARD_FAMILY_MARKER}' > '{rdir}/board_family' && "
            "mkdir -p /etc/dcentos && "
            f"cp '{rdir}/board_target' /etc/dcentos/board_target && "
            f"cp '{rdir}/platform' /etc/dcentos/platform && "
            f"cp '{rdir}/board_family' /etc/dcentos/board_family && "
            f"cp '{rdir}/dcentos-platform' /etc/dcentos-platform && "
            "printf '%s\\n' '1' > /etc/dcentos/tmp_deploy && "
            f"grep -qx '{board_target}' /etc/dcentos/board_target"
        )
        code, out = await sess.exec_command(ident)
        if code != 0:
            result["reason"] = f"identity-stamp-failed:{out.strip()}"
            return result
        if start:
            # Kill only a previous /tmp Track1 dcentrald. Never bosminer.
            await sess.exec_command(
                "for pid in $(pidof dcentrald 2>/dev/null); do "
                "exe=$(readlink /proc/$pid/exe 2>/dev/null || true); "
                "case \"$exe\" in /tmp/dcentrald_bench_t1_*) "
                "kill -TERM $pid 2>/dev/null || true;; esac; done; true"
            )
            launch = (
                f"nohup '{remote_bin}' --config '{remote_cfg}' "
                f">'{remote_log}' 2>&1 & echo $!"
            )
            code, pid_out = await sess.exec_command(launch)
            pid = (pid_out or "").strip().splitlines()[-1].strip() if pid_out else ""
            if code != 0 or not pid.isdigit():
                result["reason"] = f"start-failed:{pid_out.strip()}"
                return result
            result["pid"] = pid
            deadline = time.time() + 20.0
            log_tail = ""
            while time.time() < deadline:
                _c, log_tail = await sess.exec_command(f"tail -n 40 '{remote_log}' 2>/dev/null || true")
                if "admission=MiningInactive" in log_tail or "HTTP API server listening" in log_tail:
                    break
                await asyncio.sleep(0.4)
            result["log_tail"] = log_tail
            if "admission=MiningInactive" in log_tail:
                result["admission"] = "MiningInactive"
            if "HTTP API server listening" not in log_tail and "API servers started" not in log_tail:
                result["reason"] = "api-not-ready"
                return result
        result["success"] = True
        result["reason"] = "tmp-staged-mining-inactive"
        result["execution_allowed"] = False
        return result
    finally:
        if own_session and sess is not None:
            sess.close()
