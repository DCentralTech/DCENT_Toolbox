# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Stock S9 → DCENT_OS direct installer (two-reboot flow).

Installs DCENT_OS on a stock Antminer S9 in a single automated operation.
Uses BraiinsOS boot components (FSBL, U-Boot, FPGA, kernel) as a "boot
chain library" but never actually runs BraiinsOS — the miner boots directly
into DCENT_OS.

Two-reboot flow:
  Phase 1 (stock 3-partition kernel):
    - Upload BraiinsOS boot.bin, u-boot.img, system.bit.gz, fit.itb, uboot_env.bin
    - Flash boot chain to NAND (mtd0 + mtd2)
    - Reboot → new U-Boot creates 10-partition layout via mtdparts=

  Phase 2 (BraiinsOS 10-partition kernel):
    - Reconnect SSH, upload DCENT_OS rootfs.squashfs
    - Create UBI on mtd7, write kernel + rootfs
    - Write final U-Boot env to mtd4
    - Reboot → DCENT_OS running

Key constraints:
  - Stock dropbear 2012.55 has ~2048 byte command buffer
  - NAND tools in /usr/sbin/ (not in default PATH)
  - Reboot via kill -15 1 (no reboot command in stock PATH)
  - /tmp is tmpfs ~28MB — phase 1 uses ~11MB, phase 2 uses ~14MB
  - Phase 1 and 2 are separated by a reboot so /tmp is cleared between them
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

from dcent_toolbox.core.braiins_installer import (
    BRAIINS_PACKAGE_FILENAME,
    BraiinsPackageHashMismatch,
    _PackageContents,
    _extract_package,
    find_bundled_package,
    resolve_package_path,
)
from dcent_toolbox.core.braiins_2610_layout import (
    DESIGN_DOC as _BRAIINS_2610_DESIGN_DOC,
    INSTALL_ROUTE_STATUS as _BRAIINS_2610_INSTALL_ROUTE_STATUS,
    LAYOUT_ID as _BRAIINS_2610_LAYOUT_ID,
    is_braiins_2610_map,
)
from dcent_toolbox.core.install_intent import build_install_intent
from dcent_toolbox.core.s9_nand_tool import resolve_tool as resolve_s9_nand_tool
from dcent_toolbox.core.s9_carrier_recovery import (
    bind_final_environment as bind_carrier_final_environment,
    SCRATCH_BYTES as CARRIER_SCRATCH_BYTES,
)
from dcent_toolbox.core.s9_carrier_staging import (
    render_preparation as prepare_carrier_workspace, parse_prepared as parse_carrier_workspace,
    render_launch as launch_carrier_workspace, render_source_probe as probe_carrier_source,
    render_abort_staging as abort_carrier_staging,
)
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.nand_layout import (
    S9_BRAIINS_EXPECTED_ERASESIZE,
    S9_BRAIINS_EXPECTED_PARTITIONS,
)
from dcent_toolbox.core.stage1_builder import InstallMethod, build_stage1, validate_stage1_safety
from dcent_toolbox.core.staging_preflight import (
    STAGING_HEADROOM_BYTES,
    build_df_probe,
    describe_bytes,
    evaluate_remote_staging,
    evaluate_remote_staging_kb,
)
from dcent_toolbox.core.uboot_env import build_install_env, build_stock_transition_env, parse_uboot_env
from dcent_toolbox.core.s9_env_commit import build_preflight as build_s9_env_preflight
from dcent_toolbox.transport.ssh_session import SSHSession
from dcent_toolbox.utils.logging import log


ProgressCallback = Callable[[int, str], None]

# Stock S9 MTD hash (validated by BraiinsOS stage1.sh)
STOCK_MTD_HASHES = frozenset({
    "8bc020c6db888c7e8062fbbd4a6fb2a6",
    "dbed76afa7bff618ddea25b0c4ba69a7",
})

# Admitted stock-S9 model tokens (adversarial campaign F-03). The
# two-reboot flow is the am1-s9 public-beta route: its boot chain, NAND
# layout hashes and env geometry are pinned to the plain S9. Exact-token
# admission mirrors the normalization of
# ``braiins_installer._preflight_check`` (casefold + whitespace collapse
# + ``"antminer "`` package-name prefix), which also admits the
# VNish-on-stock compile_time form ``Antminer S9 (VNish <ver>)`` (that
# overlay keeps the stock 3-partition layout this flow is typed for).
_STOCK_S9_ADMITTED_MODEL_KEYS = frozenset({"antminer s9"})

# Sentinel separating the /proc/mtd dump from the /data df probe in the
# combined phase-2 round-trip (one SSH command, two facts).
_PHASE2_PROBE_SENTINEL = "---DCENT-DATA-DF---"

# /proc/mtd row grammar — identical shape to the AM2 strict validator
# (am2_first_install_executor.validate_partition_map): "mtd<N>: <8-hex size>
# <8-hex erasesize> \"<name>\"". Live captures:
# research/s9/S9_STOCK_LIVE_PROBE.md (stock S9),
# research/s19j/live-probe-139/10-inactive-ubi.md (AM2).
_PROC_MTD_ROW_RE = re.compile(r'mtd(\d+): ([0-9a-f]{8}) ([0-9a-f]{8}) "([^"\r\n]+)"')


class StockPartitionMapError(ValueError):
    """/proc/mtd is not a layout this installer is allowed to write."""


def parse_proc_mtd(text: str) -> list[tuple[int, str, int, int]]:
    """Decode a /proc/mtd dump into ``(index, name, size, erasesize)`` rows.

    Raises ValueError on any record that is not an exact kernel mtd row
    (the ``dev:`` header line is skipped), mirroring the AM2 decoder.
    """
    rows: list[tuple[int, str, int, int]] = []
    for line in text.splitlines():
        if line.startswith("dev:"):
            continue
        match = _PROC_MTD_ROW_RE.fullmatch(line)
        if not match:
            raise ValueError(f"invalid /proc/mtd record: {line!r}")
        rows.append((int(match[1]), match[4], int(match[2], 16), int(match[3], 16)))
    return rows


def validate_s9_braiins_partition_map(text: str) -> None:
    """Accept ONLY the exact S9 BraiinsOS 10-partition /proc/mtd map.

    Strict-exact model mirroring
    ``am2_first_install_executor.validate_partition_map`` (which pins the AM2
    dual-UBI layout with "partition map is not the AM2 dual-UBI layout"):
    every row is decoded to ``(index, name, size, erasesize)`` and the whole
    sequence must equal :data:`S9_BRAIINS_EXPECTED_PARTITIONS` at erasesize
    :data:`S9_BRAIINS_EXPECTED_ERASESIZE`. Anything else — including the
    Braiins OS 26.10 twelve-partition Zynq geometry, where mtd7 is ``stock1``
    and mtd8 is ``antminer_configs`` (the recover-to-stock regions that
    phase 2's ``ubiformat /dev/mtd7`` would destroy) — is refused fail-closed
    with the observed layout named in the message. No bypass flag exists.
    """
    try:
        rows = parse_proc_mtd(text)
    except ValueError as error:
        raise StockPartitionMapError(
            f"unreadable /proc/mtd ({error}); refusing before any NAND write"
        ) from error
    expected = [
        (index, name, size, S9_BRAIINS_EXPECTED_ERASESIZE)
        for index, (name, size) in enumerate(S9_BRAIINS_EXPECTED_PARTITIONS)
    ]
    if rows == expected:
        return
    observed = ", ".join(f"mtd{i}='{name}'" for i, name, _, _ in rows) or "empty map"
    # Recognition seam (recognition WITHOUT authorization): when the observed
    # map is EXACTLY the declared Braiins 26.10 twelve-partition layout, name
    # it and point at the design doc — the refusal itself is unchanged and no
    # install path is enabled by naming the layout.
    recognized = ""
    if is_braiins_2610_map(text):
        recognized = (
            f" Recognized layout: {_BRAIINS_2610_LAYOUT_ID} (recognition only — "
            f"install_route_status={_BRAIINS_2610_INSTALL_ROUTE_STATUS}; no "
            f"install route exists or is enabled). Design (not authorization): "
            f"{_BRAIINS_2610_DESIGN_DOC}. Use Braiins recovery to revert to stock, "
            "then use the stock first-install route."
        )
    raise StockPartitionMapError(
        f"partition map is not the S9 BraiinsOS 10-partition layout "
        f"({len(rows)} rows: {observed}). Refusing to create UBI on mtd7: on an "
        f"unexpected geometry (e.g. the Braiins 26.10 twelve-partition map, "
        f"mtd7='stock1' / mtd8='antminer_configs') that erase would destroy "
        f"the recover-to-stock regions." + recognized
    )


def _stock_s9_model_admitted(model: str) -> bool:
    """Exact model admission for the stock-S9 two-reboot flow (F-03).

    The previous gate was ``"S9" in model`` — a substring check that
    waved S9i/S9j (and any string merely containing ``S9``) into a flow
    whose boot-chain library, admitted MTD hashes and env geometry are
    pinned to the plain am1-s9. Normalization mirrors
    ``braiins_installer._preflight_check``: casefold, whitespace
    collapse, and the ``"antminer "`` package-name prefix; the
    VNish-on-stock compile_time form ``Antminer S9 (VNish <ver>)``
    stays admitted because that overlay keeps the stock 3-partition
    layout this flow is typed for.
    """
    key = " ".join(model.casefold().split())
    package_name = key if key.startswith("antminer ") else f"antminer {key}"
    if package_name in _STOCK_S9_ADMITTED_MODEL_KEYS:
        return True
    return (
        package_name.startswith("antminer s9 (vnish ")
        and package_name.endswith(")")
    )


@dataclass
class StockInstallResult:
    """Result of a stock-to-DCENT_OS install."""
    success: bool
    phase1_complete: bool = False
    phase2_complete: bool = False
    log: str = ""
    error: str = ""
    mac: str = ""
    post_verify: str = ""
    discovered_ip: str = ""
    duration_seconds: float = 0.0


async def _connect_with_creds(
    ip: str,
    passwords: list[str],
    timeout: float = 15.0,
) -> SSHSession | None:
    """Try connecting with multiple password candidates."""
    for pwd in passwords:
        try:
            session = SSHSession(ip, user="root", password=pwd, timeout=timeout)
            await session.connect()
            return session
        except Exception:
            pass
    return None


async def _reboot_miner(session: SSHSession) -> bool:
    """Reboot using the 3-method fallback chain.

    Tries /sbin/reboot first, then SIGTERM to init (stock S9),
    then Zynq hardware reset via devmem as last resort.
    """
    methods = [
        ("sync; /sbin/reboot", True),          # Check exit code
        ("sync; kill -15 1", False),            # SSH may drop immediately
        ("sync; devmem 0xF8000008 32 0xDF0D 2>/dev/null; "
         "devmem 0xF8000200 32 0x1", False),   # Hardware reset (with sync)
    ]
    for cmd, check_exit in methods:
        try:
            exit_code, _ = await session.exec_command(cmd, timeout=5.0)
            if check_exit and exit_code != 0:
                continue  # Command failed, try next method
            return True
        except Exception:
            # SSH drop during reboot is expected — consider it success
            return True
    return False


async def _wait_for_ssh(
    ip: str,
    passwords: list[str],
    timeout: float = 300.0,
    poll_interval: float = 15.0,
    on_progress: ProgressCallback | None = None,
) -> SSHSession | None:
    """Poll SSH until miner comes back online."""
    start = time.time()
    attempt = 0
    while (time.time() - start) < timeout:
        attempt += 1
        elapsed = time.time() - start
        if on_progress:
            on_progress(0, f"Waiting for reboot ({elapsed:.0f}s / {timeout:.0f}s)")
        session = await _connect_with_creds(ip, passwords, timeout=10.0)
        if session is not None:
            return session
        await asyncio.sleep(poll_interval)
    return None


def _stock_dcentos_verify_credentials(password: str) -> list[tuple[str, str]]:
    """Credentials allowed for post-install DCENT_OS verification.

    Stock ``root:admin`` is intentionally omitted: a reverted stock unit must
    not be treated as a candidate DCENT_OS boot.
    """
    candidates: list[tuple[str, str]] = [("root", "dcentral"), ("root", "")]
    if password and password not in ("admin", "root", "miner"):
        candidates.insert(0, ("root", password))
    return list(dict.fromkeys(candidates))


def _parse_dcentos_version_probe(output: str) -> tuple[str, str]:
    """Return ``(/etc/dcentos-version, uname -r)`` from the sentinel probe."""
    begin = "DCENT_VERSION_BEGIN"
    end = "DCENT_VERSION_END"
    if begin not in output or end not in output:
        return "", output.strip()
    before_end, _, after_end = output.partition(end)
    _, _, version = before_end.partition(begin)
    return version.strip(), after_end.strip()


async def _verify_stock_dcentos_boot(
    ip: str,
    password: str,
    mac: str,
    progress: ProgressCallback | None = None,
    *,
    attempts: int = 5,
    poll_interval_s: float = 15.0,
) -> tuple[bool, str, str]:
    """Verify the stock S9 flow really booted DCENT_OS.

    Success requires a non-empty ``/etc/dcentos-version`` section. ``uname -r``
    is carried only as diagnostic context, never as proof.
    """
    from dcent_toolbox.core.installer import _rediscover_dcentos_by_mac, _try_ssh_connect

    verify_creds = _stock_dcentos_verify_credentials(password)
    probe_cmd = (
        "printf 'DCENT_VERSION_BEGIN\\n'; "
        "cat /etc/dcentos-version 2>/dev/null; "
        "printf '\\nDCENT_VERSION_END\\n'; "
        "uname -r 2>/dev/null"
    )

    for attempt in range(attempts):
        verify_session = await _try_ssh_connect(
            ip,
            credentials=verify_creds,
            include_stock_s9_default=False,
        )
        if verify_session:
            try:
                _, output = await verify_session.exec_command(probe_cmd, timeout=10.0)
                dcentos_version, kernel = _parse_dcentos_version_probe(output)
                if dcentos_version:
                    proof = dcentos_version
                    if kernel:
                        proof = f"{proof} (kernel {kernel.splitlines()[0]})"
                    if progress:
                        progress(100, f"DCENT_OS verified: {proof}")
                    return True, proof, ip
            finally:
                verify_session.close()
        if attempt < attempts - 1:
            await asyncio.sleep(poll_interval_s)

    if mac:
        plan_probe = SimpleNamespace(identity=SimpleNamespace(mac=mac))
        rediscovered = await _rediscover_dcentos_by_mac(
            plan_probe,
            ip,
            verify_creds,
            None,
            progress=progress,
        )
        if rediscovered is not None:
            new_ip, post_verify = rediscovered
            if progress:
                progress(100, f"DCENT_OS verified at {new_ip}: {post_verify}")
            return True, post_verify, new_ip

    return False, "", ""


def _parse_carrier_environment(raw: str) -> dict[str, str]:
    if (not isinstance(raw, str) or not 0 < len(raw.encode()) <= 128 * 1024
            or any(character in raw for character in ("\ufffd", "\r", "\0"))):
        raise ValueError("carrier boot environment is absent, oversized or ambiguously decoded")
    values = {}
    # fw_printenv separates records with ASCII LF. Python splitlines() also
    # splits NEL/VT/FF/Unicode separators that may be literal value bytes.
    records = raw[:-1] if raw.endswith("\n") else raw
    for line in records.split("\n"):
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise ValueError("warning-bearing or duplicate carrier boot environment")
        values[key] = value
    # Reuse the exact single-line/key grammar used by the final device writer.
    build_s9_env_preflight(values, values)
    if {"stage2_off", "stage2_size", "stage2_mtd"} & values.keys():
        raise ValueError("vendor stage2 metadata remains armed in carrier source")
    if "dcent_s9_recovery_location" in values:
        raise ValueError("completed recovery-location marker is not an initial carrier source")
    return values


async def read_carrier_source(session, expected=None) -> dict[str, str]:
    """Read-only RAM/mount/env admission; no map-only resume authority."""
    rc, raw = await session.exec_command(probe_carrier_source(), timeout=15.0)
    if rc != 0:
        raise ValueError(f"carrier source probe refused: {(raw or '').strip()}")
    values = _parse_carrier_environment(raw or "")
    mac, model = values.get("ethaddr", ""), values.get("miner_model", "")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac) or not _stock_s9_model_admitted(model):
        raise ValueError("carrier source has no admitted S9 identity")
    if expected is None:
        expected, _ = parse_uboot_env(build_stock_transition_env(
            mac=mac, hwid=mac, miner_model=model,
        ))
    if any(values.get(key) != value for key, value in expected.items()):
        raise ValueError("carrier environment is not the exact authored first-party phase1 source")
    return values


def _require_carrier_payload_capacity(package, bos_contents) -> None:
    """Check the fixed 8 MiB kernel and 20 MiB rootfs plan before phase1 too."""
    kernel = package.kernel or bos_contents.firmware["fit.itb"]
    for label, data, limit in (("rootfs", package.rootfs, 20 * 1024 * 1024),
                               ("kernel", kernel, 8 * 1024 * 1024)):
        if not 0 < len(data) <= limit:
            raise ValueError(f"S9 carrier {label} requires 1..{limit} bytes; actual {len(data)}")


async def _execute_carrier_phase2(*, session, ip, password, dcentos_package,
                                  bos_contents, mac, model, final_env, env_source,
                                  env_updates, install_origin, _progress, _result,
                                  collected_log, nand_tool):
    """Shared mutation executor for fresh and authenticated resume callers."""
    workspace = None
    launched = False
    try:
        _require_carrier_payload_capacity(dcentos_package, bos_contents)
        # ── Step 5: Phase 2 — UBI create + rootfs ─────────────────────
        _progress(71, "=== PHASE 2: UBI Creation + DCENT_OS Rootfs ===")

        # Verify the EXACT 10-partition BraiinsOS layout before any phase-2
        # NAND write (fail-closed: a count-only gate used to pass 11/12-row
        # geometries; on the Braiins 26.10 twelve-partition map mtd7='stock1'
        # and mtd8='antminer_configs' are the recover-to-stock regions and
        # phase 2's ubiformat /dev/mtd7 would destroy them).
        #
        # The same round-trip carries the F-05 staging probe: the
        # post-reboot filesystem may differ from the pre-reboot one, so
        # The actual carrier /tmp is measured HERE before any phase-2 upload —
        # and the map and the space verdict describe the same moment.
        exit_code, output = await session.exec_command(
            "cat /proc/mtd 2>/dev/null; "
            f"echo {_PHASE2_PROBE_SENTINEL}; "
            f"{build_df_probe('/tmp')}",
            timeout=10.0,
        )
        mtd_text, _, carrier_df_output = (output or "").partition(_PHASE2_PROBE_SENTINEL)
        try:
            validate_s9_braiins_partition_map(mtd_text)
        except StockPartitionMapError as error:
            return _result(
                False,
                phase1_complete=True,
                mac=mac,
                error=(
                    f"Unexpected NAND layout after Phase 1 reboot: {error} "
                    "No partitions were modified — the unit keeps its "
                    "current (bootable) state."
                ),
            )

        _progress(72, "10-partition BraiinsOS layout confirmed (exact map validated)")

        await read_carrier_source(session, expected=env_source)

        # ── Staging preflight (F-05), phase 2 ────────────────────────────
        final_kernel = dcentos_package.kernel or bos_contents.firmware["fit.itb"]
        final_kernel_sha256 = hashlib.sha256(final_kernel).hexdigest()
        install_intent = build_install_intent(
            install_origin=install_origin,
            bootstrap_transport="ssh",
            install_method=InstallMethod.STOCK_PHASE2.value,
            target_ip=ip,
            model=model,
            hostname="",
            mac=mac,
            hwid=mac,
            package_version=dcentos_package.manifest.version,
            package_model=dcentos_package.manifest.model,
        )
        install_intent_sha256 = hashlib.sha256(install_intent).hexdigest()
        # The raw phase-1 FIT remains in the old stock mtd2 window. Bind the
        # exact verified archive member that phase 1 wrote/read back, rather
        # than assuming the unexecuted vendor stage2 populated mtd6 recovery.
        final_env_sha256 = hashlib.sha256(final_env).hexdigest()
        phase2_staged_bytes = (
            len(dcentos_package.rootfs)
            + len(final_kernel)
            + len(install_intent)
            + len(final_env)
            + len(nand_tool)
            + STAGING_HEADROOM_BYTES  # stage1.sh + stage1.log
        )
        staging_refusal = evaluate_remote_staging(
            carrier_df_output, "/tmp", phase2_staged_bytes + CARRIER_SCRATCH_BYTES,
        )
        if staging_refusal:
            return _result(
                False,
                phase1_complete=True,
                mac=mac,
                error=staging_refusal,
            )
        _progress(
            72,
            f"Staging preflight: carrier /tmp holds the phase-2 payload "
            f"({describe_bytes(phase2_staged_bytes + CARRIER_SCRATCH_BYTES)} including bounded recovery/environment scratch)",
        )

        # This carrier has no /data. Admit its actual RAM topology, free
        # space, retained RAM reserve and exclusive private inodes before
        # the first upload; stage1 repeats those exact identities itself.
        workspace_nonce = secrets.token_hex(16)
        workspace_rc, workspace_output = await session.exec_command(
            prepare_carrier_workspace(workspace_nonce,
                                      phase2_staged_bytes - STAGING_HEADROOM_BYTES,
                                      CARRIER_SCRATCH_BYTES),
            timeout=15.0,
        )
        if workspace_rc != 0:
            return _result(False, phase1_complete=True, mac=mac,
                           error=f"Carrier RAM staging refused: {(workspace_output or '').strip()}")
        try:
            workspace = parse_carrier_workspace(workspace_output or "", workspace_nonce)
        except ValueError as error:
            return _result(False, phase1_complete=True, mac=mac, error=str(error))
        collected_log.append(f"Carrier workspace: {workspace.root}; retained launch log: {workspace.log}")

        await session.upload_bytes(nand_tool, workspace.payload + "/s9-nand-window", mode=0o755)

        # Upload DCENT_OS rootfs
        rootfs_size_kb = len(dcentos_package.rootfs) // 1024
        _progress(73, f"Uploading DCENT_OS rootfs ({rootfs_size_kb}KB)")
        await session.upload_bytes(dcentos_package.rootfs, workspace.payload + "/rootfs.squashfs")

        _progress(76, f"Uploading kernel ({len(final_kernel) // 1024}KB)")
        await session.upload_bytes(final_kernel, workspace.payload + "/kernel.bin")

        await session.upload_bytes(
            install_intent,
            workspace.payload + "/install_intent.json",
        )

        # Build and upload final U-Boot env for mtd4
        _progress(78, "Uploading final U-Boot environment")
        await session.upload_bytes(final_env, workspace.payload + "/uboot_env.bin")

        # Generate phase 2 script
        _progress(79, "Generating phase 2 install script")
        phase2_script = build_stage1(
            method=InstallMethod.STOCK_PHASE2,
            rootfs_sha256=dcentos_package.rootfs_sha256,
            kernel_sha256=final_kernel_sha256,
            env_sha256=final_env_sha256,
            install_intent_sha256=install_intent_sha256,
            has_kernel=True,
            has_uboot_env=True,
            has_install_intent=True,
            env_source=env_source,
            env_updates=env_updates,
            carrier_workspace=workspace,
            nand_tool_sha256=hashlib.sha256(nand_tool).hexdigest(),
        )

        violations = validate_stage1_safety(phase2_script, method=InstallMethod.STOCK_PHASE2)
        if violations:
            raise ValueError(f"Phase 2 safety violations: {'; '.join(violations)}")

        await session.upload_bytes(
            phase2_script.encode("utf-8"),
            workspace.payload + "/stage1.sh",
            mode=0o755,
        )

        # Execute phase 2
        _progress(80, "Creating UBI + writing DCENT_OS rootfs — DO NOT POWER OFF")
        launched = True
        exit_code, phase2_output = await session.exec_streaming(
            launch_carrier_workspace(workspace), timeout=300.0,
        )
        collected_log.append(f"Phase 2 output:\n{phase2_output}")

        exits = [line for line in phase2_output.splitlines() if line.startswith("DCENT_EXIT=")]
        if exit_code != 0 or len(exits) != 1 or not re.fullmatch(r"DCENT_EXIT=(?:0|[1-9][0-9]{0,2})", exits[0]):
            return _result(False, phase1_complete=True, mac=mac,
                           error=f"Carrier phase2 has no unambiguous child/log outcome. DO NOT rerun or reboot; inspect {workspace.log}, both environment copies and recovery bytes")
        phase2_exit = int(exits[0].partition("=")[2])
        if phase2_exit > 255:
            return _result(False, phase1_complete=True, mac=mac,
                           error=f"Carrier phase2 child status outside its byte range. DO NOT rerun or reboot; inspect {workspace.log}, both environment copies and recovery bytes")
        if phase2_exit != 0:
            clean_release = False
            try:
                release_rc, _ = await session.exec_command(abort_carrier_staging(workspace, refused_child=True), timeout=10.0)
                clean_release = release_rc == 0
            except Exception:
                pass  # An armed/uncertain writer never supplies clean-release proof.
            recovery_guidance = (
                "Child refused before NAND and custody was released; correct the refusal before an admitted resume. "
                "This executor does not restart mining services."
                if clean_release else
                "Custody is armed or unverified. DO NOT rerun or reboot; inspect both environment copies and raw/named recovery bytes before operator recovery."
            )
            return _result(False, phase1_complete=True, mac=mac,
                           error=f"Phase 2 failed (exit {phase2_exit}); retained log: {workspace.log}. {recovery_guidance}")

        expected_readbacks = {
            f"DCENT_STOCK_PHASE2_READBACK_OK label=rootfs bytes={len(dcentos_package.rootfs)} sha256={dcentos_package.rootfs_sha256} device=/dev/ubi0_1",
            f"DCENT_STOCK_PHASE2_READBACK_OK label=kernel bytes={len(final_kernel)} sha256={final_kernel_sha256} device=/dev/ubi0_0",
            "DCENT_STOCK_PHASE2_READBACK_OK label=uboot-env inventory=complete writer=redundant-fw_setenv",
            "DCENT_STOCK_PHASE2_READBACK_OK label=recovery bytes=5888772 sha256=ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767 device=/dev/mtd6",
            f"DCENT_STOCK_PHASE2_READBACK_OK label=install-intent bytes={len(install_intent)} sha256={install_intent_sha256} device=/dev/ubi0_2",
        }
        lines = phase2_output.splitlines()
        if any(lines.count(record) != 1 for record in expected_readbacks):
            return _result(False, phase1_complete=True, mac=mac,
                           error=f"Successful child lacks complete unambiguous readback evidence. DO NOT rerun or reboot; inspect {workspace.log}, both environment copies and recovery bytes")

        _progress(92, "Phase 2 complete — DCENT_OS installed")

        # Final reboot into DCENT_OS
        _progress(93, "Rebooting into DCENT_OS")
        await _reboot_miner(session)
        session.close()
        session = None

        # ── Step 6: Verify DCENT_OS ───────────────────────────────────
        _progress(94, "Waiting for DCENT_OS to boot (60s)")
        await asyncio.sleep(60)

        # A1a-2: a slow S9 cold FIRST boot can exceed the default verify window
        # and false-negative an actually-good install. NAND is already
        # readback-verified and upgrade_stage=0 arms auto-recovery, so widen the
        # budget to ~4 min (12 x 20s) before declaring failure.
        verified, post_verify, discovered_ip = await _verify_stock_dcentos_boot(
            ip,
            password,
            mac,
            progress=_progress,
            attempts=12,
            poll_interval_s=20.0,
        )
        if verified:
            if discovered_ip and discovered_ip != ip:
                collected_log.append(f"DCENT_OS re-found at {discovered_ip}: {post_verify}")
            return _result(
                True,
                phase1_complete=True,
                phase2_complete=True,
                mac=mac,
                post_verify=post_verify,
                discovered_ip=discovered_ip,
            )

        # Couldn't verify — report as failure so caller doesn't assume success.
        # A1a-2: do NOT power-cycle yet — the NAND write succeeded (readback-
        # verified) and the unit may still be on a slow first boot. A power cycle
        # now can trip the armed auto-recovery and revert to the rollback slot.
        return _result(False, phase1_complete=True, phase2_complete=True, mac=mac,
                      error=f"Install wrote+verified the NAND but could not confirm the "
                            f"DCENT_OS boot within the wait window. DO NOT power-cycle the "
                            f"unit yet (it may still be booting; a power cycle can trigger "
                            f"auto-recovery to the rollback slot). Wait ~2 min, then re-check: "
                            f"ssh root@{ip} (or rediscover by MAC {mac or 'unknown'}); "
                            f"positive proof is a non-empty /etc/dcentos-version.")

    except Exception as error:
        if launched:
            detail = (f"Carrier phase2 outcome is unknown: {error}. "
                      f"Inspect retained log {workspace.log}; do not rerun or reboot until "
                      "the environment and recovery state are verified.")
        else:
            detail = f"Carrier phase2 admission refused: {error}"
            if workspace is not None:
                try:
                    await session.exec_command(abort_carrier_staging(workspace), timeout=10.0)
                except Exception:
                    pass  # No proof of release means the on-disk exclusion remains.
        return _result(False, phase1_complete=True, mac=mac, error=detail)
    finally:
        if session:
            session.close()


async def install_stock_to_dcentos(
    ip: str,
    password: str,
    dcentos_package: InstallPackage,
    braiins_package_path: str | Path | None = None,
    install_origin: str = "stock",
    dry_run: bool = False,
    on_progress: ProgressCallback | None = None,
    nand_tool_bundle: str | Path | None = None,
) -> StockInstallResult:
    """Install DCENT_OS on a stock S9 via the two-reboot flow.

    Args:
        ip: Miner IP address.
        password: SSH password (stock S9 default: "admin").
        dcentos_package: Validated DCENT_OS firmware package.
        braiins_package_path: Path to BraiinsOS SSH package. Auto-finds if None.
        dry_run: If True, validate and generate scripts but don't flash.
        on_progress: Optional progress callback (percent, message).

    Returns:
        StockInstallResult with success status.
    """
    start_time = time.time()
    collected_log: list[str] = []

    def _progress(pct: int, msg: str):
        collected_log.append(f"[{pct}%] {msg}")
        if on_progress:
            on_progress(pct, msg)

    def _result(success: bool, **kwargs) -> StockInstallResult:
        return StockInstallResult(
            success=success,
            log="\n".join(collected_log),
            duration_seconds=time.time() - start_time,
            **kwargs,
        )

    # ── Step 1: Resolve BraiinsOS package (download-on-demand, SHA-pinned) ──
    _progress(2, "Resolving BraiinsOS boot components")
    try:
        bos_path = resolve_package_path(braiins_package_path, progress=_progress)
    except (FileNotFoundError, BraiinsPackageHashMismatch) as e:
        return _result(False, error=str(e))

    _progress(3, f"Extracting {bos_path.name}")
    try:
        bos_contents = await asyncio.to_thread(_extract_package, bos_path)
    except Exception as e:
        return _result(False, error=f"Failed to extract BraiinsOS package: {e}")

    # Verify required boot components
    required = {"boot.bin", "u-boot.img", "system.bit.gz", "fit.itb"}
    missing = required - set(bos_contents.firmware.keys())
    if missing:
        return _result(False, error=f"BraiinsOS package missing: {', '.join(missing)}")
    # Phase 1 places the same admitted gzip in both future 2 MiB FPGA
    # partitions. The second ends exactly where the env copies begin; an
    # oversized member must refuse before SSH or any boot-partition erase.
    if not 0 < len(bos_contents.firmware["system.bit.gz"]) <= 2 * 1024 * 1024:
        return _result(False, error="BraiinsOS FPGA gzip does not fit both 2 MiB boot slots")
    try:
        _require_carrier_payload_capacity(dcentos_package, bos_contents)
    except ValueError as error:
        return _result(False, error=str(error))

    _progress(5, "BraiinsOS boot components ready")
    # Resolve locally before contacting a miner. Windows/non-build hosts use
    # an explicitly supplied source-bound bundle; no compiler is assumed.
    try:
        nand_tool = resolve_s9_nand_tool(Path(nand_tool_bundle) if nand_tool_bundle else None)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return _result(False, error=f"Cannot provision bounded S9 NAND writer: {error}")

    # ── Step 2: Connect and validate stock miner ───────────────────────
    _progress(6, f"Connecting to {ip}")
    passwords = list(dict.fromkeys([password, "admin", "root", ""]))
    session = await _connect_with_creds(ip, passwords)
    if session is None:
        return _result(False, error=f"SSH connection to {ip} failed")

    try:
        # Validate hardware
        _progress(7, "Validating stock S9 hardware")
        # The DATA_FREE_KB line rides the same round-trip as the identity
        # probes (adversarial campaign F-05: staging preflight must not
        # cost an extra SSH op on the 2048-byte-buffer stock dropbear).
        validate_script = (
            'echo "CTRL_BD=$(cat /usr/bin/ctrl_bd 2>/dev/null)";\n'
            'echo "MTD_HASH=$(cat /proc/mtd | md5sum | cut -d\' \' -f1)";\n'
            'echo "MODEL=$(sed -n 2p /usr/bin/compile_time 2>/dev/null)";\n'
            'echo "MAC=$(cat /sys/class/net/eth0/address 2>/dev/null)";\n'
            'echo "MTD_COUNT=$(grep -c \'^mtd\' /proc/mtd 2>/dev/null || echo 0)";\n'
            'echo "DATA_FREE_KB=$({ df -Pk /data || df -k /data; } 2>/dev/null | awk \'NR==2{print $4}\')";\n'
        )
        await session.upload_bytes(validate_script.encode(), "/tmp/dcent_validate.sh", mode=0o755)
        exit_code, output = await session.exec_command("sh /tmp/dcent_validate.sh", timeout=15.0)

        info = {}
        for line in output.strip().splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                info[k.strip()] = v.strip()

        ctrl_bd = info.get("CTRL_BD", "")
        mtd_hash = info.get("MTD_HASH", "")
        model = info.get("MODEL", "")
        mac = info.get("MAC", "")
        mtd_count = int(info.get("MTD_COUNT", "0"))
        data_free_kb_raw = info.get("DATA_FREE_KB", "")

        if ctrl_bd != "XILINX":
            return _result(False, error=f"Not a Zynq board (ctrl_bd={ctrl_bd})")
        if not _stock_s9_model_admitted(model):
            return _result(False, error=(
                f"Unsupported model for the stock-S9 two-reboot installer: {model or '(empty)'!r}. "
                "This flow is admitted for exactly 'Antminer S9' (including the "
                "'Antminer S9 (VNish <version>)' stock-overlay form); S9i/S9j/R4 and "
                "other S9-family SKUs carry different boot chains and NAND layouts. "
                "Use the board-specific route for that model ('dcent fingerprint' "
                "lists the applicable paths)."
            ))
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
            return _result(False, error=f"Failed to read MAC address (got '{mac}'). Cannot preserve identity.")

        # Detect phase 1 already complete (10-partition layout = skip to phase 2)
        phase1_already_done = False
        if mtd_count >= 10:
            return _result(False, error=(
                f"Miner already has a 10-partition layout ({mtd_count} MTD partitions). "
                "Refusing the stock two-phase installer because it can destroy an active firmware slot. "
                "Use the normal toolbox install/update path for already-migrated layouts."
            ))
        elif mtd_count > 3 and mtd_count < 10:
            return _result(False, error=(
                f"Unexpected partition count ({mtd_count}). "
                "Expected 3 (stock) or 10 (BraiinsOS layout)."
            ))
        elif mtd_count == 3:
            # 3-partition layout (stock or VNish-on-stock). Adversarial
            # campaign F-03: the MTD hash is an EXACT admission, not a
            # warning — an unknown 3-partition map may be an S9i/S9j/R4
            # variant or a foreign overlay whose boot-chain geometry
            # differs from what phase 1 erases. Bitmain's receiver
            # refuses wrong packages cryptographically per subtype before
            # staging; this is our equivalent fail-closed posture. No
            # override exists (mirroring
            # validate_s9_braiins_partition_map).
            if mtd_hash not in STOCK_MTD_HASHES:
                return _result(False, error=(
                    f"Unknown 3-partition /proc/mtd layout (md5={mtd_hash or '(empty)'}). "
                    f"Admitted stock layouts: {', '.join(sorted(STOCK_MTD_HASHES))}. "
                    "The unit may be an S9i/S9j/R4 variant or carry a foreign overlay; "
                    "this installer only writes geometries it can positively identify. "
                    "Capture 'cat /proc/mtd' from the unit and report it to have the "
                    "layout admitted before installing."
                ))
        else:
            return _result(False, error=(
                f"Unexpected NAND layout: {mtd_count} partitions, hash={mtd_hash}. "
                "Expected 3 (stock) or 10+ (phase 1 done)."
            ))

        _progress(9, f"Validated: {model}, MAC={mac}, {mtd_count} partitions"
                     + (" (phase 1 already done)" if phase1_already_done else ""))

        # ── Staging preflight (F-05): /data must hold the staged payload ──
        # Phase 1 stages the boot components + env (+ the stage1 script and
        # its log, covered by the headroom). The estimate is exact for the
        # boot components; headroom covers env/script/log.
        phase1_staged_bytes = (
            len(bos_contents.firmware.get("boot.bin", b""))
            + len(bos_contents.firmware.get("u-boot.img", b""))
            + len(bos_contents.firmware.get("system.bit.gz", b""))
            + len(bos_contents.firmware.get("fit.itb", b""))
            + len(nand_tool)
            + STAGING_HEADROOM_BYTES
        )
        staging_refusal = evaluate_remote_staging_kb(
            data_free_kb_raw, "/data", phase1_staged_bytes,
        )
        if staging_refusal:
            return _result(False, error=staging_refusal)
        _progress(
            9,
            f"Staging preflight: /data holds the phase-1 payload "
            f"({describe_bytes(phase1_staged_bytes)} needed)",
        )

        if dry_run:
            _progress(100, "Dry-run complete — hardware validated, no changes made")
            return _result(True, mac=mac)

        # ── Step 3: Phase 1 — Flash boot chain (skip if already done) ──
        if not phase1_already_done:
            _progress(10, "=== PHASE 1: Boot Chain Flash ===")
        # Build U-Boot transition env (needed for both phases)
        # Pass actual file sizes from the BraiinsOS package, not hardcoded defaults
        _progress(11, "Building U-Boot transition environment")
        env_bin = build_stock_transition_env(
            mac=mac, hwid=mac, miner_model=model,
            bitstream_size=len(bos_contents.firmware.get("system.bit.gz", b"")),
            kernel_size=len(bos_contents.firmware.get("fit.itb", b"")),
        )
        env_sha256 = hashlib.sha256(env_bin).hexdigest()
        recovery_fit = bos_contents.firmware["fit.itb"]
        final_env = bind_carrier_final_environment(build_install_env(
            firmware_slot=1, mac=mac, hwid=mac,
            recovery_fit_size=len(recovery_fit),
            recovery_fit_sha256=hashlib.sha256(recovery_fit).hexdigest(),
        ))
        env_source, _ = parse_uboot_env(env_bin)
        env_updates, _ = parse_uboot_env(final_env)
        # Validate every generated key/value before the FIRST payload upload
        # or destructive operation. No field can inject fw_setenv records.
        build_s9_env_preflight(env_source, env_updates)

        if not phase1_already_done:
            # Upload boot components with SHA256 verification
            uploads = [
                ("s9-nand-window", nand_tool),
                ("boot.bin", bos_contents.firmware["boot.bin"]),
                ("u-boot.img", bos_contents.firmware["u-boot.img"]),
                ("system.bit.gz", bos_contents.firmware["system.bit.gz"]),
                ("fit.itb", bos_contents.firmware["fit.itb"]),
                ("uboot_env.bin", env_bin),
            ]
            # Compute SHA256 for all boot components (injected into phase 1 script)
            boot_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in uploads}

            await session.exec_command("mkdir -p /data/dcent_install", timeout=5.0)
            total_size = sum(len(d) for _, d in uploads)
            uploaded = 0
            for name, data in uploads:
                pct = 12 + int((uploaded / total_size) * 25)
                _progress(pct, f"Uploading {name} ({len(data) // 1024}KB)")
                await session.upload_bytes(data, f"/data/dcent_install/{name}",
                                           mode=0o755 if name == "s9-nand-window" else 0o644)
                uploaded += len(data)

            _progress(38, "Boot components uploaded")

            # Generate phase 1 script with boot component SHA256 verification
            _progress(39, "Generating phase 1 install script")
            phase1_script = build_stage1(
                method=InstallMethod.STOCK_PHASE1,
                rootfs_sha256="",  # No rootfs in phase 1
                env_sha256=env_sha256,
                has_uboot_env=True,
                boot_sha256s=boot_hashes,  # All 5 components verified
            )

            # Safety check
            violations = validate_stage1_safety(phase1_script, method=InstallMethod.STOCK_PHASE1)
            if violations:
                return _result(False, error=f"Phase 1 safety violations: {'; '.join(violations)}")

            await session.upload_bytes(
                phase1_script.encode("utf-8"),
                "/data/dcent_install/stage1.sh",
                mode=0o755,
            )

            # Execute phase 1 via nohup
            _progress(40, "Flashing boot chain to NAND — DO NOT POWER OFF")
            exit_code, phase1_output = await session.exec_streaming(
                "nohup sh /data/dcent_install/stage1.sh > /data/dcent_install/stage1.log 2>&1 & "
                "STAGE1_PID=$!; "
                "echo DCENT_LAUNCHED_PID=$STAGE1_PID; "
                "while kill -0 $STAGE1_PID 2>/dev/null; do "
                "  sleep 1; "
                "done; "
                "wait $STAGE1_PID 2>/dev/null; "
                "echo DCENT_EXIT=$?; cat /data/dcent_install/stage1.log",
                timeout=300.0,
            )
            collected_log.append(f"Phase 1 output:\n{phase1_output}")

            # Parse exit code
            phase1_exit = exit_code
            for line in phase1_output.splitlines():
                if line.startswith("DCENT_EXIT="):
                    try:
                        phase1_exit = int(line.split("=", 1)[1])
                    except ValueError:
                        pass

            if phase1_exit != 0:
                return _result(False, error=f"Phase 1 failed (exit {phase1_exit})", mac=mac)

            _progress(65, "Phase 1 complete — boot chain flashed")

            # Reboot for partition table update
            _progress(66, "Rebooting for 10-partition layout")
            reboot_ok = await _reboot_miner(session)
            session.close()
            session = None

            if not reboot_ok:
                return _result(False, phase1_complete=True, mac=mac,
                              error="Phase 1 complete but reboot failed. Power cycle manually, then run 'dcent install' again.")

            # ── Step 4: Wait for reboot ───────────────────────────────
            _progress(67, "Waiting for miner to reboot into new boot chain (up to 3 min)")

            phase2_passwords = list(dict.fromkeys(["", "admin", "root", password]))
            session = await _wait_for_ssh(
                ip, phase2_passwords, timeout=180.0, poll_interval=10.0,
                on_progress=lambda _, msg: _progress(68, msg),
            )

            if session is None:
                return _result(False, phase1_complete=True, mac=mac,
                              error="Phase 1 complete, miner rebooted but SSH not reachable. "
                                    "Check miner physically. Run 'dcent install' again when accessible.")

            _progress(70, "Miner is back — connected via SSH")
        else:
            _progress(70, "Phase 1 already done — proceeding to Phase 2")

        phase2_session = session
        session = None  # Ownership transfers; shared executor closes it on every outcome.
        return await _execute_carrier_phase2(
            session=phase2_session, ip=ip, password=password,
            dcentos_package=dcentos_package, bos_contents=bos_contents,
            mac=mac, model=model, final_env=final_env, env_source=env_source,
            env_updates=env_updates, install_origin=install_origin,
            _progress=_progress, _result=_result, collected_log=collected_log,
            nand_tool=nand_tool,
        )

    except Exception as e:
        return _result(False, mac=mac, error=f"Unexpected error: {e}")
    finally:
        if session:
            session.close()


async def resume_stock_carrier_phase2(ip: str, password: str, dcentos_package: InstallPackage,
                                      braiins_package_path=None, install_origin="stock",
                                      on_progress=None, nand_tool_bundle: str | Path | None = None) -> StockInstallResult:
    """Resume only the observed authenticated RAM carrier, never an active slot."""
    started = time.time()
    collected_log = []
    def progress(percent, message):
        collected_log.append(f"[{percent}%] {message}")
        if on_progress:
            on_progress(percent, message)
    def result(success, **kwargs):
        return StockInstallResult(success=success, log="\n".join(collected_log),
                                  duration_seconds=time.time() - started, **kwargs)
    session = None
    mac = ""
    try:
        path = resolve_package_path(braiins_package_path, progress=progress)
        bos = await asyncio.to_thread(_extract_package, path)
        if not {"boot.bin", "u-boot.img", "system.bit.gz", "fit.itb"} <= bos.firmware.keys():
            raise ValueError("authenticated boot component closure incomplete")
        _require_carrier_payload_capacity(dcentos_package, bos)
        nand_tool = resolve_s9_nand_tool(Path(nand_tool_bundle) if nand_tool_bundle else None)
        session = await _connect_with_creds(ip, list(dict.fromkeys([password, "admin", "root", ""])))
        if session is None:
            raise ValueError("SSH connection to carrier failed")
        rc, mapping = await session.exec_command("cat /proc/mtd 2>/dev/null", timeout=10.0)
        if rc != 0:
            raise ValueError("carrier partition map unreadable")
        validate_s9_braiins_partition_map(mapping or "")
        source = await read_carrier_source(session)
        mac, model = source["ethaddr"], source["miner_model"]
        source_env, _ = parse_uboot_env(build_stock_transition_env(
            mac=mac, hwid=mac, miner_model=model,
            bitstream_size=len(bos.firmware["system.bit.gz"]),
            kernel_size=len(bos.firmware["fit.itb"]),
        ))
        # Local donor authority must agree with the exact observed bootstrap.
        if any(source.get(key) != value for key,value in source_env.items()):
            raise ValueError("authenticated donor differs from the observed phase1 carrier source")
        final_env = bind_carrier_final_environment(build_install_env(1, mac=mac, hwid=mac,
                                     recovery_fit_size=len(bos.firmware["fit.itb"]),
                                     recovery_fit_sha256=hashlib.sha256(bos.firmware["fit.itb"]).hexdigest()))
        updates, _ = parse_uboot_env(final_env)
        build_s9_env_preflight(source_env, updates)
        phase2_session, session = session, None
        return await _execute_carrier_phase2(
            session=phase2_session, ip=ip, password=password, dcentos_package=dcentos_package,
            bos_contents=bos, mac=mac, model=model, final_env=final_env,
            env_source=source_env, env_updates=updates, install_origin=install_origin,
            _progress=progress, _result=result, collected_log=collected_log,
            nand_tool=nand_tool,
        )
    except Exception as error:
        return result(False, mac=mac, error=f"Carrier phase2 resume refused: {error}")
    finally:
        if session:
            session.close()
