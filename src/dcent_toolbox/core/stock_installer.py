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
from dcent_toolbox.core.install_intent import build_install_intent
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.stage1_builder import InstallMethod, build_stage1, validate_stage1_safety
from dcent_toolbox.core.uboot_env import build_install_env, build_stock_transition_env
from dcent_toolbox.transport.ssh_session import SSHSession
from dcent_toolbox.utils.logging import log


ProgressCallback = Callable[[int, str], None]

# Stock S9 MTD hash (validated by BraiinsOS stage1.sh)
STOCK_MTD_HASHES = frozenset({
    "8bc020c6db888c7e8062fbbd4a6fb2a6",
    "dbed76afa7bff618ddea25b0c4ba69a7",
})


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


async def install_stock_to_dcentos(
    ip: str,
    password: str,
    dcentos_package: InstallPackage,
    braiins_package_path: str | Path | None = None,
    install_origin: str = "stock",
    dry_run: bool = False,
    on_progress: ProgressCallback | None = None,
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

    _progress(5, "BraiinsOS boot components ready")

    # ── Step 2: Connect and validate stock miner ───────────────────────
    _progress(6, f"Connecting to {ip}")
    passwords = list(dict.fromkeys([password, "admin", "root", ""]))
    session = await _connect_with_creds(ip, passwords)
    if session is None:
        return _result(False, error=f"SSH connection to {ip} failed")

    try:
        # Validate hardware
        _progress(7, "Validating stock S9 hardware")
        validate_script = (
            'echo "CTRL_BD=$(cat /usr/bin/ctrl_bd 2>/dev/null)";\n'
            'echo "MTD_HASH=$(cat /proc/mtd | md5sum | cut -d\' \' -f1)";\n'
            'echo "MODEL=$(sed -n 2p /usr/bin/compile_time 2>/dev/null)";\n'
            'echo "MAC=$(cat /sys/class/net/eth0/address 2>/dev/null)";\n'
            'echo "MTD_COUNT=$(grep -c \'^mtd\' /proc/mtd 2>/dev/null || echo 0)";\n'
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

        if ctrl_bd != "XILINX":
            return _result(False, error=f"Not a Zynq board (ctrl_bd={ctrl_bd})")
        if "S9" not in model:
            return _result(False, error=f"Unsupported model: {model}")
        if not mac or len(mac) < 11:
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
            # 3-partition layout (stock or VNish-on-stock). MTD hash may differ
            # between S9/S9i/S9j/R4 variants or VNish overlay. Structural check
            # (3 partitions + XILINX ctrl_bd) is sufficient.
            if mtd_hash not in STOCK_MTD_HASHES:
                log.warning(
                    f"Non-standard MTD hash ({mtd_hash}) on 3-partition layout. "
                    "May be S9i/S9j/R4 variant or VNish-on-stock. Proceeding."
                )
        else:
            return _result(False, error=(
                f"Unexpected NAND layout: {mtd_count} partitions, hash={mtd_hash}. "
                "Expected 3 (stock) or 10+ (phase 1 done)."
            ))

        _progress(9, f"Validated: {model}, MAC={mac}, {mtd_count} partitions"
                     + (" (phase 1 already done)" if phase1_already_done else ""))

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

        if not phase1_already_done:
            # Upload boot components with SHA256 verification
            uploads = [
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
                await session.upload_bytes(data, f"/data/dcent_install/{name}")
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

        # ── Step 5: Phase 2 — UBI create + rootfs ─────────────────────
        _progress(71, "=== PHASE 2: UBI Creation + DCENT_OS Rootfs ===")

        # Verify 10-partition layout
        exit_code, output = await session.exec_command(
            "grep -c '^mtd' /proc/mtd 2>/dev/null || echo 0", timeout=10.0,
        )
        new_mtd_count = int(output.strip()) if output.strip().isdigit() else 0
        if new_mtd_count < 10:
            return _result(False, phase1_complete=True, mac=mac,
                          error=f"Expected 10 MTD partitions after reboot, got {new_mtd_count}")

        _progress(72, f"10-partition layout confirmed ({new_mtd_count} partitions)")

        # Upload DCENT_OS rootfs
        await session.exec_command("mkdir -p /data/dcent_install", timeout=5.0)
        rootfs_size_kb = len(dcentos_package.rootfs) // 1024
        _progress(73, f"Uploading DCENT_OS rootfs ({rootfs_size_kb}KB)")
        await session.upload_bytes(dcentos_package.rootfs, "/data/dcent_install/rootfs.squashfs")

        final_kernel = dcentos_package.kernel or bos_contents.firmware["fit.itb"]
        final_kernel_sha256 = hashlib.sha256(final_kernel).hexdigest()
        _progress(76, f"Uploading kernel ({len(final_kernel) // 1024}KB)")
        await session.upload_bytes(final_kernel, "/data/dcent_install/kernel.bin")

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
        await session.upload_bytes(
            install_intent,
            "/data/dcent_install/install_intent.json",
        )

        # Build and upload final U-Boot env for mtd4
        _progress(78, "Building final U-Boot environment")
        final_env = build_install_env(firmware_slot=1, mac=mac, hwid=mac)
        final_env_sha256 = hashlib.sha256(final_env).hexdigest()
        await session.upload_bytes(final_env, "/data/dcent_install/uboot_env.bin")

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
        )

        violations = validate_stage1_safety(phase2_script, method=InstallMethod.STOCK_PHASE2)
        if violations:
            return _result(False, phase1_complete=True, mac=mac,
                          error=f"Phase 2 safety violations: {'; '.join(violations)}")

        await session.upload_bytes(
            phase2_script.encode("utf-8"),
            "/data/dcent_install/stage1.sh",
            mode=0o755,
        )

        # Execute phase 2
        _progress(80, "Creating UBI + writing DCENT_OS rootfs — DO NOT POWER OFF")
        exit_code, phase2_output = await session.exec_streaming(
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
        collected_log.append(f"Phase 2 output:\n{phase2_output}")

        phase2_exit = exit_code
        for line in phase2_output.splitlines():
            if line.startswith("DCENT_EXIT="):
                try:
                    phase2_exit = int(line.split("=", 1)[1])
                except ValueError:
                    pass

        if phase2_exit != 0:
            return _result(False, phase1_complete=True, mac=mac,
                          error=f"Phase 2 failed (exit {phase2_exit})")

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

    except Exception as e:
        return _result(False, mac=mac, error=f"Unexpected error: {e}")
    finally:
        if session:
            session.close()
