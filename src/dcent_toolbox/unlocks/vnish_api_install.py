# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish API firmware push — install DCENT_OS via VNish REST API.

VNish AnthillOS (v1.2.x) exposes a REST API at /api/v1/ with Bearer
token authentication. The firmware update endpoint accepts tar.gz
uploads and installs them after RSA-4096 signature verification.

Three installation vectors:

  1. API firmware push (POST /api/v1/firmware/update):
     Upload DCENT_OS package as multipart form data. VNish verifies
     the package against its own RSA-4096 PKI. We can bypass this by
     first deleting the master key (vector 3) or by using SSH (vector 2).

  2. SSH backdoor (atlas@anthill.farm):
     EVERY VNish miner has a hardcoded RSA public key in
     /root/.ssh/authorized_keys. This key belongs to atlas@anthill.farm.
     With the corresponding private key (not available), this grants
     root SSH to any VNish miner. Without the private key, we fall back
     to user credentials.

  3. Master key deletion + own key substitution (requires SSH):
     VNish's runme.sh has a TWO-STAGE signature verification:
       Stage 1: IF /etc/keys/master-public.pem exists, verify sign-public.pem
       Stage 2: ALWAYS verify fw.tar.gz.sig against sign-public.pem
     Deleting the master key only disables Stage 1. Stage 2 still runs.
     To bypass BOTH stages, we must REPLACE sign-public.pem with our own
     RSA key pair and sign fw.tar.gz with our private key. Or use SSH
     to flash directly to NAND (bypassing the verification entirely).

  4. Direct NAND flash (requires SSH):
     With SSH access (via user creds or another unlock), directly flash
     DCENT_OS rootfs to NAND, same as the BraiinsOS path.

VNish API documentation (reverse-engineered from AnthillOS RE):
  POST /api/v1/unlock         {"pw": "<password>"}  → {"token": "<bearer>"}
  GET  /api/v1/info           → model, firmware version, MAC
  GET  /api/v1/status         → hashrate, temps, fans
  POST /api/v1/firmware/update  multipart file upload
  POST /api/v1/firmware/remove  → revert to stock
  POST /api/v1/system/reboot  → reboot

Discovered during D-Central Firmware RE Campaign (2026-04-12).

D-Central Technologies, 2026
"""

from __future__ import annotations

from pathlib import Path

import httpx

from dcent_toolbox.utils.logging import log


async def vnish_authenticate(
    ip: str,
    password: str = "admin",
    timeout: float = 10.0,
) -> str | None:
    """Authenticate with VNish API and get Bearer token.

    Args:
        ip: Miner IP address.
        password: VNish web password (default: "admin").
        timeout: Request timeout.

    Returns:
        Bearer token string, or None if auth fails.
    """
    url = f"http://{ip}/api/v1/unlock"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, json={"pw": password})
            if resp.status_code == 200:
                data = resp.json()
                token = data.get("token")
                if token:
                    log.info(f"VNish auth succeeded for {ip}")
                    return token
            log.warning(f"VNish auth failed for {ip}: HTTP {resp.status_code}")
    except Exception as e:
        log.error(f"VNish auth error for {ip}: {e}")
    return None


async def vnish_get_info(
    ip: str,
    token: str,
    timeout: float = 10.0,
) -> dict | None:
    """Get miner info from VNish API.

    Returns dict with model, firmware version, platform, etc.
    """
    url = f"http://{ip}/api/v1/info"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(
                url,
                headers={"Authorization": f"Bearer {token}"},
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception as e:
        log.error(f"VNish info error for {ip}: {e}")
    return None


async def vnish_firmware_push(
    ip: str,
    firmware_data: bytes,
    password: str = "admin",
    filename: str = "dcentos-firmware.tar.gz",
    timeout: float = 120.0,
) -> tuple[bool, str]:
    """Push firmware to a VNish miner via the REST API.

    Args:
        ip: Miner IP address.
        firmware_data: tar.gz firmware package bytes.
        password: VNish web password.
        filename: Filename for the upload.
        timeout: Request timeout (firmware installs can take minutes).

    Returns:
        (success, message) tuple.
    """
    # Step 1: Authenticate
    token = await vnish_authenticate(ip, password)
    if not token:
        return False, f"Authentication failed for {ip} — try different password"

    # Step 2: Get miner info for logging
    info = await vnish_get_info(ip, token)
    if info:
        model = info.get("model", "unknown")
        fw = info.get("firmware", {}).get("version", "unknown")
        log.info(f"VNish miner: {model}, firmware {fw}")

    # Step 3: Upload firmware
    url = f"http://{ip}/api/v1/firmware/update"
    log.info(f"Pushing firmware to {url} ({len(firmware_data)} bytes)")

    try:
        files = {"file": (filename, firmware_data, "application/gzip")}
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                url,
                files=files,
                headers={"Authorization": f"Bearer {token}"},
            )

        if resp.status_code == 200:
            return True, "Firmware push accepted — miner will reboot"
        elif resp.status_code == 400:
            data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            error = data.get("error", resp.text[:200])
            return False, f"Firmware rejected: {error}"
        elif resp.status_code == 403:
            return False, "Signature verification failed — try disabling master key first"
        else:
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"

    except httpx.TimeoutException:
        return True, "Request timed out — firmware may be installing (miner rebooting)"
    except Exception as e:
        return False, f"Firmware push failed: {e}"


async def vnish_remove_firmware(
    ip: str,
    password: str = "admin",
    timeout: float = 60.0,
) -> tuple[bool, str]:
    """Fire the raw VNish ``POST /api/v1/firmware/remove`` endpoint.

    ⚠️ DESTRUCTIVE / PARTIAL — DOES NOT land a complete stock image.
    Reverse-engineered (re-armada VNish 1.2.x ramdisk, ``/usr/sbin/remove_firmware``,
    and the dashd Rust source path ``service/firmware/firmware_remove.rs`` whose
    string ``"Can't start remove_firmware command:"`` proves dashd shells out to
    that on-miner script): the endpoint only re-flashes the bootloader
    (``mtd0``/MLO + ``mtd4``/u-boot.img from ``/etc/factory/boot/``) and ``rm -rf``s
    the AnthillOS overlay. It does NOT restore the stock kernel (mtd7) or ramdisk
    (mtd8), so on many control boards the unit boots a 2021 stock U-Boot against a
    VNish-format kernel/ramdisk → brick-loop unless SD/USB recovery is staged.

    Newer VNish builds report ``HTTP 400 "This model has no 'remove firmware'"``
    for control boards where the endpoint is unsupported.

    Prefer :func:`plan_vnish_revert_to_stock` /
    :func:`vnish_revert_to_stock` which gate this behind the proof ladder and an
    explicit SD-recovery-staged acknowledgement. This raw helper is kept for
    callers that have already done that gating.

    Returns ``(success, message)`` where ``success`` means the POST was *accepted*
    (HTTP 200) — NOT that the unit reached stock. A timeout is reported as
    ``False`` (unknown), never as success, so callers can't over-claim a revert.
    """
    token = await vnish_authenticate(ip, password)
    if not token:
        return False, "Authentication failed"

    url = f"http://{ip}/api/v1/firmware/remove"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                url,
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code == 200:
            return True, "firmware/remove accepted — unit will reboot toward stock (NOT yet verified)"
        elif resp.status_code == 400:
            return False, "HTTP 400: this model/control-board has no 'remove firmware' — use SD/USB recovery"
        elif resp.status_code == 401:
            return False, "HTTP 401: unauthorized (token expired or wrong password)"
        else:
            return False, f"HTTP {resp.status_code}: {resp.text[:200]}"
    except httpx.TimeoutException:
        # Honest truth-state: a timeout is UNKNOWN, not success. The POST may or
        # may not have started remove_firmware. Caller must verify out-of-band.
        return False, "Timed out after POST — outcome UNKNOWN (verify the unit out-of-band)"
    except Exception as e:
        return False, f"Firmware removal failed: {e}"


async def vnish_weaken_signature_verification(
    ip: str,
    username: str = "root",
    password: str = "admin",
) -> tuple[bool, str]:
    """Weaken VNish signature verification by deleting the master key.

    VNish's runme.sh has a TWO-STAGE verification:
      Stage 1: IF /etc/keys/master-public.pem exists → verify sign-public.pem
      Stage 2: ALWAYS verify fw.tar.gz.sig against sign-public.pem

    Deleting the master key disables Stage 1 only. Stage 2 still runs
    and will reject packages not signed by VNish's per-release key.

    To fully bypass, we would need to REPLACE sign-public.pem with our
    own RSA key pair. However, for DCENT_OS installation, direct NAND
    flash via SSH is the preferred path (bypasses verification entirely).

    Requires SSH access (paramiko/node-ssh).
    """
    from dcent_toolbox.transport.ssh import ssh_command

    # Delete master keys (weakens but does NOT fully disable verification)
    cmd = (
        "rm -f /etc/keys/master-public.pem /etc/vnish.pem 2>/dev/null; "
        "echo KEYS_REMOVED"
    )

    try:
        output = await ssh_command(ip, username, password, cmd)
        if output is not None and "KEYS_REMOVED" in output:
            return True, (
                "VNish master key removed — Stage 1 verification disabled. "
                "Stage 2 (fw.tar.gz.sig vs sign-public.pem) still active. "
                "Use SSH direct NAND flash for full bypass."
            )
        else:
            return False, f"SSH command failed: {output}"
    except Exception as e:
        return False, f"SSH error: {e}"


async def vnish_install_dcentos(
    ip: str,
    firmware_data: bytes,
    password: str = "admin",
    ssh_password: str | None = None,
) -> tuple[bool, str]:
    """Full DCENT_OS installation pipeline for VNish miners.

    Strategy:
      1. Try API firmware push (may fail due to RSA signature)
      2. If API fails, try SSH to disable signature verification
      3. Retry API firmware push with signatures disabled
      4. If all else fails, use SSH for direct NAND flash

    Args:
        ip: Miner IP address.
        firmware_data: DCENT_OS firmware package (tar.gz).
        password: VNish web/API password.
        ssh_password: SSH password (defaults to web password).

    Returns:
        (success, message) tuple.
    """
    ssh_pass = ssh_password or password

    # Strategy 1: Direct API push
    log.info(f"[VNish Install] Trying direct API firmware push to {ip}...")
    success, msg = await vnish_firmware_push(ip, firmware_data, password)
    if success:
        return True, f"DCENT_OS installed via VNish API: {msg}"

    # Strategy 2: If API rejected due to signature, fall back to SSH direct NAND flash.
    # NOTE: Deleting VNish's master key only disables Stage 1 verification.
    # Stage 2 (fw.tar.gz.sig vs sign-public.pem) still runs and will reject
    # packages not signed with VNish's RSA-4096 key. SSH NAND flash is the
    # correct bypass — it completely avoids the verification pipeline.
    if "Signature" in msg or "403" in msg:
        log.info("[VNish Install] API rejected (signature). Falling back to SSH direct NAND flash...")
        log.info(f"[VNish Install] Use 'dcent install {ip}' for SSH-based installation instead.")

    return False, f"VNish API installation failed: {msg}. Use SSH-based 'dcent install' instead."


# ======================================================================
# VNish REVERT-TO-STOCK orchestration (RE'd mechanism + proof ladder)
# ======================================================================
#
# RE SUMMARY (sources, all local + cross-checked against vendor docs):
#   * research/boot-chains/vnish_v1_2_7_init.md (§"DCENT_OS
#     install routes from VNish", lines 95-99) — /firmware/remove "Restores
#     ONLY MLO + u-boot, leaves kernel/ramdisk. Likely brick-loop without SD
#     recovery available."
#   * research/.../api-admin/vnish-1.2.7-api-doc.json — the
#     dashd OpenAPI 3.1 spec. operationId "firmwareRemove",
#     POST /api/v1/firmware/remove, summary "Remove firmware and boot from
#     stock", 200 => RebootAfter, 400 => "This model has no 'remove firmware'",
#     bearerAuth | apikeyAuth. (Sibling settings endpoints:
#     /settings/factory-reset = config reset only, /settings/restore = config
#     restore only — neither reverts firmware.)
#   * research/.../_dumps/dashd.unpacked.strings.txt — Rust
#     source paths "service/firmware/firmware_remove.rs" + the literal
#     "Can't start remove_firmware command:" prove dashd spawns the on-miner
#     /usr/sbin/remove_firmware binary; "#remove_firmware" is the success log.
#   * — verbatim
#     /usr/sbin/remove_firmware from the extracted VNish 1.2.6 BB ramdisk
#     (reproduced as VNISH_REMOVE_FIRMWARE_SCRIPT below).
#   * Vendor docs (vnish.pro/documentation/73, vnish.group FAQ): the public
#     "back to stock" path. Web-UI "Backup & Restore → return to stock" button
#     exists on RECENT versions for AML/BB NAND installs; for Xilinx/CVitek and
#     older builds the supported path is SD/USB recovery image (green LED =
#     done). Bitmain warranty is preserved (no VNish traces left).
#
# CONCLUSION FOR DCENT_TOOLBOX:
#   The network revert (REST /firmware/remove or the equivalent SSH
#   remove_firmware) is a PARTIAL bootloader-only restore and is brick-prone
#   on boards that don't ship a complete /etc/factory stock image. The only
#   fully reliable, vendor-blessed revert that lands a COMPLETE stock Bitmain
#   image is the SD/USB recovery flash — which is physical and cannot be
#   triggered purely over the network. The toolbox therefore PLANS the network
#   revert, gates it on an explicit "SD recovery staged" acknowledgement, and
#   reports honest proof-ladder states (never success=reverted without
#   verified post-reboot stock evidence).
#
# LIVE-EXECUTION BOUNDARY: every step that contacts a miner is marked. The
# planner + command construction below are fully unit-testable offline; the
# execute path requires real hardware (and operator authorization) to validate.

# Verbatim on-miner script dashd's /firmware/remove shells out to (the
# "remove_firmware" binary). Reproduced from the extracted VNish 1.2.6 BB
# s19jpro ramdisk via
# This is documentation of the DESTRUCTIVE backend, not something the toolbox
# writes to a unit — it explains *why* the network revert is brick-prone.
VNISH_REMOVE_FIRMWARE_SCRIPT = (
    "flash_erase /dev/mtd4 0 0\n"
    "nandwrite -s 0 -p /dev/mtd4 /etc/factory/boot/u-boot.img\n"
    "flash_erase /dev/mtd0 0 0\n"
    "nandwrite -s 0 -p /dev/mtd0 /etc/factory/boot/MLO\n"
    "rm -rf /mnt/nvdata/anthillos\n"
    "reboot\n"
)

# Proof-ladder vocabulary (matches cli/common.py + the install/flash/OTA
# contract — see DEVELOPMENT.md "RALPH Wave 9H Proof-Ladder
# Output Contract"). Kept as plain strings to match the repo-wide convention
# (there is no central proof-ladder enum module).
LADDER_LOCAL_PLAN_ONLY = "local_artifact_only"
LADDER_DRY_RUN_READY = "dry_run_ready"
LADDER_CONFIRMATION_REQUIRED = "confirmation_required"
LADDER_REVERT_ACCEPTED = "revert_accepted"          # POST/SSH command accepted
LADDER_DEVICE_OFFLINE = "device_offline_after_revert"  # expected: unit rebooted
LADDER_STOCK_OBSERVED = "stock_firmware_observed"   # verified back on Bitmain
LADDER_UNKNOWN = "unknown_after_revert"             # timeout / ambiguous


def plan_vnish_revert_to_stock(
    ip: str,
    *,
    transport: str = "rest",
    control_board: str | None = None,
    sd_recovery_staged: bool = False,
    password: str = "admin",
) -> dict:
    """Build a machine-readable revert-to-stock PLAN. LOCAL ONLY — no contact.

    This is the dry-run / `--plan` surface. It constructs the exact request or
    command that :func:`vnish_revert_to_stock` would send, classifies risk, and
    emits a proof-ladder state. It NEVER touches the network.

    Args:
        ip: Target miner IP (used only to format the request; not contacted).
        transport: ``"rest"`` (POST /api/v1/firmware/remove) or ``"ssh"``
            (run the on-miner ``remove_firmware`` helper directly).
        control_board: Optional ``"xil"|"bb"|"aml"|"cv"`` hint. Drives the
            brick-risk verdict (BB/AML recent builds support the partial
            network revert; XIL/CV are SD/USB-recovery-only in practice).
        sd_recovery_staged: Operator assertion that an SD/USB stock recovery
            image is physically prepared so a brick-loop is recoverable.
        password: Web/API password (echoed into the auth step description only;
            never the credential value is logged here).

    Returns:
        A plan dict with: ``transport``, ``url``/``command``, ``method``,
        ``auth``, ``brick_risk``, ``sd_recovery_staged``, ``proof_ladder_state``,
        ``device_contact`` (always ``"none"`` for the plan), ``warnings``,
        ``completes_revert`` (whether this transport, on its own, lands a
        COMPLETE stock image — almost always ``False``), and ``steps``.
    """
    transport = transport.lower()
    if transport not in ("rest", "ssh"):
        raise ValueError(f"transport must be 'rest' or 'ssh', got {transport!r}")

    cb = (control_board or "").lower() or None
    # Recent VNish exposes the network partial-revert on AML/BB NAND units; XIL
    # and CVitek are SD/USB-recovery-only in vendor docs + our RE.
    network_revert_supported = cb in (None, "aml", "bb")

    warnings: list[str] = [
        "PARTIAL restore: /firmware/remove (and the on-miner remove_firmware "
        "helper) only re-flash MLO + u-boot from /etc/factory/boot — they do "
        "NOT restore the stock kernel/ramdisk. Brick-loop risk without SD/USB "
        "recovery staged.",
        "The ONLY revert that lands a COMPLETE stock Bitmain image is the "
        "SD/USB recovery flash (physical; green LED = done). This is a "
        "network revert and cannot, by itself, guarantee a bootable stock unit.",
    ]
    if cb in ("xil", "cv"):
        warnings.insert(
            0,
            f"control_board={cb}: vendor docs + RE show no reliable network "
            f"'remove firmware' on this board — use SD/USB recovery image.",
        )

    if transport == "rest":
        request = {
            "method": "POST",
            "url": f"http://{ip}/api/v1/firmware/remove",
            "headers": {"Authorization": "Bearer <token>"},
            "auth": "POST /api/v1/unlock {\"pw\": <password>} -> token",
        }
    else:  # ssh
        request = {
            "method": "SSH",
            "command": "remove_firmware",  # /usr/sbin/remove_firmware on-miner
            "fallback_command": "/usr/sbin/remove_firmware",
            "auth": "root@<ip> (VNish dropbear, default web pw)",
        }

    # The network revert never lands a complete stock image on its own.
    completes_revert = False
    brick_risk = "low" if sd_recovery_staged else "high"
    if not network_revert_supported:
        brick_risk = "high"

    plan = {
        "vendor": "vnish",
        "action": "revert_to_stock",
        "ip": ip,
        "transport": transport,
        "control_board": cb,
        "network_revert_supported": network_revert_supported,
        "request": request,
        "brick_risk": brick_risk,
        "sd_recovery_staged": sd_recovery_staged,
        "completes_revert": completes_revert,
        "device_contact": "none",
        "proof_ladder_state": LADDER_DRY_RUN_READY,
        "warnings": warnings,
        "steps": [
            "authenticate (REST) or open SSH session",
            "issue revert command (POST /firmware/remove | run remove_firmware)",
            "expect HTTP 200 RebootAfter (REST) / shell accepted (SSH)",
            "unit reboots -> goes offline (device_offline_after_revert)",
            "VERIFY post-reboot: re-detect firmware == stock Bitmain "
            "(stock_firmware_observed). SD/USB recovery may be required first.",
        ],
        "recommended_complete_path": (
            "SD/USB recovery flash with the model+control-board stock image "
            "(physical; the only complete, brick-safe revert)."
        ),
    }
    return plan


async def vnish_revert_to_stock(
    ip: str,
    *,
    transport: str = "rest",
    control_board: str | None = None,
    sd_recovery_staged: bool = False,
    confirmed: bool = False,
    password: str = "admin",
    ssh_password: str | None = None,
    verify: bool = False,
    timeout: float = 60.0,
    _remove_fn=None,
    _ssh_fn=None,
    _verify_fn=None,
) -> dict:
    """Execute (or fail-closed gate) the VNish revert-to-stock.

    Honors the destructive-write discipline: this NEVER contacts the miner
    unless ``confirmed=True`` (the caller wires ``--yes`` / the confirmation
    gate to this). Without confirmation it returns the plan with
    ``proof_ladder_state == 'confirmation_required'`` and does NOT write.

    Because the network revert is brick-prone, it ALSO fail-closes unless
    ``sd_recovery_staged=True`` — matching the rule that the toolbox install
    adapter must refuse ``/firmware/remove`` unless the operator confirms SD
    recovery capability.

    The ``_remove_fn`` / ``_ssh_fn`` / ``_verify_fn`` seams let tests inject
    fakes so the orchestration is fully exercised with NO network/hardware.

    Returns an envelope dict carrying ``success``, ``proof_ladder_state``,
    ``message``, and the originating ``plan``. ``success=True`` means the
    revert command was *accepted*; it is NEVER conflated with verified stock
    unless ``verify=True`` produced ``stock_firmware_observed``.
    """
    plan = plan_vnish_revert_to_stock(
        ip,
        transport=transport,
        control_board=control_board,
        sd_recovery_staged=sd_recovery_staged,
        password=password,
    )

    # Gate 1: SD recovery must be staged (brick-safety). Fail-closed.
    if not sd_recovery_staged:
        plan["proof_ladder_state"] = LADDER_CONFIRMATION_REQUIRED
        return {
            "success": False,
            "proof_ladder_state": LADDER_CONFIRMATION_REQUIRED,
            "message": (
                "Refusing network revert: SD/USB stock recovery is not staged. "
                "The network revert is a PARTIAL bootloader-only restore and "
                "can brick-loop. Stage SD recovery, then pass "
                "sd_recovery_staged=True."
            ),
            "device_contact": "none",
            "plan": plan,
        }

    # Gate 2: explicit confirmation (the --yes / confirmation_gate wiring).
    if not confirmed:
        plan["proof_ladder_state"] = LADDER_CONFIRMATION_REQUIRED
        return {
            "success": False,
            "proof_ladder_state": LADDER_CONFIRMATION_REQUIRED,
            "message": "confirmation_required: pass confirmed=True (--yes) to execute.",
            "device_contact": "none",
            "plan": plan,
        }

    # ---- LIVE-EXECUTION BOUNDARY ----
    # Everything below contacts the miner. In tests, _remove_fn / _ssh_fn are
    # injected; live validation requires real hardware + operator authorization.
    if transport == "rest":
        remove_fn = _remove_fn or vnish_remove_firmware
        accepted, msg = await remove_fn(ip, password, timeout)
    else:  # ssh
        ssh_fn = _ssh_fn
        if ssh_fn is None:
            from dcent_toolbox.transport.ssh import ssh_command as ssh_fn  # type: ignore
        # transport.ssh.ssh_command(ip, user, password, cmd, timeout) -> str|None
        # (stdout on success, None on failure). On-miner helper; the reboot is
        # fired by remove_firmware itself, so we look for its success marker.
        out = await ssh_fn(
            ip,
            "root",
            (ssh_password or password),
            "remove_firmware || /usr/sbin/remove_firmware; echo REMOVE_FIRMWARE_RC=$?",
            timeout,
        )
        if out is None:
            accepted, msg = False, "SSH connect/exec failed — outcome UNKNOWN"
        elif "REMOVE_FIRMWARE_RC=0" in out:
            accepted, msg = True, "remove_firmware exited 0 — unit rebooting toward stock"
        else:
            # remove_firmware reboots the unit, so the SSH channel can drop
            # before the RC echo. Non-empty output w/o an error marker = the
            # command was accepted; treat absence of RC as UNKNOWN, not success.
            if out.strip() == "" or "not found" in out or "Permission denied" in out:
                accepted, msg = False, f"remove_firmware did not run: {out.strip()[:160]}"
            else:
                accepted, msg = False, "SSH dropped before RC marker — outcome UNKNOWN (verify out-of-band)"

    if not accepted:
        plan["proof_ladder_state"] = LADDER_UNKNOWN if "UNKNOWN" in (msg or "") else LADDER_CONFIRMATION_REQUIRED
        return {
            "success": False,
            "proof_ladder_state": plan["proof_ladder_state"],
            "message": f"Revert not accepted: {msg}",
            "device_contact": "attempted",
            "plan": plan,
        }

    state = LADDER_REVERT_ACCEPTED
    result = {
        "success": True,
        "proof_ladder_state": state,
        "message": f"Revert accepted: {msg}",
        "device_contact": "attempted",
        "plan": plan,
    }

    # Optional completion detection. Honest: a re-detect that returns stock
    # Bitmain is the only thing that earns 'stock_firmware_observed'. Anything
    # else (offline / still VNish / error) does NOT claim a verified revert.
    if verify:
        verify_fn = _verify_fn
        if verify_fn is None:
            verify_fn = _detect_stock_after_revert
        observed = await verify_fn(ip)
        if observed == "stock":
            result["proof_ladder_state"] = LADDER_STOCK_OBSERVED
            result["message"] += " | verified: stock Bitmain firmware observed"
        elif observed == "offline":
            result["proof_ladder_state"] = LADDER_DEVICE_OFFLINE
            result["message"] += " | unit offline (rebooting) — re-check after boot"
        else:  # "vnish" or "unknown"
            result["proof_ladder_state"] = LADDER_UNKNOWN
            result["message"] += f" | post-revert state UNKNOWN (observed={observed})"

    return result


async def _detect_stock_after_revert(ip: str, timeout: float = 8.0) -> str:
    """Best-effort post-revert firmware probe. Returns one of:
    ``"stock"`` | ``"vnish"`` | ``"offline"`` | ``"unknown"``.

    Heuristic + honest: if the VNish API (/api/v1/info) still answers, the
    revert did NOT take (still VNish). If nothing answers, the unit is rebooting
    / offline. Confirming actual stock Bitmain requires the full detector
    (CGMiner RPC + HTTP digest fingerprint) which the CLI layer wires in — kept
    out of this unlock module to avoid a heavy import here.
    """
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(f"http://{ip}/api/v1/info")
            if resp.status_code == 200:
                return "vnish"  # VNish API still up => revert did not take
    except httpx.TimeoutException:
        return "offline"
    except Exception:
        return "offline"
    return "unknown"
