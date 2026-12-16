# SPDX-License-Identifier: GPL-3.0-only
"""One pinned-SSH AM2 install journey over the existing transaction owners.

The host state joins phases; it grants no target mutation authority. Each
executor retains its own exact request/readback/rollback contract. A successful
final observation proves a changed boot, signed image bytes and idle process,
not ASIC enumeration, useful work, or physical rail state.
"""
from __future__ import annotations

from pathlib import Path
import ipaddress
import json
import os
import re
import shlex
import time
import uuid

from . import signed_runtime_image as runtime
from .am2_first_install_executor import (
    Am2FirstInstallError, EXECUTABLE_SOURCES, _atomic_json, _file_sha, _load_json, _sha,
    execute_am2_first_install, executable_capsule_members,
    runtime_board_target, use_recovery_client_key, validate_first_install_config,
)
from .am2_install_entry import prepare_install_entry, _validate_config_and_recovery
from .am2_install_capture import (observe_install_source, capture_dual_ubi_backup,
    verify_dual_ubi_backup, stage_dual_ubi_restore_source)
from .am2_stock8_executor import (Am2Stock8Inputs, executable_stock8_members,
    execute_am2_stock8_first_install, resume_am2_stock8_first_install)
from .am2_stock_recovery import SOURCE_STOCK_8PART, BACKUP_MANIFEST as STOCK_MANIFEST
from .am2_xil_first_install import inspect_am2_first_install_capsule
from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST

SCHEMA = "dcent-toolbox.am2-install-journey.v1"


def _save(path, value, *, new=False):
    """Private durable host phase state; target authority stays in its owner."""
    if path.is_symlink() or (new and path.exists()):
        raise Am2FirstInstallError("retained journey state cannot be replaced")
    temporary = path if new else path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        if os.name == "nt":
            from dcent_toolbox.cli.commands._secret_output import _harden_windows_secret_acl
            _harden_windows_secret_acl(temporary)
        handle.write((json.dumps(value, sort_keys=True, indent=2) + "\n").encode())
        handle.flush()
        os.fsync(handle.fileno())
    if not new:
        temporary.replace(path)
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def capsule_scope(capsule: Path):
    report = inspect_am2_first_install_capsule(capsule)
    sources = report.accepted_source_layouts
    if (report.verdict != "capsule_ready" or not sources
            or (len(sources) > 1 and not set(sources) <= EXECUTABLE_SOURCES)):
        raise Am2FirstInstallError("authenticated executable capsule target/source required")
    common_files = None
    # Authenticate each declared compatible source through its existing owner.
    # Order never selects the unit's source; that comes from its live capture.
    for source in sorted(sources):
        files, digest = (executable_stock8_members(capsule, report.board_target)
            if source == SOURCE_STOCK_8PART else executable_capsule_members(capsule, report.board_target, source))
        if digest != report.capsule_sha256:
            raise Am2FirstInstallError("capsule changed while selecting the install journey")
        if common_files is not None and files != common_files:
            raise Am2FirstInstallError("authenticated source owners disagree on capsule members")
        common_files = files
    return report, runtime.squashfs_files(common_files["rootfs"])


def _unit(transport, original):
    from .am2_first_install_executor import refuse_braiins_2610
    refuse_braiins_2610(transport.read_file("/proc/mtd", 16384).decode("ascii"))
    current = {
        "model": transport.read_file("/proc/device-tree/model", 4096).decode().rstrip("\n\0"),
        "compatible": transport.read_file("/proc/device-tree/compatible", 4096).decode().rstrip("\n\0").split("\0"),
        "mac": transport.read_file("/sys/class/net/eth0/address", 128).decode().strip().lower(),
    }
    if any(current[key] != original[key] for key in current):
        raise Am2FirstInstallError("reconnected controller/unit differs from original capture")
    boot = transport.read_file("/proc/sys/kernel/random/boot_id", 128).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
        raise Am2FirstInstallError("reconnected target has no canonical boot identity")
    return boot


def _remote_sha(transport, path):
    code, output = transport.run("sha256sum " + shlex.quote(path), 120)
    if code or not re.fullmatch(r"[0-9a-f]{64}  " + re.escape(path) + r"\n?", output):
        raise Am2FirstInstallError("installed image readback failed")
    return output.split()[0]


def verify_installed_idle(transport, original, expected_files, config_bytes, previous_boot):
    return _verify_installed_process(transport, original, expected_files, config_bytes, previous_boot,
                                     recipe="board-default")


def _verify_installed_process(transport, original, expected_files, config_bytes, previous_boot, *, recipe):
    """Fresh exact process/image observation; no telemetry census substitution."""
    boot = _unit(transport, original)
    if boot == previous_boot:
        raise Am2FirstInstallError("target has not reached a new boot")
    manifest = runtime.manifest_document(expected_files[runtime.MANIFEST])
    board = runtime_board_target(original["board_target"])
    from .install_package import _load_release_pubkey_bytes
    key = _load_release_pubkey_bytes()
    if key is None:
        raise Am2FirstInstallError("pinned runtime verification key is unavailable")
    from .am2_first_install_policy import LOKI, verified_starter
    signed = runtime.verify_files(expected_files, key, board, "beta", manifest["version"], recipe)
    operating = recipe == LOKI
    if operating and verified_starter(signed, expected_files, recipe) != config_bytes:
        raise Am2FirstInstallError("installed configuration differs from the signed A7 starter")
    if transport.read_file("/etc/dcentos/board_target", 128).decode().strip() != board:
        raise Am2FirstInstallError("installed board marker differs from signed capsule")
    for member, limit in runtime.required_files(expected_files[runtime.MANIFEST]).items():
        if member == runtime.DAEMON:
            continue
        if transport.read_file("/" + member, limit) != expected_files[member]:
            raise Am2FirstInstallError("installed signed runtime companion/default differs")
    daemon = "/" + runtime.DAEMON
    if _remote_sha(transport, daemon) != manifest["daemon_sha256"]:
        raise Am2FirstInstallError("installed daemon differs from signed capsule")
    config = "/data/dcentrald.toml"
    if transport.read_file(config, 1024**2) != config_bytes:
        raise Am2FirstInstallError("installed configuration differs from admitted bytes")
    pid = transport.read_file("/var/run/dcentrald-child.pid", 128).decode().strip()
    if not re.fullmatch(r"[1-9][0-9]{0,9}", pid):
        raise Am2FirstInstallError("installed daemon has no single supervised child PID")
    stat_path = "/proc/" + pid + "/stat"
    first = transport.read_file(stat_path, 4096)
    fields = first.rsplit(b") ", 1)
    if len(fields) != 2 or len(fields[1].split()) < 20 or fields[1].split()[0] in (b"Z", b"X"):
        raise Am2FirstInstallError("installed daemon process is not live")
    start = fields[1].split()[19]
    if (transport.read_file("/proc/" + pid + "/cmdline", 4096) !=
            (daemon + "\0--config\0" + config + "\0").encode()
            or _remote_sha(transport, "/proc/" + pid + "/exe") != manifest["daemon_sha256"]):
        raise Am2FirstInstallError("actual running daemon/config differs from installed image")
    if operating:
        # The immutable root companion and exact DATA configuration were
        # compared above. The installed non-lab parser rechecks its signed roles.
        code, _ = transport.run(shlex.quote(daemon) + " --check-reset-default", 30)
    else:
        code, _ = transport.run(shlex.quote(daemon) + " --check-firstlight-idle-config " + shlex.quote(config), 30)
    if code:
        raise Am2FirstInstallError("actual installed parser refused the admitted configuration")
    last = transport.read_file(stat_path, 4096).rsplit(b") ", 1)
    if (len(last) != 2 or len(last[1].split()) < 20 or last[1].split()[19] != start
            or last[1].split()[0] in (b"Z", b"X") or _unit(transport, original) != boot
            or transport.read_file(config, 1024**2) != config_bytes
            or _remote_sha(transport, "/proc/" + pid + "/exe") != manifest["daemon_sha256"]
            or transport.read_file("/var/run/dcentrald-child.pid", 128).decode().strip() != pid):
        raise Am2FirstInstallError("installed process/context changed during verification")
    state = "installed_a7_starter_verified" if operating else "installed_idle_verified"
    result = {"state": state, "board_target": board, "version": manifest["version"],
            "daemon_sha256": manifest["daemon_sha256"], "boot_changed": True,
            "config_sha256": _sha(config_bytes), "mining_enabled": operating,
            "asic_census": "not_performed", "work_test": "not_performed", "physical_rails": "unmeasured"}
    if operating:
        result.update(boot_id=boot, previous_boot=previous_boot, supervised_pid=int(pid),
                      process_start_ticks=start.decode("ascii"), source_layout=original["source_layout"],
                      hardware_recipe=recipe)
    return result


def _reboot_and_wait(transport, original, previous_boot, session_path, session, *, timeout=600, reconnect_host=None):
    # Publication of the pending phase precedes this function. If the host
    # loses contact, the next deliberate resume must observe a different boot;
    # a reboot command's exit status is never its proof.
    try:
        transport.open()
        if _unit(transport, original) != previous_boot:
            raise Am2FirstInstallError("pre-reboot context already changed; resume observation is required")
        try:
            code, _ = transport.run("sync && /sbin/reboot", 30)
            if code not in (0, -1):
                raise Am2FirstInstallError("target refused the reboot request")
        except (OSError, EOFError):
            pass  # A disconnect is only permission to observe, never proof.
    finally:
        transport.close()
    use_recovery_client_key(session_path, session, transport)
    if reconnect_host is not None:
        ipaddress.ip_address(reconnect_host)
        transport.target_host = reconnect_host
    return _wait_new_boot(transport, original, previous_boot, timeout=timeout)


def _wait_new_boot(transport, original, previous_boot, *, timeout=600):
    import paramiko
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            transport.open()
        except paramiko.BadHostKeyException:
            transport.close()
            raise
        except (OSError, EOFError, paramiko.SSHException):
            # The old firmware may still answer briefly after reboot was
            # requested; its authorized_keys does not contain the new image
            # credential. Retry this same retained key within the deadline.
            # Server-key mismatch remains a hard refusal above.
            transport.close()
            time.sleep(min(2, max(0, deadline - time.monotonic())))
            continue
        try:
            boot = _unit(transport, original)
            if boot != previous_boot:
                return boot
        finally:
            transport.close()
        time.sleep(min(2, max(0, deadline - time.monotonic())))
    raise Am2FirstInstallError("bounded reconnect expired; retained install session requires deliberate resume")


def _open_resume_observation(transport, session_path, session):
    """One bounded lifecycle fallback, under the unchanged server-key pin.

    A lost reboot response makes old/new credential phase ambiguous. Only an
    authentication refusal permits trying the exact saved install key; a host
    key error or subsequent unit mismatch never selects another credential.
    This opens a read-only observation, not an executor or repeat write.
    """
    import paramiko
    try:
        transport.open()
    except paramiko.AuthenticationException:
        transport.close()
        use_recovery_client_key(session_path, session, transport)
        transport.open()


def execute_install_journey(*, capsule: Path, artifact_dir: Path, recovery_image: Path,
        recovery_sha256: str | None, config: Path, transport, session_path: Path,
        confirm=False, confirm_non_fan_install=False, stop_after_commit=False):
    if confirm is not True:
        raise Am2FirstInstallError("complete install journey requires explicit --yes")
    report, expected_files = capsule_scope(capsule)
    from .am2_first_install_policy import starter_binding
    binding = starter_binding(report, expected_files)
    recovery_sha256 = _validate_config_and_recovery(recovery_image, recovery_sha256, config, **binding)
    config_bytes = validate_first_install_config(config, **binding)
    if binding:
        raise Am2FirstInstallError("XIL first install requires independent live PSU topology before deployment")
    journey_path = session_path.with_name(session_path.name + ".journey.json")
    if session_path.exists() or session_path.is_symlink() or journey_path.exists() or journey_path.is_symlink():
        raise Am2FirstInstallError("retained install session exists; deliberate resume is required")
    state = {"schema": SCHEMA, "capsule_sha256": report.capsule_sha256,
             "config_sha256": _sha(config_bytes), "state": "detecting", "reboots": 0}
    try:
        transport.open()
        original = observe_install_source(transport, report.board_target,
            confirm_non_fan_install=confirm_non_fan_install)
        if original["source_layout"] not in report.accepted_source_layouts:
            raise Am2FirstInstallError("observed source layout differs from authenticated capsule")
        if artifact_dir.is_symlink():
            raise Am2FirstInstallError("backup directory cannot be a symlink")
        if original["source_layout"] != SOURCE_STOCK_8PART:
            if artifact_dir.exists():
                manifest = _load_json(artifact_dir / AM2_FULL_NAND_MANIFEST)
                verify_dual_ubi_backup(transport, artifact_dir, original, manifest)
            else:
                manifest = capture_dual_ubi_backup(transport, artifact_dir, original)
        elif artifact_dir.exists():
            raise Am2FirstInstallError("fresh stock8 journey needs a new backup directory; retained stock8 uses its explicit transaction entry")
    finally:
        transport.close()
    if original["source_layout"] == SOURCE_STOCK_8PART:
        from .am2_stock_backup_capture import capture_am2_stock8_backup
        manifest = capture_am2_stock8_backup(transport, artifact_dir, report.board_target,
            original["mac"], expected_context=original)
    state.update(original=original, selected_source_layout=original["source_layout"], state="backup_verified")
    _save(journey_path, state, new=True)
    try:
        inputs = prepare_install_entry(capsule=capsule, artifact_dir=artifact_dir,
            recovery_image=recovery_image, recovery_sha256=recovery_sha256, config=config)
        if (inputs.board_target != original["board_target"] or inputs.mac != original["mac"]
                or inputs.source_layout != original["source_layout"]
                or _file_sha(capsule) != report.capsule_sha256 or validate_first_install_config(config) != config_bytes):
            raise Am2FirstInstallError("local capsule/backup/config changed before deployment")
        try:
            transport.open()
            current = observe_install_source(transport, report.board_target,
                confirm_non_fan_install=confirm_non_fan_install)
            stable_fields = ("board_target", "model", "compatible", "mac", "boot_id",
                "source_layout", "firmware", "configured_sku_target", "identity_scope",
                "proc_mtd_sha256", "environment", "firmware_fingerprint")
            if any(current[key] != original[key] for key in stable_fields):
                raise Am2FirstInstallError("observed source/unit changed before deployment")
            state["predeployment_observation"] = current
        finally:
            transport.close()
        if not isinstance(inputs, Am2Stock8Inputs):
            state["restore_source"] = str(stage_dual_ubi_restore_source(artifact_dir, original, manifest))
        else:
            state["restore_source"] = str(artifact_dir / STOCK_MANIFEST)
        state["state"] = "deployment_invoked"
        _save(journey_path, state)
        executor = execute_am2_stock8_first_install if isinstance(inputs, Am2Stock8Inputs) else execute_am2_first_install
        session = executor(inputs, transport, session_path, confirm=True)
        if session.get("source_layout") != original["source_layout"]:
            raise Am2FirstInstallError("transaction source differs from captured install source")
        state["state"] = "committed_boot_pending"
        _save(journey_path, state)
        if stop_after_commit:
            return {**state, "transaction_state": session["state"], "proof_scope": "write_and_boot_selection_verified"}
        previous = original["boot_id"]
        state["previous_boot"] = previous
        _save(journey_path, state)
        boot = _reboot_and_wait(transport, original, previous, session_path, session,
            reconnect_host=session.get("recovery_target_host") if isinstance(inputs, Am2Stock8Inputs) else None)
        state.update(state="new_boot_observed", reboots=1)
        _save(journey_path, state)
        if isinstance(inputs, Am2Stock8Inputs):
            # The first new boot is the capsule's exact recovery kernel. The
            # existing stage2 owner authenticates its script/request again.
            transport.target_host = session.get("recovery_target_host", transport.target_host)
            state["state"] = "stock8_stage2_invoked"
            state["previous_boot"] = boot
            _save(journey_path, state)
            session = resume_am2_stock8_first_install(session_path, transport,
                action="install", confirm=True, recovery_boot=True)
            state["state"] = "stock8_committed_boot_pending"
            _save(journey_path, state)
            _reboot_and_wait(transport, original, boot, session_path, session)
            previous = boot
            state["reboots"] = 2
        transport.open()
        try:
            result = verify_installed_idle(transport, original, expected_files, config_bytes, previous)
        finally:
            transport.close()
        state.update(state=result["state"], verification=result)
        _save(journey_path, state)
        return state
    except BaseException:
        state["interrupted_phase"] = state["state"]
        state["state"] = "interrupted"
        _save(journey_path, state)
        raise


def resume_install_journey(*, capsule: Path, config: Path, transport, session_path: Path,
                           confirm=False):
    """Deliberately resume committed phases; never recapture or repeat stage1.

    An interrupted stage1 that has not reached its target commit remains with
    the original transaction's explicit status/resume/rollback commands.
    """
    if confirm is not True:
        raise Am2FirstInstallError("install resume requires explicit --yes")
    from .am2_first_install_executor import resume_am2_first_install
    report, expected_files = capsule_scope(capsule)
    from .am2_first_install_policy import starter_binding
    binding = starter_binding(report, expected_files)
    config_bytes = validate_first_install_config(config, **binding)
    path = session_path.with_name(session_path.name + ".journey.json")
    state, session = _load_json(path), _load_json(session_path)
    if (state.get("schema") != SCHEMA or state.get("state") in {"installed_idle_verified", "installed_a7_starter_verified"}
            or type(state.get("reboots")) is not int or not 0 <= state["reboots"] <= 2
            or state.get("capsule_sha256") != report.capsule_sha256
            or session.get("capsule_sha256") != report.capsule_sha256
            or state.get("config_sha256") != _sha(config_bytes)):
        raise Am2FirstInstallError("retained journey is completed or capsule/config binding differs")
    original = state.get("original", {})
    if (original.get("board_target") != report.board_target
            or original.get("source_layout") not in report.accepted_source_layouts
            or session.get("source_layout") != original.get("source_layout")
            or state.get("selected_source_layout", original.get("source_layout")) != original.get("source_layout")
            or session.get("board_target") != original.get("board_target")
            or session.get("mac") != original.get("mac")):
        raise Am2FirstInstallError("retained journey and transaction unit/source differ")
    phase = state.get("interrupted_phase") if state.get("state") == "interrupted" else state.get("state")
    if phase not in {"deployment_invoked", "committed_boot_pending", "new_boot_observed",
                     "stock8_stage2_invoked", "stock8_committed_boot_pending"}:
        raise Am2FirstInstallError("this phase needs original transaction inspection before journey resume")
    stock8 = original["source_layout"] == SOURCE_STOCK_8PART
    previous = state.get("previous_boot", original["boot_id"])
    if transport.target_host not in {session.get("target_host"), session.get("recovery_target_host")}:
        raise Am2FirstInstallError("resume SSH address differs from retained install transaction")
    # First attempt observes with the supplied original credentials. The
    # saved replacement key is selected only for the new image/recovery boot.
    if phase not in {"deployment_invoked", "committed_boot_pending"}:
        use_recovery_client_key(session_path, session, transport)
    try:
        if phase in {"deployment_invoked", "committed_boot_pending"}:
            _open_resume_observation(transport, session_path, session)
        else:
            transport.open()
        boot = _unit(transport, original)
    finally:
        transport.close()
    if binding:
        # Read-only recognition of an already committed transition. Refuse every
        # write/reboot retry until independent live PSU topology can be bound.
        from .am2_first_install_policy import require_origin_commit
        require_origin_commit(session, original["source_layout"])
        if not isinstance(previous, str) or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", previous):
            raise Am2FirstInstallError("A7 resume requires the retained prior boot identity")
        if boot in (original["boot_id"], previous) or phase not in (
                "committed_boot_pending", "stock8_stage2_invoked", "stock8_committed_boot_pending",
                "new_boot_observed"):
            raise Am2FirstInstallError("A7 resume requires a new boot after the origin-bound commit")
        use_recovery_client_key(session_path, session, transport)
        transport.open()
        try:
            result = _verify_installed_process(transport, original, expected_files, config_bytes, previous,
                                               recipe=report.hardware_recipe)
        finally:
            transport.close()
        state.update(state=result["state"], verification=result)
        _save(path, state)
        return state
    if boot == original["boot_id"]:
        if phase not in {"deployment_invoked", "committed_boot_pending"}:
            raise Am2FirstInstallError("later phase cannot fall back to the original boot")
        checked = (resume_am2_stock8_first_install(session_path, transport, action="status")
            if stock8 else resume_am2_first_install(session_path, transport, action="status"))
        if checked["state"] != ("kernel_committed" if stock8 else "committed"):
            raise Am2FirstInstallError("original target transaction is not committed; use its explicit resume/rollback")
        state.update(state="committed_boot_pending", previous_boot=boot)
        _save(path, state)
        boot = _reboot_and_wait(transport, original, boot, session_path, session,
                               reconnect_host=session.get("recovery_target_host") if stock8 else None)
        state["reboots"] += 1
        _save(path, state)
        previous = original["boot_id"]
    use_recovery_client_key(session_path, session, transport)
    # The final signed image is checked before any recovery write retry. A
    # completed image can therefore be verified after a lost final response.
    transport.open()
    try:
        try:
            result = verify_installed_idle(transport, original, expected_files, config_bytes, previous)
        except (Am2FirstInstallError, FileNotFoundError):
            result = None
    finally:
        transport.close()
    if result is None:
        if not stock8:
            raise Am2FirstInstallError("new boot has not verified the installed idle image; no write was retried")
        committed = phase == "stock8_committed_boot_pending" or (
            session.get("phase") == "stage2" and session.get("state") == "committed")
        if committed or phase == "stock8_stage2_invoked":
            if boot != previous:
                raise Am2FirstInstallError("stock8 boot changed after stage2; installed verification failed")
            # A lost host response can hide a completed target commit. Query
            # the authenticated original recovery transaction before any retry.
            status = resume_am2_stock8_first_install(session_path, transport,
                action="status", recovery_boot=True)["state"]
            if committed and status != "committed":
                raise Am2FirstInstallError("stock8 recovery commit did not survive")
            if status not in {"ready", "writing", "payloads_verified", "committed"}:
                raise Am2FirstInstallError("stock8 stage2 returned an unknown recovery phase")
            committed = status == "committed"
        if not committed:
            state.update(state="stock8_stage2_invoked", previous_boot=boot)
            _save(path, state)
            session = resume_am2_stock8_first_install(session_path, transport,
                action="install", confirm=True, recovery_boot=True)
        state.update(state="stock8_committed_boot_pending", previous_boot=boot)
        _save(path, state)
        _reboot_and_wait(transport, original, boot, session_path, session)
        state["reboots"] += 1
        _save(path, state)
        transport.open()
        try:
            result = verify_installed_idle(transport, original, expected_files, config_bytes, boot)
        finally:
            transport.close()
    state.update(state="installed_idle_verified", verification=result)
    _save(path, state)
    return state
