# SPDX-License-Identifier: GPL-3.0-only
"""Pinned-SSH firstlight execution using target-owned deadlines and closeout.

The installed configuration is never rewritten. Retained host state contains
the original bytes and exact target generation for explicit interrupted-run
recovery. No publication/upload happens in this executor.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import uuid

from .am2_first_install_executor import ParamikoAm2TargetTransport
from .firstlight import FirstlightError, TARGETS, bounded_seconds, observation, phase_configs, redacted_bundle, token

S82 = "/etc/init.d/S82dcentrald"
LATCH = "/usr/libexec/dcentos/dcentrald-session-latch.sh"
BINDING = "/usr/libexec/dcentos/dcentrald-firstlight-config.sh"
LOCK = "/usr/libexec/dcentos/dcentos-deploy-lock"
STAGE = "/data/.dcent-firstlight/current"
IDENTITY = re.compile(r"[0-9]+:[0-9]+:0:0:[0-7]{3}:[12]:[0-9]+:[0-9]+:[0-9a-f]{64}")

# Reuse the existing production pinned-key, root-only SSH transport. It never
# enables unknown-host acceptance or tries alternative credentials.
FirstlightSshTransport = ParamikoAm2TargetTransport


def _write(path: Path, raw: bytes, *, exclusive=True):
    if path.is_symlink():
        raise FirstlightError("transaction file cannot be a symbolic link")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
                         | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _state(workspace: Path, value: dict):
    encoded = (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    temporary = workspace / ("state." + uuid.uuid4().hex + ".tmp")
    _write(temporary, encoded)
    destination = workspace / "state.json"
    if destination.is_symlink():
        raise FirstlightError("transaction state cannot be a symbolic link")
    temporary.replace(destination)
    if os.name == "posix":
        descriptor = os.open(workspace, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _run(transport, command: str, *, timeout=30, action="target operation"):
    code, output = transport.run(command, timeout)
    if code != 0:
        # Target logs may contain worker/pool credentials. Keep them out of
        # default structured output and the upload-safe telemetry bundle.
        raise FirstlightError(action + " refused; retained session requires inspection")
    return output


def _remote_identity(transport, path: str, kind: str):
    output = _run(transport, ". " + BINDING + "; dcent_firstlight_identity "
                  + shlex.quote(path) + " " + shlex.quote(kind), action="exact file identity").strip()
    if not IDENTITY.fullmatch(output):
        raise FirstlightError("target file identity is malformed")
    return output


def _context(transport):
    selected = _run(transport, (
        'if [ -x /data/dcentrald ]; then echo /data/dcentrald; else echo /usr/local/bin/dcentrald; fi; '
        'if [ -f /data/dcentrald.toml ]; then echo /data/dcentrald.toml; else echo /etc/dcentrald.toml; fi'
    ), action="installed generation selection").splitlines()
    if (len(selected) != 2 or selected[0] not in ("/data/dcentrald", "/usr/local/bin/dcentrald")
            or selected[1] not in ("/data/dcentrald.toml", "/etc/dcentrald.toml")):
        raise FirstlightError("installed generation selection differs")
    target = transport.read_file("/etc/dcentos/board_target", 128).decode("ascii").strip()
    boot = transport.read_file("/proc/sys/kernel/random/boot_id", 128).decode("ascii").strip()
    if target not in TARGETS or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
        raise FirstlightError("target has no exact owned firstlight route/boot")
    original_id = _remote_identity(transport, selected[1], "original")
    original = transport.read_file(selected[1], 1024 * 1024)
    if (hashlib.sha256(original).hexdigest() != original_id.rsplit(":", 1)[1]
            or _remote_identity(transport, selected[1], "original") != original_id):
        raise FirstlightError("installed configuration changed during capture")
    return {"board": target, "boot": boot, "daemon_path": selected[0],
            "daemon": _remote_identity(transport, selected[0], "daemon"),
            "original_path": selected[1], "original": original_id}, original


def _prepare_remote(transport, context: dict, session: str, census: bytes, work: bytes):
    session = token(session)
    source = "/tmp/dcent-firstlight-" + session
    transport.stage(source, {"census.toml": census, "work.toml": work})
    q = shlex.quote
    prefix = {"schema": "dcentos.firstlight-config.v1", "token": session, **context}
    record = "".join(key + "=" + value + "\n" for key, value in prefix.items())
    prepared = STAGE.rsplit("/", 1)[0] + "/prepared-" + session
    # Every persistent operation runs under the same compiled owner lock as
    # deployment and S82. Only a complete checked directory becomes current.
    script = _preparation_preflight(context) + f"""
DCENT_FIRSTLIGHT_PREPARED={q(prepared)}
for pending in /data/.dcent-firstlight/* /data/.dcent-firstlight/.[!.]* /data/.dcent-firstlight/..?*; do
    [ ! -e "$pending" ] && [ ! -L "$pending" ] || exit 1
done
mkdir -m 700 "$DCENT_FIRSTLIGHT_PREPARED"
sync
for phase in census work; do
    dcent_firstlight_identity {q(source)}/"$phase.toml" phase >/dev/null
    cp {q(source)}/"$phase.toml" "$DCENT_FIRSTLIGHT_PREPARED/$phase.toml"
    chmod 600 "$DCENT_FIRSTLIGHT_PREPARED/$phase.toml"
    cmp {q(source)}/"$phase.toml" "$DCENT_FIRSTLIGHT_PREPARED/$phase.toml"
    sync
done
set -C
printf %s {q(record)} > "$DCENT_FIRSTLIGHT_PREPARED/session"
printf 'census=%s\\n' "$(dcent_firstlight_identity "$DCENT_FIRSTLIGHT_PREPARED/census.toml" phase)" >> "$DCENT_FIRSTLIGHT_PREPARED/session"
printf 'work=%s\\n' "$(dcent_firstlight_identity "$DCENT_FIRSTLIGHT_PREPARED/work.toml" phase)" >> "$DCENT_FIRSTLIGHT_PREPARED/session"
""" + _publish_preparation(context, session) + f"""
rm {q(source)}/census.toml {q(source)}/work.toml
rmdir {q(source)}
"""
    _run(transport, LOCK + " -- sh -c " + q(script), timeout=90, action="firstlight stage preparation")


def _preparation_preflight(context):
    q = shlex.quote
    return f"""set -eu
umask 077
. {BINDING}
[ ! -e /run/dcentos-sysupgrade.lock ] && [ ! -L /run/dcentos-sysupgrade.lock ] || exit 1
[ ! -e /data/dcent/reset-settings ] && [ ! -L /data/dcent/reset-settings ] || exit 1
[ "$(sh {LATCH} status)" = clear ]
[ -z "$(pidof dcentrald 2>/dev/null || true)" ]
[ "$(cat /etc/dcentos/board_target)" = {q(context['board'])} ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = {q(context['boot'])} ]
[ "$(dcent_firstlight_identity {q(context['daemon_path'])} daemon)" = {q(context['daemon'])} ]
[ "$(dcent_firstlight_identity {q(context['original_path'])} original)" = {q(context['original'])} ]
[ ! -L /data ] && [ -d /data ] || exit 1
if [ ! -e /data/.dcent-firstlight ] && [ ! -L /data/.dcent-firstlight ]; then
    mkdir -m 700 /data/.dcent-firstlight
fi
dcent_firstlight_directory /data/.dcent-firstlight
"""


def _publish_preparation(context, session):
    q = shlex.quote
    return f"""
[ ! -e {STAGE} ] && [ ! -L {STAGE} ] || exit 1
for pending in /data/.dcent-firstlight/* /data/.dcent-firstlight/.[!.]* /data/.dcent-firstlight/..?*; do
    [ "$pending" = "$DCENT_FIRSTLIGHT_PREPARED" ] && continue
    [ ! -e "$pending" ] && [ ! -L "$pending" ] || exit 1
done
for item in "$DCENT_FIRSTLIGHT_PREPARED"/* "$DCENT_FIRSTLIGHT_PREPARED"/.[!.]* "$DCENT_FIRSTLIGHT_PREPARED"/..?*; do
    [ ! -e "$item" ] && [ ! -L "$item" ] && continue
    case "${{item##*/}}" in census.toml|work.toml|session) ;; *) exit 1 ;; esac
done
DCENT_FIRSTLIGHT_STAGE=$DCENT_FIRSTLIGHT_PREPARED
dcent_firstlight_capture_config {q(session)} census {q(context['daemon_path'])} {q(context['original_path'])}
dcent_firstlight_verify_config {q(context['daemon_path'])} {q(context['original_path'])}
sync
dcent_firstlight_verify_config {q(context['daemon_path'])} {q(context['original_path'])}
# The private mode-0700 parent and retained deploy lock exclude competing
# owners; recheck after sync. Use BusyBox's supported no-clobber form.
[ ! -e {STAGE} ] && [ ! -L {STAGE} ] || exit 1
prepared_identity=$(stat -c '%d:%i' "$DCENT_FIRSTLIGHT_PREPARED")
mv -n "$DCENT_FIRSTLIGHT_PREPARED" {STAGE}
[ ! -e "$DCENT_FIRSTLIGHT_PREPARED" ] && [ ! -L "$DCENT_FIRSTLIGHT_PREPARED" ] || exit 1
[ "$(stat -c '%d:%i' {STAGE})" = "$prepared_identity" ] || exit 1
sync
DCENT_FIRSTLIGHT_STAGE={STAGE}
dcent_firstlight_capture_config {q(session)} census {q(context['daemon_path'])} {q(context['original_path'])}
dcent_firstlight_verify_config {q(context['daemon_path'])} {q(context['original_path'])}
"""


def _recover_remote_preparation(transport, context, session):
    """Publish only a complete owned preparation before ordinary idle restore.

    This cannot recover an incomplete/unknown manifest, invent a closeout, or
    launch a census/work phase. Old current/retired stages keep their validator.
    """
    q = shlex.quote
    prepared = STAGE.rsplit("/", 1)[0] + "/prepared-" + token(session)
    script = f"""set -eu
DCENT_FIRSTLIGHT_PREPARED={q(prepared)}
[ -e "$DCENT_FIRSTLIGHT_PREPARED" ] || [ -L "$DCENT_FIRSTLIGHT_PREPARED" ] || exit 0
""" + _preparation_preflight(context) + _publish_preparation(context, session)
    _run(transport, LOCK + " -- sh -c " + q(script), timeout=90, action="exact prepared-session recovery")


def _restore(transport, context, session, original):
    _recover_remote_preparation(transport, context, session)
    _run(transport, "sh " + S82 + " firstlight-restore " + session, timeout=150,
         action="original-generation idle restore")
    after_context, restored = _context(transport)
    if after_context != context or restored != original:
        raise FirstlightError("original generation changed during restore")
    return restored


def _read_private(path, maximum):
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= maximum
            or (os.name == "posix" and (before.st_uid != os.geteuid() or before.st_mode & 0o077))):
        raise FirstlightError("bounded private transaction file required")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)), "rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                              value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    # Windows path stat reports creation time while the open handle may report
    # change time after rename. Compare like-for-like timestamps and still bind
    # the path/open inode, mode, links, size and mtime across the complete read.
    if (identity(before)[:-1] != identity(opened)[:-1] or identity(opened) != identity(after)
            or identity(before) != identity(path.lstat()) or len(raw) != before.st_size):
        raise FirstlightError("transaction input changed while reading")
    return raw


def restore_firstlight(transport, *, workspace: Path, confirm=False) -> dict:
    """Deliberately retry only the bound original-config restore, never work."""
    if confirm is not True:
        raise FirstlightError("firstlight restore requires explicit operation consent")
    workspace = workspace.absolute()
    if any(path.is_symlink() for path in (workspace, *workspace.parents)) or not workspace.is_dir():
        raise FirstlightError("real retained firstlight workspace required")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise FirstlightError("duplicate firstlight state field")
            result[key] = value
        return result
    state = json.loads(_read_private(workspace / "state.json", 256 * 1024), object_pairs_hook=unique)
    if not isinstance(state, dict) or state.get("schema") != "dcent-toolbox.firstlight-session/v1":
        raise FirstlightError("retained firstlight state schema differs")
    session = token(state.get("session"))
    if state.get("state") == "restored_idle":
        raise FirstlightError("firstlight restore already completed; no retained authority to replay")
    context = state.get("context")
    original = _read_private(workspace / "original.toml", 1024 * 1024)
    if (not isinstance(context, dict) or set(context) != {"board", "boot", "daemon_path", "daemon", "original_path", "original"}
            or hashlib.sha256(original).hexdigest() != state.get("original_sha256")):
        raise FirstlightError("retained firstlight original/context differs")
    opened = False
    try:
        transport.open()
        opened = True
        current, observed = _context(transport)
        if current != context or observed != original:
            raise FirstlightError("retained firstlight context is foreign or stale")
        _restore(transport, context, session, original)
        state["state"] = "restored_idle"
        _state(workspace, state)
        return {"state": "restored_idle", "board_target": context["board"],
                "config_restore": "original_bytes_and_generation_verified",
                "physical_rail": "unmeasured", "work_acceptance": "not_inferred", "upload": "not_requested"}
    finally:
        if opened:
            transport.close()


def execute_firstlight(transport, *, workspace: Path, pool_url: str, worker: str,
                       pool_password: str = "x", seconds: int = 60, confirm=False) -> dict:
    """Execute both real owner phases and restore the original idle service.

    No SSH is opened without explicit operation consent. The work duration
    includes startup, and is enforced by the target's own monotonic timer.
    """
    if confirm is not True:
        raise FirstlightError("firstlight requires explicit operation consent")
    bounded_seconds(seconds)
    if workspace.exists() or workspace.is_symlink() or workspace.parent.is_symlink():
        raise FirstlightError("use a new private workspace; resume the retained run separately")
    workspace.mkdir(parents=True, mode=0o700)
    session = uuid.uuid4().hex
    state = {"schema": "dcent-toolbox.firstlight-session/v1", "session": session,
             "state": "created", "seconds": seconds, "reports": {}}
    _state(workspace, state)
    opened = False
    restore_attempted = False
    staged = False
    try:
        transport.open()
        opened = True
        context, original = _context(transport)
        census_config, work_config = phase_configs(original, target=context["board"],
            pool_url=pool_url, worker=worker, pool_password=pool_password)
        _write(workspace / "original.toml", original)
        state.update(context=context, state="captured", original_sha256=hashlib.sha256(original).hexdigest())
        _state(workspace, state)
        _run(transport, "sh " + S82 + " stop", timeout=150, action="initial checked idle stop")
        _prepare_remote(transport, context, session, census_config, work_config)
        staged = True
        state["state"] = "staged"
        _state(workspace, state)
        reports = state["reports"]
        for phase in ("census", "work"):
            state["state"] = phase + "_pending"
            _state(workspace, state)
            command = "sh " + S82 + " firstlight-" + phase + " " + session
            if phase == "work":
                command += " " + str(seconds)
            _run(transport, command, timeout=(90 if phase == "census" else seconds) + 150,
                 action=phase + " owner/checked closeout")
            if _run(transport, "sh " + LATCH + " status").strip() != "clear":
                raise FirstlightError("phase has no consumed exact-session software closeout")
            log = _run(transport, "tail -c 1048576 /tmp/dcentrald.log", action="bounded phase observation").encode()
            report = observation(log, session=session, target=context["board"], phase=phase)
            if phase == "work" and report["maximum_owner_seconds"] != seconds:
                raise FirstlightError("work deadline differs from the explicit trial")
            reports[phase] = report
            state["state"] = phase + "_closed"
            _state(workspace, state)
        restore_attempted = True
        restored = _restore(transport, context, session, original)
        bundle = redacted_bundle(reports["census"], reports["work"], checked_closeout=True,
                                 original_config=original, restored_config=restored)
        _write(workspace / "bundle.json", (json.dumps(bundle, indent=2) + "\n").encode())
        state["state"] = "restored_idle"
        _state(workspace, state)
        return bundle
    except BaseException:
        state["interrupted_at"] = state["state"]
        state["state"] = "interrupted"
        state["restore_attempted"] = restore_attempted
        if staged and not restore_attempted:
            # Missing observations cannot prevent checked cleanup. The target
            # still requires its actual no-live-process, clear-latch and exact
            # retained-record/original-generation checks before any restart.
            try:
                state["restore_attempted"] = True
                _restore(transport, context, session, original)
                state["state"] = "restored_idle"
            except Exception:
                state["restore_status"] = "refused_or_unconfirmed"
        _state(workspace, state)
        # Never delete a stage or announce restore after loss of target proof.
        # The daemon's local work deadline still runs if the SSH channel dies.
        raise
    finally:
        if opened:
            transport.close()
