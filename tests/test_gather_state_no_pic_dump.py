# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Run the shipped gather in private mount, PID and network namespaces.

The initial filesystem is a synthetic miner. Only the shells and dash's
runtime libraries are mounted from the host. Even the absolute paths and
the sbin PATH additions in the base gather resolve inside the fixture.
The shell tests require permission to create namespaces. The transcript
test exercises the parser without that host dependency.
"""

import asyncio
import ctypes
import os
import re
import subprocess
import struct
from pathlib import Path
from unittest.mock import AsyncMock, Mock

from dcent_toolbox.core import installer, preflight
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import (
    GATHER_STATE_CMD,
    Severity,
    check_hardware_identity,
    detect_board_family,
    parse_miner_state,
)


def _put(root, name, data):
    path = root / name.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
    return path


def _recording_stub(root, name, reply=""):
    path = _put(
        root, name,
        f"#!/bin/dash\nprintf '%s\\n' \"{Path(name).name} $*\" >> /trace\n{reply}\n",
    )
    path.chmod(0o755)


def _fixture(root, files):
    for directory in ("bin", "etc", "tmp", "proc", "sys", "dev", "config"):
        (root / directory).mkdir(parents=True)
    for applet in ("awk", "cat", "cut", "df", "find", "grep", "head", "ls", "od", "readlink",
                   "sed", "tail", "tr", "wc"):
        (root / "bin" / applet).symlink_to("/bin/busybox")
    _put(root, "bin/uname", "#!/bin/dash\necho armv7l\n").chmod(0o755)
    _put(root, "bin/hostname", "#!/bin/dash\necho fixture\n").chmod(0o755)
    for name in ("nanddump", "dd", "fw_printenv", "i2cget", "i2cdump", "i2cdetect",
                 "i2ctransfer", "i2cset"):
        _recording_stub(root, "bin/" + name, "exit 1")
    _recording_stub(root, "bin/dd", 'case "$1" in if=/sys/bus/i2c/devices/*/eeprom) '
                    'exec /bin/busybox dd "$@" ;; *) exit 1 ;; esac')
    if "etc/bos_version" in files:
        _recording_stub(root, "usr/bin/bosminer", "exit 1")
    for bus in (0, 1):
        _put(root, f"dev/i2c-{bus}", "")
        for slot in range(0x50, 0x58):
            _put(root, f"sys/bus/i2c/devices/{bus}-{slot:04x}/eeprom", "decoy" * 16)
    _put(root, "dev/null", "")
    _put(root, "trace", "")
    for name, value in files.items():
        _put(root, name, value)


def _gather(root, shell, payload=GATHER_STATE_CMD, expected_opens=()):
    # BusyBox is static on the release host. dash links libc via this loader.
    script = _put(root, "gather.sh", payload)
    cmd = [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--bind", str(root), "/", "--chdir", "/",
        "--ro-bind", "/usr/bin/busybox", "/bin/busybox",
        "--ro-bind", "/usr/bin/dash", "/bin/dash",
        "--ro-bind", "/lib64/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2",
        "--ro-bind", "/lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6",
        "--clearenv", "--setenv", "PATH", "/bin", "--",
    ]
    subprocess.run([*cmd, "/bin/busybox", "sh", "-n", "/gather.sh"], check=True, timeout=15)
    run_target = "/" + script.name
    if shell[0] == "/bin/busybox":
        # Host busybox-static may be built with FEATURE_PREFER_APPLETS=y, which
        # bypasses /bin/dd and /bin/uname stubs unless shadowed by functions.
        wrapper = _put(
            root,
            "run_gather.sh",
            'dd() { /bin/dd "$@"; }\nuname() { /bin/uname "$@"; }\n. /gather.sh\n',
        )
        run_target = "/" + wrapper.name
    (root / "trace").write_text("")
    # An inotify IN_OPEN watch on every decoy also catches opens made through
    # shell redirections. PATH stubs alone only see external commands.
    libc = ctypes.CDLL(None, use_errno=True)
    watch = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    if watch < 0:
        raise OSError(ctypes.get_errno(), "inotify_init1")
    try:
        watches = {}
        watched = list((root / "sys/bus/i2c/devices").glob("*/eeprom"))
        watched.extend((root / "dev").glob("i2c-*"))
        for path in watched:
            descriptor = libc.inotify_add_watch(watch, os.fsencode(path), 0x20)
            watches[descriptor] = path.parent.name
            if descriptor < 0:
                raise OSError(ctypes.get_errno(), str(path))
        result = subprocess.run(
            [*cmd, *shell, run_target], check=True, text=True, capture_output=True, timeout=15,
        )
        try:
            opened = os.read(watch, 4096)
        except BlockingIOError:
            opened = b""
        if expected_opens:
            # File watches produce fixed-size events (no filename payload).
            seen = [watches[wd] for wd, _, _, _ in struct.iter_unpack("iIII", opened)]
            assert seen == list(expected_opens)
        else:
            assert not opened, "the gather opened a decoy EEPROM attribute"
    finally:
        os.close(watch)
    trace = (root / "trace").read_text().splitlines()
    assert result.stdout.splitlines()[-1] == "GATHER_DONE", result.stderr
    return parse_miner_state(result.stdout), trace


def _direct_calls(trace):
    return [line for line in trace if line.startswith("i2c")]


def test_am1_stock_gather_skips_pic_and_eeprom(tmp_path, monkeypatch):
    session = Mock(user="")
    session.upload_bytes = AsyncMock()
    session.exec_command = AsyncMock(return_value=(1, ""))
    monkeypatch.setattr(installer, "_check_ssh_port", AsyncMock(return_value=True))
    monkeypatch.setattr(installer, "_try_ssh_connect", AsyncMock(return_value=session))
    asyncio.run(installer.create_install_plan(
        Miner(ip="192.0.2.1"), package=None, accept_risk=True, accept_degraded_hardware=True,
    ))
    session.upload_bytes.assert_awaited_once()
    payload = session.upload_bytes.await_args.args[0].decode()
    assert payload == GATHER_STATE_CMD
    for i, model in enumerate(("Antminer S9", "ANTMINER S9i", "S9j", "Antminer S9 Dual",
                               "Antminer S9 SE", "Antminer T9+", "Antminer R4")):
        root = tmp_path / str(i)
        _fixture(root, {"config/CONF_MINER_TYPE": model, "sys/devices/soc0/soc_id": "zynq"})
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell, payload)
            assert _direct_calls(trace) == []
            assert not any(call.startswith("bosminer ") for call in trace)
            assert detect_board_family(state) == "am1"
            assert not re.search(r"(?m)^[^#\n]*\bi2cset\b", payload)
            assert not state.dspic_probe and not state.eeprom_probe
            assert any(c.severity == Severity.INFO and "by design on am1" in c.label
                       for c in check_hardware_identity(state))


def test_am1_passive_source_vetoes_conflicting_stock_model(tmp_path):
    for i, evidence in enumerate((
        {"config/CONF_HARDWARE_ID": "am1-s9"},
        {"config/CONF_HARDWARE_ID": "am2", "etc/miner_hwid": "am1-s9"},
        {"proc/device-tree/model": "Bitmain Antminer S9\x00"},
        {"etc/bosminer.toml": 'model = "Antminer S9j"\n'},
        {"etc/bos_version": "fixture", "etc/bosminer.toml": 'model = "Antminer S9j"\n'},
        {"etc/dcentos-version": "0.11.0", "etc/dcentos/board_target": "am1-s9"},
        {"etc/dcentos-version": "0.11.0", "etc/dcentos/board_family": "am1"},
        {"etc/dcentos-version": "0.11.0", "etc/dcentos/platform": "zynq-am1"},
    )):
        root = tmp_path / str(i)
        _fixture(root, {"config/CONF_MINER_TYPE": "Antminer S19j Pro",
                        "sys/devices/soc0/soc_id": "zynq", **evidence})
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell)
            assert _direct_calls(trace) == []
            assert not any(call.startswith("bosminer ") for call in trace)
            assert state.model == "Antminer S19j Pro"
            if "etc/bosminer.toml" in evidence:
                assert state.bosminer_toml_model == "Antminer S9j"


def test_incomplete_passive_identity_skips_direct_probes(tmp_path, monkeypatch):
    # Capture the bytes from the actual Node upload and last-resort inline call.
    # No SSH client, credential store or resolver is used.
    from dcent_toolbox.transport import ssh, ssh_session

    session = Mock()
    session.connect = AsyncMock()
    session.upload_bytes = AsyncMock()
    session.exec_command = AsyncMock(return_value=(0, "GATHER_DONE"))
    monkeypatch.setattr(ssh_session, "NodeSSHSession", Mock(return_value=session))
    asyncio.run(preflight.gather_state_via_node_fallback("192.0.2.1", "", ""))
    node_payload = session.upload_bytes.await_args.args[0].decode()

    monkeypatch.setattr(ssh_session, "HAS_PARAMIKO", False)
    monkeypatch.setattr(preflight, "gather_state_via_node_fallback", AsyncMock(return_value=None))
    monkeypatch.setattr("dcent_toolbox.core.credentials.get_credentials", lambda *a, **kw: [("", "")])
    inline = AsyncMock(return_value="GATHER_DONE")
    monkeypatch.setattr(ssh, "ssh_command", inline)
    asyncio.run(preflight.gather_miner_state(Miner(ip="192.0.2.1")))
    inline_payload = inline.await_args.args[3]
    assert node_payload == inline_payload == GATHER_STATE_CMD

    uio_only = {f"sys/class/uio/uio{i}/name": "fixture" for i in range(19)}
    for i, (files, family) in enumerate((
        ({}, "unknown"),
        ({"etc/bos_version": "fixture"}, "unknown"),
        ({"sys/devices/soc0/soc_id": "zynq"}, "zynq-unknown"),
        ({"config/CONF_MINER_TYPE": "Antminer S19j Pro"}, "unknown"),
        ({"sys/devices/soc0/soc_id": "zynq", "config/CONF_HARDWARE_ID": "am2"}, "am2"),
        ({"sys/devices/soc0/soc_id": "zynq", "config/CONF_HARDWARE_ID": "02:00:00:00:00:01"},
         "zynq-unknown"),
        ({"sys/devices/soc0/soc_id": "am335x", "etc/miner_hwid": "BeagleBone"}, "am3-bb"),
        ({"sys/devices/soc0/soc_id": "zynq", "etc/dcentos-version": " ",
          "etc/dcentos/board_target": "am2-s19j"}, "zynq-unknown"),
        (uio_only, "am2"),
        ({"bin/uname": "#!/bin/dash\necho aarch64\n"}, "amlogic"),
    )):
        root = tmp_path / str(i)
        _fixture(root, files)
        for shell, payload in ((["/bin/dash"], node_payload), (["/bin/busybox", "sh"], inline_payload)):
            state, trace = _gather(root, shell, payload)
            assert _direct_calls(trace) == []
            assert not any(call.startswith("bosminer ") for call in trace)
            assert detect_board_family(state) == family
            assert any("identity is incomplete" in c.detail for c in check_hardware_identity(state))


def test_conflicting_passive_identities_skip_direct_probes(tmp_path):
    for i, conflict in enumerate((
        {"etc/bosminer.toml": "  model = 'Antminer S19j Pro' # fitted board\n"},
        {"proc/device-tree/compatible": "vendor,carrier\x00ti,am335x-bone-black\x00"},
    )):
        root = tmp_path / str(i)
        _fixture(root, {"sys/devices/soc0/soc_id": "zynq",
                        "config/CONF_MINER_TYPE": "Antminer S19 Pro", **conflict})
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell)
            assert _direct_calls(trace) == []
            assert not any(call.startswith("bosminer ") for call in trace)
            assert any("identities disagree" in c.detail for c in check_hardware_identity(state))


def test_dspic_short_read_excludes_the_entire_protected_range(tmp_path):
    _fixture(tmp_path, {"sys/devices/soc0/soc_id": "zynq",
                        "config/CONF_MINER_TYPE": "Antminer S19j Pro"})
    for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
        _, trace = _gather(tmp_path, shell)
        reads = [int(line.split()[-1], 16) for line in trace if line.startswith("i2cget ")]
        assert set(reads).isdisjoint(range(0x50, 0x58)), reads


def test_explicit_am1_skip_is_reported_and_cannot_hide_fw86():
    receipt = "SOC=zynq\nMODEL=Antminer S9\nHARDWARE_PROBE_SKIP=am1\n"
    checks = check_hardware_identity(parse_miner_state(receipt + "GATHER_DONE\n"))
    assert any(c.severity == Severity.INFO and "skipped by design on am1" in c.label
               and "have not been checked" in c.detail for c in checks)

    # A contradictory transcript still carries the measured corruption evidence.
    checks = check_hardware_identity(parse_miner_state(receipt + "DSPIC_PROBE=0x21=0x86\nGATHER_DONE\n"))
    assert any(c.severity == Severity.BLOCKER and "0x21" in c.label and "fw=0x86" in c.label
               for c in checks)


def _bind_at24(root, bus, slot, payload):
    driver = root / "sys/bus/i2c/drivers/at24"
    driver.mkdir(parents=True, exist_ok=True)
    node = root / f"sys/bus/i2c/devices/{bus}-{slot:04x}"
    (node / "driver").symlink_to("/sys/bus/i2c/drivers/at24")
    (node / "eeprom").write_bytes(payload)
    return node.name


def test_zynq_s19j_pro_routes_use_fixed_at24_headers_and_keep_fw86(tmp_path):
    forms = (
        {"config/CONF_MINER_TYPE": "Antminer S19j Pro"},
        {"etc/bos_version": "fixture", "etc/bosminer.toml": 'model = "Antminer S19J Pro"'},
        {"etc/bosminer.toml": 'model = "Antminer S19j Pro"'},
        {"etc/dcentos-version": "0.11", "etc/dcentos/board_target": "am2-s19j",
         "etc/dcentos/board_family": "am2", "etc/dcentos/platform": "zynq-bm3-am2"},
    )
    for i, fields in enumerate(forms):
        root = tmp_path / str(i)
        _fixture(root, {"sys/devices/soc0/soc_id": "0x3", **fields})
        _recording_stub(root, "bin/i2cget", "echo 0xff")
        _recording_stub(root, "bin/i2cdetect", 'printf "20: %s\\n70:   \\n" "${4#0x}"')
        _recording_stub(root, "bin/i2ctransfer", 'case "$3" in r5@*) echo "0x86 0x01 0x02 0x03 0x04" ;; esac')
        _recording_stub(root, "bin/sleep")
        names = [_bind_at24(root, 0, slot, bytes([slot - 0x4c]) + bytes(range(1, 96)))
                 for slot in range(0x50, 0x53)]
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell, expected_opens=names)
            assert [line for line in trace if line.startswith("dd if=/sys/")] == [
                f"dd if=/sys/bus/i2c/devices/{name}/eeprom bs=32 count=1" for name in names]
            assert _direct_calls(trace) == [
                *[f"i2cget -y 0 {addr}" for addr in ("0x20", "0x21", "0x22")],
                *[f"i2cdetect -y -r 0 {addr} {addr}" for addr in ("0x20", "0x21", "0x22")],
                *[cmd for addr in ("0x20", "0x21", "0x22") for cmd in
                  (f"i2ctransfer -y 0 w3@{addr} 0x55 0xaa 0x17", f"i2ctransfer -y 0 r5@{addr}")],
            ]
            assert state.eeprom_bus == dict.fromkeys(("0x50", "0x51", "0x52"), "0")
            assert bytes.fromhex(state.eeprom_probe["0x50"]) == b"\x04" + bytes(range(1, 32))
            assert state.dspic_ack == dict.fromkeys(("0x20", "0x21", "0x22"), "ack")
            findings = check_hardware_identity(state)
            assert any(c.severity == Severity.BLOCKER and "fw=0x86" in c.label for c in findings)
            assert any(c.severity == Severity.BLOCKER and "0x52 untrusted header" in c.label for c in findings)


def _capture_eeprom_command(monkeypatch, bus):
    from types import SimpleNamespace
    from dcent_toolbox.cli.commands import eeprom

    issued = []

    async def ssh(ip, user, password, cmd, **kwargs):
        if cmd == "echo OK":
            return "OK"
        issued.append(cmd)
        return ""

    miner = Miner(ip="192.0.2.1", ports_open=[22])
    with monkeypatch.context() as patch:
        patch.setattr(eeprom, "detect_firmware", AsyncMock())
        patch.setattr(eeprom, "get_targets", lambda args: [miner])
        patch.setattr(eeprom, "get_credentials", lambda *a, **kw: [("fixture", "")])
        patch.setattr(eeprom, "ssh_command", ssh)
        eeprom.run(SimpleNamespace(output_format="json", bus=bus))
    assert len(issued) == 1
    return issued[0]


def test_nopic_and_exact_beaglebone_only_open_their_bound_slots(tmp_path, monkeypatch):
    profiles = (
        (1, {"sys/devices/soc0/soc_id": "A113D", "config/CONF_MINER_TYPE": "Antminer S19K Pro NoPic"}),
        (0, {"proc/device-tree/model": "BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0\0",
             "proc/device-tree/compatible": "ti,am335x-bone-black\0ti,am33xx\0"}),
    )
    for bus, fields in profiles:
        root = tmp_path / str(bus)
        _fixture(root, fields)
        names = [_bind_at24(root, bus, slot, bytes(range(96))) for slot in range(0x50, 0x53)]
        _bind_at24(root, 1 - bus, 0x50, b"wrong bus" * 8)
        _bind_at24(root, bus, 0x53, b"wrong slot" * 8)
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell, expected_opens=names)
            assert not _direct_calls(trace)
            assert state.eeprom_bus == dict.fromkeys(("0x50", "0x51", "0x52"), str(bus))
            assert all(bytes.fromhex(h) == bytes(range(32)) for h in state.eeprom_probe.values())

            wrong_bus = _capture_eeprom_command(monkeypatch, 1 - bus) + '\necho GATHER_DONE\n'
            skipped, trace = _gather(root, shell, payload=wrong_bus)
            assert skipped.hardware_probe_skip == "bus-mismatch" and not _direct_calls(trace)


def test_slot_failures_are_visible_beside_success_without_raw_fallback(tmp_path):
    _fixture(tmp_path, {"sys/devices/soc0/soc_id": "A113D", "config/CONF_MINER_TYPE": "S19K Pro NoPic"})
    first = _bind_at24(tmp_path, 1, 0x50, b"\xff" * 64)
    second = _bind_at24(tmp_path, 1, 0x51, b"\xff" * 8)
    (tmp_path / "sys/bus/i2c/devices/1-0052/driver").symlink_to("/sys/bus/i2c/drivers/other")
    for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
        state, trace = _gather(tmp_path, shell, expected_opens=[first, second])
        assert not _direct_calls(trace)
        assert state.eeprom_status == {"0x50": "complete", "0x51": "partial read (8/32 bytes)",
                                       "0x52": "reader unavailable"}
        assert list(state.eeprom_probe) == ["0x50"]
        warnings = [c.label for c in check_hardware_identity(state) if c.severity == Severity.WARNING]
        assert warnings == ["EEPROM-header check omitted at 0x51", "EEPROM-header check omitted at 0x52"]
    _recording_stub(tmp_path, "bin/dd", "exit 1")
    for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
        state, trace = _gather(tmp_path, shell)
        assert not _direct_calls(trace)
        assert list(state.eeprom_status.values()) == ["read failed", "read failed", "reader unavailable"]
        assert not state.eeprom_probe


def test_unmapped_and_near_match_profiles_never_touch_the_bus(tmp_path):
    for i, fields in enumerate((
        {"sys/devices/soc0/soc_id": "zynq", "config/CONF_MINER_TYPE": "Antminer S17+"},
        {"sys/devices/soc0/soc_id": "A113D", "config/CONF_MINER_TYPE": "S21 Pro"},
        {"sys/devices/soc0/soc_id": "CV1835", "config/CONF_MINER_TYPE": "S19K Pro NoPic"},
        {"proc/device-tree/model": "BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0-extra",
         "proc/device-tree/compatible": "ti,am335x-bone-black"},
        {"sys/devices/soc0/soc_id": "zynq", "config/CONF_MINER_TYPE": "S19j Pro",
         "etc/dcentos-version": "0.11", "etc/dcentos/board_target": "am2-s19pro"},
    )):
        root = tmp_path / str(i)
        _fixture(root, {"etc/bos_version": "fixture", **fields})
        _bind_at24(root, 0, 0x50, bytes(range(64)))
        for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
            state, trace = _gather(root, shell)
            assert not _direct_calls(trace) and not any(c.startswith("bosminer ") for c in trace)
            assert any(c.severity == Severity.WARNING and "fw=0x86" in c.detail
                       and "EEPROM-header" in c.detail for c in check_hardware_identity(state))


def test_withheld_and_partial_header_reports_preserve_measured_damage():
    state = parse_miner_state("SOC=zynq\nMODEL=Antminer S17\nHARDWARE_PROBE_SKIP=unmapped")
    assert any(c.severity == Severity.WARNING and "fw=0x86" in c.detail and "EEPROM-header" in c.detail
               for c in check_hardware_identity(state))
    state = parse_miner_state("HARDWARE_PROFILE=s19j-zynq\nEEPROM_STATUS=0x50=complete\nEEPROM_BUS=0x50=0\n"
                              "DSPIC_FRAMED=0x20=0xff 0xff\nEEPROM_PROBE=0x50=" + "99 " * 32 +
                              "\nEEPROM_STATUS=0x51=partial read (5/32 bytes)")
    checks = check_hardware_identity(state)
    assert any(c.severity == Severity.BLOCKER and "0x50 untrusted header" in c.label for c in checks)
    assert any("0x51" in c.label and "partial read" in c.detail for c in checks)
    assert any("0x52" in c.label and "reader unavailable" in c.detail for c in checks)
    assert sum("dsPIC firmware check unavailable" in c.label for c in checks) == 3


def test_nack_needs_named_hardware_consent_in_install_json(monkeypatch):
    from dcent_toolbox.core.install_risk import RiskWarning
    from tests.test_preflight_dcentos_disk_identity import _gather as disk_receipt

    receipt = disk_receipt().replace("GATHER_DONE", "DSPIC_ACK=0x22=nack\nGATHER_DONE")
    session = Mock(user="")
    session.upload_bytes = AsyncMock()
    session.exec_command = AsyncMock(return_value=(0, receipt))
    monkeypatch.setattr(installer, "_check_ssh_port", AsyncMock(return_value=True))
    monkeypatch.setattr(installer, "_try_ssh_connect", AsyncMock(return_value=session))
    for accepted in (True, False):
        plan = asyncio.run(installer.create_install_plan(
            Miner(ip="192.0.2.1"), package=None, accept_risk=True, accept_degraded_hardware=accepted,
        ))
        checks = [c for c in plan.checks if "0x22" in c.label and "DEAD/absent" in c.label]
        assert len(checks) == 1 and checks[0].severity == (Severity.WARNING if accepted else Severity.BLOCKER)
        report = plan.to_dict()
        assert report["risk_acknowledged"] is accepted
        risk = report["risk_warning"]["degraded_hardware"]
        assert risk == {"flag": "--accept-degraded-hardware", "findings": [checks[0].label],
                        "acknowledged": accepted}
        for maturity_ack in (False, True):
            plan.risk_warning = RiskWarning(plan.board_target, "lab", acknowledged=maturity_ack)
            combined = plan.to_dict()
            assert combined["risk_warning"]["acknowledged"] is maturity_ack
            assert combined["risk_warning"]["degraded_hardware"]["acknowledged"] is accepted
            assert combined["risk_acknowledged"] is (accepted and maturity_ack)


def test_diagnostics_reach_only_bounded_headers_or_passive_inventory(tmp_path, monkeypatch, capsys):
    import json
    from contextlib import ExitStack
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from dcent_toolbox.cli.commands import diag, probe
    from dcent_toolbox.core import doctor
    from dcent_toolbox.core.miner import FirmwareType
    from dcent_toolbox.diagnostics import deep_diag
    from dcent_toolbox.unlocks import vnish_probe
    from tests.test_doctor import _patch_happy

    issued = []

    async def ssh(ip, user, password, cmd, **kwargs):
        issued.append(cmd)
        if cmd == "echo OK":
            return "OK"
        if "HEADER_DONE" in cmd:
            return "HARDWARE_PROBE_SKIP=am1\nHEADER_DONE"
        if cmd.startswith("ls /dev/i2c-"):
            return "/dev/i2c-0"
        return ""

    client = MagicMock()
    client.__aenter__.return_value.post = AsyncMock(return_value=Mock(status_code=403))
    monkeypatch.setattr(vnish_probe.httpx, "AsyncClient", lambda **kw: client)
    for module in (vnish_probe, deep_diag):
        monkeypatch.setattr(module, "ssh_command", ssh)
        monkeypatch.setattr(module, "get_credentials", lambda *a, **kw: [("fixture", "")])
    miner = Miner(ip="192.0.2.1", firmware=FirmwareType.VNISH, ports_open=[22])
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])
    monkeypatch.setattr(probe, "detect_firmware", AsyncMock())
    probe.run(SimpleNamespace(output_dir=tmp_path, output_format="json", deep_diag=True))
    row = json.loads(capsys.readouterr().out)["results"][0]
    with ExitStack() as stack:
        for patch in _patch_happy(firmware_type="vnish", vnish=True):
            stack.enter_context(patch)
        report = asyncio.run(doctor.run_doctor(miner.ip, mode="quick", deep=True))
    doctor_result = next(check for check in report.checks if check.name == "vnish_probe")
    assert not any("i2cdump" in cmd or "i2cdetect" in cmd or "i2cget" in cmd for cmd in issued)
    assert sum("HEADER_DONE" in cmd for cmd in issued) == 2
    assert any("/sys/bus/i2c/devices/*" in cmd for cmd in issued)
    assert row["vnish_eeprom_count"] == 0 and "am1" in doctor_result.evidence["eeprom_observations"][0]
    assert "am1" in row["detail"] and "am1" in doctor_result.summary
    assert not any("i2cdetect" in a.command or "i2cdump" in a.command for a in diag._ARTIFACTS)
    assert any(a.name == "i2c-clients.txt" and a.command in issued for a in diag._ARTIFACTS)


def test_transported_payload_parses_and_contains_no_raw_eeprom_or_vendor_command():
    # Syntax checks only. Executing the gather requires the namespace fixture.
    for shell in (["/usr/bin/dash"], ["/usr/bin/busybox", "sh"]):
        subprocess.run([*shell, "-n"], input=GATHER_STATE_CMD, text=True, check=True)
    commands = "\n".join(line for line in GATHER_STATE_CMD.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"\b(?:i2cdump|i2cset|bosminer model -d)\b", commands)
    assert 'if [ "$PROFILE" = s19j-zynq ]; then' in commands
    assert commands.index("HARDWARE_PROFILE=") < commands.index("i2cget -y")
    assert commands.count('dd if="$device/eeprom" bs=32 count=1') == 1
    assert commands.rstrip().endswith('echo "GATHER_DONE"')


def test_cv1835_child_veto_precedes_all_bus_probes(tmp_path):
    # Real CV root compatible, crossed legacy identity hints, and each genuine
    # path/token from held miner DTB 5b62a37d. No real sysfs or bus is mounted.
    bindings = (("clock-controller", "cvitek,cv1835-clk"),
                ("pinctrl@3001000", "cvitek,pinctrl-cv1835"),
                ("cv-emmc@4300000", "cvitek,cv1835-emmc"))
    for view in ("sys/firmware/devicetree/base", "proc/device-tree"):
        for child, token in bindings:
            root = tmp_path / (view.split("/")[0] + "-" + child)
            _fixture(root, {
                "config/CONF_MINER_TYPE": "Antminer S19j Pro",
                "sys/devices/soc0/soc_id": "zynq",
                "proc/device-tree/compatible": "linux,dummy-virt\0",
                f"{view}/{child}/compatible": "vendor,first\0" + token + "\0vendor,last\0",
            })
            # Make the legacy at24 path observable as well as the command
            # probes. A wrong admission will open a watched ordinary decoy.
            driver = root / "sys/bus/i2c/drivers/at24"
            driver.mkdir(parents=True)
            for slot in (0x50, 0x51, 0x52):
                path = root / f"sys/bus/i2c/devices/0-{slot:04x}/driver"
                path.symlink_to("/sys/bus/i2c/drivers/at24")
            for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
                state, trace = _gather(root, shell)
                assert state.cv1835_child_identity
                assert detect_board_family(state) == "cv1835"
                assert state.hardware_probe_skip == "conflict"
                assert _direct_calls(trace) == []
                assert not any(line.startswith("od ") for line in trace)
                assert not any("if=/sys/bus/i2c/devices/" in line for line in trace)
                assert not state.dspic_probe and not state.eeprom_probe


def test_cv1835_child_prefix_does_not_veto_legacy_control(tmp_path):
    # This exact legacy controller/profile is accepted by WP-25. A related
    # model string containing the CV token is not the held CV child binding.
    _fixture(tmp_path, {"config/CONF_MINER_TYPE": "Antminer S19j Pro",
                        "sys/devices/soc0/soc_id": "zynq",
                        "proc/device-tree/compatible": "xlnx,zynq-7000\0",
                        "proc/device-tree/clock-controller/compatible": "cvitek,cv1835-clk-extra\0"})
    for shell in (["/bin/dash"], ["/bin/busybox", "sh"]):
        state, trace = _gather(tmp_path, shell)
        assert state.hardware_profile == "s19j-zynq"
        reads = [line.split()[-1] for line in trace if line.startswith("i2cget ")]
        assert reads == ["0x20", "0x21", "0x22"]
