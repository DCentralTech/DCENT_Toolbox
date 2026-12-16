"""Offline signed-fixture host custody; no miner, process stop or NAND access.

The tiny FPGA/runtime payloads are explicitly source-authored transport
fixtures. Their test-only pins do not claim production BOSP/hardware proof.
"""
import asyncio
import builtins
from email.message import Message
import io
import json
import os
from pathlib import Path
import shlex
import sys
import tarfile
from types import SimpleNamespace
import urllib.error
import urllib.request
import urllib.response

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest

from dcent_toolbox.core.artifact_contract import SYSUPGRADE_AUTHORITY_PROFILE, NonInstallableArtifactError
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core import uboot_env as u
from dcent_toolbox.unlocks import s9_stock95_host as h

OLD_BOOT = "11111111-1111-4111-8111-111111111111"
NEW_BOOT = "22222222-2222-4222-8222-222222222222"
MAC = "02:00:00:00:00:01"


def tar_bytes(files, *, link=None, duplicate=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.mode = 0o700
            if name == link:
                member.type = tarfile.SYMTYPE; member.linkname = "/etc/passwd"
                archive.addfile(member)
            else:
                member.size = len(data); archive.addfile(member, io.BytesIO(data))
                if name == duplicate:archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


@pytest.fixture
def signed_package(monkeypatch, tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(b"\x19" * 32)
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", pub.hex())
    fabric = b"source-authored gzip transport fixture"
    monkeypatch.setattr(h, "FPGA_SIZE", len(fabric))
    monkeypatch.setattr(h, "FPGA_SHA256", h.sha(fabric))
    recovery = b"source-authored recovery FIT transport fixture"
    monkeypatch.setattr(h, "RECOVERY_SIZE", len(recovery))
    monkeypatch.setattr(h, "RECOVERY_SHA256", h.sha(recovery))

    def make(*, changes=None, link=None, duplicate=None, missing=None, bad_capsule=False,
             unsigned=False, include_recovery=False, recovery_change=None, recovery_bytes=None):
        runtime = {name: ("fixture-only:" + name).encode() for name in h.CAPSULE_MEMBERS}
        if missing:runtime.pop(missing)
        capsule = tar_bytes(runtime, link=link, duplicate=duplicate)
        payloads = {"kernel": b"source kernel fixture", "root": b"source rootfs fixture",
                    "METADATA": b"source metadata fixture", "release_ed25519.pub": pub.hex().encode() + b"\n"}
        roles = {"kernel": "kernel", "rootfs": "root", "metadata": "METADATA", "verification_key": "release_ed25519.pub"}
        value = {"schema": 1, "manifest_profile": SYSUPGRADE_AUTHORITY_PROFILE,
                 "product": "DCENT_OS", "package_type": "sysupgrade", "installable": True,
                 "artifact_maturity": "experimental", "board": "am1-s9", "board_target": "am1-s9",
                 "board_family": "am1", "version": "fixture-2", "status": "beta",
                 "storage_profile": h.PROFILE, "initialize_inactive": True,
                 "toolbox": {"install_mode": "target_sysupgrade"},
                 "payloads": {role: {"path": h.PREFIX + name, "size": len(payloads[name]),
                                     "sha256": h.sha(payloads[name])} for role, name in roles.items()},
                 "artifacts": {
                     "updater": {"file": "stock95-updater.tar", "size": len(capsule), "sha256": h.sha(capsule)},
                     "fpga": {"file": "system.bit.gz", "size": len(fabric), "sha256": h.sha(fabric)}}}
        if include_recovery:
            value["artifacts"]["recovery"] = {
                "file": "recovery.itb", "size": len(recovery), "sha256": h.sha(recovery),
            } | (recovery_change or {})
        if changes:value.update(changes)
        manifest = json.dumps(value, sort_keys=True).encode()
        files = {h.PREFIX + name: data for name, data in payloads.items()}
        files.update({h.PREFIX + "MANIFEST.json": manifest,
                      h.PREFIX + "stock95-updater.tar": capsule + (b"corruption" if bad_capsule else b""),
                      h.PREFIX + "system.bit.gz": fabric})
        if include_recovery:
            files[h.PREFIX + "recovery.itb"] = recovery if recovery_bytes is None else recovery_bytes
        if not unsigned:files[h.PREFIX + "MANIFEST.sig"] = key.sign(manifest)
        path = tmp_path / "fixture.tar"
        path.write_bytes(tar_bytes(files))
        return InstallPackage.load(path)
    return make


def env_for(slot):
    data = u.parse_uboot_env(u.build_install_env(
        slot, recovery_fit_size=u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256))[0]
    data.pop("first_boot"); data.pop("upgrade_stage")
    return "".join(k + "=" + v + "\n" for k, v in sorted(data.items()))


def status_for(verified, nonce):
    environment = env_for(2)
    digest = h._snapshot(environment)[1]
    return {"boot_id": NEW_BOOT, "active_mtd": 8, "mac": MAC,
            "environment": environment, "daemon_pid": 123, "daemon_start_ticks": 456,
            "live_health": {"daemon": {"pid": 123, "uptime_s": 100}},
            "receipt": {"schema": "dcentos-s9-health-v1", "profile": h.PROFILE,
                        "phase": "healthy-committed", "source": {"slot": 2, "boot_id": NEW_BOOT},
                        "health": {"qualified": True, "verdict": "healthy", "boot_id": NEW_BOOT,
                                   "pid": 123, "start_ticks": 456, "session_token": "source-session", "uptime_s": 90, "window_s": 25},
                        "committed_env_sha256": digest,
                        "transaction": {"manifest_sha256": verified.manifest_sha256,
                                        "attestation_nonce": nonce, "target_slot": 2,
                                        "payloads": verified.payloads}}}


def test_detached_profile_and_exact_dependency_closure(signed_package):
    package = signed_package()
    value = h.verify_stock95_package(package)
    assert h.stock95_requested(package)
    assert len(value.runtime) == 17 and {name for name, _ in value.runtime} == set(h.CAPSULE_MEMBERS)
    assert value.archive_sha256 == package.source_archive_sha256


def test_optional_recovery_fit_is_bound_by_full_manifest_and_package(signed_package):
    legacy = h.verify_stock95_package(signed_package())
    repaired = h.verify_stock95_package(signed_package(include_recovery=True))
    assert repaired.manifest_sha256 != legacy.manifest_sha256
    assert repaired.updater == legacy.updater
    assert repaired.payloads == legacy.payloads


@pytest.mark.parametrize("change,body", [
    ({"file": "foreign.itb"}, None), ({"size": 1}, None),
    ({"sha256": "f" * 64}, None), ({"extra": True}, None),
    ({}, b"corrupted FIT"), ({}, b""),
])
def test_even_signed_recovery_must_match_exact_source_and_actual_member(signed_package, change, body):
    with pytest.raises((ValueError, NonInstallableArtifactError)):
        h.verify_stock95_package(signed_package(include_recovery=True,
                                              recovery_change=change, recovery_bytes=body))


@pytest.mark.parametrize("change", [{"initialize_inactive": 1}, {"storage_profile": "foreign"},
                                    {"storage_profile": None}, {"toolbox": {"install_mode": "first_install_only"}}])
def test_wrong_authority_never_opens_transport(signed_package, monkeypatch, tmp_path, change):
    try:package = signed_package(changes=change)
    except ValueError:return  # common contract may refuse still earlier
    async def forbidden(*args):raise AssertionError("remote contact")
    monkeypatch.setattr(h, "_transport", forbidden)
    result = asyncio.run(h.write_stock95_sysupgrade(SimpleNamespace(mac=MAC), package, tmp_path))
    assert result["match"] is False and result["launch_attempted"] is False


@pytest.mark.parametrize("fault", ["link", "duplicate", "missing", "corrupt", "unsigned"])
def test_signed_but_unsafe_capsule_or_missing_detached_signature_refuses(signed_package, fault):
    kwargs = {"link": {"link": "launch"}, "duplicate": {"duplicate": "sysupgrade"},
              "missing": {"missing": "libexec/dcentos/s9-nand-window"},
              "corrupt": {"bad_capsule": True}, "unsigned": {"unsigned": True}}[fault]
    with pytest.raises((ValueError, NonInstallableArtifactError)):
        h.verify_stock95_package(signed_package(**kwargs))


@pytest.mark.parametrize("fault", ["same-boot", "wrong-nonce", "wrong-payload", "pending", "bad-crc",
                                    "unknown-health", "short-window", "dead-daemon", "wrong-start", "unprotected",
                                    "foreign-profile", "foreign-schema", "missing-api-pid", "wrong-api-pid"])
def test_newboot_requires_real_qualified_exact_transaction(signed_package, fault):
    verified = h.verify_stock95_package(signed_package());nonce = "a" * 64
    status = status_for(verified, nonce)
    if fault == "same-boot":status["boot_id"] = OLD_BOOT;status["receipt"]["source"]["boot_id"] = OLD_BOOT
    if fault == "wrong-nonce":status["receipt"]["transaction"]["attestation_nonce"] = "b" * 64
    if fault == "wrong-payload":status["receipt"]["transaction"]["payloads"] = {}
    if fault == "pending":status["environment"] += "upgrade_stage=1\n"
    if fault == "bad-crc":status["environment"] += "Warning: Bad CRC\n"
    if fault == "unknown-health":status["receipt"]["health"]["verdict"] = "unknown"
    if fault == "short-window":status["receipt"]["health"]["window_s"] = 1
    if fault == "dead-daemon":status["live_health"]["daemon"]["uptime_s"] = 0
    if fault == "missing-api-pid":status["live_health"]["daemon"].pop("pid")
    if fault == "wrong-api-pid":status["live_health"]["daemon"]["pid"] += 1
    if fault == "wrong-start":status["daemon_start_ticks"] += 1
    if fault == "foreign-profile":status["receipt"]["profile"] = "foreign"
    if fault == "foreign-schema":status["receipt"]["schema"] = "foreign"
    if fault == "unprotected":
        status["environment"] = "firmware=2\nbootcmd=echo bypass\n"
        status["receipt"]["committed_env_sha256"] = h._snapshot(status["environment"])[1]
    with pytest.raises(ValueError):
        h.verify_new_boot(status, before={"slot": 1, "boot_id": OLD_BOOT, "mac": MAC}, package=verified, nonce=nonce)


class Transport:
    def __init__(self, verified, *, corrupt=False, bad_post=False):
        self.verified = verified;self.files = {};self.calls = [];self.nonce = None
        self.corrupt = corrupt;self.bad_post = bad_post;self.launches = 0
        self.mode = "node_direct"
    async def upload_resilient(self, local, remote, timeout):
        body = Path(local).read_bytes()
        if self.corrupt and remote.endswith("/sysupgrade"):body += b"corrupt"
        self.files[remote] = body;self.calls.append(("upload", remote));return True
    async def _interop_pause(self):pass
    async def _command_once(self, command, timeout):
        self.calls.append(("launch", command));self.launches += 1
        args = shlex.split(command);self.nonce = args[args.index("--request-nonce") + 1]
        raise ConnectionError("simulated reboot disconnect")
    async def command(self, command, timeout):
        self.calls.append(("command", command))
        if command.startswith("df "):return "Filesystem 1K-blocks Used Available Use% Mounted\nfixture 200000 0 200000 0% /data\n"
        if command.startswith("f="):
            filename = shlex.split(command.split(";", 1)[0])[0][2:]
            return "" if h.sha(self.files[filename]) == command.split()[-1] else None
        if command.startswith("python3 "):
            if command.endswith(" source"):
                return json.dumps({"boot_id": OLD_BOOT, "active_mtd": 7, "mac": MAC, "environment": env_for(1)})
            result = status_for(self.verified, self.nonce)
            if self.bad_post:result["receipt"]["health"]["qualified"] = False
            return json.dumps(result)
        return ""
    def close(self):pass


@pytest.mark.parametrize("bad_post", [False, True])
def test_launch_disconnect_never_relaunches_and_only_exact_newboot_succeeds(signed_package, monkeypatch, tmp_path, bad_post):
    package = signed_package();verified = h.verify_stock95_package(package)
    transport = Transport(verified, bad_post=bad_post)
    async def connect(*args):return transport
    async def noop(*args):pass
    monkeypatch.setattr(h, "_transport", connect);monkeypatch.setattr(h.asyncio, "sleep", noop)
    result = asyncio.run(h.write_stock95_sysupgrade(SimpleNamespace(mac=MAC), package, tmp_path, verify_polls=2))
    assert result["match"] is not bad_post
    assert transport.launches == 1
    launch = next(i for i, c in enumerate(transport.calls) if c[0] == "launch")
    checks = [c[1] for c in transport.calls[:launch] if c[0] == "command" and c[1].startswith("f=")]
    assert len(checks) == 19  # 17 owner files + original package and capsule
    assert all(" stop" not in c[1] for c in transport.calls[:launch])
    assert "--stop-miner" in transport.calls[launch][1]  # only the new owner can stop
    # The SSH owner has no interactive stdin. -f skips only confirmation;
    # nonce custody, signatures and the owner's health/SafeOff gates remain.
    root = result["remote_root"]
    assert shlex.split(transport.calls[launch][1]) == [
        root + "/launch", "-f", "--request-nonce", transport.nonce,
        "--stop-miner", root + "/package.tar",
    ]
    # Count the actual SSH exec payload including production Node RC wrapper,
    # not merely the Python code before shell quoting. Never open a socket.
    from dcent_toolbox.transport import ssh, ssh_session
    wrapped = []
    async def capture(ip, user, password, command, timeout):
        wrapped.append(command)
        return ssh_session._RC_MARKER + "0\n"
    monkeypatch.setattr(ssh, "_node_ssh_exec", capture)
    async def budget():
        session = ssh_session.NodeSSHSession("192.0.2.9")
        for kind, command in transport.calls:
            if kind in ("command", "launch"):
                await session._exec_with_rc(command, 1)
    asyncio.run(budget())
    assert wrapped and max(len(command.encode()) for command in wrapped) < 2048


def test_upload_hash_failure_never_launches_or_stops(signed_package, monkeypatch, tmp_path):
    package = signed_package();transport = Transport(h.verify_stock95_package(package), corrupt=True)
    async def connect(*args):return transport
    monkeypatch.setattr(h, "_transport", connect)
    result = asyncio.run(h.write_stock95_sysupgrade(SimpleNamespace(mac=MAC), package, tmp_path))
    assert result["match"] is False and transport.launches == 0 and not result["launch_attempted"]


@pytest.mark.parametrize("pinned", [False, True])
def test_real_stateless_transport_is_pinned_before_owner_and_never_falls_back(signed_package, monkeypatch, tmp_path, pinned):
    from dcent_toolbox.unlocks import firmware_backup as f
    package = signed_package();recorder = Transport(h.verify_stock95_package(package))
    transport = f._ResolvedWriteTransport(SimpleNamespace(ip="192.0.2.9"), "root", "fixture", "fixture")
    transport.mode = "stateless"
    class Session:
        is_connected = True
        async def exec_command(self, command, timeout):
            await recorder._command_once(command, timeout)
        def close(self):pass
    async def ensure():return Session() if pinned else None
    async def connect(*args):return transport
    async def no_wait(*args):pass
    async def forbidden(*args, **kwargs):raise AssertionError("Owner must not reach replaying stateless fallback")
    monkeypatch.setattr(transport, "_ensure_session", ensure)
    monkeypatch.setattr(transport, "command", recorder.command)
    monkeypatch.setattr(transport, "upload_resilient", recorder.upload_resilient)
    monkeypatch.setattr(f, "ssh_command", forbidden)
    monkeypatch.setattr(h, "_transport", connect);monkeypatch.setattr(h.asyncio, "sleep", no_wait)
    result = asyncio.run(h.write_stock95_sysupgrade(SimpleNamespace(mac=MAC), package, tmp_path, verify_polls=2))
    assert result["match"] is pinned and result["launch_attempted"] is pinned
    assert recorder.launches == int(pinned)
    if pinned:assert transport.mode == "session"


def test_readonly_probe_fits_dropbear_and_has_no_stop():
    for post in (False, True):
        command = h.probe_command(post)
        assert len(command.encode()) < 2048
        assert " stop" not in command and "kill " not in command


def test_capsule_method_never_emits_stage1_or_raw_env():
    from dcent_toolbox.core.stage1_builder import InstallMethod, build_stage1
    for has_env in (False, True):
        with pytest.raises(ValueError, match="capsule-only"):
            build_stage1(InstallMethod.S9_STOCK95_SYSUPGRADE, "a" * 64, has_uboot_env=has_env)


def plan_for(package, directory):
    from dcent_toolbox.core import installer as i
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.core.preflight import DeploymentState
    plan = i.InstallPlan(
        miner=Miner(ip="192.0.2.9", model="Antminer S9", mac=MAC),
        method=i.InstallMethod.S9_STOCK95_SYSUPGRADE, source_firmware="dcentos",
        board_family="am1", board_target="am1-s9", active_slot="1", ubi_mtd_num="7",
        artifact_dir=str(directory), deployment_state=DeploymentState.SAFE_TO_DEPLOY,
        available_capabilities=["auth-ssh", "root-ssh", "persistent-install", "stock95-signed-capsule"],
    )
    plan.identity.model = "Antminer S9"
    i._bind_install_package_identity(plan, package)
    plan._package_signature_status = package.signature_status
    plan.accept_risk = True
    return i._finalize_plan(plan)


def test_typed_executor_never_reaches_am2_or_raw_writer(signed_package, monkeypatch, tmp_path):
    from dcent_toolbox.core import installer as i
    package = signed_package();verified = h.verify_stock95_package(package)
    transport = Transport(verified)
    async def connect(*args):return transport
    async def noop(*args):pass
    async def forbidden(*args, **kwargs):raise AssertionError("AM2 writer must not run")
    def no_stage1(*args, **kwargs):raise AssertionError("raw stage1 must not run")
    monkeypatch.setattr(h, "_transport", connect);monkeypatch.setattr(h.asyncio, "sleep", noop)
    monkeypatch.setattr(i, "write_target_sysupgrade", forbidden);monkeypatch.setattr(i, "build_stage1", no_stage1)
    plan = plan_for(package, tmp_path)
    result = asyncio.run(i.execute_install(plan.miner, plan, package))
    assert result.success,result.error
    assert "positive health" in result.post_verify and "V1-V14" not in result.post_verify
    assert transport.launches == 1


@pytest.mark.parametrize("field,value", [("source_firmware", "braiinsos"), ("board_family", "am2"),
                                          ("board_target", "am1-s9j"), ("active_slot", "2")])
def test_capsule_executor_refuses_foreign_or_mismatched_sources(signed_package, monkeypatch, tmp_path, field, value):
    from dcent_toolbox.core import installer as i
    package = signed_package();plan = plan_for(package, tmp_path);setattr(plan, field, value)
    async def forbidden(*args):raise AssertionError("no target contact")
    monkeypatch.setattr(h, "_transport", forbidden)
    result = asyncio.run(i.execute_install(plan.miner, plan, package))
    assert not result.success and result.error


def test_actual_device_elapsed_window_float_is_accepted(signed_package):
    verified = h.verify_stock95_package(signed_package());nonce = "a" * 64
    status = status_for(verified, nonce);status["receipt"]["health"]["window_s"] = 25.25
    assert h.verify_new_boot(status, before={"slot": 1, "boot_id": OLD_BOOT, "mac": MAC},
                             package=verified, nonce=nonce)["phase"] == "healthy-committed"


@pytest.mark.parametrize("redirect", [False, True])
def test_actual_postboot_probe_uses_only_local_health_without_proxy_or_redirect(monkeypatch, tmp_path, capsys, redirect):
    """Execute production probe; adapt only proc/file and HTTP I/O, no socket."""
    import subprocess
    from unittest.mock import Mock
    receipt = tmp_path / "receipt.json";receipt.write_text('{"phase":"fixture-only"}')
    receipt.chmod(0o600)
    real_open = builtins.open;real_fd_open = os.open;real_fstat = os.fstat
    files = {"/proc/sys/kernel/random/boot_id": NEW_BOOT,
             "/sys/class/ubi/ubi0/mtd_num": "8", "/sys/class/net/eth0/address": MAC,
             "/proc/123/stat": "123 (dcentrald) " + " ".join(["S"] + ["0"] * 18 + ["456"])}
    def read_file(path, *args, **kwargs):
        return io.StringIO(files[path]) if path in files else real_open(path, *args, **kwargs)
    def open_receipt(path, flags, *args, **kwargs):
        assert path == "/data/dcent/sysupgrade/s9-health-v1.json"
        return real_fd_open(receipt, flags, *args, **kwargs)
    def root_receipt(fd):
        stat = real_fstat(fd)
        return SimpleNamespace(st_mode=stat.st_mode, st_uid=0, st_nlink=1, st_size=stat.st_size)
    seen = []
    def http_open(self, request):
        seen.append(request)
        headers = Message();code = 200
        if redirect and len(seen) == 1:
            headers["Location"] = "http://foreign-health.invalid/positive";code = 302
        response = urllib.response.addinfourl(io.BytesIO(b'{"daemon":{"pid":123,"uptime_s":100}}'),
                                              headers, request.full_url, code=code)
        response.msg = "Found" if code == 302 else "OK"
        return response
    # Global os.open/fstat adapters must end before tmp_path's cleanup opens
    # its directory; neither fixture teardown order nor Python's rmtree I/O
    # is part of the production probe being exercised.
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", read_file)
        patch.setattr(os, "open", open_receipt);patch.setattr(os, "fstat", root_receipt)
        patch.setattr(subprocess, "run", Mock(return_value=SimpleNamespace(returncode=0, stderr="", stdout="firmware=2\n")))
        patch.setattr(subprocess, "check_output", Mock(return_value=b"123\n"))
        for name in ("http_proxy", "HTTP_PROXY"):
            patch.setenv(name, "http://untrusted-proxy.invalid:12345")
        for name in ("no_proxy", "NO_PROXY"):
            patch.setenv(name, "")
        patch.setattr(urllib.request, "_opener", None)
        patch.setattr(urllib.request.HTTPHandler, "http_open", http_open)
        patch.setattr(sys, "argv", ["probe", "post"])
        if redirect:
            with pytest.raises(urllib.error.HTTPError, match="302"):
                exec(compile(h._PROBE, "<actual-stock95-probe>", "exec"), {})
            assert capsys.readouterr().out == ""
        else:
            exec(compile(h._PROBE, "<actual-stock95-probe>", "exec"), {})
            assert json.loads(capsys.readouterr().out)["live_health"]["daemon"]["pid"] == 123
    assert len(seen) == 1 and seen[0].host == "127.0.0.1:8080" and not seen[0].has_proxy()


def test_real_planner_selects_only_typed_s9_capsule(signed_package, monkeypatch, tmp_path):
    from dcent_toolbox.core import installer as i
    from dcent_toolbox.core.miner import Miner
    gather = "\n".join((
        "KERNEL_VER=4.4.0-xilinx", "HOSTNAME=fixture", "ARCH=armv7l", f"MAC={MAC}",
        "FW_TYPE=dcentos", "FW_VER=2026.11.08", "SOC=zynq", "UIO_COUNT=0", "MTD_COUNT=10",
        "HAS_UBI=yes", "HAS_FLASH_ERASE=yes", "HAS_NANDWRITE=yes", "HAS_UBIUPDATEVOL=yes",
        "HAS_UBIFORMAT=yes", "HAS_NANDDUMP=yes", "HAS_SHA256SUM=yes", "TMP_FREE_KB=180000",
        "RAM_MB=512", "NAND_BLOCK0=ok", "HWID=am1", "MODEL=Antminer S9", "ACTIVE_SLOT=1",
        "UBI_MTD_NUM=7", "UBI_VOLS=3", "UBI_VOL_NAME=kernel", "UBI_VOL_NAME=rootfs",
        "UBI_VOL_NAME=rootfs_data", "GATHER_DONE",
    )) + "\n"
    class Session:
        user = "root"
        password = "fixture"
        async def upload_bytes(self, *args, **kwargs):pass
        async def exec_command(self, *args, **kwargs):return 0, gather
        def close(self):pass
    async def opened(*args, **kwargs):return True
    async def connect(*args, **kwargs):return Session()
    monkeypatch.setattr(i, "_check_ssh_port", opened)
    monkeypatch.setattr(i, "_try_ssh_connect", connect)
    plan = asyncio.run(i.create_install_plan(Miner(ip="192.0.2.9"), signed_package(),
                                             artifact_dir=str(tmp_path), accept_risk=True))
    assert not plan.blockers,plan.blockers
    assert plan.method == i.InstallMethod.S9_STOCK95_SYSUPGRADE
    assert plan.planner_outcome == "supported" and not plan.needs_uboot_env
    assert plan.route_id == "dcentos-am1-s9-stock95-capsule"
