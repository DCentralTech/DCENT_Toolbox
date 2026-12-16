# SPDX-License-Identifier: GPL-3.0-only
"""Authenticated stock95 updater staging and new-boot receipt verification.

The staged device owner acquires exclusion and attests positive health BEFORE
its own SafeOff request. This host never stops the daemon or repeats a launch.
"""
from __future__ import annotations

from dataclasses import dataclass
import asyncio
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import tarfile

from dcent_toolbox.core.artifact_contract import (
    inspect_archive_contract_bytes, install_rejection, parse_manifest_json,
)
from dcent_toolbox.core.install_package import (
    InstallPackage, _verify_sysupgrade_tar_payloads, verify_detached_release_signature,
)

PROFILE = "am1-s9-stock95-v1"
PREFIX = "sysupgrade-am1-s9/"
FPGA_SIZE = 164570
FPGA_SHA256 = "bdf2b3bff4f5f06169b302ccfac8424e46bb2089b6313e363457bf2ae1d4bd40"
RECOVERY_SIZE = 5888772
RECOVERY_SHA256 = "ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767"
MAX_UPDATER = 16 * 1024 * 1024
MAX_RUNTIME = 16 * 1024 * 1024
MIN_HEALTH_WINDOW = 25
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
CAPSULE_MEMBERS = (
    "launch", "sysupgrade",
    *("libexec/dcentos/" + name for name in (
        "sysupgrade-persistent-state.sh", "sysupgrade-transaction-lock.sh",
        "sysupgrade-transaction-workspace.sh", "sysupgrade-package-input.sh",
        "sysupgrade-archive-admission.sh", "sysupgrade-manifest-json.py",
        "sysupgrade-ubi-identity.sh", "sysupgrade-ubi-node.sh",
        "sysupgrade-zynq-geometry.sh", "sysupgrade-uboot-env-admission.sh",
        "dcentrald-session-latch.sh", "dcentos-deploy-lock",
        "dcentrald-deploy-upgrade-guard.sh", "sysupgrade-s9-stock95.py", "s9-nand-window",
    )),
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stock95_requested(package: InstallPackage) -> bool:
    """Never silently send a malformed/foreign profile to the legacy writer."""
    if not getattr(package, "manifest_bytes", b""):
        return False
    value = parse_manifest_json(package.manifest_bytes, manifest_name="MANIFEST.json")
    artifacts = value.get("artifacts")
    return ("storage_profile" in value or "initialize_inactive" in value
            or isinstance(artifacts, dict) and "updater" in artifacts)


def _one_member(archive: tarfile.TarFile, name: str, maximum: int) -> bytes:
    matches = [member for member in archive.getmembers() if member.name == name]
    if len(matches) != 1 or not matches[0].isfile() or matches[0].issparse():
        raise ValueError(f"{name}: expected one ordinary archive member")
    member = matches[0]
    if member.size <= 0 or member.size > maximum:
        raise ValueError(f"{name}: archive member size outside its bound")
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"{name}: archive member cannot be read")
    data = stream.read(maximum + 1)
    if len(data) != member.size:
        raise ValueError(f"{name}: archive member length changed")
    return data


def _artifact(value: object, filename: str, maximum: int) -> dict:
    if not isinstance(value, dict) or set(value) != {"file", "size", "sha256"}:
        raise ValueError(f"{filename}: artifact must have exact file/size/sha256 fields")
    if (value["file"] != filename or type(value["size"]) is not int
            or not 0 < value["size"] <= maximum
            or not isinstance(value["sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", value["sha256"])):
        raise ValueError(f"{filename}: invalid canonical artifact declaration")
    return value


def _runtime_files(data: bytes) -> tuple[tuple[str, bytes], ...]:
    inventory: dict[str, bytes] = {}
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        members = archive.getmembers()
        if len(members) > len(CAPSULE_MEMBERS) + 3:
            raise ValueError("Updater capsule inventory exceeds the exact closure")
        for member in members:
            name = member.name
            if name in seen:
                raise ValueError("Updater capsule has duplicate members")
            seen.add(name)
            if member.isdir() and name in {"libexec", "libexec/dcentos"}:
                continue
            if name not in CAPSULE_MEMBERS or not member.isfile() or member.issparse():
                raise ValueError(f"Updater capsule has unknown/nonordinary member {name!r}")
            inventory[name] = _one_member(archive, name, 4 * 1024 * 1024)
    if set(inventory) != set(CAPSULE_MEMBERS) or sum(map(len, inventory.values())) > MAX_RUNTIME:
        raise ValueError("Updater capsule dependency closure is incomplete or oversized")
    return tuple((name, inventory[name]) for name in CAPSULE_MEMBERS)


@dataclass(frozen=True)
class VerifiedStock95:
    archive: bytes
    archive_sha256: str
    manifest_sha256: str
    updater: bytes
    runtime: tuple[tuple[str, bytes], ...]
    payloads: dict[str, dict]
    staging_bytes: int


def verify_stock95_package(package: InstallPackage) -> VerifiedStock95:
    """Verify complete detached authority and bytes BEFORE any remote action."""
    data = package.verified_source_archive_bytes()
    contract = inspect_archive_contract_bytes(data)
    rejection = install_rejection(contract)
    if contract is None or rejection:
        raise ValueError(rejection or "Missing authoritative package contract")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        manifest = _one_member(archive, PREFIX + "MANIFEST.json", 128 * 1024)
        signature = _one_member(archive, PREFIX + "MANIFEST.sig", 64)
        public_key = _one_member(archive, PREFIX + "release_ed25519.pub", 4096)
        if len(signature) != 64:
            raise ValueError("Stock95 requires detached full-manifest Ed25519 authority")
        error = verify_detached_release_signature(
            manifest_bytes=manifest, signature=signature, embedded_pubkey=public_key,
        )
        if error:
            raise ValueError(error)
        if manifest != package.manifest_bytes or signature != package.manifest_sig:
            raise ValueError("Package object differs from its authenticated archive")
        value = parse_manifest_json(manifest, manifest_name="MANIFEST.json")
        toolbox = value.get("toolbox")
        if (value.get("storage_profile") != PROFILE or value.get("initialize_inactive") is not True
                or value.get("board_target") != "am1-s9" or not isinstance(toolbox, dict)
                or toolbox.get("install_mode") != "target_sysupgrade"):
            raise ValueError("Package is not the exact stock95 initialization authority")
        _verify_sysupgrade_tar_payloads(data, value)
        artifacts = value.get("artifacts")
        if not isinstance(artifacts, dict) or set(artifacts) not in (
                {"updater", "fpga"}, {"updater", "fpga", "recovery"}):
            raise ValueError("Stock95 requires exact updater/FPGA and optional recovery declarations")
        updater_decl = _artifact(artifacts.get("updater"), "stock95-updater.tar", MAX_UPDATER)
        fpga_decl = _artifact(artifacts.get("fpga"), "system.bit.gz", FPGA_SIZE)
        if fpga_decl["size"] != FPGA_SIZE or fpga_decl["sha256"] != FPGA_SHA256:
            raise ValueError("Stock95 FPGA artifact is not the admitted S9 gzip")
        updater = _one_member(archive, PREFIX + "stock95-updater.tar", MAX_UPDATER)
        fpga = _one_member(archive, PREFIX + "system.bit.gz", FPGA_SIZE)
        for declared, payload in ((updater_decl, updater), (fpga_decl, fpga)):
            if len(payload) != declared["size"] or sha(payload) != declared["sha256"]:
                raise ValueError("Signed stock95 artifact bytes differ from their declaration")
        if "recovery" in artifacts:
            recovery_decl = _artifact(artifacts["recovery"], "recovery.itb", RECOVERY_SIZE)
            if recovery_decl["size"] != RECOVERY_SIZE or recovery_decl["sha256"] != RECOVERY_SHA256:
                raise ValueError("Stock95 recovery FIT is not the admitted S9 image")
            recovery = _one_member(archive, PREFIX + "recovery.itb", RECOVERY_SIZE)
            if len(recovery) != RECOVERY_SIZE or sha(recovery) != RECOVERY_SHA256:
                raise ValueError("Signed stock95 recovery FIT bytes differ from their declaration")
    runtime = _runtime_files(updater)
    payloads = {kind: {"sha256": value["payloads"][kind]["sha256"],
                       "size": value["payloads"][kind]["size"]}
                for kind in ("kernel", "rootfs")}
    if any(payloads[kind]["size"] > maximum for kind, maximum in (
            ("kernel", 8 * 1024 * 1024), ("rootfs", 20 * 1024 * 1024))):
        raise ValueError("Stock95 payload exceeds the signed profile's 8/20 MiB volume bounds")
    # Package, original capsule, expanded owner and extracted normal payloads
    # coexist. Workspace relocation is device-owned and capsule-qualified.
    extracted = sum(decl["size"] for decl in value["payloads"].values())
    staging = len(data) + len(updater) + sum(len(body) for _, body in runtime) + extracted + 1024 * 1024
    return VerifiedStock95(data, sha(data), sha(manifest), updater, runtime, payloads, staging)


def _snapshot(value: object) -> tuple[dict[str, str], str]:
    if not isinstance(value, str) or any(c in value for c in "\0\r"):
        raise ValueError("Invalid full environment snapshot")
    if any(warning in value for warning in ("Bad CRC", "bad CRC", "using default environment")):
        raise ValueError("CRC/default warning in environment snapshot")
    result: dict[str, str] = {}
    for line in value.splitlines():
        key, separator, item = line.partition("=")
        if not separator or not key or key in result:
            raise ValueError("Malformed/duplicate/warning-bearing environment snapshot")
        result[key] = item
    if not result:
        raise ValueError("Empty full environment snapshot")
    canonical = "".join(f"{key}={result[key]}\n" for key in sorted(result)).encode()
    return result, sha(canonical)


def verify_new_boot(
    status: dict, *, before: dict, package: VerifiedStock95, nonce: str,
) -> dict:
    """Only a new boot's qualified exact transaction can report success."""
    receipt = status.get("receipt")
    if (not isinstance(receipt, dict) or receipt.get("schema") != "dcentos-s9-health-v1"
            or receipt.get("profile") != PROFILE or receipt.get("phase") != "healthy-committed"):
        raise ValueError("New boot has no healthy-committed receipt")
    target = 3 - before["slot"]
    source = receipt.get("source")
    health = receipt.get("health")
    transaction = {"manifest_sha256": package.manifest_sha256,
                   "attestation_nonce": nonce, "target_slot": target,
                   "payloads": package.payloads}
    if receipt.get("transaction") != transaction:
        raise ValueError("New boot receipt belongs to another update transaction")
    if (not isinstance(source, dict) or type(source.get("slot")) is not int or source["slot"] != target
            or not isinstance(status.get("boot_id"), str) or status["boot_id"] == before["boot_id"]
            or not UUID.fullmatch(status["boot_id"])
            or source.get("boot_id") != status["boot_id"]
            or status.get("active_mtd") != target + 6 or status.get("mac") != before["mac"]):
        raise ValueError("New boot receipt does not match this device/opposite active slot")
    if (not isinstance(health, dict) or health.get("qualified") is not True
            or health.get("verdict") != "healthy" or health.get("boot_id") != status["boot_id"]
            or type(health.get("uptime_s")) is not int or health["uptime_s"] <= 0
            or type(health.get("window_s")) not in (int, float)
            or not math.isfinite(health["window_s"]) or health["window_s"] < MIN_HEALTH_WINDOW
            or type(health.get("pid")) is not int or health["pid"] <= 0
            or health["pid"] != status.get("daemon_pid")
            or type(health.get("start_ticks")) is not int or health["start_ticks"] <= 0
            or health["start_ticks"] != status.get("daemon_start_ticks")
            or not isinstance(health.get("session_token"), str) or not health["session_token"]
            or any(c in health["session_token"] for c in "\0\r\n")):
        raise ValueError("New boot health is not positively qualified")
    live_health = status.get("live_health")
    if (not isinstance(live_health, dict) or not isinstance(live_health.get("daemon"), dict)
            or type(live_health["daemon"].get("pid")) is not int
            or live_health["daemon"]["pid"] != health["pid"]
            or type(live_health["daemon"].get("uptime_s")) is not int
            or live_health["daemon"]["uptime_s"] < health["uptime_s"]):
        raise ValueError("New boot's current health API is not positively healthy")
    environment, digest = _snapshot(status.get("environment"))
    from dcent_toolbox.core.uboot_env import env_has_stock_ladder
    if (environment.get("firmware") != str(target) or "upgrade_stage" in environment
            or "first_boot" in environment or receipt.get("committed_env_sha256") != digest
            or not env_has_stock_ladder(environment)):
        raise ValueError("New boot environment is not the exact committed receipt inventory")
    return receipt


def _checked_remote_file(root: str, name: str, body: bytes, executable: bool) -> str:
    path = shlex.quote(root + "/" + name)
    mode = "700" if executable else "600"
    return (f"f={path}; test -f \"$f\" && test ! -L \"$f\" && "
            f"chmod {mode} \"$f\" && test \"$(stat -c '%a:%u:%g:%h' \"$f\")\" = '{mode}:0:0:1' && "
            f"test \"$(sha256sum \"$f\" | cut -d' ' -f1)\" = {sha(body)}")


async def stage_stock95_owner(
    transport, package: VerifiedStock95, local_root: Path, nonce: str,
) -> str:
    """Upload exact verified bytes. Never call stop, SafeOff or an old writer."""
    from dcent_toolbox.core.staging_preflight import build_df_probe, evaluate_remote_staging
    output = await transport.command(build_df_probe("/data"), 30.0)
    refusal = evaluate_remote_staging(output or "", "/data", package.staging_bytes)
    if refusal:
        raise ValueError(refusal)
    if not re.fullmatch("[0-9a-f]{64}", nonce):
        raise ValueError("Invalid stock95 request nonce")
    root = "/data/.dcent-stock95." + nonce
    if await transport.command(
        "test -d /data && test ! -L /data && test \"$(stat -c %u /data)\" = 0 && "
        f"umask 077 && mkdir -m 700 {shlex.quote(root)}", 15.0,
    ) is None:
        raise ValueError("Could not establish a private stock95 staging root")
    if await transport.command(
        f"test ! -L {shlex.quote(root)} && test \"$(stat -c '%a:%u:%g' {shlex.quote(root)})\" = 700:0:0 && "
        f"mkdir -m 700 {shlex.quote(root + '/libexec')} {shlex.quote(root + '/libexec/dcentos')}", 15.0,
    ) is None:
        raise ValueError("Stock95 staging directory custody failed")
    files = (("package.tar", package.archive, False),
             ("stock95-updater.tar", package.updater, False),
             *((name, body, True) for name, body in package.runtime))
    for index, (name, body, executable) in enumerate(files):
        local = local_root / f"upload-{index}"
        local.write_bytes(body)
        uploaded = await transport.upload_resilient(local, root + "/" + name, timeout=600.0)
        if not uploaded or await transport.command(
            _checked_remote_file(root, name, body, executable), 30.0,
        ) is None:
            raise ValueError(f"Stock95 upload integrity failed for {name}; owner was not launched")
    return root


# Below the old Dropbear command rail, including shell quoting. No uploaded
# unsigned probe or extra file enters the authenticated runtime directory.
_PROBE = r'''import json,os,stat,subprocess as s,sys
def ck(v):
 if not v:raise ValueError('Unqualified stock95 observation')
def obj(p):
 d={}
 for k,v in p:
  ck(k not in d);d[k]=v
 return d
r=lambda p:open(p).read().strip()
e=s.run(['fw_printenv','-c','/etc/fw_env.config'],capture_output=True,text=True,timeout=15)
ck(e.returncode==0 and not e.stderr)
ids=s.check_output(['pidof','dcentrald']).decode().split();ck(len(ids)==1)
pid=int(ids[0]);ticks=int(r('/proc/%d/stat'%pid).rsplit(')',1)[1].split()[19])
o={'boot_id':r('/proc/sys/kernel/random/boot_id'),'active_mtd':int(r('/sys/class/ubi/ubi0/mtd_num')),'mac':r('/sys/class/net/eth0/address').lower(),'environment':e.stdout,'daemon_pid':pid,'daemon_start_ticks':ticks}
if sys.argv[1]=='post':
 f=os.open('/data/dcent/sysupgrade/s9-health-v1.json',os.O_RDONLY|os.O_NOFOLLOW);z=os.fstat(f)
 ck(stat.S_ISREG(z.st_mode) and z.st_uid==0 and stat.S_IMODE(z.st_mode)==0o600 and z.st_nlink==1 and 0<z.st_size<=65536)
 b=os.read(f,65537);os.close(f);ck(len(b)==z.st_size);o['receipt']=json.loads(b,object_pairs_hook=obj)
 import urllib.request
 class NR(urllib.request.HTTPRedirectHandler):
  def redirect_request(self,*a,**k):return None
 op=urllib.request.build_opener(urllib.request.ProxyHandler({}),NR())
 with op.open('http://127.0.0.1:8080/api/system/health',timeout=4) as h:b=h.read(65537)
 ck(len(b)<=65536);o['live_health']=json.loads(b,object_pairs_hook=obj)
print(json.dumps(o,separators=(',',':')))
'''


def probe_command(post: bool) -> str:
    command = "python3 -I -c " + shlex.quote(_PROBE) + (" post" if post else " source")
    if len(command.encode()) >= 2048:
        raise ValueError("Stock95 read-only probe exceeds the old Dropbear command rail")
    return command


def _decode_status(output: str | None) -> dict:
    if not isinstance(output, str) or len(output.encode()) > 256 * 1024:
        raise ValueError("Stock95 runtime status unavailable or oversized")
    value = parse_manifest_json(output.encode(), manifest_name="stock95 runtime status")
    if not isinstance(value, dict):
        raise ValueError("Stock95 runtime status is not an object")
    return value


def _source(status: dict, miner) -> dict:
    environment, _ = _snapshot(status.get("environment"))
    slot = environment.get("firmware")
    boot = status.get("boot_id")
    mac = status.get("mac")
    if (slot not in ("1", "2") or "upgrade_stage" in environment
            or environment.get("first_boot") not in (None, "no")
            or status.get("active_mtd") != int(slot) + 6
            or not isinstance(boot, str) or not UUID.fullmatch(boot)
            or not isinstance(mac, str) or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)):
        raise ValueError("Stock95 source is not a committed matching active boot")
    expected_mac = getattr(miner, "mac", "") or ""
    if expected_mac and expected_mac.lower() != mac:
        raise ValueError("Stock95 source MAC differs from the selected miner")
    return {"slot": int(slot), "boot_id": boot, "mac": mac}


async def _transport(miner, password):
    # Reuse the existing cross-platform/throttle-aware transport and pinned
    # credentials, preserving its Node-first avoidance of poisoned SSH probes.
    from dcent_toolbox.unlocks.firmware_backup import _ResolvedWriteTransport, _resolve_ssh_auth
    result = _ResolvedWriteTransport(miner, "root", password or "", password)
    await result.resolve()
    if result.mode != "node_direct":
        auth = await _resolve_ssh_auth(miner, password)
        if not auth:
            result.close()
            raise ValueError("Stock95 SSH authentication failed")
        result.user, result.pwd = auth
    return result


async def _pin_owner_transport(transport) -> None:
    # Stateless ssh_command can replay a command across transport fallbacks.
    # Resolve a non-fallback session with harmless probes BEFORE owner launch.
    if transport.mode not in ("node_direct", "session"):
        if await transport._ensure_session() is None:
            raise ValueError("Stock95 owner requires a pinned single-command SSH session")
        transport.mode = "session"


async def write_stock95_sysupgrade(
    miner, package: InstallPackage, artifact_dir: Path, password: str | None = None,
    *, verify_polls: int = 36, verify_interval_s: float = 10,
) -> dict:
    """Launch once; only an opposite-slot healthy new boot is success."""
    import tempfile
    nonce = secrets.token_hex(32)
    outcome = {"profile": PROFILE, "match": False, "request_nonce": nonce,
               "launch_attempted": False, "stage": "package_refused"}
    transport = None
    verified = None
    try:
        if type(verify_polls) is not int or not 0 < verify_polls <= 120 or verify_interval_s < 0:
            raise ValueError("Invalid bounded stock95 observation budget")
        verified = verify_stock95_package(package)
        outcome.update(expected_sha256=verified.archive_sha256,
                       manifest_sha256=verified.manifest_sha256)
        transport = await _transport(miner, password)
        before = _source(_decode_status(await transport.command(probe_command(False), 30.0)), miner)
        outcome["source"] = before
        outcome["stage"] = "staging"
        with tempfile.TemporaryDirectory(prefix="dcent-stock95-host-") as directory:
            root = await stage_stock95_owner(transport, verified, Path(directory), nonce)
        outcome["remote_root"] = root
        # The authenticated owner performs attestation under exclusion BEFORE
        # stop. No host stop, legacy writer call or transport retry is used.
        launch = shlex.join([root + "/launch", "-f", "--request-nonce", nonce,
                             "--stop-miner", root + "/package.tar"])
        await _pin_owner_transport(transport)
        outcome["launch_attempted"] = True
        outcome["stage"] = "new_boot_not_verified"
        try:
            # Bypass the general command wrapper's throttle retry. Even a
            # missing exit sentinel must never cause a second owner launch.
            await transport._interop_pause()
            output = await transport._command_once(launch, 600.0)
            if output is not None:
                outcome["owner_output"] = output[-65536:]
        except Exception:
            # Disconnect/timeout may mean reboot or partial execution. NEVER
            # repeat launch; only read-only new-boot observation can resolve it.
            pass
        for attempt in range(verify_polls):
            transport.close()
            await asyncio.sleep(verify_interval_s)
            try:
                status = _decode_status(await transport.command(probe_command(True), 30.0))
                receipt = verify_new_boot(status, before=before, package=verified, nonce=nonce)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError):
                continue
            outcome.update(match=True, stage="new_boot_verified", healthy_receipt=receipt,
                           verified_boot_id=status["boot_id"], verified_slot=3 - before["slot"],
                           verification_polls=attempt + 1)
            break
        if not outcome["match"]:
            outcome["verify_error"] = (
                "Stock95 owner launch was attempted, but its exact new-boot healthy transaction "
                "was not verified. Execution/boot state remains indeterminate; launch was not repeated."
            )
    except Exception as error:
        outcome["verify_error"] = str(error)
    finally:
        if transport is not None:
            transport.close()
    private = Path(artifact_dir) / ("stock95-" + nonce)
    private.mkdir(parents=True, mode=0o700, exist_ok=False)
    manifest_path = private / "host-result.json"
    fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(outcome, stream, indent=2)
    outcome["manifest_path"] = str(manifest_path)
    return outcome
