"""Recheck historical management evidence. Only the replay subcommand boots a guest."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RETAIL = Path("firmware-continuation-20261119/s19j-pro-a-cvitek-shared-carrier")
NOPIC = Path("firmware-continuation-20261122/cvitek-nopic-qualified")
READER = Path("firmware-continuation-20261119/cv1835-sd-partition-reader")
ARCHIVE = "SIGNED-CVITEK-MODELS.tar.zst"
ARCHIVE_SHA = "8d51f95340ab429293274b1ea1c9fe675572641eeca7deb1d3dd43ac6ced8575"
CHECKER = Path("firmware-continuation-20261119/s23e-zynq-signed-loader/build/tools/fit_check_sign")
CHECKER_SHA = "f094e69c12aae7391610329b1e497fa8b442ad480f0ab6e4ad4d1cd916daa591"
CARD = "cv1835-sdboot-media.img"
LOADER = "qemu-model-u-boot.bin"
CONTROL = "qemu-model-control.dtb"
FILES = (CARD, LOADER, CONTROL)
PROFILES = json.loads((HERE / "historical_inputs.json").read_bytes())
CROSSES = {"pro-a-in-retail": ("pro-a", "retail-j"), "j-in-k": ("j-nopic", "k-nopic"),
           "k-in-j": ("k-nopic", "j-nopic"), "plus-in-j": ("plus-nopic", "j-nopic"),
           "j-in-plus": ("j-nopic", "plus-nopic")}
PARTITIONS = {"valid-p1": ("exact.img", "04ddd03ccec1e5e0e68f5ae0ec36a770c84e591d03c0fe1c2cce17f1ad38246d"),
              "wrong-lba": ("p1-wrong-lba.img", "81cd1ddca0452781277d7880a5738852aa83eb1143d3fdbf16d09e5eed70082d")}
POSITIVES = ("retail-j", "j-nopic", "k-nopic", "plus-nopic")
CASES = (*POSITIVES, *CROSSES, "altered-payload", *PARTITIONS)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    require(stat.S_ISREG(path.lstat().st_mode), f"expected an ordinary file: {path}")
    with path.open("rb") as stream:
        sha = hashlib.sha256()
        while block := stream.read(1024 * 1024):
            sha.update(block)
    return sha.hexdigest()


def run(args, **kwargs):
    return subprocess.run(args, timeout=40, check=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "MTOOLSRC": "/dev/null"},
                          **kwargs)


def private_parent(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
            and info.st_uid == os.getuid(), f"expected an owned mode-0700 directory: {path}")


def stage(held, inputs):
    """Copy only the named ordinary image, loader and control-DTB bytes."""
    private_parent(inputs)
    require(not any(inputs.iterdir()), "inputs must be a fresh directory")
    archive = held / RETAIL / ARCHIVE
    require(digest(archive) == ARCHIVE_SHA, "sealed archive mismatch")
    for name, profile in PROFILES.items():
        folder = inputs / name
        folder.mkdir(mode=0o700)
        for member in FILES:
            dest = folder / member
            if profile["sealed"]:
                with dest.open("xb") as output:
                    run(["tar", "--zstd", "-xOf", archive,
                         profile["directory"] + "/" + member], stdout=output)
            else:
                source = held / NOPIC / profile["directory"] / member
                require(digest(source) == profile["files"][member]["sha256"], "source mismatch")
                shutil.copyfile(source, dest)
            require(digest(dest) == profile["files"][member]["sha256"], "staged pin mismatch")
    for name, pin in PARTITIONS.values():
        source = held / READER / name
        require(digest(source) == pin, "partition source mismatch")
        shutil.copyfile(source, inputs / name)
        require(digest(inputs / name) == pin, "staged partition mismatch")


def get_fit(card, output, profile):
    # This byte offset is used only on a whole card with a verified digest.
    require(digest(card) == profile["files"][CARD]["sha256"], "FIT source card mismatch")
    run(["mcopy", "-i", str(card) + "@@1048576", "::/sdboot.itb", output], capture_output=True)
    require(digest(output) == profile["fit"]["sha256"], "inner FIT digest mismatch")


def change_payload(fit, scratch, profile):
    """Change one byte of the covered guest DTB without changing the signature or hash nodes."""
    board = scratch / "board.dtb"
    run(["dumpimage", "-T", "flat_dt", "-p", "2", "-o", board, fit], capture_output=True)
    require(digest(board) == profile["guest_dtb"]["sha256"], "fixture DTB mismatch")
    payload = board.read_bytes()
    original = fit.read_bytes()
    require(original.count(payload) == 1, "ambiguous DTB payload")
    offset = original.index(payload) + len(payload) - 1
    changed = bytearray(original)
    changed[offset] ^= 1
    fit.write_bytes(changed)
    return offset


def observations(case, serial, events):
    """Only the bootloader has a console. Guest checks are aggregate, via its poweroff."""
    require("Partition Type: DOS" in serial, "missing DOS partition scan")
    if case in PARTITIONS:
        start = 2048 if case == "valid-p1" else 4096
        require(re.search(rf"\s1\s+{start}\s+32768\s+[\w-]+\s+0e", serial), "wrong p1 extent")
        if case == "valid-p1":
            require("7179152 bytes read" in serial
                    and "Signature checking prevents use of unit addresses" in serial,
                    "legacy partition/FIT policy witness missing")
        else:
            require("Can't set block device" in serial and "bytes read" not in serial,
                    "wrong LBA did not prevent FAT load")
        require("Starting kernel" not in serial, "unexpected partition-control Linux handoff")
        return {"p1_start": start, "legacy_selector_rejected": case == "valid-p1"}
    card, trust = CROSSES.get(case, ("j-nopic", "j-nopic") if case == "altered-payload" else (case, case))
    profile = PROFILES[card]
    require(f"{profile['fit']['bytes']} bytes read" in serial, "missing exact FAT load")
    require(f"Using '{profile['configuration']}' configuration" in serial,
            "incorrect FIT configuration")
    if case in CROSSES or case == "altered-payload":
        if case in CROSSES:
            required_key = PROFILES[trust]["configuration"].removesuffix("-qemu-idle") + "-qemu-only"
            required = f"Failed to verify required signature 'key-{required_key}'"
        else:
            required = "Bad Data Hash"
            key = profile["configuration"].removesuffix("-qemu-idle") + "-qemu-only"
            start = serial.find("## Loading fdt")
            require(start >= 0 and f"sha256,rsa2048:{key}+ OK" in serial[start:]
                    and "Trying 'board' fdt subimage" in serial[start:]
                    and "Bad hash value" in serial[start:], "changed DTB did not reach its hash check")
        require(required in serial and "Starting kernel" not in serial, "FIT refusal missing")
        return {"pre_linux_refusal": required}
    key = profile["configuration"].removesuffix("-qemu-idle") + "-qemu-only"
    require(not any(marker in serial for marker in ("Bad Data Hash", "Bad hash value",
                "Failed to verify required signature", "Signature checking prevents")),
            "failed verification in positive transcript")
    require(serial.count("Starting kernel") == 1 and serial.count("bytes read") == 1
            and all(serial.count("## Loading " + name) == 1 for name in ("kernel", "ramdisk", "fdt"))
            and serial.count(f"sha256,rsa2048:{key}+ OK") == 3 and serial.count("sha256+ OK") == 3,
            "missing ordered FIT markers or repeated boot attempt")
    cursor = 0
    for name, member in (("kernel", "linux"), ("ramdisk", "root"), ("fdt", "board")):
        for marker in (f"## Loading {name}", f"sha256,rsa2048:{key}+ OK", f"Trying '{member}'", "sha256+ OK"):
            pos = serial.find(marker, cursor)
            require(pos >= 0, f"missing ordered FIT marker: {marker}")
            cursor = pos + len(marker)
    require("Starting kernel" in serial[cursor:], "Linux handoff missing")
    shutdowns = [e.get("data") for e in events if e.get("event") == "SHUTDOWN"]
    require(shutdowns == [{"guest": True, "reason": "guest-shutdown"}]
            and not any(e.get("event") == "RESET" for e in events), "guest poweroff missing or reset")
    checks = ["board target", "kernel release", "kernel command line", "read-only proc/sys",
              "loopback management HTTP 200", "clean daemon exit"]
    if case != "retail-j":
        checks.extend(["hashboard witness", "zero chains", "nominal 0.0 TH/s", "unavailable rate provenance"])
    return {"signed_fit_components": ["linux", "root", "board"], "linux_handoff": True,
            "observed_qmp_shutdown": shutdowns[0], "pid1_sha256": profile["pid1"]["sha256"],
            "conditions_inferred_from_pinned_pid1_poweroff": checks, "individual_guest_console_markers": []}


def boot(card, loader, control, configuration, case, work, out):
    import pexpect

    paths = [(card, "/card"), (loader, "/loader")]
    if control:
        paths.append((control, "/control.dtb"))
    sandbox = ["--unshare-all", "--die-with-parent", "--clearenv", "--ro-bind", "/usr", "/usr",
               "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc",
               "--dev", "/dev", "--tmpfs", "/tmp", "--bind", str(work), "/work"]
    for source, target in paths:
        sandbox += ["--ro-bind", str(source), target]
    command = ["/usr/bin/qemu-system-aarch64", "-no-user-config", "-nodefaults", "-machine",
               "virt,accel=tcg", "-cpu", "cortex-a53", "-smp", "2", "-m", "1024", "-display",
               "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
               "-no-shutdown", "-qmp", "unix:/work/q,server=on,wait=off", "-bios", "/loader",
               "-drive", "if=none,id=card,format=raw,readonly=on,file=/card", "-device",
               "virtio-blk-device,drive=card"]
    if control:
        command += ["-dtb", "/control.dtb"]
    (out / "command.json").write_text(json.dumps(command, indent=2) + "\n")
    events = []
    with (out / "boot.serial").open("x") as log:
        proc = pexpect.spawn("/usr/bin/bwrap", sandbox + command, encoding="utf-8",
                             codec_errors="replace", timeout=45)
        proc.logfile_read = log
        try:
            proc.expect_exact("Hit any key to stop autoboot:")
            proc.send(" ")
            proc.expect_exact("=> ")
            with socket.socket(socket.AF_UNIX) as monitor:
                monitor.settimeout(50)
                # AF_UNIX paths are short even when the explicit scratch parent has a long name.
                dfd = os.open(work, os.O_DIRECTORY)
                try:
                    monitor.connect(f"/proc/self/fd/{dfd}/q")
                finally:
                    os.close(dfd)
                with monitor.makefile("rwb") as qmp:
                    greeting = json.loads(qmp.readline())
                    require("QMP" in greeting, "missing QMP greeting")
                    qmp.write(b'{"execute":"qmp_capabilities"}\n')
                    qmp.flush()
                    reply = json.loads(qmp.readline())
                    require("return" in reply, "QMP capabilities failed")
                    for cmd in ("virtio scan", "part list virtio 0", "fatload virtio 0:1 50000000 sdboot.itb"):
                        proc.sendline(cmd)
                        proc.expect_exact("=> ")
                    if case != "wrong-lba":
                        verb = "bootm start" if case == "valid-p1" else "bootm"
                        proc.sendline(f"{verb} 50000000#{configuration}")
                        if case in POSITIVES:
                            proc.expect_exact("Starting kernel")
                            while True:
                                event = json.loads(qmp.readline())
                                events.append(event)
                                if event.get("event") in ("SHUTDOWN", "RESET"):
                                    break
                        else:
                            proc.expect_exact("=> ")
                    qmp.write(b'{"execute":"quit"}\n')
                    qmp.flush()
                    proc.expect(pexpect.EOF)
        finally:
            proc.close(force=True)
            (out / "qmp.json").write_text(json.dumps(events, indent=2) + "\n")
    require(proc.exitstatus == 0, "QEMU did not exit cleanly")
    return observations(case, (out / "boot.serial").read_text(), events)


def replay(inputs, scratch, out, case):
    private_parent(inputs)
    private_parent(scratch)
    out.mkdir(mode=0o700)  # Exclusive receipt directory per attempt.
    if case in PARTITIONS:
        name, sha = PARTITIONS[case]
        card, loader, control = inputs / name, inputs / "k-nopic" / LOADER, None
        pins = {card: sha, loader: PROFILES["k-nopic"]["files"][LOADER]["sha256"]}
        config = "config@cv1835_miner_emmc"
    else:
        source, trust = CROSSES.get(case, ("j-nopic", "j-nopic") if case == "altered-payload" else (case, case))
        card, loader, control = inputs / source / CARD, inputs / trust / LOADER, inputs / trust / CONTROL
        pins = {card: PROFILES[source]["files"][CARD]["sha256"], loader: PROFILES[trust]["files"][LOADER]["sha256"],
                control: PROFILES[trust]["files"][CONTROL]["sha256"]}
        config = PROFILES[source]["configuration"]
    before = {str(path): digest(path) for path in pins}
    require(before == {str(path): value for path, value in pins.items()}, "input identity mismatch")
    receipt = {"case": case, "status": "failed", "before": before, "scope": "historical management model; S only on passing observations"}
    try:
        with tempfile.TemporaryDirectory(prefix="replay-", dir=scratch) as tmp:
            work = Path(tmp)
            if case == "altered-payload":
                fit = work / "sdboot.itb"
                get_fit(card, fit, PROFILES["j-nopic"])
                receipt["changed_dtb_byte_at_fit_offset"] = change_payload(fit, work, PROFILES["j-nopic"])
                copied = work / "altered.img"
                shutil.copyfile(card, copied)
                run(["mcopy", "-o", "-i", str(copied) + "@@1048576", fit, "::/sdboot.itb"], capture_output=True)
                card = copied
            run_card_sha = digest(card)
            receipt["observations"] = boot(card, loader, control, config, case, work, out)
            require(digest(card) == run_card_sha, "mounted card changed")
            receipt["mounted_card_sha256"] = run_card_sha
    finally:
        receipt["after"] = {str(path): digest(path) for path in pins}
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    require(receipt["after"] == before, "one or more allowlisted inputs changed")
    receipt["status"] = "passed"
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    prepare = actions.add_parser("stage")
    prepare.add_argument("--held", required=True, type=Path)
    prepare.add_argument("--inputs", required=True, type=Path)
    play = actions.add_parser("replay")
    for name in ("inputs", "scratch", "output"):
        play.add_argument("--" + name, required=True, type=Path)
    play.add_argument("--case", choices=CASES, required=True)
    opts = parser.parse_args()
    if opts.action == "stage":
        stage(opts.held.resolve(), opts.inputs.resolve())
    else:
        replay(opts.inputs.resolve(), opts.scratch.resolve(), opts.output.resolve(), opts.case)


if __name__ == "__main__":
    main()
