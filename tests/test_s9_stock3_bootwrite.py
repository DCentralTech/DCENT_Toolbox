# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""WP-39 behavioral controls for stock am1-s9 phase-1 boot-path write hardening.

Exercises the real generated STOCK_PHASE1 stage1.sh script and validator through
a dual-ABI ordinary-file NAND adapter that understands both base raw commands
(nandwrite/nanddump) and candidate bounded helper verbs (stock3-boot-check,
stock3-boot-program, stock3-boot-verify).
"""

from __future__ import annotations

import binascii
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace
from dcent_toolbox.core.stage1_builder import (
    InstallMethod,
    build_stage1,
    validate_stage1_safety,
)
from dcent_toolbox.core.uboot_env import (
    S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    S9_PARTITION_RECOVERY,
    build_uboot_env,
)


ROLE_TO_LABEL = {
    "fsbl": "boot-bin",
    "uboot": "u-boot-img",
    "fpga1": "system-bit-gz",
    "fpga2": "system-bit-gz-slot2",
    "env1": "env-primary",
    "env2": "env-redundant",
    "fit": "fit-itb",
}

PROGRAM_ORDER = ("fsbl", "uboot", "fpga1", "fpga2", "fit", "env1", "env2")


DUAL_ABI_ADAPTER = r'''
import binascii
import json
import os
import pathlib
import struct
import sys

ERASE = 0x20000
PAGE = 0x800
ROLES = {
    "fsbl":  ("mtd0", 0x000000, 0x080000, False, True),
    "uboot": ("mtd0", 0x080000, 0x280000, False, True),
    "fpga1": ("mtd0", 0x300000, 0x200000, False, False),
    "fpga2": ("mtd0", 0x500000, 0x200000, False, False),
    "env1":  ("mtd0", 0x700000, 0x020000, True,  True),
    "env2":  ("mtd0", 0x720000, 0x020000, True,  True),
    "fit":   ("mtd2", 0x000000, 0x1600000, False, True),
}
MTD_SIZES = {"mtd0": 0x2000000, "mtd2": 0x5000000}

root = pathlib.Path(os.environ["CASE"])
cfg = json.loads((root / "fault_config.json").read_text(encoding="utf-8"))
state_path = root / "nand_state.json"


def load_state():
    if state_path.exists():
        return json.loads(state_path.read_text(encoding="utf-8"))
    return {"erased": {}, "writes": {}}


def save_state(state):
    state_path.write_text(json.dumps(state), encoding="utf-8")


def record(event):
    with (root / "trace.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(event) + "\n")


def die(msg):
    sys.stderr.write(f"s9-nand-window: {msg}\n")
    sys.exit(1)


def validate_env_bytes(data):
    if len(data) != 0x20000:
        die("stock3 env payload must have exact 131072-byte extent")
    if data[4] == 0xFF:
        die("stock3 env record flag byte is invalid")
    stored = struct.unpack("<I", data[:4])[0]
    if (binascii.crc32(data[5:]) & 0xFFFFFFFF) != stored:
        die("carrier env copy CRC differs")
    end = data.find(b"\x00\x00", 5)
    if end < 0:
        die("carrier env copy lacks complete inventory terminator")
    if b"\n" in data[5:end] or b"\r" in data[5:end]:
        die("carrier env record contains inline LF/CR")


def check_device_and_blocks(role, mtd, start, required):
    if cfg.get("unreadable_geom"):
        die("stock3 boot MTD identity/geometry/lock differs")
    if cfg.get("ecc_unavailable"):
        die("stock3 boot ECC status unavailable")
    if cfg.get("unreadable_bbt"):
        die("stock3 unreadable bad-block map in fixed boot window")
    bad_blocks = set(cfg.get("bad_blocks", {}).get(mtd, []))
    if role in cfg.get("bad_roles", []):
        die(f"stock3 bad physical block in fixed boot window ({role})")
    for off in range(start, start + required, ERASE):
        if off in bad_blocks:
            die(f"stock3 bad physical block in fixed boot window at {mtd}+0x{off:x}")


def load_payload(path_str, limit, exact_env):
    p = pathlib.Path(path_str)
    st = p.stat()
    size = st.st_size
    if size <= 0:
        die("stock3 boot payload must be a non-empty regular file")
    if exact_env:
        if size != 0x20000:
            die("stock3 env payload must have exact 131072-byte extent")
    elif size > limit:
        die("stock3 boot payload exceeds fixed window limit")
    padded = ((size + PAGE - 1) // PAGE) * PAGE
    required = ((padded + ERASE - 1) // ERASE) * ERASE
    if padded > limit or required > limit:
        die("stock3 page-rounded boot payload exceeds fixed window limit")
    data = p.read_bytes()
    if exact_env:
        validate_env_bytes(data)
    padded_data = data + (b"\xff" * (padded - len(data)))
    return data, padded_data, required


def store_write(mtd, offset, data, padded_data):
    state = load_state()
    if not state["erased"].get(mtd):
        die(f"{mtd} is not erased before program")
    img = root / f"{mtd}_{offset:x}.bin"
    img.write_bytes(padded_data)
    state["writes"][f"{mtd}:{offset:x}"] = {
        "file": str(img),
        "raw_len": len(data),
        "padded_len": len(padded_data),
    }
    save_state(state)


def read_stored(mtd, offset, count):
    state = load_state()
    key = f"{mtd}:{offset:x}"
    if key not in state["writes"]:
        return b"\xff" * count
    meta = state["writes"][key]
    raw = pathlib.Path(meta["file"]).read_bytes()
    if len(raw) < count:
        raw = raw + b"\xff" * (count - len(raw))
    return raw[:count]


def check_fault(role, phase, strict):
    if cfg.get("fault_role") != role or cfg.get("fault_phase") != phase:
        return
    kind = cfg.get("fault_kind", "")
    if kind == "short_program" and phase == "program":
        die(f"bounded page write failed ({role})")
    if kind == "ecc_unavailable":
        die(f"stock3 ECC status unavailable ({role})")
    if kind == "ecc_failed_equal_bytes":
        die(f"uncorrectable ECC read on stock3 boot page ({role})")
    if kind == "ecc_corrected_equal_bytes" and strict:
        die(f"corrected ECC bitflip refused on fresh stock3 boot page ({role})")
    if kind == "byte_mismatch":
        die(f"stock3 boot readback differs ({role})")
    if kind == "non_ff_erased_tail":
        die(f"stock3 boot erased tail differs ({role})")


mode, *args = sys.argv[1:]
record({"mode": mode, "args": args})

if mode == "erase":
    dev = next(a for a in args if a.startswith("/dev/mtd"))
    mtd = dev.rsplit("/", 1)[1]
    assert mtd in MTD_SIZES, f"unexpected erase target {dev}"
    state = load_state()
    state["erased"][mtd] = True
    state["writes"] = {k: v for k, v in state["writes"].items() if not k.startswith(mtd + ":")}
    save_state(state)
    sys.exit(0)

if mode == "nandwrite":
    dev = next(a for a in args if a.startswith("/dev/mtd"))
    mtd = dev.rsplit("/", 1)[1]
    off = int(args[args.index("-s") + 1], 0) if "-s" in args else 0
    src = pathlib.Path(args[-1]).read_bytes()
    padded = src + b"\xff" * (((len(src) + PAGE - 1) // PAGE) * PAGE - len(src))
    store_write(mtd, off, src, padded)
    sys.exit(0)

if mode == "nanddump":
    dev = args[-1]
    mtd = dev.rsplit("/", 1)[1]
    off = int(args[args.index("-s") + 1], 0)
    count = int(args[args.index("-l") + 1], 0)
    out_path = pathlib.Path(args[args.index("-f") + 1])
    data = read_stored(mtd, off, count)
    # Raw nanddump only sees a byte difference if logical bytes actually differ.
    # For ecc_corrected_equal_bytes and ecc_failed_equal_bytes, logical bytes
    # still match (proving raw nanddump+SHA alone cannot catch ECC faults).
    for role, (rmtd, roff, _, _, _) in ROLES.items():
        if rmtd == mtd and roff == off:
            if (cfg.get("fault_role") == role
                    and cfg.get("fault_phase") == "verify"
                    and cfg.get("fault_kind") == "byte_mismatch"):
                data = bytes([data[0] ^ 1]) + data[1:]
    out_path.write_bytes(data)
    sys.exit(0)

if mode == "helper":
    cmd = args[0]
    if cmd == "check":
        role, path_str = args[1], args[2]
        assert role in ("fpga1", "fpga2")
        mtd, start, limit, exact_env, _ = ROLES[role]
        _, _, required = load_payload(path_str, limit, exact_env)
        check_device_and_blocks(role, mtd, start, required)
        print(f"state=checked\ngood_capacity={limit}\nbytes={pathlib.Path(path_str).stat().st_size}")
        sys.exit(0)

    if cmd == "write":
        role, path_str = args[1], args[2]
        assert role in ("fpga1", "fpga2")
        mtd, start, limit, exact_env, strict = ROLES[role]
        data, padded_data, required = load_payload(path_str, limit, exact_env)
        check_device_and_blocks(role, mtd, start, required)
        check_fault(role, "program", strict)
        store_write(mtd, start, data, padded_data)
        print(f"state=readback_verified\nwindow={role}\nbytes={len(data)}")
        sys.exit(0)

    if cmd == "stock3-boot-check":
        role, path_str = args[1], args[2]
        assert role in ("fsbl", "uboot", "fit", "env1", "env2")
        mtd, start, limit, exact_env, _ = ROLES[role]
        data, padded_data, required = load_payload(path_str, limit, exact_env)
        check_device_and_blocks(role, mtd, start, required)
        print(f"state=checked\nrole={role}\nmtd={mtd[3:]}\noffset=0x{start:x}\nbytes={len(data)}\npadded={len(padded_data)}")
        sys.exit(0)

    if cmd == "stock3-boot-program":
        role, path_str = args[1], args[2]
        assert role in ("fsbl", "uboot", "fit", "env1", "env2")
        mtd, start, limit, exact_env, strict = ROLES[role]
        data, padded_data, required = load_payload(path_str, limit, exact_env)
        check_device_and_blocks(role, mtd, start, required)
        check_fault(role, "program", strict)
        store_write(mtd, start, data, padded_data)
        print(f"state=programmed_verified\nrole={role}\nmtd={mtd[3:]}\noffset=0x{start:x}\nbytes={len(data)}\npadded={len(padded_data)}")
        sys.exit(0)

    if cmd == "stock3-boot-verify":
        role, path_str = args[1], args[2]
        assert role in ROLES
        mtd, start, limit, exact_env, strict = ROLES[role]
        data, padded_data, required = load_payload(path_str, limit, exact_env)
        check_device_and_blocks(role, mtd, start, required)
        check_fault(role, "verify", strict)
        observed = read_stored(mtd, start, len(padded_data))
        if observed != padded_data:
            die(f"stock3 boot readback differs ({role})")
        print(f"state=readback_verified\nrole={role}\nmtd={mtd[3:]}\noffset=0x{start:x}\nbytes={len(data)}\npadded={len(padded_data)}")
        sys.exit(0)

    die(f"unsupported helper command: {cmd}")

die(f"unsupported adapter mode: {mode}")
'''


def _valid_env_bytes() -> bytes:
    return build_uboot_env(
        {
            "firmware": "1",
            "ethaddr": "02:dc:00:00:00:09",
            "miner_model": "Antminer S9",
        },
        header_size=5,
        flags_byte=b"\x01",
    )


def _run_generated_phase1(
    tmp_path: Path,
    *,
    overrides: dict[str, bytes] | None = None,
    sparse_sizes: dict[str, int] | None = None,
    fault_config: dict | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict], dict[str, str]]:
    staging = tmp_path / "staging"
    staging.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        "boot.bin": b"FSBL-FIXTURE-" + b"\x55" * 4096,
        "u-boot.img": b"UBOOT-FIXTURE-" + b"\xaa" * 8192,
        "system.bit.gz": gzip.compress(b"FPGA-BITSTREAM-FIXTURE" * 64, mtime=0),
        "fit.itb": b"FIT-RECOVERY-FIXTURE-" + b"\x33" * 8192,
        "uboot_env.bin": _valid_env_bytes(),
    }
    if overrides:
        files.update(overrides)

    boot_hashes: dict[str, str] = {}
    for name, data in files.items():
        path = staging / name
        if sparse_sizes and name in sparse_sizes:
            with path.open("wb") as fh:
                fh.truncate(sparse_sizes[name])
            # Hash computed only when not a huge sparse file; omit from sha map if sparse.
        else:
            path.write_bytes(data)
            boot_hashes[name] = hashlib.sha256(data).hexdigest()

    (tmp_path / "adapter.py").write_text(DUAL_ABI_ADAPTER, encoding="utf-8")
    (tmp_path / "fault_config.json").write_text(
        json.dumps(fault_config or {}), encoding="utf-8"
    )

    helper = staging / "s9-nand-window"
    helper.write_text(
        '#!/bin/sh\nexec "$PYTHON" "$CASE/adapter.py" helper "$@"\n',
        encoding="utf-8",
    )
    helper.chmod(0o755)

    # Generate the REAL production STOCK_PHASE1 stage1.sh script.
    script = build_stage1(
        method=InstallMethod.STOCK_PHASE1,
        rootfs_sha256="",
        env_sha256=boot_hashes.get("uboot_env.bin"),
        has_uboot_env=True,
        boot_sha256s=boot_hashes if not sparse_sizes else None,
        board_family="am1",
    )
    assert validate_stage1_safety(script, method=InstallMethod.STOCK_PHASE1) == []

    # Redirect only staging/temp paths and stub non-NAND system utilities so the
    # exact generated script body runs safely on any host without touching /dev.
    script = script.replace('STAGING="/data/dcent_install"', f'STAGING="{staging}"')
    script = script.replace(
        "/tmp/dcent_stock_phase1_readback_",
        str(tmp_path / "readback_"),
    )
    prelude = r'''
pidof() { return 1; }
sleep() { :; }
sync() { :; }
devmem() { :; }
flash_erase() { "$PYTHON" "$CASE/adapter.py" erase "$@"; }
nandwrite() { "$PYTHON" "$CASE/adapter.py" nandwrite "$@"; }
nanddump() { "$PYTHON" "$CASE/adapter.py" nanddump "$@"; }
'''
    lines = script.splitlines()
    injected = lines[0] + "\n" + prelude + "\n".join(lines[1:]) + "\n"
    script_path = tmp_path / "stage1.sh"
    script_path.write_text(injected, encoding="utf-8")
    script_path.chmod(0o755)

    proc = subprocess.run(
        ["sh", str(script_path)],
        env=os.environ | {"CASE": str(tmp_path), "PYTHON": sys.executable},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    trace_file = tmp_path / "trace.jsonl"
    trace = (
        [json.loads(line) for line in trace_file.read_text(encoding="utf-8").splitlines()]
        if trace_file.exists()
        else []
    )
    return proc, trace, boot_hashes


def _has_any_erase_or_program(trace: list[dict]) -> bool:
    for entry in trace:
        if entry["mode"] in ("erase", "nandwrite"):
            return True
        if entry["mode"] == "helper" and entry["args"] and entry["args"][0] in (
            "write",
            "stock3-boot-program",
        ):
            return True
    return False


def _programmed_roles(trace: list[dict]) -> list[str]:
    roles: list[str] = []
    for entry in trace:
        if entry["mode"] == "helper" and len(entry["args"]) >= 2:
            if entry["args"][0] in ("write", "stock3-boot-program"):
                roles.append(entry["args"][1])
    return roles


def test_clean_stock_phase1_control_verifies_all_seven_regions(tmp_path):
    proc, trace, hashes = _run_generated_phase1(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "DCENT_STAGE:complete" in proc.stdout
    for role, label in ROLE_TO_LABEL.items():
        assert f"DCENT_STOCK_PHASE1_READBACK_OK label={label} " in proc.stdout, role
    assert _programmed_roles(trace) == list(PROGRAM_ORDER)
    # Every preflight check occurred strictly before the first erase.
    first_erase_idx = next(i for i, e in enumerate(trace) if e["mode"] == "erase")
    check_indices = [
        i
        for i, e in enumerate(trace)
        if e["mode"] == "helper" and e["args"] and e["args"][0] in ("check", "stock3-boot-check")
    ]
    assert len(check_indices) == 7
    assert all(i < first_erase_idx for i in check_indices)
    # All seven regions verified via strict helper readback after final env write.
    verify_roles = [
        e["args"][1]
        for e in trace
        if e["mode"] == "helper" and e["args"] and e["args"][0] == "stock3-boot-verify"
    ]
    assert set(verify_roles) == set(ROLE_TO_LABEL.keys())
    assert hashes["boot.bin"] in proc.stdout


@pytest.mark.parametrize(
    ("case_id", "overrides", "sparse_sizes", "fault_config"),
    [
        ("bad_block_fsbl", None, None, {"bad_blocks": {"mtd0": [0x000000]}}),
        ("bad_block_uboot", None, None, {"bad_blocks": {"mtd0": [0x080000]}}),
        ("bad_block_env1", None, None, {"bad_blocks": {"mtd0": [0x700000]}}),
        ("bad_block_env2", None, None, {"bad_blocks": {"mtd0": [0x720000]}}),
        ("bad_block_fit", None, None, {"bad_blocks": {"mtd2": [0x000000]}}),
        ("unreadable_bbt", None, None, {"unreadable_bbt": True}),
        ("unreadable_geom", None, None, {"unreadable_geom": True}),
        ("ecc_unavailable", None, None, {"ecc_unavailable": True}),
        ("fsbl_exceeds_512k", None, {"boot.bin": 0x80000 + 1}, None),
        ("uboot_reaches_fpga1", None, {"u-boot.img": 0x280000 + 1}, None),
        ("fit_exceeds_window", None, {"fit.itb": 0x1600000 + 1}, None),
        ("env_crosses_eraseblock", {"uboot_env.bin": _valid_env_bytes() + b"\x00"}, None, None),
        ("env_corrupt_crc", {"uboot_env.bin": bytes([_valid_env_bytes()[0] ^ 1]) + _valid_env_bytes()[1:]}, None, None),
        (
            "env_unterminated",
            {
                "uboot_env.bin": (
                    lambda body: binascii.crc32(body).to_bytes(4, "little") + b"\x01" + body
                )(b"A" * (0x20000 - 5))
            },
            None,
            None,
        ),
        (
            "env_inline_lf",
            {
                "uboot_env.bin": (
                    lambda body: binascii.crc32(body).to_bytes(4, "little") + b"\x01" + body
                )((b"firmware=1\nshadow=2\x00\x00").ljust(0x20000 - 5, b"\xff"))
            },
            None,
            None,
        ),
    ],
)
def test_invalid_fixed_window_refuses_before_first_erase(
    tmp_path, case_id, overrides, sparse_sizes, fault_config
):
    proc, trace, _ = _run_generated_phase1(
        tmp_path,
        overrides=overrides,
        sparse_sizes=sparse_sizes,
        fault_config=fault_config,
    )
    assert proc.returncode != 0, f"{case_id} unexpectedly succeeded: {proc.stdout}"
    assert not _has_any_erase_or_program(trace), (
        f"{case_id} reached erase/program before failing: {trace}"
    )
    assert "DCENT_STAGE:complete" not in proc.stdout
    assert "DCENT_ERROR:" in proc.stdout


@pytest.mark.parametrize("role", ["fsbl", "uboot", "fit", "env1", "env2"])
@pytest.mark.parametrize(
    ("phase", "fault_kind"),
    [
        ("verify", "ecc_corrected_equal_bytes"),
        ("verify", "ecc_failed_equal_bytes"),
        ("verify", "ecc_unavailable"),
        ("verify", "byte_mismatch"),
        ("verify", "non_ff_erased_tail"),
        ("program", "short_program"),
        ("program", "ecc_corrected_equal_bytes"),
        ("program", "ecc_failed_equal_bytes"),
    ],
)
def test_boot_readback_fault_prevents_completion(tmp_path, role, phase, fault_kind):
    proc, trace, _ = _run_generated_phase1(
        tmp_path,
        fault_config={
            "fault_role": role,
            "fault_phase": phase,
            "fault_kind": fault_kind,
        },
    )
    label = ROLE_TO_LABEL[role]
    assert proc.returncode != 0, (
        f"fault ({role}, {phase}, {fault_kind}) unexpectedly completed: {proc.stdout}"
    )
    assert "DCENT_STAGE:complete" not in proc.stdout
    assert "ready for reboot" not in proc.stdout
    assert f"DCENT_STOCK_PHASE1_READBACK_OK label={label} " not in proc.stdout
    assert "DCENT_ERROR:" in proc.stdout

    if phase == "program":
        programmed = _programmed_roles(trace)
        # No role AFTER the failing role may be programmed (in particular, env1/env2
        # must never run after a failed fsbl/uboot/fit program).
        role_pos = PROGRAM_ORDER.index(role)
        forbidden_later = set(PROGRAM_ORDER[role_pos + 1 :])
        assert not (forbidden_later & set(programmed)), (
            f"later writes {forbidden_later & set(programmed)} ran after {role} program fault"
        )


def _carrier_phase2_script() -> str:
    return build_stage1(
        method=InstallMethod.STOCK_PHASE2,
        rootfs_sha256="a" * 64,
        kernel_sha256="b" * 64,
        env_sha256="c" * 64,
        install_intent_sha256="d" * 64,
        has_kernel=True,
        has_uboot_env=True,
        has_install_intent=True,
        board_family="am1",
        env_source={"fixture": "original"},
        env_updates={
            "dcent_s9_first_install_recovery": S9_PARTITION_RECOVERY,
            "dcent_s9_recovery_fit_expected_sha256": S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
        },
        nand_tool_sha256="e" * 64,
        carrier_workspace=CarrierWorkspace(
            "a" * 32,
            13,
            100,
            101,
            102,
            103,
            "01234567-89ab-cdef-0123-456789abcdef",
        ),
    )


def _non_phase1_script(method: InstallMethod) -> str:
    if method == InstallMethod.STOCK_PHASE2:
        return _carrier_phase2_script()
    return build_stage1(
        method=method,
        rootfs_sha256="a" * 64,
        kernel_sha256="b" * 64,
        env_sha256="c" * 64,
        has_kernel=True,
        has_uboot_env=(method != InstallMethod.UBI_CREATE_INACTIVE),
        board_family="am1",
    )


@pytest.mark.parametrize(
    "method",
    [
        InstallMethod.UBI_REPLACE,
        InstallMethod.UBI_CREATE,
        InstallMethod.UBI_CREATE_INACTIVE,
        InstallMethod.SYSUPGRADE,
        InstallMethod.STOCK_PHASE2,
    ],
)
@pytest.mark.parametrize(
    "injected",
    [
        '"$S9_NAND_TOOL" stock3-boot-program fsbl "$STAGING/boot.bin"',
        '"$S9_NAND_TOOL" stock3-boot-program env1 "$STAGING/uboot_env.bin"',
        '"$S9_NAND_TOOL" stock3-boot-program fit "$STAGING/fit.itb"',
        '"$S9_NAND_TOOL" write fpga1 "$STAGING/system.bit.gz"',
    ],
)
def test_validator_rejects_stock3_boot_program_on_other_methods(method, injected):
    clean = _non_phase1_script(method)
    assert validate_stage1_safety(clean, method=method) == []

    tampered = clean + "\n" + injected + "\n"
    violations = validate_stage1_safety(tampered, method=method)
    assert violations, f"validator missed {injected!r} on {method.value}"
    assert any("STOCK_PHASE1" in v and "FORBIDDEN" in v for v in violations), violations


def test_validator_rejects_misordered_stock3_boot_program_in_phase1():
    clean = build_stage1(
        method=InstallMethod.STOCK_PHASE1,
        rootfs_sha256="",
        env_sha256="e" * 64,
        has_uboot_env=True,
        board_family="am1",
    )
    assert validate_stage1_safety(clean, method=InstallMethod.STOCK_PHASE1) == []

    # 1. Boot program appended after final readback / complete.
    after_complete = clean + '\n"$S9_NAND_TOOL" stock3-boot-program fsbl "$STAGING/boot.bin"\n'
    v1 = validate_stage1_safety(after_complete, method=InstallMethod.STOCK_PHASE1)
    assert any("verify_boot_chain_readback" in v or "env write" in v for v in v1), v1

    # 2. Non-env boot write placed after env1 write.
    after_env = clean.replace(
        '"$S9_NAND_TOOL" stock3-boot-program env2 "$STAGING/uboot_env.bin"',
        '"$S9_NAND_TOOL" stock3-boot-program uboot "$STAGING/u-boot.img"\n'
        '"$S9_NAND_TOOL" stock3-boot-program env2 "$STAGING/uboot_env.bin"',
    )
    v2 = validate_stage1_safety(after_env, method=InstallMethod.STOCK_PHASE1)
    assert any("env writes must be LAST" in v for v in v2), v2

    # 3. Boot program placed before mtd0 erase.
    before_erase = clean.replace(
        "flash_erase /dev/mtd0 0 0",
        '"$S9_NAND_TOOL" stock3-boot-program fsbl "$STAGING/boot.bin"\nflash_erase /dev/mtd0 0 0',
    )
    v3 = validate_stage1_safety(before_erase, method=InstallMethod.STOCK_PHASE1)
    assert any("BEFORE mtd0 erase" in v for v in v3), v3

    # 4. FIT program placed before mtd2 erase.
    fit_before_erase = clean.replace(
        "flash_erase /dev/mtd2 0 0",
        '"$S9_NAND_TOOL" stock3-boot-program fit "$STAGING/fit.itb"\nflash_erase /dev/mtd2 0 0',
    )
    v4 = validate_stage1_safety(fit_before_erase, method=InstallMethod.STOCK_PHASE1)
    assert any("BEFORE mtd2 erase" in v for v in v4), v4

    # 5. Unrecognized role rejected.
    unknown_role = clean.replace(
        '"$S9_NAND_TOOL" stock3-boot-program fit "$STAGING/fit.itb"',
        '"$S9_NAND_TOOL" stock3-boot-program rootfs "$STAGING/fit.itb"',
    )
    v5 = validate_stage1_safety(unknown_role, method=InstallMethod.STOCK_PHASE1)
    assert any("unrecognized stock3-boot-program role" in v for v in v5), v5


def test_c_source_preserves_capabilities_bounds_and_strict_ecc_contract():
    c_path = (
        Path(__file__).resolve().parents[1]
        / "src/dcent_toolbox/_s9_install/s9_nand_window.c"
    )
    src = c_path.read_text(encoding="utf-8")
    # stock95 capsule builder checks exact --capabilities stdout byte-for-byte.
    assert 'puts("stock3-check-write-v1\\nstock95-read-verify-inactive-install-v1");' in src
    # Fixed stock3 regions and strict limits.
    for row in (
        '{"fsbl",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x000000U, 0x080000U, 0}',
        '{"uboot", 0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x080000U, 0x280000U, 0}',
        '{"env1",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x700000U, 0x020000U, 1}',
        '{"env2",  0U, 0x2000000U, "BOOT.bin-env-dts-kernel", 0x720000U, 0x020000U, 1}',
        '{"fit",   2U, 0x5000000U, "upgrade-rootfs",          0x000000U, 0x1600000U, 0}',
    ):
        assert row in src
    # mtd1 is never writable in stock3 boot table.
    table_block = src.split("stock3_boot_regions[]={", 1)[1].split("};", 1)[0]
    assert "1U," not in table_block
    assert "angstram-rootfs" not in table_block
    # Strict per-read ECC delta check refuses both failed and corrected deltas.
    strict_fn = src.split("static void page_read_strict", 1)[1].split("}", 1)[0]
    assert "ECCGETSTATS" in strict_fn
    assert "after.failed!=before.failed" in strict_fn
    assert "after.corrected!=before.corrected" in strict_fn
    # Legacy page_read keeps established FPGA/stock95 behavior.
    legacy_fn = src.split("static void page_read(", 1)[1].split("}", 1)[0]
    assert "before.failed!=after.failed" in legacy_fn
    assert "corrected" not in legacy_fn
    # Basic brace/paren balance sanity check.
    assert src.count("{") == src.count("}")
    assert src.count("(") == src.count(")")


def _load_fault_driver():
    import importlib.util

    driver_path = (
        Path(__file__).resolve().parents[2]
        / "dcentos/scripts/s9_stock3_bootwrite_faults.py"
    )
    spec = importlib.util.spec_from_file_location("s9_stock3_bootwrite_faults", driver_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fault_driver_bit_selection_and_outcome_evaluation():
    drv = _load_fault_driver()
    page = b"\x00\x05" + b"\xff" * (drv.PAGE - 2)
    flips1 = drv.select_bits_to_clear(page, 1)
    assert len(flips1) == 1
    m1 = drv.apply_bit_clears(page, flips1)
    assert m1 != page and (m1[flips1[0][0]] & flips1[0][1]) == 0

    flips2 = drv.select_bits_to_clear(page, 2)
    assert len(flips2) == 2 and flips2[0] != flips2[1]
    m2 = drv.apply_bit_clears(page, flips2)
    assert m2 != page

    # build_faulted_stage1 injects strictly before verify_boot_chain_readback.
    clean_script = build_stage1(
        method=InstallMethod.STOCK_PHASE1,
        rootfs_sha256="",
        env_sha256="e" * 64,
        has_uboot_env=True,
        board_family="am1",
    )
    faulted = drv.build_faulted_stage1(clean_script, "echo INJECT_HERE")
    assert faulted.index("echo INJECT_HERE") < faulted.index('stage "verify_boot_chain_readback"')

    # Correctable refusal accepted ONLY when observed, bytes matched, and stage1 refused.
    receipt = {
        "observed": True,
        "logical_bytes_matched": True,
        "ecc_before": {"corrected": 0, "failed": 0},
        "ecc_after": {"corrected": 1, "failed": 0},
    }
    res = drv.evaluate_case_outcome(
        mode="correctable",
        role="fsbl",
        returncode=1,
        log_text="DCENT_ERROR:boot-bin readback mismatch or ECC fault\n",
        injection_receipt=receipt,
    )
    assert res["status"] == "refused_as_expected"

    # Base-like false-green (exit 0 / complete) MUST raise.
    with pytest.raises(RuntimeError, match="unexpectedly succeeded"):
        drv.evaluate_case_outcome(
            mode="correctable",
            role="fsbl",
            returncode=0,
            log_text="DCENT_STAGE:complete\n",
            injection_receipt=receipt,
        )

    # Unobserved fault MUST raise (separates setup failure from refusal).
    with pytest.raises(RuntimeError, match="not independently observed"):
        drv.evaluate_case_outcome(
            mode="correctable",
            role="fsbl",
            returncode=1,
            log_text="DCENT_ERROR:fail\n",
            injection_receipt={**receipt, "observed": False},
        )


def test_virtme_runner_s9_bootwrite_mode_validates_sentinels(tmp_path):
    runner = (
        Path(__file__).resolve().parents[2]
        / "dcentos/scripts/sysupgrade_offline_virtme_nandsim_runner.sh"
    )
    kernel = tmp_path / "vmlinuz"
    kernel.write_bytes(b"fixture-kernel")
    s9_pkg = tmp_path / "s9.tar"
    s9_pkg.write_bytes(b"fixture-s9")
    bos_pkg = tmp_path / "braiins.tar.gz"
    bos_pkg.write_bytes(b"fixture-bos")

    stub = tmp_path / "vng"
    sentinels = [
        "OFFLINE_NANDSIM_GUEST_ROOT_OK backing=tmpfs host_transport=read-only network=none",
        "OFFLINE_NANDSIM_ENTROPY_HELPER_READY",
        "OFFLINE_FIRST_INSTALL_BOOTWRITE_CLEAN_OK target=am1-s9 role=all",
        "OFFLINE_FIRST_INSTALL_BOOTWRITE_BITFLIP_REFUSED_OK target=am1-s9 mode=correctable role=fsbl label=boot-bin",
        "OFFLINE_FIRST_INSTALL_BOOTWRITE_BITFLIP_REFUSED_OK target=am1-s9 mode=uncorrectable role=env1 label=env-primary",
        "OFFLINE_FIRST_INSTALL_PROOF_OK target=am1-s9 route=stock-am1-s9-stock3_bootwrite",
    ]
    stub.write_text(
        "#!/bin/sh\n" + "".join(f"printf '%s\\n' '{line}'\n" for line in sentinels) + "exit 0\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = os.environ | {"PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", "")}

    ok = subprocess.run(
        [
            "bash",
            str(runner),
            "--s9-bootwrite",
            "--target",
            "am1-s9",
            "--require-nandsim",
            "--kernel",
            str(kernel),
            "--s9-package",
            str(s9_pkg),
            "--braiins-package",
            str(bos_pkg),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "stock3 clean control" in ok.stdout
    assert "stock3 observed bitflip refused" in ok.stdout
    assert ok.stdout.rstrip().endswith("PASS")

    # Missing bitflip refusal sentinel MUST fail closed even on guest exit 0.
    stub.write_text(
        "#!/bin/sh\n"
        + "".join(f"printf '%s\\n' '{line}'\n" for line in sentinels[:3])
        + "exit 0\n",
        encoding="utf-8",
    )
    bad = subprocess.run(
        [
            "bash",
            str(runner),
            "--s9-bootwrite",
            "--target",
            "am1-s9",
            "--require-nandsim",
            "--kernel",
            str(kernel),
            "--s9-package",
            str(s9_pkg),
            "--braiins-package",
            str(bos_pkg),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "without required evidence" in bad.stderr
    assert "stock3 observed bitflip refused" not in bad.stdout

    # Missing donor package MUST fail closed before launching guest.
    missing = subprocess.run(
        [
            "bash",
            str(runner),
            "--s9-bootwrite",
            "--target",
            "am1-s9",
            "--require-nandsim",
            "--kernel",
            str(kernel),
            "--s9-package",
            str(s9_pkg),
            "--braiins-package",
            str(tmp_path / "nonexistent.tar.gz"),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode != 0
    assert "BraiinsOS donor package not found" in missing.stderr
