"""Execute recovery admission and migration against forged/incomplete boot envs.

All mutation is confined to ordinary files in tmp_path. The production shell
regions run unchanged; fw_* tools are explicit stateful test doubles, so this
proves control-flow and readback admission, not physical NAND behavior.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core import uboot_env as u

ROOT = Path(__file__).resolve().parents[3]
SYSUPGRADE = ROOT / "projects/dcentos/br2_external_dcentos/board/zynq/rootfs-overlay/usr/sbin/sysupgrade"


def snapshot(env: dict[str, str]) -> str:
    return "\n".join(f"{key}={value}" for key, value in env.items())


def canonical_minimal() -> dict[str, str]:
    return {
        "bootcmd": "run nand_boot",
        "nand_boot": u.MINIMAL_NAND_BOOT,
        "auto_recovery": u.AUTO_RECOVERY_SCRIPT,
        "firmware_select": u.FIRMWARE_SELECT_SCRIPT,
        "firmware": "1",
        "bootargs": u.LEGACY_MINIMAL_BOOTARGS + " panic=5",
        "mtdparts": u.BRAIINS_MTDPARTS,
        "mtdids": "nand0=pl35x-nand",
        "dcent_s9_first_install_recovery": u.S9_FIRST_INSTALL_RECOVERY,
    }


FORGERIES = [
    {"auto_recovery": "echo x${upgrade_stage} = x0 x${upgrade_stage} = x1"},
    {"nand_boot": "bootm 0x3000000; run auto_recovery"},
    {"nand_boot": "echo run auto_recovery; bootm 0x3000000"},
    {"nand_boot": "if test 0 = 1; then run auto_recovery; fi; bootm 0x3000000"},
    {"bootcmd": "bootm 0x3000000"},
    {"bootcmd": "run nandboot", "nandboot": "bootm 0x3000000"},
    {"firmware_select": "setenv firmware_name firmware1"},
    {"firmware_select": ""},
    {"mtdparts": "mtdparts=pl35x-nand:8m(only_one_slot)"},
    {"mtdids": "nand0=foreign-device"},
]


def installed_classifier() -> str:
    source = SYSUPGRADE.read_text()
    start = source.index("# BEGIN stock_ladder_shell")
    return source[source.index("\n", start) + 1 : source.index("# END stock_ladder_shell", start)]


def classify(raw: str, command: str | None = None) -> str:
    result = subprocess.run(
        ["sh", "-c", (command or installed_classifier()) + '\n_dcent_ladder_classify "$SNAPSHOT"\nprintf "%s:%s\\n" "$_LC_NAND_OK" "$_LC_SCRIPT_OK"'],
        env=os.environ | {"SNAPSHOT": raw}, capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


@pytest.mark.parametrize("changes", FORGERIES)
def test_forged_recovery_scripts_do_not_gain_admission(changes):
    env = canonical_minimal() | changes
    assert not u.env_has_stock_ladder(env)
    assert classify(snapshot(env)) != "1:1"
    # A known operative boot script with damaged helper bytes is repaired;
    # unknown/unreachable scripts themselves are never made authoritative.
    try:
        repaired = u.migrate_env_ladder(env)
    except ValueError:
        return
    assert u.env_has_stock_ladder(repaired)


@pytest.mark.parametrize("boot_key,boot", [
    ("nand_boot", u.MINIMAL_NAND_BOOT),
    ("nandboot", u.AM2_VENDOR_NANDBOOT_RECEIPT),
    ("nandboot", u.S9_VENDOR_NANDBOOT_RECEIPT),
])
def test_exact_proven_boot_chains_remain_admitted(boot_key, boot):
    env = canonical_minimal() | {"bootcmd": f"run {boot_key}", boot_key: boot}
    assert u.env_has_stock_ladder(env)
    assert classify(snapshot(env)) == "1:1"


@pytest.mark.parametrize("boot", [u.S9_VENDOR_NANDBOOT_RECEIPT, u.AM2_VENDOR_NANDBOOT_RECEIPT])
@pytest.mark.parametrize("flag,helper", [
    ("sd_boot", "sdboot"), ("recovery", "nandboot_recovery"), ("factory_reset", "uenv_reset"),
])
def test_actual_vendor_pre_ladder_handoffs_are_refused_by_all_admissions(tmp_path, boot, flag, helper):
    env = canonical_minimal() | {
        "bootcmd": "run nandboot", "nandboot": boot, "upgrade_stage": "0", "first_boot": "yes",
        flag: "yes", helper: "bootm 0x3000000",
    }
    # Explicit hush adapter: env deletion preserves the recovery local; bootm
    # models a successful nonreturning handoff. No U-Boot binary is claimed.
    executed = subprocess.run(["bash", "-c", r'''
env() { printf 'ENV_DELETE:%s\n' "$2"; }
setenv() { local k=$1; shift; export "$k=$*"; }
saveenv() { printf 'SAVE_STAGE:%s\n' "${upgrade_stage-}"; }
run() { local v; eval 'v=${'"$1"'-}'; eval "$v"; }
bootm() { printf 'HANDOFF_STAGE:%s\n' "${upgrade_stage-}"; exit 0; }
run nandboot
'''], env=os.environ | env, capture_output=True, text=True, check=True)
    assert "HANDOFF_STAGE:0" in executed.stdout
    assert "SAVE_STAGE:1" not in executed.stdout
    if flag == "recovery":
        assert "ENV_DELETE:recovery\n" in executed.stdout
        assert "SAVE_STAGE:0\n" in executed.stdout
    assert not u.env_has_stock_ladder(env)
    assert classify(snapshot(env)) != "1:1"
    with pytest.raises(ValueError, match="pre-ladder boot bypass"):
        u.migrate_env_ladder(env)
    fw = tmp_path / "fw_printenv"
    fw.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
    fw.chmod(0o755)
    probe = subprocess.run(["sh", "-c", u.stock_ladder_probe_command()],
        env=os.environ | {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "SNAPSHOT": snapshot(env)},
        capture_output=True, text=True, check=True)
    assert ota._parse_ladder_posture(probe.stdout) == ota.LADDER_POSTURE_LADDERLESS


@pytest.mark.parametrize("flag", ["sd_boot", "recovery", "factory_reset"])
def test_dormant_stock_flags_do_not_deny_minimal_or_inactive_vendor_path(tmp_path, flag):
    for boot_key, boot, value in (("nand_boot", u.MINIMAL_NAND_BOOT, "yes"),
                                 ("nandboot", u.S9_VENDOR_NANDBOOT_RECEIPT, "no"),
                                 ("nandboot", u.S9_VENDOR_NANDBOOT_RECEIPT, "YES")):
        env = canonical_minimal() | {"bootcmd": f"run {boot_key}", boot_key: boot, flag: value}
        assert u.env_has_stock_ladder(env)
        assert classify(snapshot(env)) == "1:1"
        assert u.env_has_stock_ladder(u.migrate_env_ladder(env))


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("flag", ["sd_boot", "recovery", "factory_reset"])
def test_vendor_bypass_refuses_before_any_payload_write(tmp_path, legacy, flag):
    env = canonical_minimal() | {
        "bootcmd": "run nandboot", "first_boot": "no", flag: "yes",
        "nandboot": u.LEGACY_S9_VENDOR_NANDBOOT if legacy else u.S9_VENDOR_NANDBOOT_RECEIPT,
    }
    source = SYSUPGRADE.read_text()
    start = source.index("# BEGIN prewrite boot-trial admission")
    end = source.index("# END prewrite boot-trial admission", start)
    for name in ("fw_printenv", "fw_setenv"):
        binary = tmp_path / name
        binary.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
        binary.chmod(0o755)
    result = subprocess.run(["sh", "-c", installed_classifier() + source[start:end] + '\nprintf "PAYLOAD_WRITE\\n"'],
        env=os.environ | {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
                          "SNAPSHOT": snapshot(env), "CURRENT_FW": "1", "FW_ENV_CONFIG": "unused"},
        capture_output=True, text=True, check=False)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "pre-ladder boot bypass" in result.stdout
    assert "PAYLOAD_WRITE" not in result.stdout
    assert source.index("# END stock_ladder_shell") < start


@pytest.mark.parametrize("cmd", ["run $modeboot", "run ${modeboot}"])
def test_stock_dynamic_boot_mode_requires_nand_route(cmd):
    env = canonical_minimal() | {"bootcmd": cmd, "nandboot": u.S9_VENDOR_NANDBOOT_RECEIPT}
    for mode in (None, "nandboot", "sdboot", ""):
        case = dict(env)
        if mode is not None:
            case["modeboot"] = mode
        expected = mode in (None, "nandboot")
        assert u.env_has_stock_ladder(case) == expected
        assert (classify(snapshot(case)) == "1:1") == expected


def test_duplicate_script_or_dispatch_is_ambiguous():
    raw = snapshot(canonical_minimal())
    for duplicate in ("bootcmd=run nand_boot", "auto_recovery=" + u.AUTO_RECOVERY_SCRIPT, "unrelated=x\nunrelated=y"):
        assert classify(raw + "\n" + duplicate) != "1:1"


def test_relocated_recovery_stays_admitted_and_is_never_migrated_back(tmp_path):
    env = canonical_minimal() | {"dcent_s9_first_install_recovery": u.S9_PARTITION_RECOVERY,
                                 "dcent_s9_recovery_location": "recovery-v1"}
    assert u.S9_PARTITION_RECOVERY == u.S9_FIRST_INSTALL_RECOVERY.replace("0xb000000", "recovery")
    assert u.env_has_stock_ladder(env)
    assert classify(snapshot(env)) == "1:1"
    assert u.migrate_env_ladder(env) == env
    fw = tmp_path / "fw_printenv"
    fw.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
    fw.chmod(0o755)
    probe = subprocess.run(["sh", "-c", u.stock_ladder_probe_command()],
        env=os.environ | {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "SNAPSHOT": snapshot(env)},
        capture_output=True, text=True, check=True)
    assert ota._parse_ladder_posture(probe.stdout) == ota.LADDER_POSTURE_PRESENT
    for forged in (u.S9_PARTITION_RECOVERY.replace("recovery 0x", "firmware1 0x"),
                   u.S9_PARTITION_RECOVERY.replace("0x59db04", "0x800000")):
        changed = env | {"dcent_s9_first_install_recovery": forged}
        assert not u.env_has_stock_ladder(changed)
        assert classify(snapshot(changed)) != "1:1"


def test_fixed_offset_transition_is_not_a_protected_ota_route():
    env, _ = u.parse_uboot_env(u.build_stock_transition_env("00:11:22:33:44:55"))
    assert not u.env_has_stock_ladder(env)
    assert classify(snapshot(env)) != "1:1"
    # Execute the authored boot script with fake load/handoff operations.
    # Both selectors still read the same fixed kernel window. A real selector
    # revert therefore cannot provide an A/B image fallback on this form.
    runner = r'''
setenv() { key=$1; shift; export "$key=$*"; }
saveenv() { :; }
run() {
    case "$1" in
        firmware_select) eval "$SELECT" ;;
        auto_recovery) eval "$RECOVERY" ;;
        uenv_load|set_bootargs|load_fpga) : ;;
        *) exit 94 ;;
    esac
}
nand() { printf 'NAND:%s\n' "$*"; }
bootm() { :; }
eval "$BOOT"
'''
    reads = []
    for selector in ("1", "2"):
        result = subprocess.run(
            ["sh", "-c", runner],
            env=os.environ | {
                "BOOT": env["nandboot"], "SELECT": env["firmware_select"],
                "RECOVERY": env["auto_recovery"], "firmware": selector,
                "upgrade_stage": "0", "sd_boot": "no", "load_addr": "0x3000000",
                "kernel_off": env["kernel_off"], "kernel_size": env["kernel_size"],
            }, capture_output=True, text=True, check=True,
        )
        reads.append([line for line in result.stdout.splitlines() if line.startswith("NAND:")])
    assert reads[0] and reads[0] == reads[1]


def test_host_device_and_fleet_use_identical_executable_stock_law():
    assert installed_classifier() == u.stock_ladder_shell()
    assert u.stock_ladder_probe_command() == ota._UBOOT_LADDER_PROBE_CMD
    assert len(ota._UBOOT_LADDER_PROBE_CMD.encode("ascii")) < 2048


def test_fleet_probe_executes_the_same_refusal_cases(tmp_path):
    binary = tmp_path / "fw_printenv"
    binary.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
    binary.chmod(0o755)
    for changes in ({}, *FORGERIES):
        result = subprocess.run(
            ["sh", "-c", ota._UBOOT_LADDER_PROBE_CMD],
            env=os.environ | {"PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "SNAPSHOT": snapshot(canonical_minimal() | changes)},
            capture_output=True, text=True, check=True,
        )
        posture = ota._parse_ladder_posture(result.stdout)
        assert posture == (ota.LADDER_POSTURE_LADDERLESS if changes else ota.LADDER_POSTURE_PRESENT)


def test_compact_fleet_probe_missing_hash_tool_is_unknown(tmp_path):
    for name in ("awk", "sed", "cut"):
        binary = shutil.which(name)
        assert binary
        (tmp_path / name).symlink_to(binary)
    printenv = tmp_path / "fw_printenv"
    printenv.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
    printenv.chmod(0o755)
    result = subprocess.run(
        ["/bin/sh", "-c", ota._UBOOT_LADDER_PROBE_CMD],
        env=os.environ | {"PATH": str(tmp_path), "SNAPSHOT": snapshot(canonical_minimal())},
        capture_output=True, text=True, check=True,
    )
    assert ota._parse_ladder_posture(result.stdout) == ota.LADDER_POSTURE_UNKNOWN


def test_duplicate_posture_records_are_unknown():
    assert ota._parse_ladder_posture("DCENT_LADDER_POSTURE=ladder_present\nDCENT_LADDER_POSTURE=ladderless") == ota.LADDER_POSTURE_UNKNOWN


@pytest.mark.parametrize("extra,admitted", [
    ("", True),
    ("first_boot=no\n", True),
    ("upgrade_stage=0\n", False),
    ("upgrade_stage=1\n", False),
    ("upgrade_stage=\n", False),
    ("first_boot=yes\n", False),
    ("first_boot=unknown\n", False),
    ("first_boot=no\nfirst_boot=no\n", False),
    ("Warning: using default environment\n", False),
])
def test_pending_boot_trials_refuse_before_inactive_attachment(tmp_path, extra, admitted):
    source = SYSUPGRADE.read_text()
    start = source.index("# BEGIN prewrite boot-trial admission")
    end = source.index("# END prewrite boot-trial admission", start)
    attach = source.index('if ! dcent_ubi_attach_mtd "$INACTIVE_MTD"')
    assert end < attach
    printenv = tmp_path / "fw_printenv"
    printenv.write_text('#!/bin/sh\nprintf "%s\\n" "$SNAPSHOT"\n')
    printenv.chmod(0o755)
    setenv = tmp_path / "fw_setenv"
    setenv.write_text('#!/bin/sh\nexit 99\n')
    setenv.chmod(0o755)
    result = subprocess.run(
        ["sh", "-c", installed_classifier() + source[start:end] + '\nprintf "PREWRITE_ADMITTED\\n"'],
        env=os.environ | {
            "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
            "SNAPSHOT": snapshot(canonical_minimal()) + "\n" + extra,
            "CURRENT_FW": "1", "FW_ENV_CONFIG": str(tmp_path / "unused"),
        }, capture_output=True, text=True, check=False,
    )
    assert result.returncode == (0 if admitted else 1), result.stdout + result.stderr
    assert ("PREWRITE_ADMITTED" in result.stdout) == admitted


def test_fresh_install_arms_the_tuple_required_by_real_s99_commit():
    env, _ = u.parse_uboot_env(u.build_install_env(
        1, recovery_fit_size=u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    ))
    # Execute the unchanged production first_boot precondition, rather than
    # comparing only two independently written prose/constant assertions.
    s99 = (ROOT / "projects/dcentos/br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d/S99upgrade").read_text()
    start = s99.index('        if [ "$PRECHK_FIRST_BOOT" != yes ]; then')
    end = s99.index("\n        fi", start) + len("\n        fi")
    result = subprocess.run(
        ["sh", "-c", s99[start:end] + '\nprintf "ADMITTED\\n"'],
        env=os.environ | {"PRECHK_FIRST_BOOT": env.get("first_boot", ""), "UPGRADE_COMMIT_MARKER": "/dev/null"},
        capture_output=True, text=True, check=True,
    )
    assert env["upgrade_stage"] == "0"
    assert "ADMITTED" in result.stdout


@pytest.mark.parametrize("size,digest", [
    (None, None),
    (u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE - 1, u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256),
    (u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE, "0" * 64),
    (float(u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE), u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256),
])
def test_fresh_install_cannot_invent_recovery_artifact_authority(size, digest):
    with pytest.raises(ValueError, match="exact admitted phase-1 recovery FIT"):
        u.build_install_env(1, recovery_fit_size=size, recovery_fit_sha256=digest)


@pytest.mark.parametrize("transition", [False, True])
def test_fresh_environment_is_readable_by_real_redundant_env_tools(tmp_path, transition):
    tool = shutil.which("fw_printenv")
    if not tool:
        pytest.skip("libubootenv fw_printenv is not installed")
    blob = u.build_stock_transition_env("00:11:22:33:44:55") if transition else u.build_install_env(
        1, recovery_fit_size=u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=u.S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    )
    values, header = u.parse_uboot_env(blob)
    assert header == 5 and blob[4] == 1
    pair = tmp_path / "pair.bin"
    config = tmp_path / "fw_env.config"
    config.write_text(f"{pair} 0x0 0x20000 0x20000\n{pair} 0x20000 0x20000 0x20000\n")
    pair.write_bytes(blob + blob)
    actual = subprocess.run([tool, "-c", str(config)], capture_output=True, text=True, check=True)
    assert not actual.stderr
    observed = dict(line.split("=", 1) for line in actual.stdout.splitlines())
    assert observed == values
    # The prior producer's standard header really fails the exact redundant
    # tool/config ABI; this check would catch the pre-fix first-reboot defect.
    wrong = u.build_uboot_env(values, header_size=4)
    pair.write_bytes(wrong + wrong)
    rejected = subprocess.run([tool, "-c", str(config)], capture_output=True, text=True, check=False)
    assert rejected.returncode != 0 or "default" in rejected.stderr


def migration_probe(tmp_path: Path, *, mode: str = "ok", malformed=False, transition=False, flip=False, legacy_v1=False, missing_map=False):
    case = tmp_path / mode
    case.mkdir()
    env = canonical_minimal() | {"nand_boot": u.LEGACY_MINIMAL_NAND_BOOT, "bootargs": u.LEGACY_MINIMAL_BOOTARGS}
    if malformed:
        env["nand_boot"] = "echo run auto_recovery; bootm 0x3000000"
    if transition:
        env = {"bootcmd": "run nandboot", "nandboot": u.LEGACY_TRANSITION_NANDBOOT, "firmware": "1"}
    if flip:
        env = canonical_minimal()
    if legacy_v1:
        env["nand_boot"] = u.LEGACY_LADDER_MINIMAL_NAND_BOOT
    if missing_map:
        env.pop("mtdparts", None)
        env.pop("mtdids", None)
    state = case / "state"
    state.write_text(snapshot(env) + "\n")
    bin_dir = case / "bin"
    bin_dir.mkdir()
    printenv = bin_dir / "fw_printenv"
    printenv.write_text('#!/bin/sh\ncat "$STATE"\n')
    printenv.chmod(0o755)
    writer = bin_dir / "fw_setenv"
    writer.write_text(f'''#!{sys.executable}
import os, pathlib, sys
p=pathlib.Path(os.environ['STATE'])
env=dict(line.split('=', 1) for line in p.read_text().splitlines())
mode=os.environ['MODE']
with open(os.environ['STORES'], 'a') as out: out.write('store\\n')
if mode in ('failed-untouched', 'flip-failed-untouched'): sys.exit(1)
if mode == 'failed-bootargs-drift':
    env['bootargs']='unbootable-root-drift'
elif mode == 'flip-failed-recovery-drift':
    env['bootcmd']='bootm 0xdeadbeef'
else:
    for line in pathlib.Path(sys.argv[-1]).read_text().splitlines():
        key,value=line.split('=',1); env[key]=value
if mode == 'success-selector-drift': env['firmware']='2'
if mode == 'flip-success-recovery-drift': env['auto_recovery']='echo missing recovery'
p.write_text(''.join(key+'='+value+'\\n' for key,value in env.items()))
sys.exit(1 if mode.startswith(('failed-', 'flip-failed-')) else 0)
''')
    writer.chmod(0o755)
    source = SYSUPGRADE.read_text()
    a = source.index("_LADDER_MIGRATED=0")
    b = source.index("# Keep the process-wide transaction lock", a) if flip else source.index("# Forensic-only snapshot of the pre-flip env", a)
    body = source[a:b]
    prelude = r'''
_ENV_TXN_ARMED=0
CURRENT_FW=1
INACTIVE_FW=2
_CUR_FW_NOW=1
_CUR_STG_NOW=
_CUR_FIRST_BOOT_NOW=
_CUR_STG_COUNT=0
_CUR_FIRST_COUNT=0
FW_ENV_CONFIG=unused
_env_txn_arm() { _ENV_TXN_ARMED=1; printf armed > "$JOURNAL"; }
dcent_sysupgrade_lock_abort_env_commit() { rm -f "$JOURNAL"; }
_dcent_env_flip_mirror_remove() { rm -f "$SYSUPGRADE_ENV_FLIP_MIRROR"; }
dcent_sysupgrade_workspace_require_absent() { [ ! -e "$1" ]; }
_recovery_hint() { printf 'SAFE_REFUSAL\n'; }
sync() { :; }
_PRECHK=$(cat "$STATE")
_dcent_ladder_classify "$_PRECHK"
'''
    result = subprocess.run(
        ["sh", "-c", installed_classifier() + prelude + body + '\nprintf "MIGRATION_ADMITTED\\n"'],
        env=os.environ | {
            "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"], "STATE": str(state),
            "STORES": str(case / "stores"), "MODE": mode,
            "JOURNAL": str(case / "journal"), "ENV_MIGRATION_SCRIPT": str(case / "migration"),
            "SYSUPGRADE_ENV_FLIP_MIRROR": str(case / "mirror"),
            "ENV_PRE_TEMP": str(case / "pre"), "FW_SETENV_SCRIPT": str(case / "flip"),
        },
        capture_output=True, text=True, check=False,
    )
    return case, result


def test_actual_migration_repairs_legacy_path(tmp_path):
    case, result = migration_probe(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "MIGRATION_ADMITTED" in result.stdout
    env = dict(line.split("=", 1) for line in (case / "state").read_text().splitlines())
    assert u.env_has_stock_ladder(env)
    assert env["firmware"] == "1"
    assert env["bootargs"].endswith("panic=5")


@pytest.mark.parametrize("legacy_v1", [False, True])
def test_actual_migration_repairs_old_minimal_loader_with_missing_map(tmp_path, legacy_v1):
    case, result = migration_probe(tmp_path, legacy_v1=legacy_v1, missing_map=True)
    assert result.returncode == 0, result.stdout + result.stderr
    env = dict(line.split("=", 1) for line in (case / "state").read_text().splitlines())
    assert u.env_has_stock_ladder(env)
    assert env["nand_boot"] == u.MINIMAL_NAND_BOOT
    assert env["mtdparts"] == u.BRAIINS_MTDPARTS
    assert env["mtdids"] == "nand0=pl35x-nand"


def test_actual_migration_refuses_unknown_boot_path_before_any_store(tmp_path):
    case, result = migration_probe(tmp_path, malformed=True)
    assert result.returncode == 1
    assert not (case / "stores").exists()
    assert "MIGRATION_ADMITTED" not in result.stdout


def test_actual_migration_refuses_fixed_offset_transition_without_mutation(tmp_path):
    case, result = migration_probe(tmp_path, transition=True)
    assert result.returncode == 1
    assert not (case / "stores").exists()
    assert not (case / "journal").exists()
    assert "fixed-offset loader" in result.stdout
    assert "MIGRATION_ADMITTED" not in result.stdout


@pytest.mark.parametrize("mode,retains_journal", [
    ("failed-untouched", False),
    ("failed-bootargs-drift", True),
    ("success-selector-drift", True),
])
def test_migration_readback_rejects_partial_or_unrelated_drift(tmp_path, mode, retains_journal):
    case, result = migration_probe(tmp_path, mode=mode)
    assert result.returncode == 1, result.stdout + result.stderr
    assert (case / "journal").exists() == retains_journal
    assert "MIGRATION_ADMITTED" not in result.stdout


@pytest.mark.parametrize("mode,admitted,retains_journal", [
    ("flip-ok", True, True),
    ("flip-failed-untouched", False, False),
    ("flip-failed-recovery-drift", False, True),
    ("flip-success-recovery-drift", False, True),
])
def test_final_flip_preserves_complete_recovery_environment(tmp_path, mode, admitted, retains_journal):
    case, result = migration_probe(tmp_path, mode=mode, flip=True)
    assert result.returncode == (0 if admitted else 1), result.stdout + result.stderr
    assert (case / "journal").exists() == retains_journal
    assert ("MIGRATION_ADMITTED" in result.stdout) == admitted
