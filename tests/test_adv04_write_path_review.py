"""ADV-04 executable review pins for restore/install write paths.

These tests are static by design: they keep the focused review's invariants
from drifting without connecting to or commanding a miner.
"""

from __future__ import annotations

from pathlib import Path


TOOLBOX_ROOT = Path(__file__).resolve().parents[1]
PROJECTS_ROOT = TOOLBOX_ROOT.parent
DCENTOS_ROOT = PROJECTS_ROOT / "dcentos"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _index_after(text: str, needle: str, start: int = 0) -> int:
    idx = text.find(needle, start)
    assert idx != -1, f"missing review invariant: {needle}"
    return idx


def test_restore_to_stock_confirm_path_keeps_operator_and_platform_gates() -> None:
    src = _read(
        DCENTOS_ROOT
        / "dcentrald"
        / "dcentrald-api"
        / "src"
        / "routes"
        / "restore_to_stock.rs"
    )

    handler = _index_after(src, "pub async fn restore_to_stock(")
    lock = _index_after(src, "let restore_guard = match try_lock_restore", handler)
    preflight = _index_after(src, "let preflight = match run_preflight", lock)
    dry_run_return = _index_after(src, 'resp.status = "dry_run".to_string();', preflight)
    high_finding_ack = _index_after(
        src,
        "has_high_findings && !body.acknowledge_high_findings",
        dry_run_return,
    )
    profile_lookup = _index_after(src, "profile_for_current_platform().await", high_finding_ack)
    live_test_gate = _index_after(src, "if !profile.verified_revertable", profile_lookup)
    run_preflight_def = _index_after(src, "async fn run_preflight(")
    typed_confirm = _index_after(
        src,
        'body.confirm_string_typed.trim() != "RESTORE TO STOCK"',
        run_preflight_def,
    )
    writer_spawn = _index_after(src, "tokio::spawn(async move", live_test_gate)

    assert lock < preflight < dry_run_return < high_finding_ack < profile_lookup
    assert profile_lookup < live_test_gate < writer_spawn
    assert run_preflight_def < typed_confirm
    assert "copy_fw_setenv_into_backup_dir" in src
    assert 'Command::new("sysupgrade")' not in src


def test_toolbox_target_sysupgrade_keeps_restore_signature_recovery_gates() -> None:
    src = _read(TOOLBOX_ROOT / "src" / "dcent_toolbox" / "core" / "installer.py")

    branch = _index_after(src, "if plan.method == InstallMethod.TARGET_SYSUPGRADE:")
    artifact_dir = _index_after(src, "Target sysupgrade install requires --artifact-dir", branch)
    root_ssh = _index_after(src, "Target sysupgrade install requires root SSH", artifact_dir)
    opt_in = _index_after(src, "--accept-am2-persistent-beta operator opt-in", root_ssh)
    recovery = _index_after(src, "Target sysupgrade install requires --i-have-recovery", opt_in)
    signature = _index_after(
        src,
        "Target sysupgrade install requires an ed25519-signed",
        recovery,
    )
    bound_restore = _index_after(
        src,
        "AM2 restore-action proof is not bound to the ",
        signature,
    )
    writer = _index_after(src, "write_target_sysupgrade(", bound_restore)

    assert branch < artifact_dir < root_ssh < opt_in < recovery < signature
    assert signature < bound_restore < writer
    assert "allow_unsigned_lab=_allow_unsigned_lab" in src


def test_toolbox_stage1_is_validated_before_upload_and_ssh_drop_fails_closed() -> None:
    src = _read(TOOLBOX_ROOT / "src" / "dcent_toolbox" / "core" / "installer.py")

    build = _index_after(src, "stage1_script = build_stage1(")
    validate = _index_after(src, "violations = validate_stage1_safety(", build)
    upload = _index_after(src, '"/data/dcent_install/stage1.sh"', validate)
    launch = _index_after(src, "nohup sh /data/dcent_install/stage1.sh", upload)
    ssh_drop = _index_after(src, "refusing to force reboot while stage1 state is unknown", launch)
    reboot = _index_after(src, 'session.exec_command("/sbin/reboot"', ssh_drop)

    assert build < validate < upload < launch < ssh_drop < reboot


def test_stage1_builder_refuses_weak_ecc_raw_env_flip_and_checks_inactive_slot() -> None:
    src = _read(TOOLBOX_ROOT / "src" / "dcent_toolbox" / "core" / "stage1_builder.py")

    weak_ecc = _index_after(src, "WEAK_ECC_ENV_BOARD_FAMILIES")
    raw_env = _index_after(src, "_emits_raw_mtd4_env", weak_ecc)
    refusal = _index_after(src, "Refusing to generate a raw /dev/mtd4", raw_env)
    inactive_guard = _index_after(
        src,
        'error "Refusing to format mtd{target_mtd}: it is the RUNNING firmware slot (ubi0)"',
    )
    safety_validator = _index_after(src, "def validate_stage1_safety(", refusal)
    mtd4_tracking = _index_after(src, 'if "mtd4" in stripped', safety_validator)

    assert weak_ecc < raw_env < refusal < safety_validator < mtd4_tracking
    assert inactive_guard < safety_validator
    assert '"am2"' in src
