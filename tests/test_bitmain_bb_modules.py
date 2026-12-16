from dcent_toolbox.bitmain_bb import (
    BB_STOCK_UPDATE_PORT,
    BB_STOCK_UPDATE_PORT_HEX,
    BB_TTY_MAP,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_detect import (
    detect_from_cpuinfo,
    detect_from_system_info,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_install import (
    forbidden_install_artifacts,
    plan_luxos_uninstall_then_sd_first_boot,
    plan_sd_card_first_boot,
    plan_stock_side_install,
    rejects_stock_daemon_route,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_pic_recover import plan_pic_recovery
from dcent_toolbox.bitmain_bb.bitmain_bb_psu_test import plan_psu_read_only_probe
from dcent_toolbox.bitmain_bb.bitmain_bb_pull import (
    build_read_only_pull_plan,
    stock_backup_manifest,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_recover import (
    plan_nand_recovery,
    plan_sd_card_recovery,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_ssh import (
    build_base64_download_command,
    build_base64_upload_plan,
    default_credentials,
    supports_exec_transfer,
)
from dcent_toolbox.bitmain_bb.bitmain_bb_uart_test import (
    build_uart_probe_plan,
    tty_paths,
)


def test_detects_am335x_system_info_as_am3_bb():
    profile = detect_from_system_info(
        {
            "system_kernel_version": "Linux 3.8.13+ #36 SMP armv7l am33xx",
            "minertype": "Antminer S19j Pro",
            "macaddr": "00:11:22:33:44:55",
            "hostname": "antMiner",
        }
    )

    assert profile is not None
    assert profile.platform == "am3-bb"
    assert profile.board_target == "am3-bb-s19jpro"
    assert profile.confidence == "high"
    assert "bb-exec-transfer" in profile.capabilities


def test_detects_am335x_cpuinfo_without_system_info():
    profile = detect_from_cpuinfo(
        "Processor\t: ARMv7 Processor rev 2 (v7l)\nHardware\t: Generic AM33XX",
        miner_model="Antminer S19j Pro",
    )

    assert profile is not None
    assert profile.platform == "am3-bb"
    assert profile.board_target == "am3-bb-s19jpro"


def test_ssh_module_uses_miner_creds_and_exec_channel_base64():
    plan = build_base64_upload_plan("/tmp/dcent payload.bin", b"dcent")

    assert default_credentials()[0] == ("miner", "miner")
    assert supports_exec_transfer(has_sftp=False)
    assert plan.exec_command == "base64 -d > '/tmp/dcent payload.bin'"
    assert plan.stdin_payload_b64 == "ZGNlbnQ="
    assert plan.byte_count == 5
    assert build_base64_download_command("/tmp/dcent payload.bin") == "base64 '/tmp/dcent payload.bin'"


def test_pull_manifest_captures_stock_daemon_artifacts_read_only():
    manifest = stock_backup_manifest()
    names = {item.local_name for item in manifest}
    plan = build_read_only_pull_plan()
    commands = "\n".join(plan.commands)

    assert "usr_sbin_daemons" in names
    assert "usr_bin_monitor-ipsig" in names
    assert "find /lib/modules -name uart_trans.ko" in commands
    assert "sha256sum /usr/sbin/daemons" in commands
    assert "base64 /usr/sbin/daemons" not in commands
    assert "base64 /usr/sbin/daemonc" not in commands
    assert "base64 /usr/bin/update-daemon" not in commands
    assert plan.destructive is False


def test_install_adapter_is_sd_first_and_rejects_stock_daemon_route():
    sd_plan = plan_sd_card_first_boot("dcentos-am3-bb.img")
    luxos_plan = plan_luxos_uninstall_then_sd_first_boot("dcentos-am3-bb-s19jpro-sdcard.tar", "203.0.113.79")
    stock_plan = plan_stock_side_install()

    assert "dcent sdcard am3-bb-validate dcentos-am3-bb.img" in sd_plan.commands
    assert "dcent sdcard am3-bb-stage dcentos-am3-bb.img --output-dir ./dcentos-am3-bb-s19jpro-stage" in sd_plan.commands
    assert not sd_plan.contains_forbidden_stock_artifact
    assert luxos_plan.requires_operator_confirmation
    assert "dcent install 203.0.113.79 --revert-to-stock" in luxos_plan.commands
    assert "/uninstall.sh" in " ".join(luxos_plan.notes)
    assert "am3-bb-validate" in " ".join(luxos_plan.notes)
    assert "boot artifacts" in " ".join(luxos_plan.notes)
    assert not luxos_plan.contains_forbidden_stock_artifact
    assert stock_plan.requires_operator_confirmation
    assert rejects_stock_daemon_route(("daemonc --update",))
    assert "updateporc.sh" in forbidden_install_artifacts()


def test_recovery_plans_do_not_emit_destructive_commands():
    sd_plan = plan_sd_card_recovery("recovery.img")
    nand_plan = plan_nand_recovery()

    assert sd_plan.commands == ()
    assert nand_plan.commands == ()
    assert nand_plan.destructive
    assert nand_plan.requires_operator_confirmation


def test_uart_probe_is_read_only_and_uses_known_tty_map():
    plan = build_uart_probe_plan()
    commands = "\n".join(plan.commands)

    assert tty_paths() == ("/dev/ttyO1", "/dev/ttyO2", "/dev/ttyO4", "/dev/ttyO5")
    assert BB_TTY_MAP[2] == "/dev/ttyO4"
    assert "lsmod | grep -w uart_trans" in commands
    assert "insmod" not in commands
    assert "rmmod" not in commands


def test_pic_and_psu_modules_are_lab_gated_empty_command_plans():
    pic_plan = plan_pic_recovery()
    psu_plan = plan_psu_read_only_probe()

    assert pic_plan.commands == ()
    assert psu_plan.commands == ()
    assert pic_plan.requires_operator_confirmation
    assert psu_plan.requires_operator_confirmation
    assert "RESET" in " ".join(pic_plan.notes)
    assert "Voltage" in " ".join(psu_plan.notes)


def test_stock_update_port_tracking_matches_no_22322_live_gate():
    assert BB_STOCK_UPDATE_PORT == 22322
    assert BB_STOCK_UPDATE_PORT_HEX == "5732"
