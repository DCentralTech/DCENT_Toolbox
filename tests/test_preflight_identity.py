"""Tests for the hardware-identity preflight checks added 2026-04-29.

These checks defend against installing DCENT_OS onto a unit whose dsPIC
firmware was downgraded to fw=0x86 (proven corruption state from prior
PIC RESET) or whose hashboard EEPROM is unreadable. Both conditions
guarantee the post-install unit will not mine — flashing them wastes
time AND risks driving a corrupted dsPIC into a worse state.

Live evidence (2026-04-29): on lab unit (S19j Pro Zynq am2), bosminer-plus-
tuner 0.9.0 rejected fw=0x86 with `{ERR:V3} unexpected power controller
version 134` and crash-looped. Concurrently hb2 EEPROM decoded as
garbage. Recovery is physical (ICSP / hashboard swap), not via flash.
"""
from __future__ import annotations

from dcent_toolbox.core.preflight import (
    MinerState,
    PreflightCheck,
    Severity,
    check_hardware_identity,
    deployment_state_for_target,
    detect_board_family,
    detect_board_target,
    has_blockers,
    parse_framed_fw_byte,
    parse_miner_state,
    run_preflight_checks,
)


def _state(**kwargs) -> MinerState:
    s = MinerState()
    for k, v in kwargs.items():
        setattr(s, k, v)
    return s


def test_fw_0x86_is_a_blocker():
    """A dsPIC reporting fw=0x86 must produce a BLOCKER finding."""
    state = _state(dspic_probe={"0x21": "0x86"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert len(blockers) == 1
    assert "0x21" in blockers[0].label
    assert "fw=0x86" in blockers[0].label
    assert "ICSP" in blockers[0].detail


def test_fw_0x89_is_info_only():
    """fw=0x89 (production) should not block."""
    state = _state(dspic_probe={"0x21": "0x89"})
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any("0x21" in c.label and "0x89" in c.label for c in infos)


def test_fw_0xff_is_warning_not_blocker():
    """A silent dsPIC (returns 0xff) is a WARNING, not a BLOCKER."""
    state = _state(dspic_probe={"0x21": "0xff"})
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert any("0x21" in c.label and "silent" in c.label.lower() for c in warnings)


def test_mixed_dspic_addrs_one_corrupted_one_healthy():
    """Real-world: hb2 corrupted, hb3 healthy — still BLOCKED on hb2."""
    state = _state(dspic_probe={"0x21": "0x86", "0x22": "0x89"})
    checks = check_hardware_identity(state)
    assert has_blockers(checks)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x21" in c.label for c in blockers)


def test_eeprom_garbage_first_byte_blocks():
    """An EEPROM whose populated first byte isn't 0x04/0x05 (BHB-class
    preamble) is an untrusted board identity → BLOCKER.

    Updated 2026-05-21 (productionization-sweep CRITICAL, EE/Perf/RE):
    a populated-but-unexpected preamble previously emitted only a WARNING,
    which let an untrusted/garbage board identity be energized/tuned/
    persistently-installed. It must BLOCK (corruption-prevention guarantee).
    """
    state = _state(eeprom_probe={"0x50": "7b d0 63 e5 69 47 3f 77"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x50" in c.label and "untrusted header" in c.label.lower() for c in blockers)
    # And no longer a mere WARNING for this address.
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert not any("0x50" in c.label for c in warnings)


def test_eeprom_untrusted_header_blocker_is_override_downgradeable():
    """The EEPROM untrusted-header BLOCKER label must match the installer's
    --accept-degraded-hardware downgrade condition.

    `create_install_plan` (core/installer.py) downgrades a hardware-identity
    BLOCKER to a WARNING when the operator passes --accept-degraded-hardware,
    matching on the label substrings. This test pins the contract: the
    untrusted-header BLOCKER carries exactly the substrings the installer
    keys on ("EEPROM" + "untrusted header"), so the documented lab/recovery
    override actually downgrades it (and nothing else accidentally widens).
    """
    state = _state(eeprom_probe={"0x50": "99 ab cd ef 01 23 45 67"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    target = [c for c in blockers if "0x50" in c.label]
    assert target, "expected an untrusted-header BLOCKER for 0x50"
    label = target[0].label
    # Exactly the substrings core/installer.py:create_install_plan matches on.
    assert "EEPROM" in label and "untrusted header" in label
    # The detail names the sanctioned lab/recovery override (no new flag).
    assert "--accept-degraded-hardware" in target[0].detail


def test_eeprom_clean_passes():
    """Healthy BHB42xxx EEPROM (header 04 11 ...) is INFO, not warning.
    Regression guard: 0x04 must remain healthy (BM1362 family).
    """
    state = _state(eeprom_probe={"0x50": "04 11 ea 2d e1 2a 84 c3"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert not blockers
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    # Clean header should NOT generate a warning
    assert not any("0x50" in c.label and "unusual" in c.label.lower() for c in warnings)


def test_eeprom_0x05_preamble_bhb56902_passes():
    """Healthy BHB56xxx EEPROM (header 05 11 ...) is INFO, not warning.

    Live-verified: lab unit S19K Pro all 3 hashboards return 0x05 0x11 preamble
    and bosminer eeprom-parse decodes them via the x21_aes parser. Without
    accepting 0x05 the toolbox would BLOCKER S19K Pro / S19 XP / S19J XP
    installs (BM1366 family).
    """
    state = _state(eeprom_probe={"0x50": "05 11 b2 1f ec 3a 66 f7"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert not blockers
    assert not any("0x50" in c.label and "unusual" in c.label.lower() for c in warnings)
    # Should appear as INFO with the BM1366 family label in the detail
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any(
        "0x50" in c.label and "preamble OK" in c.label and "BM1366" in c.detail
        for c in infos
    )


def test_eeprom_0x01_format1_preamble_passes_identity_only():
    """A healthy format-1 (A3HB S21 Pro/XP, BM1370) EEPROM passes the preamble
    gate as IDENTITY-ONLY INFO — not an untrusted-identity BLOCKER.

    Before the whitelist gained 0x01 (2026-08-23), a healthy S21 Pro / Pro+ /
    XP / + hashboard was false-BLOCKED as "untrusted board identity", pushing
    operators toward --accept-degraded-hardware. Byte 1 is 0x41 = 'A' =
    board_name[0] of "A3HB70501", NOT a key-version selector. The enciphered
    body key is unrecovered, so the classification must stay identity-only.
    """
    # 01 41 33 48 42 37 ... = 0x01 + "A3HB70501" plaintext board_name prefix.
    state = _state(eeprom_probe={"0x50": "01 41 33 48 42 37 30 35 30 31"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert not blockers
    assert not any("0x50" in c.label for c in warnings)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any(
        "0x50" in c.label and "preamble OK" in c.label
        and "BM1370" in c.detail and "identity_only_plaintext_name" in c.detail
        for c in infos
    )


def test_eeprom_0x06_unknown_preamble_blocks():
    """A populated but unexpected preamble (e.g. 0x06) is an untrusted
    board identity → BLOCKER, not a WARNING.

    Updated 2026-05-21 (productionization-sweep CRITICAL): a populated
    first byte that is neither 0x04 nor 0x05 (and not the all-0xff
    unpopulated case) must BLOCK persistent install + energize/tune.
    Operators with genuinely-new-but-trusted hardware can still proceed
    via the existing lab/recovery override (--accept-degraded-hardware),
    which the installer downgrades to a WARNING.
    """
    state = _state(eeprom_probe={"0x50": "06 11 aa bb cc dd ee ff"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x50" in c.label and "untrusted header" in c.label.lower() for c in blockers)
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert not any("0x50" in c.label for c in warnings)


def test_eeprom_0x99_unexpected_populated_blocks():
    """A clearly-garbage populated first byte (0x99) → BLOCKER."""
    state = _state(eeprom_probe={"0x50": "99 ab cd ef 01 23 45 67"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x50" in c.label and "untrusted header" in c.label.lower() for c in blockers)


def test_eeprom_0x00_unexpected_populated_blocks():
    """A 0x00 populated first byte (zeroed/corrupt) → BLOCKER, and is
    distinct from the all-0xff unpopulated benign case."""
    state = _state(eeprom_probe={"0x50": "00 00 00 00 11 22 33 44"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x50" in c.label and "untrusted header" in c.label.lower() for c in blockers)


def test_eeprom_xx_unreadable_reply_blocks_with_clear_detail():
    """lab unit-style i2cdump XX bytes mean unreadable identity, not an absent slot."""
    state = _state(eeprom_probe={"0x51": "XX XX XX XX XX XX XX XX"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    target = [c for c in blockers if "0x51" in c.label]
    assert target
    assert "untrusted header" in target[0].label
    assert "unknown/unreadable byte placeholders" in target[0].detail
    assert "treated as untrusted rather than absent" in target[0].detail
    assert "First byte 0xxx" not in target[0].detail


def test_eeprom_partial_ff_reply_is_not_treated_as_absent():
    """Only all-0xff is benign; mixed ff/non-ff identity bytes still block."""
    state = _state(eeprom_probe={"0x51": "ff 00 ff 00 11 22 33 44"})
    checks = check_hardware_identity(state)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x51" in c.label and "untrusted header" in c.label.lower() for c in blockers)


def test_eeprom_all_ff_unpopulated_is_not_a_blocker():
    """All-0xff EEPROM = unpopulated/absent slot — benign, never a BLOCKER.
    Non-regression guard against the untrusted-header BLOCKER firing on an
    unpopulated slot (and against the prior dsPIC all-FF benign finding)."""
    state = _state(eeprom_probe={"0x52": "ff ff ff ff ff ff ff ff"})
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    # An all-ff slot produces no finding for that address at all.
    assert not any("0x52" in c.label for c in checks)


def test_unpopulated_eeprom_addr_is_silent():
    """0xff first byte = unpopulated address; no warning."""
    state = _state(eeprom_probe={"0x52": "ff ff ff ff ff ff ff ff"})
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    # Should not even appear as INFO since 'ff' is treated as 'no address present'
    assert not any("0x52" in c.label for c in checks)


def test_no_probes_yields_skip_info_no_blocker():
    """If the target firmware lacks i2cget / i2cdump, we skip — don't block."""
    state = _state()  # both dspic_probe and eeprom_probe empty
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    assert any("skipped" in c.label.lower() or "skip" in c.label.lower() for c in checks)


def test_parse_dspic_probe_lines():
    """parse_miner_state extracts DSPIC_PROBE entries from SSH output."""
    sample_output = """KERNEL_VER=4.4.0-xilinx
HOSTNAME=Antminer
ARCH=armv7l
DSPIC_PROBE=0x20=
DSPIC_PROBE=0x21=0x86
DSPIC_PROBE=0x22=0xff
EEPROM_PROBE=0x50=04 11 ea 2d
EEPROM_PROBE=0x51=
GATHER_DONE
"""
    state = parse_miner_state(sample_output)
    assert state.dspic_probe == {"0x20": "", "0x21": "0x86", "0x22": "0xff"}
    assert state.eeprom_probe["0x50"] == "04 11 ea 2d"
    assert state.eeprom_probe["0x51"] == ""


def test_parse_stock_update_daemon_proof_ladder():
    sample_output = """FW_TYPE=stock
STOCK_DAEMONC_LINK=/usr/sbin/update-daemon
STOCK_UPDATE_DAEMON_PRESENT=yes
STOCK_UPDATE_DAEMON_RUNNING=no
STOCK_UPDATE_DAEMON_PORT_22322=no
STOCK_UPDATEPORC_MODE=-rwx------:root:root
STOCK_UPDATEPORC_EXEC_BY_USER=no
GATHER_DONE
"""
    state = parse_miner_state(sample_output)
    assert state.stock_daemonc_link == "/usr/sbin/update-daemon"
    assert state.stock_update_daemon_present is True
    assert state.stock_update_daemon_running is False
    assert state.stock_update_daemon_port_22322 is False
    assert state.stock_updateporc_mode == "-rwx------:root:root"
    assert state.stock_updateporc_executable_by_user is False


def test_parse_ubi_rootfs_capacity_lines():
    sample_output = """HAS_UBI=yes
UBI_VOLS=3
UBI_VOL_NAME=kernel
UBI_VOL_NAME=rootfs
UBI_ROOTFS_VOL_ID=1
UBI_ROOTFS_NAME=rootfs
UBI_ROOTFS_DATA_BYTES=17014784
UBI_ROOTFS_USABLE_EB_SIZE=126976
UBI_ROOTFS_RESERVED_EBS=134
UBI_VOL_NAME=rootfs_data
GATHER_DONE
"""
    state = parse_miner_state(sample_output)
    assert state.has_ubi is True
    assert state.ubi_volume_names == ["kernel", "rootfs", "rootfs_data"]
    assert state.ubi_rootfs_vol_id == "1"
    assert state.ubi_rootfs_name == "rootfs"
    assert state.ubi_rootfs_data_bytes == 17_014_784
    assert state.ubi_rootfs_usable_eb_size == 126_976
    assert state.ubi_rootfs_reserved_ebs == 134


def test_braiinsos_s9_numeric_soc_keeps_am1_preflight_and_ignores_unused_flash_erase():
    """Live BraiinsOS S9 reports SOC=0x2 and may not ship flash_erase.

    The direct S9 route is UBI_REPLACE, which uses ubiupdatevol rather than
    raw MTD erase/write tools, so missing flash_erase must not block once the
    board is positively identified as AM1/S9.
    """
    state = _state(
        arch="armv7l",
        soc="0x2",
        firmware_type="braiinsos",
        bosminer_toml_model="Antminer S9",
        mtd_count=10,
        has_ubi=True,
        has_flash_erase=False,
        has_nandwrite=True,
        has_ubiupdatevol=True,
        has_nanddump=True,
        has_sha256sum=True,
        nand_block0_ok=True,
    )

    checks = run_preflight_checks(state, rootfs_size=20 * 1024 * 1024)

    assert detect_board_family(state) == "am1"
    assert detect_board_target(state) == "am1-s9"
    assert not any(c.severity == Severity.BLOCKER and c.label == "Unknown platform" for c in checks)
    assert not any(c.severity == Severity.BLOCKER and c.label == "Missing NAND tools" for c in checks)
    assert any(c.label == "Route-unused NAND tools" and "flash_erase" in c.detail for c in checks)


def test_braiinsos_s9_blocks_rootfs_larger_than_live_ubi_volume():
    """Regression for 2026-06-05 live S9 install attempt on .135.

    BraiinsOS exposed ubi0_1/rootfs as 17,014,784 bytes. The lab-unsigned
    DCENT_OS S9 rootfs was 20,520,960 bytes, so the direct UBI_REPLACE route
    must fail during dry-run/preflight rather than after staging on hardware.
    """
    state = _state(
        arch="armv7l",
        soc="0x2",
        firmware_type="braiinsos",
        bosminer_toml_model="Antminer S9",
        mtd_count=10,
        has_ubi=True,
        ubi_volumes=3,
        ubi_volume_names=["kernel", "rootfs", "rootfs_data"],
        ubi_rootfs_vol_id="1",
        ubi_rootfs_name="rootfs",
        ubi_rootfs_data_bytes=17_014_784,
        has_flash_erase=False,
        has_nandwrite=True,
        has_ubiupdatevol=True,
        has_nanddump=True,
        has_sha256sum=True,
        nand_block0_ok=True,
    )

    checks = run_preflight_checks(state, rootfs_size=20_520_960)

    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any(c.label == "Rootfs too large for UBI volume" for c in blockers)
    blocker_detail = " ".join(c.detail for c in blockers)
    assert "20,520,960 bytes" in blocker_detail
    assert "17,014,784 bytes" in blocker_detail


def test_realistic_corruption_scenario_74_hb2():
    """End-to-end: simulate the exact lab unit corruption state from 2026-04-29.
    Confirms our preflight would have refused that install."""
    state = _state(
        dspic_probe={"0x20": "", "0x21": "0x86", "0x22": "0xff"},
        eeprom_probe={
            "0x50": "7b d0 63 e5 69 47 3f 77",  # garbage hb2
            "0x51": "04 11 ea 2d e1 2a 84 c3",  # healthy hb3
        },
    )
    checks = check_hardware_identity(state)
    assert has_blockers(checks), "must BLOCK install on lab unit-style hb2 corruption"
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert len(blockers) >= 1
    # Both signals should be reflected in the findings
    blocker_text = " ".join(c.label + c.detail for c in blockers).lower()
    assert "0x21" in blocker_text and "0x86" in blocker_text


def test_bosminer_detected_model_surfaces_in_preflight():
    """When `bosminer model -d` reports the model, preflight surfaces it
    as INFO. This is the cleanest variant identification (BraiinsOS+
    handles x21_aes EEPROM decryption for us)."""
    state = _state(
        eeprom_probe={"0x50": "05 11 b2 1f ec 3a 66 f7"},
        bosminer_detected_model="Antminer S19K Pro NoPic",
        bosminer_toml_model="Antminer S19K Pro NoPic",
    )
    checks = check_hardware_identity(state)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any(
        "Bosminer auto-detected model" in c.label
        and "S19K Pro NoPic" in c.detail
        for c in infos
    )
    assert any(
        "Bosminer config model" in c.label
        and "S19K Pro NoPic" in c.detail
        for c in infos
    )


def test_eeprom_bus_tag_surfaces_in_preflight_detail():
    """EEPROM bus (0 for am2, 1 for am3-aml) is shown in the INFO detail
    so operators can confirm the hardware is on the expected I²C bus."""
    state = _state(
        eeprom_probe={"0x50": "05 11 b2 1f ec 3a 66 f7"},
        eeprom_bus={"0x50": "1"},  # am3-aml
    )
    checks = check_hardware_identity(state)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any(
        "0x50" in c.label and "preamble OK" in c.label and "i2c-1" in c.detail
        for c in infos
    )


def test_canonical_seven_partition_bitmain_amlogic_stock_target():
    """Bitmain stock Amlogic layout must not collapse to board_target=unknown."""
    state = _state(
        arch="aarch64",
        soc="amlogic",
        mtd_count=7,
        mtd_lines=[
            'mtd0: 00400000 00020000 "bootloader"',
            'mtd1: 00400000 00020000 "tpl"',
            'mtd2: 00400000 00020000 "misc"',
            'mtd3: 02000000 00020000 "recovery"',
            'mtd4: 02000000 00020000 "boot"',
            'mtd5: 00400000 00020000 "config"',
            'mtd6: 08000000 00020000 "nvdata"',
        ],
    )

    assert detect_board_target(state) == "amlogic-stock"


def test_canonical_amlogic_stock_target_survives_missing_soc_hint():
    """Some stock Amlogic images omit /sys/devices/soc0/soc_id."""
    state = _state(
        arch="aarch64",
        soc="unknown",
        mtd_count=7,
        mtd_lines=[
            'mtd0: 00200000 00020000 "bootloader"',
            'mtd1: 00800000 00020000 "tpl"',
            'mtd2: 00200000 00020000 "misc"',
            'mtd3: 01000000 00020000 "recovery"',
            'mtd4: 02000000 00020000 "boot"',
            'mtd5: 00500000 00020000 "config"',
            'mtd6: 0b900000 00020000 "nvdata"',
        ],
    )

    assert detect_board_target(state) == "amlogic-stock"


def test_am335x_s19jpro_is_am3_bb_not_am2():
    state = _state(
        arch="armv7l",
        soc="am335x",
        model="Antminer S19j Pro",
        uio_count=0,
    )

    assert detect_board_family(state) == "am3-bb"
    assert detect_board_target(state) == "am3-bb-s19jpro"
    deployment_state, guidance = deployment_state_for_target(state)
    assert deployment_state.value == "runtime_only"
    assert "SD-card" in guidance


def test_cv1835_is_not_collapsed_to_amlogic():
    state = _state(
        arch="aarch64",
        soc="cv1835",
        model="Antminer S19j Pro CVITEK",
        hwid="CVCtrl",
        uio_count=0,
    )

    assert detect_board_family(state) == "cv1835"
    assert detect_board_target(state) == "cv1835-s19jpro"
    deployment_state, guidance = deployment_state_for_target(state)
    assert deployment_state.value == "blocked"
    assert "CV1835" in guidance


# ---------------------------------------------------------------------------
# am2 dsPIC short-form 0xff read-artifact fix (2026-05-21, lab unit live finding).
#
# Live i2cdetect on lab unit proved the dsPICs at 0x20/0x22 ACK (ALIVE), but the
# short-form preflight read returns 0xff (the known am2 framed-protocol
# read-artifact). The framed GET_VERSION (per the lab unit RE) returns the real
# fw byte (0x89 production / 0x86 corrupt). These tests pin the enhanced
# classification: DEAD->BLOCK, ALIVE-via-framed->allow, framed-0x86->BLOCK,
# inconclusive->fail-safe (no INFO-allow). MOCKED probe responses — no live HW.
# ---------------------------------------------------------------------------

def test_parse_framed_fw_byte_valid_and_noise():
    """parse_framed_fw_byte extracts the fw byte; rejects NAK/bus-noise."""
    # Live lab unit framed GET_VERSION fw=0x86 reply.
    assert parse_framed_fw_byte("0x86 0x0c 0x18 0x30 0x60") == "0x86"
    # Production fw=0x89.
    assert parse_framed_fw_byte("0x89 0x01 0x02") == "0x89"
    # Bare hex tokens normalise.
    assert parse_framed_fw_byte("89 01 02") == "0x89"
    # Wrong-format bus-noise floor [FF FE FC F8 F0] -> inconclusive.
    assert parse_framed_fw_byte("0xff 0xfe 0xfc 0xf8 0xf0") is None
    # Empty / NAK -> inconclusive (fail-safe None).
    assert parse_framed_fw_byte("") is None
    assert parse_framed_fw_byte("   ") is None


def test_dspic_no_ack_is_blocker_dead():
    """(a) No bus ACK -> DEAD/absent -> BLOCK (still refuse)."""
    state = _state(
        dspic_probe={"0x20": "0xff"},
        dspic_ack={"0x20": "nack"},
        dspic_framed={"0x20": ""},
    )
    checks = check_hardware_identity(state)
    assert has_blockers(checks)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x20" in c.label and "DEAD" in c.label for c in blockers)


def test_dspic_short_0xff_but_framed_0x89_is_alive_allow():
    """(b) The lab unit case: ACK + short 0xff + framed 0x89 -> ALIVE, do NOT block."""
    state = _state(
        dspic_probe={"0x20": "0xff", "0x22": "0xff"},
        dspic_ack={"0x20": "ack", "0x22": "ack"},
        dspic_framed={"0x20": "0x89 0x01 0x02 0x03 0x04",
                      "0x22": "0x89 0x01 0x02 0x03 0x04"},
    )
    checks = check_hardware_identity(state)
    assert not has_blockers(checks), "must NOT false-block a live lab unit dsPIC"
    # No 'silent 0xff' WARNING — it is downgraded to informational INFO.
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert not any("silent" in c.label.lower() for c in warnings)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any(
        "0x20" in c.label and "alive" in c.label.lower()
        and "0x89" in c.label for c in infos
    )
    # The detail explains the read-artifact.
    assert any("read-artifact" in c.detail for c in infos)


def test_dspic_framed_0x86_is_blocker_even_when_acks():
    """(c) ACK + framed fw=0x86 -> CORRUPT -> BLOCK (corruption guarantee)."""
    state = _state(
        dspic_probe={"0x21": "0xff"},
        dspic_ack={"0x21": "ack"},
        dspic_framed={"0x21": "0x86 0x0c 0x18 0x30 0x60"},
    )
    checks = check_hardware_identity(state)
    assert has_blockers(checks)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any(
        "0x21" in c.label and "fw=0x86" in c.label for c in blockers
    )
    assert any("ICSP" in c.detail for c in blockers)


def test_dspic_ack_but_framed_inconclusive_is_failsafe_warning():
    """(d) ACK but framed read inconclusive -> WARNING (fail-safe, no allow).

    The chip is present, but we could not confirm the fw byte. We must NOT
    emit an INFO/alive verdict (would be falsely allowing degraded HW), and
    we must NOT BLOCK on ACK alone (the chip IS present).
    """
    state = _state(
        dspic_probe={"0x20": "0xff"},
        dspic_ack={"0x20": "ack"},
        dspic_framed={"0x20": "0xff 0xfe 0xfc 0xf8 0xf0"},  # bus-noise NAK
    )
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert any(
        "0x20" in c.label and "inconclusive" in c.label.lower()
        for c in warnings
    )
    # Must not falsely declare it alive/healthy.
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert not any("alive" in c.label.lower() for c in infos)


def test_dspic_short_0x86_still_blocks_without_framed():
    """Back-compat: legacy gather emitting only short-form 0x86 still BLOCKs."""
    state = _state(dspic_probe={"0x21": "0x86"})
    checks = check_hardware_identity(state)
    assert has_blockers(checks)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any("0x21" in c.label and "fw=0x86" in c.label for c in blockers)


def test_dspic_legacy_short_0xff_only_still_warns():
    """Back-compat: legacy gather with only short-form 0xff (no ACK/framed)
    still produces the 'silent (0xff)' WARNING (does not block, does not
    falsely allow)."""
    state = _state(dspic_probe={"0x21": "0xff"})
    checks = check_hardware_identity(state)
    assert not has_blockers(checks)
    warnings = [c for c in checks if c.severity == Severity.WARNING]
    assert any("0x21" in c.label and "silent" in c.label.lower() for c in warnings)


def test_parse_dspic_ack_and_framed_lines():
    """parse_miner_state extracts DSPIC_ACK + DSPIC_FRAMED entries."""
    sample_output = """KERNEL_VER=4.4.0-xilinx
DSPIC_PROBE=0x20=0xff
DSPIC_PROBE=0x22=0xff
DSPIC_ACK=0x20=ack
DSPIC_ACK=0x21=nack
DSPIC_ACK=0x22=ack
DSPIC_FRAMED=0x20=0x89 0x01 0x02
DSPIC_FRAMED=0x21=
DSPIC_FRAMED=0x22=0x89 0x01 0x02
GATHER_DONE
"""
    state = parse_miner_state(sample_output)
    assert state.dspic_ack == {"0x20": "ack", "0x21": "nack", "0x22": "ack"}
    assert state.dspic_framed["0x20"] == "0x89 0x01 0x02"
    assert state.dspic_framed["0x21"] == ""


def test_dspic_only_ack_framed_probe_does_not_skip():
    """If only the new ACK+framed probes ran (no short-form/EEPROM), the
    classifier must still evaluate them, not emit the 'probe skipped' INFO."""
    state = _state(
        dspic_ack={"0x20": "ack"},
        dspic_framed={"0x20": "0x89 0x01 0x02"},
    )
    checks = check_hardware_identity(state)
    assert not any("skipped" in c.label.lower() for c in checks)
    infos = [c for c in checks if c.severity == Severity.INFO]
    assert any("0x20" in c.label and "alive" in c.label.lower() for c in infos)
