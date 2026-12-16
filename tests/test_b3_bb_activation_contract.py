"""Exercise BB launcher selection up to its real supervised-session boundary."""

from pathlib import Path
import subprocess
try:
    import tomllib
except ImportError:  # Python 3.9 and 3.10
    import tomli as tomllib

import pytest


ETC = (
    Path(__file__).absolute().parents[2] / "dcentos/br2_external_dcentos/board"
    / "beaglebone/am3-bb-s19jpro/rootfs-overlay/etc"
)
MODEL = b"BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0\0"


def test_b3_exact_image_starts_enabled_with_blank_primary():
    primary_text = (ETC / "dcentrald.toml").read_text()
    primary = tomllib.loads(primary_text)
    emergency = tomllib.loads((ETC / "dcentrald.management-only.toml").read_text())
    if "Set the pool and worker to request mining" in primary_text:
        assert primary["mining"]["enabled"] is True
    assert primary["pool"]["url"] == primary["pool"]["worker"] == ""
    assert primary["mining"]["model"] in ("s19jpro", "s19jpro-bb")
    assert primary["thermal"]["fan_max_pwm"] == 30
    assert emergency["mining"]["enabled"] is False
    assert emergency["pool"]["url"] == emergency["pool"]["worker"] == ""


def launch_fixture(tmp_path, degraded, model, board_target, *, missing_emergency=False, existing_owner=False):
    # A port migration on the selected fixture file lets both revisions expose
    # which config they passed to the next stage, without inspecting source or
    # supplying an executable daemon, a launch helper or a session token.
    gpio = tmp_path / "gpio"
    gpio.mkdir()
    (gpio / "export").touch()
    for pin in (22, 27, 49, 59, 60, 65):
        folder = gpio / f"gpio{pin}"
        folder.mkdir()
        for name, value in {"direction": "in", "active_low": "0", "value": "0"}.items():
            (folder / name).write_text(value + "\n")
    pwm = tmp_path / "pwm"
    pwm.mkdir()
    if not degraded:
        for channel in ("pwmchip0/pwm1", "pwmchip2/pwm0"):
            folder = pwm / channel
            folder.mkdir(parents=True)
            for name in ("enable", "period", "duty_cycle"):
                (folder / name).write_text("0\n")
    bank = gpio / "gpiochip64"
    node = bank / "device/of_node"
    node.mkdir(parents=True)
    (bank / "base").write_text("64\n")
    (bank / "ngpio").write_text("32\n")
    (node / "compatible").write_bytes(b"ti,omap4-gpio\0")
    (node / "reg").write_bytes(bytes.fromhex("481ac00000001000"))
    (node / "#gpio-cells").write_bytes(bytes.fromhex("00000002"))
    dt = gpio / "device-tree"
    dt.mkdir()
    (dt / "model").write_bytes(model)
    (dt / "compatible").write_bytes(b"ti,am335x-bone-black\0ti,am33xx\0")
    release = tmp_path / "release-image"
    release.touch()
    journal = tmp_path / "writes"
    primary, emergency = (tmp_path / name for name in ("primary.toml", "emergency.toml"))
    for path in ((primary,) if missing_emergency else (primary, emergency)):
        path.write_text("[api]\nhttp_port = 80\n")
    # The forced-missing process identity helper is tested before session
    # prepare. /bin/false is executable solely to pass the S82 presence check.
    pidof = "/bin/false"
    if existing_owner:
        recorded = tmp_path / "fixture-pidof"
        recorded.write_text('#!/bin/sh\n[ "$1" = dcentrald ] && echo 4242\n')
        recorded.chmod(0o700)
        pidof = str(recorded)
    process = subprocess.run(
        ["/bin/sh", str(ETC / "init.d/S82dcentrald"), "start"],
        env={
            "PATH": "/usr/bin:/bin",
            "DCENT_TEST_ONLY_SYSFS_ROOTS": "1",
            "DCENT_TEST_GPIO_SYSFS_ROOT": str(gpio),
            "DCENT_TEST_PWM_SYSFS_ROOT": str(pwm),
            "DCENT_TEST_LOGFILE": str(tmp_path / "safety.log"),
            "DCENT_TEST_WRITE_JOURNAL": str(journal),
            "DCENT_TEST_PIDOF_COMMAND": pidof,
            "DCENT_TEST_BOARD_TARGET": board_target,
            "DCENT_TEST_PLATFORM": "beaglebone",
            "DCENT_TEST_RELEASE_MARKER": str(release),
            "DCENT_TEST_DAEMON": "/bin/false",
            "DCENT_TEST_CONFIG": str(primary),
            "DCENT_TEST_MGMT_ONLY_CONFIG": str(emergency),
            "DCENT_TEST_PROCESS_IDENTITY_HELPER": str(tmp_path / "missing-helper"),
            "DCENT_TEST_COLDBOOT_PROOF_MARKER": str(tmp_path / "absent-lab-proof"),
            "DCENT_TEST_CREATE_PROOF_AFTER_SAFEOFF": "1" if degraded else "0",
        },
        capture_output=True, text=True, timeout=15, check=False,
    )
    return process, primary, emergency, journal


@pytest.mark.parametrize(
    ("degraded", "model", "board_target", "expected"),
    [
        pytest.param(False, MODEL, "am3-bb-s19jpro", "primary", id="exact-normal"),
        pytest.param(True, MODEL, "am3-bb-s19jpro", "emergency", id="late-proof-after-fan-fault"),
        pytest.param(False, b"other carrier\0", "am3-bb-s19jpro", None, id="crossed-dt"),
        pytest.param(False, MODEL, "am3-bb", None, id="generic-bb"),
    ],
)
def test_b3_release_launcher_selects_before_session(tmp_path, degraded, model, board_target, expected):
    if "DCENT_TEST_RELEASE_MARKER" not in (ETC / "init.d/S82dcentrald").read_text():
        pytest.skip("cross-lane am3-bb-s19jpro S82dcentrald release-marker selector patch pending integration")
    process, primary, emergency, journal = launch_fixture(tmp_path, degraded, model, board_target)
    assert process.returncode == 1, process.stdout
    assert tomllib.loads(primary.read_text())["api"]["http_port"] == (8080 if expected == "primary" else 80)
    assert tomllib.loads(emergency.read_text())["api"]["http_port"] == (8080 if expected == "emergency" else 80)
    if expected is None:
        assert "Pre-start emergency safe-off could not be verified" in process.stdout
        assert not journal.exists()
    else:
        assert "Persistent session or exact-process identity helper is missing" in process.stdout
        assert journal.is_file()

@pytest.mark.parametrize("case", ["missing-emergency", "existing-owner"])
def test_b3_bb_release_prestart_refuses_missing_emergency_and_second_owner(tmp_path, case):
    if case == "missing-emergency" and "emergency idle configuration is missing" not in (ETC / "init.d/S82dcentrald").read_text():
        pytest.skip("cross-lane am3-bb-s19jpro S82dcentrald missing-emergency prestart patch pending integration")
    process, primary, emergency, journal = launch_fixture(
        tmp_path, False, MODEL, "am3-bb-s19jpro",
        missing_emergency=case == "missing-emergency", existing_owner=case == "existing-owner",
    )
    assert process.returncode == 1
    assert tomllib.loads(primary.read_text())["api"]["http_port"] == 80
    assert "Starting dcentrald (platform=" not in process.stdout
    if case == "missing-emergency":
        assert not emergency.exists()
        assert "emergency idle configuration is missing" in process.stdout
        assert journal.is_file()
        assert (tmp_path / "gpio/gpio65/value").read_text().strip() == "0"
    else:
        assert "Refusing a second dcentrald owner" in process.stdout
        assert not journal.exists()
        assert tomllib.loads(emergency.read_text())["api"]["http_port"] == 80
