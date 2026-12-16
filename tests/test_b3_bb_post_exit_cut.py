"""Exercise the exact S82 safety action used by the surviving BB supervisor.

The injected sysfs and device tree consist entirely of ordinary fixture files.
The fake cat only changes the designated PSU value observation. This models
stuck and unreadable GPIO65 without changing the successful GPIO59 result.
"""
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest


BOARD = Path(__file__).resolve().parents[2] / "dcentos/br2_external_dcentos/board"
S82 = BOARD / "beaglebone/am3-bb-s19jpro/rootfs-overlay/etc/init.d/S82dcentrald"


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def test_current_bb_s82_safety_cuts_board_enable_gpio59_and_sets_fans(tmp_path):
    gpio = tmp_path / "gpio"
    pwm = tmp_path / "pwm"
    log = tmp_path / "action.log"
    journal = tmp_path / "writes"
    put(gpio / "export", b"")
    put(gpio / "device-tree/model", b"BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0\0")
    put(gpio / "device-tree/compatible", b"ti,am335x-bone-black\0ti,am33xx\0")
    bank = gpio / "gpiochip64"
    put(bank / "base", b"64\n")
    put(bank / "ngpio", b"32\n")
    node = bank / "device/of_node"
    put(node / "compatible", b"ti,omap4-gpio\0")
    put(node / "#gpio-cells", struct.pack(">I", 2))
    put(node / "reg", struct.pack(">II", 0x481AC000, 0x1000))
    for number in [65, 59, 49, 60, 27, 22]:
        pin = gpio / f"gpio{number}"
        put(pin / "active_low", b"0\n")
        put(pin / "direction", b"out\n")
        put(pin / "value", b"1\n")
    fans = [pwm / "pwmchip0/pwm1", pwm / "pwmchip2/pwm0"]
    for fan in fans:
        put(fan / "enable", b"1\n")
        put(fan / "period", b"100000\n")
        put(fan / "duty_cycle", b"23000\n")
    action = subprocess.run(
        ["/bin/sh", str(S82), "safety"],
        env={
            "PATH": os.defpath,
            "PLATFORM": "beaglebone",
            "DCENT_TEST_ONLY_SYSFS_ROOTS": "1",
            "DCENT_TEST_GPIO_SYSFS_ROOT": str(gpio),
            "DCENT_TEST_PWM_SYSFS_ROOT": str(pwm),
            "DCENT_TEST_LOGFILE": str(log),
            "DCENT_TEST_WRITE_JOURNAL": str(journal),
            "DCENT_TEST_BOARD_TARGET": "am3-bb-s19jpro",
        },
        timeout=10,
        capture_output=True,
        text=True,
    )
    assert action.returncode == 0, action.stderr
    assert "safeoff-verified" in log.read_text()
    assert (gpio / "gpio59/value").read_text() == "0\n"
    assert f"{gpio}/gpio59/direction=low" in journal.read_text().splitlines()


@pytest.mark.parametrize("fault", ["confirmed-off", "missing", "still-on", "unconfirmed", "crossed-bank"])
def test_exact_bb_post_exit_cut(tmp_path, fault, record_property):
    if "gpio65" not in S82.read_text():
        pytest.skip("cross-lane am3-bb-s19jpro S82dcentrald gpio65 post-exit cut patch pending powercut integration")
    gpio = tmp_path / "gpio"
    pwm = tmp_path / "pwm"
    log = tmp_path / "action.log"
    journal = tmp_path / "writes"
    put(gpio / "export", b"")
    put(gpio / "device-tree/model", b"BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0\0")
    put(gpio / "device-tree/compatible", b"ti,am335x-bone-black\0ti,am33xx\0")
    bank = gpio / "gpiochip64"
    put(bank / "base", b"64\n")
    put(bank / "ngpio", b"32\n")
    node = bank / "device/of_node"
    put(node / "compatible", b"ti,omap4-gpio\0")
    put(node / "#gpio-cells", struct.pack(">I", 2))
    address = 0x44E07000 if fault == "crossed-bank" else 0x481AC000
    put(node / "reg", struct.pack(">II", address, 0x1000))
    for number in [65, 59, 49, 60, 27, 22]:
        if number == 65 and fault == "missing":
            continue
        pin = gpio / f"gpio{number}"
        put(pin / "active_low", b"1\n" if number == 65 else b"0\n")
        put(pin / "direction", b"out\n")
        put(pin / "value", b"1\n")
    fans = [pwm / "pwmchip0/pwm1", pwm / "pwmchip2/pwm0"]
    for fan in fans:
        put(fan / "enable", b"1\n")
        put(fan / "period", b"100000\n")
        put(fan / "duty_cycle", b"23000\n")
    # Timestamp the exact read returned to the actor, including fault injection.
    # This extra process is part of the fixture's measured elapsed time.
    observations = tmp_path / "observations.jsonl"
    reader = tmp_path / "observe.py"
    reader.write_text(
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        "path = Path(sys.argv[1])\n"
        "fault = os.environ['READ_FAULT'] if sys.argv[1] == os.environ['PSU_OBS'] else ''\n"
        "if fault == 'unconfirmed':\n"
        "    value = None\n"
        "elif fault == 'still-on':\n"
        "    value = '1\\n'\n"
        "else:\n"
        "    value = path.read_text()\n"
        "event = {'observed_ns': time.monotonic_ns(), 'path': str(path.relative_to(sys.argv[2])), "
        "'value': value.strip() if value is not None else None}\n"
        "with open(sys.argv[3], 'a') as log:\n"
        "    print(json.dumps(event), file=log)\n"
        "if value is None:\n"
        "    sys.exit(1)\n"
        "sys.stdout.write(value)\n"
    )
    fake = tmp_path / "bin/cat"
    put(fake, b'#!/bin/sh\n'
              b'case "$1" in "$PSU_OBS"|"$BOARD_OBS"|"$FAN1_OBS"|"$FAN2_OBS")\n'
              b'  exec "$PYTHON" -I "$OBSERVER" "$1" "$FIXTURE" "$OBS_LOG";;\n'
              b'esac\nexec /bin/cat "$@"\n')
    fake.chmod(0o755)
    started = time.monotonic_ns()
    action = subprocess.run(
        ["/bin/sh", str(S82), "safety"],
        env={
            "PATH": f"{fake.parent}:{os.defpath}",
            "PLATFORM": "beaglebone",
            "DCENT_TEST_ONLY_SYSFS_ROOTS": "1",
            "DCENT_TEST_GPIO_SYSFS_ROOT": str(gpio),
            "DCENT_TEST_PWM_SYSFS_ROOT": str(pwm),
            "DCENT_TEST_LOGFILE": str(log),
            "DCENT_TEST_WRITE_JOURNAL": str(journal),
            "DCENT_TEST_BOARD_TARGET": "am3-bb-s19jpro",
            "PSU_OBS": str(gpio / "gpio65/value"),
            "BOARD_OBS": str(gpio / "gpio59/value"),
            "FAN1_OBS": str(fans[0] / "duty_cycle"),
            "FAN2_OBS": str(fans[1] / "duty_cycle"),
            "PYTHON": sys.executable,
            "OBSERVER": str(reader),
            "FIXTURE": str(tmp_path),
            "OBS_LOG": str(observations),
            "READ_FAULT": fault,
        },
        timeout=10, capture_output=True, text=True,
    )
    finished = time.monotonic_ns()
    readings = [json.loads(line) for line in observations.read_text().splitlines()]
    assert readings
    for sample in readings:
        observed = sample.pop("observed_ns")
        assert started <= observed <= finished
        sample["elapsed_ns"] = observed - started
    assert any(s["path"] == "gpio/gpio59/value" and s["value"] == "0" for s in readings)
    record_property("b3_s82", json.dumps({
        "fault": fault, "rc": action.returncode, "elapsed_ns": finished - started,
        "readbacks": readings,
    }))
    writes = journal.read_text().splitlines()
    assert (gpio / "gpio59/value").read_text() == "0\n"
    assert f"{gpio}/gpio59/direction=low" in writes
    if fault == "confirmed-off":
        assert action.returncode == 0, action.stderr
        assert "safeoff-verified" in log.read_text()
        assert (gpio / "gpio65/value").read_text() == "0\n"
        assert writes.index(f"{gpio}/gpio65/direction=low") < writes.index(f"{gpio}/gpio65/active_low=0")
        assert writes.index(f"{gpio}/gpio65/active_low=0") < writes.index(f"{gpio}/gpio59/direction=low")
        assert all((fan / "duty_cycle").read_text() == "30000\n" for fan in fans)
    else:
        assert action.returncode != 0, (fault, log.read_text(), writes)
        assert "safeoff-failed gpio_cut=failed fan=preserved board_enable=verified" in log.read_text()
        assert "safeoff-verified" not in log.read_text()
        assert all((fan / "duty_cycle").read_text() == "23000\n" for fan in fans)
        assert all((fan / "enable").read_text() == "1\n" for fan in fans)
        assert not any(line.startswith(str(pwm) + "/") for line in writes)
        if fault == "crossed-bank":
            assert not any(line.startswith(str(gpio / "gpio65") + "/") for line in writes)
