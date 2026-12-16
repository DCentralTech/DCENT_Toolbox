"""Exercise heat units, currency and absent tach on the production readout."""
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DASHBOARD = Path("projects/dcentos/dashboard")
RENDER = ROOT / "tools/trackb/b10/heating/render.cjs"


class Readouts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.values = []
        self.in_value = False

    def handle_starttag(self, tag, attrs):
        if tag == "strong" and "heater-big-value" in dict(attrs).get("class", "").split():
            self.in_value = True
            self.values.append("")

    def handle_endtag(self, tag):
        if tag == "strong":
            self.in_value = False

    def handle_data(self, data):
        if self.in_value:
            self.values[-1] += data


def check_readout(dashboard, tmp_path):
    if not shutil.which("node"):
        pytest.skip("node unavailable")
    deps = dashboard / "node_modules"
    if not deps.is_dir():
        common = subprocess.check_output(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT, text=True
        ).strip()
        cache = Path(common).parent / DASHBOARD
        if not (cache / "node_modules").is_dir():
            pytest.skip("dashboard node_modules unavailable")
        assert (cache / "package-lock.json").read_bytes() == (dashboard / "package-lock.json").read_bytes()
        deps = cache / "node_modules"
    html = subprocess.check_output(
        ["node", RENDER, dashboard, deps, tmp_path / "readout.cjs"], text=True
    )
    parser = Readouts()
    parser.feed(html)
    print("B10-READOUT", {"displayed": parser.values, "thermal_kw": "1.5 kW thermal" in html, "five_point_one": "5.1 kW" in html})
    assert "1.5 kW thermal" in html
    assert [value.replace(",", "").replace("\u202f", "") for value in parser.values] == [
        "5118 BTU/h", "1500 W", "—"
    ]
    assert "€" in html and ("7.20" in html or "7,20" in html)


def test_readout_1500w(tmp_path):
    check_readout(ROOT / DASHBOARD, tmp_path)


def check_schedule_contract(component):
    import json
    from .test_b10_mining_ui import CACHE, dashboard_dependencies

    if not shutil.which("node"):
        pytest.skip("node unavailable")
    driver = next((p.parent for p in sorted((Path.home() / ".npm/_npx").glob("*/node_modules/playwright-core/package.json"))
                   if json.loads(p.read_bytes())["version"] == "1.65.1"), None)
    binary = CACHE / "chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell"
    if driver is None or not binary.is_file():
        pytest.skip("Playwright 1.65.1 driver or offline chromium_headless_shell cache unavailable")
    result = subprocess.check_output([
        "node", RENDER.with_name("schedule.cjs"), component, dashboard_dependencies(), driver, binary,
    ], text=True, timeout=50)
    observed = json.loads(result)
    print("B10-SCHEDULE", json.dumps(observed))
    assert observed["alert"] == ["warning", "422: schedule rejected"]
    for row in observed["observations"]:
        valid = row["watts"] == 0 or 200 <= row["watts"] <= 1800
        assert (row["denied"], row["writes"], row["saved"]) == (not valid, int(valid), valid)


def test_schedule_contract():
    check_schedule_contract(ROOT / DASHBOARD / "src/components/features/TouScheduler.tsx")


def test_room_dispatch():
    import json
    from .test_b10_mining_ui import CACHE, dashboard_dependencies

    if not shutil.which("node"):
        pytest.skip("node unavailable")
    driver = next((p.parent for p in sorted((Path.home() / ".npm/_npx").glob("*/node_modules/playwright-core/package.json"))
                   if json.loads(p.read_bytes())["version"] == "1.65.1"), None)
    binary = CACHE / "chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell"
    if driver is None or not binary.is_file():
        pytest.skip("Playwright 1.65.1 driver or offline chromium_headless_shell cache unavailable")
    component = ROOT / DASHBOARD / "src/components/basic/HeaterSensorSource.tsx"
    result = subprocess.check_output([
        "node", RENDER.with_name("room.cjs"), component, dashboard_dependencies(), driver, binary,
    ], text=True, timeout=60)
    observed = json.loads(result)
    print("B10-ROOM", json.dumps(observed))
    assert observed["invalid"]["writes"] == 0 and observed["invalid"]["toast"][1] == "warning"
    assert observed["writes"] == [
        ["/api/home/room-target", "POST", {"mode": "setpoint", "target_c": temp}]
        for temp in (21.5, 25)
    ]
    assert observed["refusal"] == ["Failed to change room setpoint", "error"]
    assert observed["accepted"] == 21500 and observed["holds"] == ["operator"]
