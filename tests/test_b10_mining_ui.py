"""Offline browser observations. Full owner save-to-work stays a family qualification."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = ROOT / "tools/trackb/b10/contract"
SHARED = ROOT / "projects/dcent-ui-shared/mining-status.js"
PORTAL = Path("projects/dcentos-esp/dcentaxe/src/provisioning.rs")
POOL = Path("projects/dcentos/dashboard/src/components/wizard/PoolStep.tsx")
DASH = Path("projects/dcentos/dashboard")
CACHE = Path.home() / ".cache/ms-playwright"


def browser(**request):
    import shutil

    if not shutil.which("node"):
        pytest.skip("node unavailable")
    drivers = sorted((Path.home() / ".npm/_npx").glob("*/node_modules/playwright-core/package.json"))
    driver = next((p.parent for p in drivers if json.loads(p.read_bytes())["version"] == "1.65.1"), None)
    binary = CACHE / "chromium_headless_shell-1255/chrome-headless-shell-linux64/chrome-headless-shell"
    if driver is None or not binary.is_file():
        pytest.skip("Playwright 1.65.1 driver or offline chromium_headless_shell cache unavailable")
    result = subprocess.run(
        ["node", CONTRACT / "dom-fixture.cjs"], input=json.dumps({
            **request, "driver": str(driver), "browser": str(binary),
        }), capture_output=True, text=True, timeout=50,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    observation = json.loads(result.stdout)
    # Keep the observed values in the broker log even on historical assertion
    # failures. Hash assets locally and emit only these fixture results.
    sources = {"browser_fixture": (CONTRACT / "dom-fixture.cjs").read_bytes()}
    if request["operation"] == "wizard":
        sources["wizard_fixture"] = (CONTRACT / "wizard-browser.cjs").read_bytes()
    if "html" in request:
        sources["served_html"] = request["html"].encode()
    if "componentDir" in request:
        sources["component"] = (Path(request["componentDir"]) / "PoolStep.tsx").read_bytes()
    for name in ("module", "component", "policy"):
        if name in request:
            sources[name] = Path(request[name]).read_bytes()
    for name, data in request.get("assets", {}).items():
        sources[name] = data.encode()
    print("B10_UI_OBSERVATION " + json.dumps({
        "operation": request["operation"], "family": request.get("family"),
        "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()},
        "observation": observation,
    }, separators=(",", ":")))
    return observation


def portal_observation(source):
    template = re.search(r'const PORTAL_WIZARD_HTML: &str = r#"(.*?)"#;', source, re.S)
    assert template
    assert 'PORTAL_WIZARD_HTML' in source.split('fn portal_html(', 1)[1].split('const PORTAL_WIZARD_HTML:', 1)[0]
    html = template[1].replace("{{MODEL_OPTIONS}}", '<option value="gamma">Gamma</option>')
    for key, value in {"DEFAULT_MODEL": "gamma", "DEFAULT_FREQ": "525", "DEFAULT_VOLT": "1150",
                       "LORA_MODE_DISABLED": "disabled", "AP_SSID": "Fixture", "AP_PASSWORD": ""}.items():
        html = html.replace("{{" + key + "}}", value)
    return browser(operation="portal", family="esp", html=html)


def test_esp_portal():
    result = portal_observation((ROOT / PORTAL).read_text())
    assert result["suppliedPool"] is False, "first-run form supplied a pool without owner input"
    assert result == dict(suppliedPool=False, suppliedWorker=False, emptyPoolInvalid=True,
                          action="/api/config", method="post", fund=True)


def dashboard_dependencies():
    common = Path(subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], cwd=ROOT, text=True).strip())
    deps = (ROOT / DASH / "node_modules")
    if not deps.is_dir():
        cached = common.parent / DASH
        assert (cached / "package-lock.json").read_bytes() == (ROOT / DASH / "package-lock.json").read_bytes()
        deps = cached / "node_modules"
    return deps


def antminer_observation(component):
    return browser(operation="antminer", family="antminer", componentDir=str(component.parent), dependencies=str(dashboard_dependencies()))


def test_antminer_owner_input():
    result = antminer_observation(ROOT / POOL)
    assert result["suppliedPool"] is False, "Heating mode supplied a pool without owner input"
    assert result == dict(suppliedPool=False, suppliedWorker=False, chosenPool=True,
                          selectedWorker=False, ownerWorker=True, clearedOwner=True)


BASE_DATA = {
    "antminer": {"hashrate_5s_ghs": 1000, "mode": "standard", "mining_capable": True,
                 "power": {"watts": 27, "source": "estimated"}},
    "esp": {"hashRate_1m": 1000, "power": 27, "dcentaxe": {"miningEnabled": True,
            "deployment": {"supportTier": "experimental", "evidenceLevel": "inferred"},
            "power": {"source": "measured"}}},
    "avalon": {"sys_status": 1, "realtime_hash": 1, "power": 27},
    "whatsminer": {"mining": {"state": "mining"}, "metrics": {"hashrate_ths": 1, "power_watts": 27}},
}
IDLE = {
    "antminer": ({"hashrate_5s_ghs": 0}, "idle"),
    "esp": ({"dcentaxe": {"miningEnabled": False}, "hashRate": 200}, "stopped"),
    "avalon": ({"sys_status": 2, "realtime_hash": 1}, "stopped"),
    "whatsminer": ({"mining": {"state": "stopped", "message": "No transport"}}, "stopped"),
}


@pytest.mark.parametrize("family", list(BASE_DATA))
def test_render_controls(family):
    data = BASE_DATA[family]
    idle, expected_idle = IDLE[family]
    context = {"fresh": True}
    rows = [
        (data, context, "hashing"), (idle, context, expected_idle),
        (data, {**context, "external": True}, "external"), ({}, context, "unavailable"),
        (data, {**context, "powerFresh": False}, "hashing"),
        (data, {"fresh": False}, "unavailable"),
        (data, {**context, "interlock": "<b>Thermal cut</b>"}, "interlock"),
        (data, {**context, "consentRequired": True}, "consent"),
    ]
    # The two static Linux domains lack a power-provenance wire field. An
    # unrecognized future marker must not turn generated watts into a wall
    # measurement. ESP and Antminer have real source fields.
    modeled = dict(data, power_source="estimated")
    metered = dict(data, power_source="measured")
    if family == "antminer":
        modeled["power"] = {"watts": 27, "source": "estimated"}
        metered["power"] = {"watts": 27, "source_detail": "pmbus_measured"}
    elif family == "esp":
        modeled["dcentaxe"] = {**data["dcentaxe"], "power": {"source": "estimated"}}
        metered["dcentaxe"] = {**data["dcentaxe"], "power": {"source": "measured"}}
    rows.extend([
        (modeled, context, "hashing"), (metered, context, "hashing"),
        ({**data, "mode": "standard"}, {**context, "localMode": "heater"}, "hashing"),
    ])
    results = browser(operation="render", family=family, module=str(SHARED), rows=[
        {"family": family, "data": payload, "context": options} for payload, options, _ in rows
    ])
    assert [item["state"] for item in results] == [expected for _, _, expected in rows]
    assert results[3]["miningCapable"] is None
    assert results[4]["power"] is None and results[5]["power"] is None
    assert "stale" in results[5]["text"] and results[3]["reason"] is None
    assert results[6]["htmlElements"] == 0 and "<b>Thermal cut</b>" in results[6]["text"]
    assert results[0]["power"]["source"] == {
        "antminer": "modeled", "esp": "measured", "avalon": "reported PSU output",
        "whatsminer": "source unavailable",
    }[family]
    if family in {"esp", "antminer"}:
        assert [item["power"]["source"] for item in results[8:10]] == ["modeled", "measured"]
    else:
        assert results[8]["power"] == results[9]["power"] == results[0]["power"]
    assert results[10]["modeMismatch"] and "Device mode Standard" in results[10]["text"]
    assert "27 W (" in results[8]["text"] and "27 W (" in results[9]["text"]
    if family == "esp":
        assert results[0]["evidence"] == "inferred" and results[0]["channel"] == "experimental"


def test_disclosure_and_mode_disagreement():
    fixture = {"channel": "Experimental", "evidence": "S", "risk": "Synthetic replay only"}
    view, = browser(operation="render", family="antminer", module=str(SHARED), rows=[
        {"family": "antminer", "data": BASE_DATA["antminer"],
         "context": {"fresh": True, "release": fixture, "localMode": "heater"}}])
    assert view["modeMismatch"] and view["deviceMode"] == "standard"
    assert all(value in view["text"] for value in fixture.values())
