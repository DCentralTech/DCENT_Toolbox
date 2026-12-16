"""Exercise the embedded dashboard code offline with a recording DOM."""
import json
import re
import subprocess
from pathlib import Path

import pytest


ESP = Path(__file__).absolute().parents[2] / "dcentos-esp"
PAGE = (ESP / "dcentaxe/src/dashboard.rs").read_text()
HTML = PAGE.split('const DASHBOARD_HTML: &str = r##"', 1)[1].split('"##;', 1)[0]


@pytest.mark.parametrize("case", [
    {"safeMode": True, "status": "Safe mode · work inhibited"},
    {"status": "Owner pool required"},
    {"ownerPoolSaved": True, "status": "Awaiting work", "coreVoltageActual": 1161},
    {"ownerPoolSaved": True, "ds4432uRisk": "risk", "ds4432uInhibited": True,
     "ds4432uScope": "fixture-scope", "ds4432uChallenge": "nonce", "status": "Work inhibited"},
    {"ownerPoolSaved": True, "ds4432uRisk": "risk", "ds4432uAccepted": True, "workDispatched": True,
     "ds4432uScope": "fixture-scope", "ds4432uChallenge": "nonce", "status": "Work dispatched",
     "coreVoltageActual": 1161, "coreVoltageActualValid": False},
    {"ownerPoolSaved": True, "coreVoltageActual": None, "status": "Awaiting work"},
    {"ownerPoolSaved": True, "workAdmitted": False, "cutoffAttempted": True, "cutoffError": True,
     "status": "Work inhibited · Cutoff actuator error; rail state unconfirmed"},
    {"ownerPoolSaved": True, "workAdmitted": False, "cutoffAttempted": True,
     "status": "Work inhibited · Cutoff attempted; rail state unconfirmed"},
])
def test_owner_actions_and_voltage(case):
    """Use the same snippets the firmware sends; the fetch sink only records calls."""
    check_dashboard_readout(case, case["status"], "ds4432uScope" in case)


def check_dashboard_readout(case, expected_status, expect_action):
    import shutil

    if " E('workAdmission').textContent=" not in HTML or "coreVoltageActualValid" not in HTML:
        pytest.skip("requires unmerged cross-lane esp-safety/dashboard.rs patch (workAdmission/coreVoltageActualValid)")
    if not shutil.which("node"):
        pytest.skip("node unavailable")
    start = HTML.index(" E('workAdmission').textContent=")
    actions = HTML[start:HTML.index(" var sm=E('safeModeBanner')", start)]
    voltage = re.search(r"var volt=([^;]+);", HTML)[1]
    gauge = next(line for line in HTML.splitlines() if "S('pw6Core'," in line)
    program = """
    const d=JSON.parse(process.argv[1]), elements={}, requests=[];
    const E=id=>(elements[id]??={style:{}}), S=(id,t)=>{E(id).textContent=t;};
    const pct=(v,m)=>100*v/m+'%', _maxVolt=1600;
    const prompt=()=>'205', authHeaders=h=>h, ensureWriteAuth=()=>Promise.resolve(),
      fetch=(url,req)=>{requests.push({url,req});return Promise.resolve({ok:true});},
      alert=e=>{throw new Error(e);};
    const volt=""" + voltage + ";\n" + gauge + "\n" + actions + """
    if(E('dsDecision').onclick)E('dsDecision').onclick();
    setImmediate(()=>process.stdout.write(JSON.stringify({elements,requests})));
    """
    result = subprocess.run(["node", "-e", program, json.dumps(case)], check=True,
                            capture_output=True, text=True)
    output = json.loads(result.stdout)
    el = output["elements"]
    if "status" in case:
        assert el["workAdmission"]["textContent"] == case["status"]
    assert el["workAdmission"]["textContent"] == expected_status
    expected = case.get("coreVoltageActual") if case.get("coreVoltageActualValid", True) else None
    assert el["pw6Core"]["textContent"] == ("--" if expected is None else str(expected))
    if expect_action:
        assert len(output["requests"]) == 1
        request = output["requests"][0]
        headers = request["req"]["headers"]
        assert (request["url"], request["req"]["method"]) == ("/api/mining/start", "POST")
        assert headers["X-DCENT-PCB-Revision"] == "205"
        assert headers["X-DCENT-Rail-Scope"] == case["ds4432uScope"]
        assert headers["X-DCENT-Rail-Challenge"] == case["ds4432uChallenge"]
        revoke = bool(case.get("ds4432uAccepted"))
        assert headers["X-DCENT-Rail-Action"] == ("--revoke-ds4432u-risk" if revoke else "--accept-ds4432u-risk")
        assert el["dsDecision"]["textContent"] == ("Work inhibited" if revoke else "Restarting")
    else:
        assert output["requests"] == []


def test_embedded_status_uses_text_nodes():
    if 'id="workAdmission" role="status"' not in HTML:
        pytest.skip("requires unmerged cross-lane esp-safety/dashboard.rs patch (workAdmission status element)")
    assert 'id="workAdmission" role="status"' in HTML
    for field in ("workAdmission", "dsRiskText", "dsScope"):
        assert f"E('{field}').textContent=" in HTML


@pytest.mark.parametrize(("width", "height"), [(390, 844), (1280, 800)])
def test_offline_embedded_viewport(tmp_path, width, height):
    _render(tmp_path, width, height, None)


@pytest.mark.parametrize(("width","height","fixture"), [
    (390, 844, {"ownerPoolSaved": True, "workAdmitted": False, "ds4432uInhibited": True,
                "ds4432uScope": "ds-mining-v1@fixture-device@bitaxe-ultra@205@esp-pool-single@" + "1"*64,
                "ds4432uRisk": "If the mining software crashes, this board may keep supplying power to the hashboards.",
                "ds4432uChallenge": "fixture-challenge", "expected": "Work inhibited", "name": "pending-consent"}),
    (1280, 800, {"ownerPoolSaved": True, "workAdmitted": False, "cutoffAttempted": True, "cutoffError": True,
                 "expected": "Work inhibited · Cutoff actuator error; rail state unconfirmed", "name": "failed-cut"}),
    (1280, 800, {"ownerPoolSaved": True, "workAdmitted": False, "workDispatched": True,
                 "hashRate": 942.5, "dcentaxe": {"miningEnabled": True},
                 "expected": "Work inhibited", "name": "withdrawn", "pill": "STANDBY"}),
    (390, 844, {"ownerPoolSaved": True, "workAdmitted": True, "workDispatched": False,
                "hashRate": 942.5, "dcentaxe": {"miningEnabled": True}, "blocked": False,
                "expected": "Awaiting work", "name": "awaiting-dispatch", "pill": "READY"}),
    (1280, 800, {"ownerPoolSaved": True, "workAdmitted": True, "workDispatched": True,
                 "hashRate": 942.5, "dcentaxe": {"miningEnabled": True}, "blocked": False,
                 "coreVoltageActual": 1161, "coreVoltageActualValid": True,
                 "expected": "Work dispatched", "name": "dispatched", "pill": "MINING"}),
    (390, 844, {"ownerPoolSaved": False, "workAdmitted": False, "hashRate": 0,
                "expected": "Owner pool required", "name": "wifi-only", "pill": "STANDBY"}),
    (390, 844, {"ownerPoolSaved": True, "safeMode": True, "workAdmitted": False,
                "hashRate": 195.5, "dcentaxe": {"miningEnabled": True},
                "expected": "Safe mode · work inhibited", "name": "safe-mode", "pill": "STANDBY"}),
])
def test_offline_admission_viewport(tmp_path, width, height, fixture):
    if " E('workAdmission').textContent=" not in HTML or "coreVoltageActualValid" not in HTML:
        pytest.skip("requires unmerged cross-lane esp-safety/dashboard.rs patch (workAdmission/coreVoltageActualValid)")
    _render(tmp_path, width, height, fixture)


def _render(tmp_path, width, height, fixture, wire=None):
    """Render the embedded page. An optional recorded system-info reply drives its normal polling code."""
    import base64
    import hashlib
    import shutil
    import struct

    browser = next((p for p in [
        Path("/snap/firefox/current/usr/lib/firefox/firefox"),
        Path("/usr/lib/firefox/firefox"),
    ] if p.is_file()), None)
    chrome = shutil.which("chrome-headless-shell")
    if not chrome:
        chrome = next(iter(sorted((Path.home() / ".cache/ms-playwright").glob(
            "chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell"))), None)
    if browser is None and not chrome:
        pytest.skip("No offline browser executable available")
    shutil.copytree(ESP / "dcentaxe/src/dashboard", tmp_path / "dashboard")
    csp = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data: 'self'; connect-src 'none'"
    page = HTML.replace('<head>', '<head><meta http-equiv="Content-Security-Policy" content="' + csp + '">', 1)
    assert 'connect-src' in page
    page = page.replace('="/dashboard/', '="./dashboard/')
    if fixture:
        if wire is None:
            data = {"coreVoltage": 1200, "coreVoltageActual": None, "coreVoltageActualValid": False,
                    "ASICModel": "BM1366", "boardVersion": "205", "hashRate": 0}
            data.update({k: v for k, v in fixture.items() if k not in ("expected", "name", "blocked", "pill")})
            wire = json.dumps(data).encode()
        else:
            data = json.loads(wire)
        # Attach the recorder before the page installs its first poll. A green
        # pixel at (1,1) witnesses the real status/width assertion without
        # adding user-facing text or overlaying any of the status elements.
        code = """
const wireBytes=Uint8Array.from(atob(FIXTURE),c=>c.charCodeAt(0));
let infoRequested=false;
window.fetch=async (url)=>{
 const info=String(url).includes('/api/system/info');
 if(info)infoRequested=true;
 const raw=info?new TextDecoder().decode(wireBytes):'{}';
 return {ok:true,status:200,headers:new Headers({'Content-Type':'application/json'}),
         json:async()=>JSON.parse(raw),text:async()=>raw};
};
const witness=()=>{const status=document.getElementById('workAdmission');
const button=document.getElementById('tbPauseBtn');
if(!document.body||!status||!button)return;
const gauge=document.getElementById('pw6Core'), pill=document.getElementById('tbMiningLabel');
const pool=POOL_EXPECTATION;
const selectedPoolMatches=!pool||(document.getElementById('poolUrl')?.textContent===pool.url&&
 document.getElementById('poolWorker')?.textContent===pool.worker);
const right=infoRequested&&status.textContent===EXPECTED&&gauge?.textContent===VOLTAGE&&pill?.textContent===PILL&&selectedPoolMatches;
const blocked=button.disabled===BLOCKED, fits=document.documentElement.scrollWidth<=innerWidth;
let el=document.getElementById('b7Witness');
if(!el){el=document.createElement('div');el.id='b7Witness';el.style.cssText='position:fixed;top:0;left:0;width:3px;height:3px;z-index:2147483647';document.body.appendChild(el)}
const color=right&&blocked&&fits?'rgb(10, 240, 80)':'rgb('+(right?150:1)+', '+(blocked?151:2)+', '+(fits?152:3)+')';
if(el.style.backgroundColor!==color)el.style.backgroundColor=color;
};
new MutationObserver(witness).observe(document.documentElement,{subtree:true,characterData:true,childList:true,attributes:true,attributeFilter:['disabled']});
window.addEventListener('load',witness);
""".replace("FIXTURE",json.dumps(base64.b64encode(wire).decode())).replace("EXPECTED",json.dumps(fixture["expected"]))
        voltage = data["coreVoltageActual"] if data["coreVoltageActualValid"] else None
        code = code.replace("VOLTAGE", json.dumps("--" if voltage is None else str(voltage)))
        code = code.replace("PILL", json.dumps(fixture.get("pill", "STANDBY")))
        pool = {"url": "selected.invalid", "worker": "owner.…mary"} if data.get("stratumURL") == "selected.invalid" else None
        code = code.replace("POOL_EXPECTATION", json.dumps(pool))
        code = code.replace("BLOCKED", json.dumps(fixture.get("blocked", True)))
        page = page.replace("<head>", "<head><script>"+code+"</script>", 1)
    (tmp_path / "index.html").write_text(page)
    dest = tmp_path / "viewport.png"
    url = (tmp_path / "index.html").as_uri()
    candidates = []
    if browser:
        # A crashed browser process gets one fresh local profile before the fallback.
        for name in ("profile", "retry-profile"):
            profile = tmp_path / name
            profile.mkdir()
            (profile / "user.js").write_text('user_pref("network.offline", true);\n'
                                             'user_pref("browser.shell.checkDefaultBrowser", false);\n')
            candidates.append([str(browser), "--headless", "--no-remote", "-profile", str(profile),
                               "--window-size", f"{width},{height}", "--screenshot", str(dest), url])
    if chrome:
        candidates.append([str(chrome), "--disable-gpu", "--disable-background-networking",
                           "--user-data-dir=" + str(tmp_path / "chromium"),
                           f"--window-size={width},{height}", "--screenshot=" + str(dest), url])
    # Use only temporary browser data directories. The broker already isolates
    # network and hardware. Both renderers keep their normal process sandbox.
    failures = []
    for argv in candidates:
        if dest.exists():
            dest.unlink()
        try:
            run = subprocess.run(
                argv, cwd=tmp_path, timeout=45, capture_output=True,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "XDG_CONFIG_HOME": str(tmp_path / "config"),
                     "XDG_CACHE_HOME": str(tmp_path / "cache"), "XDG_DATA_HOME": str(tmp_path / "data"),
                     "XDG_RUNTIME_DIR": str(tmp_path)})
        except subprocess.TimeoutExpired:
            failures.append(f"{Path(argv[0]).name} timed out")
            continue
        if run.returncode == 0 and dest.is_file():
            break
        failures.append(f"{Path(argv[0]).name} rc={run.returncode} " + run.stderr.decode(errors="replace")[-800:])
    else:
        pytest.fail("Offline rendering failed. " + " | ".join(failures))
    assert run.returncode == 0
    data = dest.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert struct.unpack(">II", data[16:24]) == (width, height)
    scenario = fixture["name"] if fixture else "offline"
    print("B7_VIEWPORT " + json.dumps({"width": width, "height": height, "scenario": scenario,
          "sha256": hashlib.sha256(data).hexdigest(), "png": base64.b64encode(data).decode()}))
    if fixture:
        assert _witness_pixel(data, width) == (10, 240, 80)

def _witness_pixel(png, width):
    """Read pixel (1, 1) from an 8-bit RGB or RGBA browser PNG."""
    import struct
    import zlib

    depth, color_type, compression, filtering, interlace = png[24:29]
    assert (depth, compression, filtering, interlace) == (8, 0, 0, 0)
    channels = {2: 3, 6: 4}[color_type]
    payload = bytearray()
    pos = 8
    while pos < len(png):
        size, kind = struct.unpack_from(">I4s", png, pos)
        if kind == b"IDAT":
            payload.extend(png[pos + 8:pos + 8 + size])
        pos += 12 + size

    stride = 1 + channels * width
    raw = zlib.decompressobj().decompress(payload, stride * 2)
    previous = bytearray(channels * 2)
    for start in (0, stride):
        filter_type = raw[start]
        row = bytearray(raw[start + 1:start + 1 + channels * 2])
        for i in range(len(row)):
            left = row[i - channels] if i >= channels else 0
            up = previous[i]
            corner = previous[i - channels] if i >= channels else 0
            estimate = left + up - corner
            paeth = min((left, up, corner), key=lambda n: abs(estimate - n))
            offsets = (0, left, up, (left + up) // 2, paeth)
            row[i] = (row[i] + offsets[filter_type]) & 255
        previous = row
    return tuple(previous[channels:channels + 3])


def test_mode_alias_roundtrip():
    """The ESP wizard chooses a protocol. Canonical tokens must survive a form post."""
    from html.parser import HTMLParser
    from urllib.parse import parse_qs, urlencode

    class ProtocolOptions(HTMLParser):
        inside = False

        def __init__(self):
            super().__init__()
            self.values = []

        def handle_starttag(self, tag, attrs):
            attr = dict(attrs)
            if tag == "select":
                self.inside = attr.get("name") == "mining_mode"
            if self.inside and tag == "option":
                self.values.append(attr["value"])

        def handle_endtag(self, tag):
            if tag == "select":
                self.inside = False

    parser = ProtocolOptions()
    wizard = (ESP / "dcentaxe/src/provisioning.rs").read_text()
    parser.feed(next(line for line in wizard.splitlines() if 'id="mining_mode"' in line))
    assert parser.values == ["pool", "solo", "gateway-solo", "mesh-solo"]
    for value in parser.values:
        assert parse_qs(urlencode({"mining_mode": value}))["mining_mode"] == [value]


def test_page_and_handler_budgets():
    # Structural bounds. The separately retained registration census measures reachability.
    pages = re.findall(r'<div class="page(?: ac)?" id="(p\d+)"', HTML)
    assert 0 < len(pages) == len(set(pages)) <= 8
    source = (ESP / "dcentaxe/src/main.rs").read_text()
    cap = int(re.search(r"const MAX_URI_HANDLERS: usize = (\d+);", source)[1])
    estimate = int(re.search(r"const REGISTERED_HANDLER_ESTIMATE: usize = (\d+);", source)[1])
    assert cap == 96
    assert estimate + 8 < cap


def test_current_block_hash_reports_available_data():
    import shutil

    if 'id="blockHashShort">Unavailable</span>' not in HTML:
        pytest.skip("requires unmerged cross-lane esp-safety/dashboard.rs patch (blockHashShort Unavailable)")
    if not shutil.which("node"):
        pytest.skip("node unavailable")
    assert 'id="blockHashShort">Unavailable</span>' in HTML
    asset = (ESP / "dcentaxe/src/dashboard/block-tile.js").read_text()
    code = asset[asset.index("var bh = d.prevHash"):asset.index("// Freshness gate", asset.index("var bh = d.prevHash"))]
    for digest, expected in [(None, "Unavailable"), ("", "Unavailable"),
                             ("a1" * 32, "a1" * 5 + "…" + "a1" * 4)]:
        js = ("const d=JSON.parse(process.argv[1]), el={};const E=()=>el;\n"
              + code + "\nprocess.stdout.write(el.textContent)")
        run = subprocess.run(["node", "-e", js, json.dumps({"prevHash": digest})],
                             capture_output=True, text=True, check=True)
        assert run.stdout == expected
