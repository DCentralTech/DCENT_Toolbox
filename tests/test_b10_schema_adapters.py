"""Run four version-neutral responses through each real dashboard reader."""
import json
import re
from pathlib import Path

import pytest

from .test_b10_mining_ui import BASE_DATA, CONTRACT, DASH, POOL, ROOT, browser, dashboard_dependencies

ESP = Path("projects/dcentos-esp/dcentaxe/src/dashboard.rs")
AVALON = Path("projects/dcentos-avalon/meta-dcent-nano3s/recipes-apps/miner-web/files/dashboard.html")
WM = Path("projects/dcentos-whatsminer/dcentrald/dcentrald/src/dashboard")
SHARED = Path("projects/dcent-ui-shared/mining-status.js")
CASES = json.loads((CONTRACT / "schema-projections.json").read_text())


def run_family(family, checkout, support_root):
    assets = {}
    shared = (checkout / SHARED).read_text()
    if family == "avalon":
        html = (checkout / AVALON).read_text()
        assets["/mining-status.js"] = shared
        route, selector = "/api/v1/dashboard", "#mining-observation"
    elif family == "whatsminer":
        html = (checkout / WM / "index.html").read_text()
        hook = (checkout / WM.parent / "dashboard.rs").read_text()
        embedded = (support_root / WM / "mining-status.js").read_text()
        assert embedded == shared
        if 'include_str!("dashboard/mining-status.js")' not in hook:
            pytest.skip("requires unmerged cross-lane thermal/whatsminer dashboard.rs patch (mining-status.js include_str!)")
        assert 'include_str!("dashboard/mining-status.js")' in hook
        assets["/assets/dashboard.js"] = embedded + "\n" + (checkout / WM / "dashboard.js").read_text()
        route, selector = "/api/status", "#mining-observation"
    elif family == "esp":
        source = (checkout / ESP).read_text()
        literal = re.search(r'const DASHBOARD_HTML: &str = r##"(.*?)"##;', source, re.S)
        if not literal or 'mining-status.js")' not in source:
            pytest.skip("requires unmerged cross-lane esp-safety/dashboard.rs patch (mining-status.js include_str!)")
        assert literal and 'mining-status.js")' in source
        html = literal[1]
        for name in re.findall(r'<script src="(/dashboard/[\w.-]+\.js)"', html):
            asset = (support_root / ESP.parent / name[1:]).read_text()
            assets[name] = shared + "\n" + asset if name.endswith("/core.js") else asset
        route, selector = "/api/system/info", "#miningObservation"
    else:
        html = '<!doctype html><main></main><script src="/reader.js"></script>'
        route, selector = "/api/status", 'main p[role="status"]'

    data = dict(BASE_DATA[family])
    data.pop("mode", None)
    data.pop("mining_capable", None)
    if family == "whatsminer":
        data["device"] = {"model": "Fixture"}
    results = browser(
        operation="projection", html=html, assets=assets, family=family, route=route, selector=selector,
        rows=[{**data, **row["wire"]} for row in CASES],
        antComponent=str(checkout / POOL), antClient=str(support_root / DASH / "src/api/client.ts"),
        dependencies=str(dashboard_dependencies()),
    )
    assert len(results) == len(CASES)
    for row, observed in zip(CASES, results):
        assert observed["read"] >= 1, row["id"]
        assert "Device mode " + row["mode"] in observed["text"], row["id"]
        assert ("Heating available" if row["capable"] else "Heating unavailable") in observed["text"], row["id"]


@pytest.mark.parametrize("family", list(BASE_DATA))
def test_adapter(family):
    run_family(family, ROOT, ROOT)
