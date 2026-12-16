"""Run the normal ESP OTA decision and writer against recording HTTP adapters."""
import asyncio
import hashlib
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from dcent_toolbox import core


@pytest.mark.parametrize("case", ["decline", "accept", "wrong-board", "wrong-model", "ambiguous-miner",
                                  "bad-role", "changed-image", "ds-only-maturity", "native",
                                  "missing-info", "missing-asic", "missing-proof", "unsigned"])
def test_axeos_crossgrade_disclosure_and_acknowledged_dispatch(case, monkeypatch, tmp_path):
    src = Path(__file__).absolute().parents[1] / "src/dcent_toolbox"
    ota_src = (src / "transport/ota.py").read_text()
    if "accept_crossgrade_risk" not in ota_src or "axeos_crossgrade" not in ota_src:
        pytest.skip("requires unmerged cross-lane toolbox-safety/ota.py patch (axeos_crossgrade)")
    monkeypatch.setattr(core, "__path__", [str(src / "core"), *core.__path__])
    spec = importlib.util.spec_from_file_location("dcent_toolbox.transport.b7_ota", src / "transport/ota.py")
    ota = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, ota)
    spec.loader.exec_module(ota)

    image = tmp_path / "update.bin"
    image.write_bytes(b"b7 synthetic application bytes")
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    ultra = case == "ds-only-maturity"
    model, pcb, chip = ("Ultra", "205", "BM1366") if ultra else ("Gamma", "601", "BM1370")
    manifest = SimpleNamespace(board_target="bitaxe-" + model.lower(), device_model=model.lower(),
                               update_payload={"sha256": digest if case != "changed-image" else "0" * 64})
    calls = []

    def gate(fw, **policy):
        calls.append(policy)
        assert fw == image and policy["required_payload_name"] == "update"
        return SimpleNamespace(ok=case != "bad-role", manifest_verified=case != "unsigned", manifest=manifest, detail="fixture gate")

    monkeypatch.setattr(ota, "validate_esp32_binary", lambda _: (True, "fixture app"))
    monkeypatch.setattr(ota, "validate_dcentaxe_esp_flash", gate)
    monkeypatch.setattr(ota, "_load_signed_manifest_headers", lambda *args, **kwargs: {})
    info = {"ASICModel": chip, "deviceModel": "Ultra" if case == "wrong-model" else model,
            "boardVersion": "205" if case == "wrong-board" else pcb}
    if case == "missing-info":
        info = None
    if case == "missing-asic":
        del info["ASICModel"]
    if case == "missing-proof":
        info = {"dcentaxe": {}}
    if case == "ambiguous-miner":
        info["minerModel"] = "LV08"
    if case == "native":
        info["dcentaxe"] = {"runtimeDeviceModel": model.lower()}
        info["boardTarget"] = manifest.board_target

    async def read(url, **kwargs):
        return info if url.endswith("/api/system/info") else {}

    monkeypatch.setattr(ota, "http_get_json", read)
    client = MagicMock()
    client.__aenter__ = AsyncMock(return_value=client)
    client.post = AsyncMock(return_value=SimpleNamespace(status_code=200))
    monkeypatch.setattr(ota.httpx, "AsyncClient", lambda **kwargs: client)
    result = asyncio.run(ota.ota_update_detailed("192.0.2.1", image, accept_crossgrade_risk=case not in ("decline", "native")))
    accepted = case in ("accept", "native")
    assert calls and result.accepted is accepted
    assert client.post.await_count == int(accepted)
    if case in ("accept", "decline", "ds-only-maturity"):
        assert result.risk_fields["crossgrade_tier"] == "Experimental"
        assert "USB recovery" in result.risk_fields["crossgrade_warning"]
    if case == "accept":
        assert "redacted dcent support bundle" in result.message
        assert client.post.await_args.kwargs["content"] == image.read_bytes()
    if case == "ds-only-maturity":
        assert result.risk_fields["risk_acknowledged"] is False
