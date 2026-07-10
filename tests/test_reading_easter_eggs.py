"""Bundled TUI reading easter eggs."""

from __future__ import annotations

from importlib import resources

import pytest

from dcent_toolbox.tui.assets.readings import load_reading, list_readings
from dcent_toolbox.tui.tools import ToolSpec, list_tools


def _specs_by_name() -> dict[str, ToolSpec]:
    return {spec.name: spec for spec in list_tools()}


def test_bundled_readings_load_from_package_resources() -> None:
    metas = {meta.id: meta for meta in list_readings()}
    assert {"bitcoin-whitepaper", "cyberspace-independence"} <= set(metas)

    cyber = load_reading("cyberspace-independence")
    assert "A Declaration of the Independence of Cyberspace" in cyber.text
    assert "Governments of the Industrial World" in cyber.text
    assert cyber.source_url == "https://www.eff.org/cyberspace-independence"

    bitcoin = load_reading("bitcoin-whitepaper")
    assert "Bitcoin: A Peer-to-Peer Electronic Cash System" in bitcoin.text
    assert "Satoshi Nakamoto" in bitcoin.text
    assert bitcoin.source_url == "https://bitcoin.org/bitcoin.pdf"


def test_original_bitcoin_pdf_is_bundled() -> None:
    pdf = resources.files("dcent_toolbox.tui.assets").joinpath(
        "readings",
        "bitcoin.pdf",
    )
    data = pdf.read_bytes()
    assert data.startswith(b"%PDF")
    assert len(data) > 100_000


def test_reading_palette_entries_are_read_only_and_local() -> None:
    specs = _specs_by_name()
    for name in ("read-bitcoin-whitepaper", "read-cyberspace-independence"):
        spec = specs[name]
        assert spec.risk == "read"
        assert spec.requires_target is False
        assert spec.supports_bulk is False
        assert spec.has_plan_mode is False
        assert "offline" in spec.description.lower() or "bundled" in spec.description.lower()


@pytest.mark.asyncio
async def test_main_screen_routes_readings_to_modal_without_tool_launcher() -> None:
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets.reading import ReadingModal

    app = DcentToolboxTUI(seed=27, enable_audio=False, enable_fx=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        launches: list[str] = []
        screen._launch_tool = lambda spec, targets: launches.append(spec.name)  # type: ignore[method-assign]

        screen._on_palette_pick((_specs_by_name()["read-bitcoin-whitepaper"], {}))
        await pilot.pause()

        assert isinstance(app.screen, ReadingModal)
        assert app.screen.reading_id == "bitcoin-whitepaper"
        assert launches == []


def test_greetz_credit_operator_communities_and_no_location() -> None:
    from dcent_toolbox.tui.assets.logo import GREETZ_TEXT

    lower = GREETZ_TEXT.lower()
    assert "pleb miners" in lower
    assert "hash grinders" in lower
    assert "heatpunks" in lower
    assert "cypherpunks" in lower
    assert "bitcoiners" in lower
    assert "open source miners" in lower
    assert "music: dcentral omega v2" in lower
    assert "scene: d-central mining hackers" in lower
    assert "demoscene forever" not in lower
    assert "chiptune by omega" not in lower
    assert "laval" not in lower
    assert "quebec" not in lower
    assert "canada" not in lower
    assert "solo.ckpool" not in lower
    assert "braiins pool" not in lower
    assert lower.count("ckpool") == 1
