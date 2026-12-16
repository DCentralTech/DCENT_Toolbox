# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The device-simulation substrate: connect → run → PASS/FAIL, offline.

These tests drive the REAL transport code (``transport.cgminer_api`` /
``transport.http``) against the loopback simulator servers — no monkeypatching
of the transport, no hand-rolled per-test double. If these pass, any future
lifecycle test can stand up a simulated board and exercise the real code path
without hardware.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.simulators import (
    DeviceProfile,
    MockAxeOSServer,
    MockBTMinerServer,
    MockCgminerServer,
    MockMinerDevice,
    build_default_profiles,
    default_profile,
)
from dcent_toolbox.transport.cgminer_api import (
    CgStatus,
    cgminer_write,
    get_devs,
    get_pools,
    get_summary,
    get_version,
)
from dcent_toolbox.transport.http import http_get_json


# ── Profiles stay in lockstep with the board catalog (spine payoff) ────────
def test_default_profiles_seed_from_catalog():
    from dcent_toolbox.core.board_catalog import lookup_board

    profiles = build_default_profiles()
    assert profiles, "expected at least one default profile"
    for p in profiles:
        descriptor = lookup_board(p.board_target)
        assert descriptor is not None, f"profile {p.key} names unknown board {p.board_target}"
        assert p.board_family == descriptor.board_family, (
            f"{p.key}: family {p.board_family} != catalog {descriptor.board_family}"
        )
        # ASIC is pinned per-target and must be a real chip for that board.
        if descriptor.asic_chips:
            assert p.asic in descriptor.asic_chips, (
                f"{p.key}: asic {p.asic} not in catalog chips {descriptor.asic_chips}"
            )
    # Pin the safety-relevant exact chips (guards against a future seed silently
    # emitting the wrong chip from the generation-granularity set).
    assert default_profile("amlogic-s21").asic == "BM1368"  # base S21 is BM1368
    assert default_profile("bitaxe-gamma").asic == "BM1370"


def test_stock_avalon_models_preserve_exact_wire_identity():
    for board, product, model, display in (
        ("avalon-q-k230", "Avalon Q", "Q", "Avalon Q"),
        ("avalon-mini3", "Avalon Mini3", "Mini3", "Avalon Mini 3"),
    ):
        profile = default_profile(board)
        wire = profile.version_reply()["VERSION"][0]
        assert (wire["PROD"], wire["MODEL"], profile.model) == (product, model, display)


def test_profile_identity_is_coherent_across_transports_by_construction():
    # cgminer_type (the wire's VERSION.Type, read back as the model) is derived
    # from model for non-Avalon profiles; stock Avalon profiles report exact
    # PROD/MODEL/HWTYPE wire fields instead of Type.
    for p in build_default_profiles():
        wire = p.version_reply()["VERSION"][0]
        if p.avalon_hwtype:
            assert wire["HWTYPE"] == p.avalon_hwtype
            assert wire["MODEL"] == p.avalon_model
            assert wire["PROD"] == p.cgminer_prod
            if p.avalon_model == "Mini3":
                assert p.model == "Avalon Mini 3"
        else:
            assert wire["Type"] == p.model
        assert p.btminer_reply("get_version")["Msg"]["miner_type"] == p.model
        assert p.system_info()["model"] == p.model
        assert f"MODEL={p.model}" in p.gather_stdout()
    # even an ad-hoc profile that only sets model stays coherent
    ad_hoc = DeviceProfile(key="adhoc", model="Antminer S21 Pro")
    assert ad_hoc.version_reply()["VERSION"][0]["Type"] == "Antminer S21 Pro"


def test_default_profile_lookup_and_missing():
    assert default_profile("am1-s9").board_target == "am1-s9"
    with pytest.raises(KeyError):
        default_profile("no-such-board")


def test_healthy_antminer_lifecycle_dry_run_sequence_is_deterministic():
    profile = default_profile("am1-s9")
    rows = profile.install_lifecycle_dry_run()

    assert [r["state"] for r in rows] == [
        "preflight",
        "backup",
        "write",
        "reboot-marker",
        "post-boot-verify",
        "rollback",
    ]
    assert [r["status"] for r in rows] == [
        "ok",
        "ok",
        "ok",
        "ok",
        "ok",
        "not_required",
    ]
    assert not any(r["rollback_required"] for r in rows)


def test_bad_config_fault_surfaces_config_error_and_dead_pool():
    profile = default_profile("am1-s9").faulted("bad-config")

    assert profile.pools[0].status == "Dead"
    assert profile.pools[0].url == ""
    assert "bad-config" in profile.to_dict()["simulator_faults"]
    gather = profile.gather_stdout()
    assert "SIM_FAULT=bad-config" in gather
    assert "CONFIG_VALID=no" in gather
    assert "CONFIG_ERROR=missing_pool_url" in gather


def test_interrupted_install_fault_triggers_staged_write_rollback():
    profile = default_profile("am1-s9").faulted("interrupted-install")
    rows = profile.install_lifecycle_dry_run()
    by_state = {r["state"]: r for r in rows}

    assert by_state["write"]["status"] == "failed"
    assert by_state["write"]["detail"] == "staged_write_failure"
    assert by_state["write"]["rollback_required"] is True
    assert by_state["reboot-marker"]["status"] == "blocked"
    assert by_state["post-boot-verify"]["status"] == "skipped"
    assert by_state["rollback"]["status"] == "triggered"
    assert by_state["rollback"]["detail"] == "rollback_triggered"
    assert "ROLLBACK_REQUIRED=yes" in profile.gather_stdout()


def test_pic_nack_fault_surfaces_framed_nack_artifacts():
    profile = default_profile("am2-s19jpro-zynq").faulted("pic-nack")
    gather = profile.gather_stdout()

    assert "SIM_FAULT=pic-nack" in gather
    assert "DSPIC_ACK=0x21=nack" in gather
    assert "DSPIC_FRAMED=0x21=" in gather


def test_pic_silent_fault_surfaces_probe_and_empty_frame():
    profile = default_profile("am2-s19jpro-zynq").faulted("pic-silent")
    gather = profile.gather_stdout()

    assert "SIM_FAULT=pic-silent" in gather
    assert "DSPIC_PROBE=0x22=0xff" in gather
    assert "DSPIC_ACK=0x22=silent" in gather
    assert "DSPIC_FRAMED=0x22=" in gather


def test_eeprom_corrupt_fault_surfaces_untrusted_hashboard_artifact():
    profile = default_profile("am2-s19jpro-zynq").faulted("eeprom-corrupt")
    gather = profile.gather_stdout()

    assert "SIM_FAULT=eeprom-corrupt" in gather
    assert "EEPROM_PROBE=0x51=99 00 ff 10" in gather
    assert "EEPROM_STATE=corrupt" in gather


def test_unknown_simulator_fault_fails_closed():
    with pytest.raises(ValueError, match="unknown simulator fault"):
        default_profile("am1-s9").faulted("mystery")


# ── Real CGMiner transport ↔ loopback server ───────────────────────────────
@pytest.mark.asyncio
async def test_cgminer_reads_over_loopback_socket():
    profile = default_profile("am1-s9")
    async with MockCgminerServer(profile) as srv:
        version = await get_version(srv.host, port=srv.port)
        summary = await get_summary(srv.host, port=srv.port)
        pools = await get_pools(srv.host, port=srv.port)
        devs = await get_devs(srv.host, port=srv.port)

    assert version["VERSION"][0]["Type"] == profile.model
    assert summary["SUMMARY"][0]["GHS 5s"] == profile.hashrate_ghs
    assert summary["SUMMARY"][0]["Accepted"] == profile.accepted
    assert pools["POOLS"][0]["URL"] == profile.pools[0].url
    assert len(devs["DEVS"]) == profile.board_count
    # the server recorded the exact verbs the real transport sent
    assert ("version", None) in srv.requests
    assert ("summary", None) in srv.requests


@pytest.mark.asyncio
async def test_btminer_reads_over_loopback_socket():
    import asyncio
    import json

    profile = default_profile("whatsminer-m60s")

    async def call(srv, cmd):
        reader, writer = await asyncio.open_connection(srv.host, srv.port)
        try:
            writer.write(json.dumps({"cmd": cmd}).encode())
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(65536), timeout=5.0)
            return json.loads(raw.decode("utf-8"))
        finally:
            writer.close()
            await writer.wait_closed()

    async with MockBTMinerServer(profile) as srv:
        version = await call(srv, "get_version")
        summary = await call(srv, "summary")
        denied = await call(srv, "reboot")

    assert version["Msg"]["miner_type"] == profile.model
    assert summary["Msg"]["MHS av"] == 0.0
    assert summary["Msg"]["Accepted"] == 0
    assert denied["STATUS"] == "E"
    assert ("get_version", {"cmd": "get_version"}) in srv.requests


@pytest.mark.asyncio
async def test_cgminer_write_success_and_permission_denied():
    ok_profile = default_profile("am1-s9")
    async with MockCgminerServer(ok_profile) as srv:
        result = await cgminer_write(srv.host, "switchpool", "0", port=srv.port)
    assert result.status is CgStatus.SUCCESS

    ro_profile = DeviceProfile(key="ro", read_only_cgminer=True)
    async with MockCgminerServer(ro_profile) as srv:
        denied = await cgminer_write(srv.host, "addpool", "url,w,p", port=srv.port)
    assert denied.status is CgStatus.PERMISSION_DENIED


# ── Real HTTP transport ↔ loopback AxeOS server ────────────────────────────
@pytest.mark.asyncio
async def test_axeos_info_over_loopback_socket():
    profile = default_profile("bitaxe-gamma")
    with MockAxeOSServer(profile) as srv:
        body = await http_get_json(f"{srv.base_url}/api/system/info", client=None)
    assert body is not None
    assert body["model"] == profile.model
    assert body["boardTarget"] == profile.board_target
    assert body["ASICModel"] == profile.asic
    # wire-faithful: hashRate is GH/s (== the profile's hashrate_ghs), not *1000
    assert body["hashRate"] == profile.hashrate_ghs
    assert "/api/system/info" in srv.paths_served


@pytest.mark.asyncio
async def test_real_bitaxe_backend_get_status_over_sim():
    # End-to-end: the REAL BitAxeBackend.get_status hits the loopback AxeOS
    # server (via the host:port authority) and reads hashrate faithfully as GH/s
    # — proving both the sim fidelity AND the backend hashRate fix together.
    from dcent_toolbox.backends.bitaxe import BitAxeBackend
    from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake

    profile = default_profile("bitaxe-gamma")
    async with MockMinerDevice(profile) as dev:
        miner = Miner(ip=dev.http_authority, make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)
        status = await BitAxeBackend().get_status(miner)
    assert status.hashrate_ghs == profile.hashrate_ghs  # 1200.0 GH/s, not 1.2


@pytest.mark.asyncio
async def test_axeos_root_page_carries_the_detector_fingerprint_marker():
    # The real detector fingerprints BitAxe by fetching "/" and substring-
    # matching "axeos"/"bitaxe" in the HTML. Prove the sim's root page carries
    # that marker so a detector run (given the port) would classify it — done
    # via the same http_get the detector uses, against the loopback server.
    from dcent_toolbox.transport.http import http_get

    profile = default_profile("bitaxe-gamma")
    with MockAxeOSServer(profile) as srv:
        resp = await http_get(f"{srv.base_url}/", client=None)
    assert resp is not None and resp.status_code == 200
    text = resp.text.lower()
    assert "axeos" in text or "bitaxe" in text


# ── MockMinerDevice: coherent across every transport it speaks ──────────────
@pytest.mark.asyncio
async def test_device_is_coherent_across_transports():
    profile = default_profile("am1-s9")
    async with MockMinerDevice(profile) as dev:
        version = await get_version(dev.cgminer_host, port=dev.cgminer_port)
        rc, gather = await dev.ssh_session.exec_command("... GATHER_STATE ...")

    # cgminer identity == ssh gather identity == profile identity
    assert version["VERSION"][0]["Type"] == profile.model
    assert f"MODEL={profile.model}" in gather
    assert f"HWID={profile.board_target}" in gather
    assert "GATHER_DONE" in gather
    assert rc == 0


@pytest.mark.asyncio
async def test_device_drives_the_real_preflight_classifier():
    from dcent_toolbox.core import board_catalog as bc
    from dcent_toolbox.core.preflight import (
        detect_board_family,
        detect_board_target,
        parse_miner_state,
    )

    profile = default_profile("am1-s9")
    async with MockMinerDevice(profile) as dev:
        _rc, gather = await dev.ssh_session.exec_command("gather")

    state = parse_miner_state(gather)
    assert detect_board_family(state) == profile.board_family
    target = detect_board_target(state)
    assert target in bc.known_board_targets()
    assert target != "unknown"


def test_bitaxe_device_speaks_only_http():
    profile = default_profile("bitaxe-gamma")
    # a Bitaxe is HTTP-only: no cgminer, no ssh
    assert profile.speaks_axeos is True
    assert profile.speaks_cgminer is False
    assert profile.speaks_ssh is False


@pytest.mark.asyncio
async def test_whatsminer_device_speaks_only_btminer():
    profile = default_profile("whatsminer-m60s")
    assert profile.speaks_btminer is True
    assert profile.speaks_cgminer is False
    assert profile.speaks_axeos is False
    assert profile.speaks_ssh is False

    async with MockMinerDevice(profile) as dev:
        assert dev.btminer_host == "127.0.0.1"
        assert dev.btminer_port in dev.open_ports
        assert dev.cgminer_host is None
        assert dev.http_base is None
        assert dev.ssh_session is None


# ── Degraded variants exercise the failure paths ───────────────────────────
@pytest.mark.asyncio
async def test_over_temp_variant_surfaces_hot_boards():
    profile = default_profile("am1-s9").degraded("over-temp")
    async with MockCgminerServer(profile) as srv:
        devs = await get_devs(srv.host, port=srv.port)
        summary = await get_summary(srv.host, port=srv.port)
    assert max(d["Temperature"] for d in devs["DEVS"]) >= 100.0
    assert summary["SUMMARY"][0]["Temperature"] >= 100.0


@pytest.mark.asyncio
async def test_zero_hash_variant_surfaces_dead_mining():
    profile = default_profile("am1-s9").degraded("zero-hash")
    async with MockCgminerServer(profile) as srv:
        summary = await get_summary(srv.host, port=srv.port)
        devs = await get_devs(srv.host, port=srv.port)
    assert summary["SUMMARY"][0]["GHS 5s"] == 0.0
    assert summary["SUMMARY"][0]["Hardware Errors"] > 0
    assert all(d["Status"] == "Sick" for d in devs["DEVS"])


@pytest.mark.asyncio
async def test_dead_variant_starts_no_servers():
    profile = default_profile("am1-s9").degraded("dead")
    async with MockMinerDevice(profile) as dev:
        assert dev.cgminer_host is None
        assert dev.http_base is None
        assert dev.ssh_session is None
        assert dev.open_ports == []


# ── SimSSHSession failure injection ────────────────────────────────────────
@pytest.mark.asyncio
async def test_sim_ssh_fail_injection():
    from dcent_toolbox.simulators import SimSSHSession

    session = SimSSHSession(default_profile("am1-s9"), fail_substr="nandwrite")
    rc_ok, out = await session.exec_command("cat /proc/mtd")
    rc_bad, _ = await session.exec_command("nandwrite -p /dev/mtd4 image")
    assert rc_ok == 0 and "GATHER_DONE" in out
    assert rc_bad == 1
