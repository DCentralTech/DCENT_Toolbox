"""Exercise pool-only import below pristine media authentication using synthetic records."""
from hashlib import sha256
import inspect
import json
try:
    import tomllib
except ImportError:
    import tomli as tomllib

import pytest
from dcent_toolbox.core import current_sd_first_boot as first
from dcent_toolbox.core.am2_sd_operating_policy import starter_digest, verify_starter_bytes

STARTER = (b'[mining]\nenabled=true\n[pool]\nurl=""\nworker=""\npassword=""\n'
           b'[hash_on_disconnect]\nenabled=false\n[thermal]\nfan_max_pwm=30\n')
POOL = json.dumps({"pools": [{"url": "stratum+tcp://pool.invalid:3333",
                             "user": "example", "pass": "x"}]}).encode()


@pytest.mark.parametrize("fault", [None, "signer", "root", "board", "version", "channel",
                                   "recipe", "generic-xil", "reset-role", "changed-byte", "legacy"])
def test_bound_a7_pool_import_preserves_every_non_pool_field(fault):
    board, version, channel = "am2-s19pro", "0.11.0", "experimental"
    manifest = dict(manifest_profile="dcentos-runtime-image/v2", board_target=board, version=version,
                    channel=channel, settings_default_sha256="a" * 64,
                    first_boot_config_sha256=sha256(STARTER).hexdigest())
    checked = dict(runtime_manifest=manifest, release_authentication_verified=fault != "signer",
                   independent_boot_and_root_verified=fault != "root")
    default = STARTER + (b"# drift\n" if fault == "changed-byte" else b"")
    if fault in ("board", "version", "channel", "recipe", "reset-role"):
        manifest[dict(board="board_target", version="version", channel="channel",
                      recipe="hardware_recipe", **{"reset-role": "settings_default_sha256"})[fault]] = "other"
    if fault == "generic-xil":
        board = manifest["board_target"] = "am2-s19j"
    if fault == "legacy":
        manifest["manifest_profile"] = "dcentos-runtime-image/v1"

    params = inspect.signature(first._pool_config).parameters

    def run():
        expected = starter_digest(checked, board, version, channel)
        approved = verify_starter_bytes(default, expected)
        if "a7_starter" in params:
            return first._pool_config(default, POOL, "stock", a7_starter=approved)
        if "a7" in params:
            return first._pool_config(default, POOL, "stock", a7=approved)
        return approved, None, None
    if fault:
        with pytest.raises(ValueError):
            run()
    else:
        output, count, _ = run()
        if count is None:
            assert output is True
        else:
            assert count == 1
            expected = tomllib.loads(STARTER.decode())
            observed = tomllib.loads(output.decode())
            expected["pool"] = {"url": "stratum+tcp://pool.invalid:3333", "worker": "example", "password": "x"}
            assert observed == expected


@pytest.mark.parametrize(("target", "profile", "version", "authenticated", "requested", "expected"), [
    ("am2-s19pro", "v2", "0.11.0", True, None, "Save an owner pool"),
    ("am2-s19pro", "v1", "0.9.0", True, None, "select Start Mining"),
    ("am2-s19j", "v2", "0.11.0", True, None, "generic XIL"),
    ("am2-s19pro", "v1", "0.11.0", True, None, "signed v2"),
    ("am2-s19pro", "v2", "0.11.0", False, None, "binding differs"),
    ("am2-s19pro", "v1", "0.9.0", True, "0.11.0", "Requested AM2 SD version differs"),
])
def test_native_install_plan_uses_verified_version(tmp_path, monkeypatch, target, profile, version,
                                                  authenticated, requested, expected):
    from dcent_toolbox.core import sd_first_install as install
    if "am2_sd_operating_policy" not in inspect.getsource(install):
        pytest.skip("cross-lane sd_first_install.py am2_sd_operating_policy wiring pending integration")

    image = tmp_path / "ordinary.img"
    image.write_bytes(b"synthetic media observation")
    manifest = dict(manifest_profile="dcentos-runtime-image/" + profile, board_target=target,
                    version=version, channel="beta", settings_default_sha256="0" * 64,
                    first_boot_config_sha256=sha256(STARTER).hexdigest())
    observed = dict(image_path=str(image), version=version, runtime_manifest=manifest,
                    release_authentication_verified=authenticated, independent_boot_and_root_verified=True)
    monkeypatch.setattr(install, "inspect_current_sd_install", lambda *args, **kwargs: observed)
    result = install._plan_current_native_image(target, image, None, dry_run=True, yes=False,
                                                output_path=None, release_version=requested)
    ready = expected in ("Save an owner pool", "select Start Mining")
    assert result["sd_first_state"] == (install.SdFirstState.DRY_RUN_READY if ready
                                        else install.SdFirstState.PAYLOAD_INVALID)
    assert expected in result["next_step" if ready else "message"]
    assert result["write_outcome"] == "not_attempted"
    if ready and version == "0.11.0":
        steps = result["next_step"]
        assert steps.index("leave the hashboards powered") < steps.index("--accept-crash-cut-gap")
        assert "device, revision, route and image" in steps


def test_network_only_generic_xil_v2_stops_at_custody(tmp_path, monkeypatch):
    if "am2_sd_operating_policy" not in inspect.getsource(first):
        pytest.skip("cross-lane current_sd_first_boot.py am2_sd_operating_policy wiring pending integration")
    image = tmp_path / "ordinary.img"
    image.write_bytes(b"synthetic observation")
    monkeypatch.setattr(first.install, "select_current_sd_input", lambda *args, **kwargs: (image, None))
    record = {"version": "0.11.0", "runtime_manifest": {"manifest_profile": "dcentos-runtime-image/v2"}}
    monkeypatch.setattr(first.custody, "_capture_pristine_release", lambda *args, **kwargs: ([], b"", {}, record))
    with pytest.raises(ValueError, match="generic XIL"):
        first._observe(image, "am2-s19j", None, "beta", None, "stock", None, "static", True, [])


@pytest.mark.parametrize("changed", [False, True])
def test_network_only_air_v2_reads_the_bound_root_starter(tmp_path, monkeypatch, changed):
    if "am2_sd_operating_policy" not in inspect.getsource(first):
        pytest.skip("cross-lane current_sd_first_boot.py am2_sd_operating_policy wiring pending integration")
    from types import SimpleNamespace
    target = "am2-s19pro"
    image = tmp_path / "simulated.img"
    image.write_bytes(b"private fixture")
    digest = sha256(STARTER).hexdigest()
    manifest = dict(manifest_profile="dcentos-runtime-image/v2", board_target=target, version="0.11.0",
                    channel="beta", first_boot_config_sha256=digest, settings_default_sha256="0"*64)
    checked = dict(version="0.11.0", runtime_manifest=manifest, data_uuid="fixture-uuid", schema="fixture",
                   daemon_selection={}, release_authentication_verified=True, independent_boot_and_root_verified=True)
    network_script = b"synthetic network consumer"
    defaults = {"etc/dcentrald.toml": STARTER + (b"# changed\n" if changed else b""),
                "etc/init.d/S40network": network_script}
    root = SimpleNamespace(read=defaults.__getitem__, executable=lambda name: None)
    monkeypatch.setattr(first.install, "select_current_sd_input", lambda *args, **kwargs: (image, None))
    monkeypatch.setattr(first.custody, "_capture_pristine_release",
                        lambda *args, **kwargs: ([], b"data", {".manifest.json": b"{}"}, checked))
    monkeypatch.setattr(first.media, "data_bounds", lambda *_: 0)
    monkeypatch.setattr(first.media, "data_reader", lambda *args, **kwargs: (None, {}, {b"", b"lost+found"}))
    monkeypatch.setattr(first.media.current_native_release, "native_contents", lambda *_: (root,))
    monkeypatch.setattr(first, "NETWORK", first.media.pin(network_script))

    def _observe():
        return first._observe(image, target, None, "beta", None, "stock", None, "static", True, [])

    if changed:
        with pytest.raises(ValueError, match="starter digest differs"):
            _observe()
    else:
        plan, *_ = _observe()
        assert plan["signed_starter_sha256"] == digest
        assert plan["pool_count"] == 0
        assert plan["network_mode"] == "dhcp"
        assert set(plan["operator_files"]) == {"network/static"}
        assert plan["crash_cut_grant_issued_by_provisioning"] is False
        assert "--accept-crash-cut-gap" in plan["mining_consent_notice"]

        # A generic acknowledgement in a migrated pool input has no authority
        # to become consent on the running device.
        defaults["etc/init.d/S82dcentrald"] = b"synthetic supervisor"
        monkeypatch.setattr(first, "SUPERVISOR", first.media.pin(defaults["etc/init.d/S82dcentrald"]))
        pool = tmp_path / "stock-pool.json"
        pool.write_text(json.dumps({**json.loads(POOL), "accept_crash_cut_gap": True}))
        with first.custody._resources() as resources:
            received, _, _, _, _, bodies = first._observe(
                image, target, None, "beta", pool, "stock", None, "static", False, resources)
            assert received["pool_count"] == 1
            assert received["crash_cut_grant_issued_by_provisioning"] is False
            assert set(bodies) == {b"dcentrald.toml"}
            observed = tomllib.loads(bodies[b"dcentrald.toml"].decode())
            expected = tomllib.loads(STARTER.decode())
            assert observed.pop("pool")["url"] == "stratum+tcp://pool.invalid:3333"
            expected.pop("pool")
            assert observed == expected


@pytest.mark.parametrize(("target", "native_gap"), [
    ("am2-s17p", True), ("am2-s17plus", True), ("am2-t17", True), ("am2-t17plus", True),
    ("am2-s19", True), ("am2-s19pro", True), ("am2-s19a", True), ("am2-s19plus", True),
    ("am2-t19", True), ("am2-s17e", False), ("am2-t17e", False), ("am2-s19j", False)])
def test_gap_inventory_only_discloses_the_running_image_review(target, native_gap):
    from dcent_toolbox.core.am2_sd_operating_policy import crash_gap_notice

    notice = crash_gap_notice(target)
    if native_gap:
        assert notice.index("leave the hashboards powered") < notice.index("--accept-crash-cut-gap")
        assert "device, revision, route and image" in notice
        assert "--accept-ds4432u-risk" not in notice
    else:
        assert notice is None
