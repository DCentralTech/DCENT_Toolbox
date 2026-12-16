"""The AM2 source observation must classify twelve-row media before origin hints."""
import pytest

from dcent_toolbox.core import am2_install_capture as capture, braiins_2610_layout
from dcent_toolbox.core.am2_first_install_executor import Am2FirstInstallError
from tests.test_am2_install_capture import Source


@pytest.mark.parametrize("confirmed", [False, True])
@pytest.mark.parametrize("marker", ["stock", "braiins", "luxos", "conflicting"])
def test_2610_refuses_before_firmware_markers_or_destination(confirmed, marker):
    source = Source()
    source.files["/proc/mtd"] = braiins_2610_layout.synthetic_proc_mtd().encode()
    source.files.pop("/etc/bos_version")
    if marker in ("braiins", "conflicting"):
        source.files["/etc/bos_version"] = b"fixture"
    if marker in ("luxos", "conflicting"):
        source.files["/config/luxminer.toml"] = b"# fixture"
    with pytest.raises(Am2FirstInstallError) as raised:
        capture.observe_install_source(source, "am2-s19jpro-zynq", confirm_non_fan_install=confirmed)
    assert str(raised.value) == braiins_2610_layout.refusal_text()
    assert source.commands == []


def test_classic_ten_row_still_classifies():
    observation = capture.observe_install_source(Source(), "am2-s19jpro-zynq")
    assert observation["source_layout"] == "braiins-dual-ubi-mtd7-mtd8"


@pytest.mark.parametrize("origin,action", [("classic", "status"), ("classic", "install"),
                                          ("classic", "rollback"), ("stock8", "status"),
                                          ("stock8", "install"), ("stock8", "restore-kernel")])
def test_forced_origin_and_resumed_action_refuse_2610_before_writer(origin, action, tmp_path):
    import json
    from dcent_toolbox.core import am2_first_install_executor as classic, am2_stock8_executor as stock
    class Transport:
        target_host = "synthetic.invalid"
        def __init__(self):
            self.steps = []
        def open(self):
            self.steps.append("open")
        def close(self):
            self.steps.append("close")
        def read_file(self, path, limit):
            self.steps.append(path)
            assert path == "/proc/mtd"
            return braiins_2610_layout.synthetic_proc_mtd().encode()
        def run(self, *args, **kwargs):
            pytest.fail("writer or target command reached")

    peer = Transport()
    session = tmp_path / "session.json"
    direct = origin == "classic"
    prefix = "first-install" if direct else "stock8"
    session.write_text(json.dumps(dict(schema=classic.TRANSACTION_SCHEMA if direct else stock.SESSION_SCHEMA,
        target_host=peer.target_host, remote_directory=f"/tmp/dcent-am2-{prefix}-" + "1"*32,
        request_sha256="a"*64, stage1_sha256="b"*64)))
    old = session.read_bytes()
    resume = classic.resume_am2_first_install if direct else stock.resume_am2_stock8_first_install
    with pytest.raises(Am2FirstInstallError) as raised:
        resume(session, peer, action=action, confirm=True)
    assert str(raised.value) == braiins_2610_layout.refusal_text()
    assert peer.steps == ["open", "/proc/mtd", "close"]
    assert session.read_bytes() == old


@pytest.mark.parametrize("origin", ["stock-s19jpro-8part", "braiins-dual-ubi-mtd7-mtd8"])
@pytest.mark.parametrize("resume", [False, True])
def test_legacy_enabled_config_refuses_at_journey_preflight(origin, resume, monkeypatch, tmp_path):
    """Inject only capsule-scope authentication to isolate public config admission."""
    from types import SimpleNamespace
    from dcent_toolbox.core import am2_install_journey as journey
    from dcent_toolbox.core.am2_stock_recovery import SOURCE_STOCK_8PART

    source = origin if origin.startswith("braiins") else SOURCE_STOCK_8PART
    monkeypatch.setattr(journey, "capsule_scope", lambda _: (
        SimpleNamespace(accepted_source_layouts=(source,)), {}))
    class NoContact:
        def open(self):
            pytest.fail("enabled legacy configuration reached source observation")
    config = tmp_path / "candidate.toml"
    config.write_text("[mining]\nenabled=true\n")
    recovery = tmp_path / "matching-card"
    recovery.write_bytes(b"synthetic recovery preflight")
    session = tmp_path / "session.json"
    kwargs = dict(capsule=tmp_path / "scope-only", config=config, transport=NoContact(),
                  session_path=session, confirm=True)
    with pytest.raises(Am2FirstInstallError, match=r"mining.enabled=false"):
        if resume:
            journey.resume_install_journey(**kwargs)
        else:
            journey.execute_install_journey(artifact_dir=tmp_path / "backup", recovery_image=recovery,
                                            recovery_sha256=None, **kwargs)
    assert not session.exists()
    assert not (tmp_path / "backup").exists()


@pytest.mark.parametrize("forced", ["stock", "braiins"])
@pytest.mark.parametrize("acknowledged", [False, True])
def test_public_forced_origin_refuses_2610_without_target_writes(tmp_path, monkeypatch, capsys, forced, acknowledged):
    import json
    from types import SimpleNamespace
    from dcent_toolbox.cli.commands import am2_install_entry as cli
    from dcent_toolbox.core import am2_install_journey as journey

    class Peer(Source):
        def open(self):
            pass

        def close(self):
            pass

    peer = Peer()
    peer.files["/proc/mtd"] = braiins_2610_layout.synthetic_proc_mtd().encode()
    peer.target_host = "192.0.2.1"
    monkeypatch.setattr(cli, "ParamikoAm2TargetTransport", lambda *args, **kwargs: peer)
    monkeypatch.setattr(cli, "enrollment_status", lambda: True)
    # Bind the verification boundary to an already admitted fixture capsule.
    report = SimpleNamespace(capsule_sha256="a" * 64, board_target="am2-s19jpro-zynq",
                             accepted_source_layouts=("braiins-dual-ubi-mtd7-mtd8", "stock8"))
    monkeypatch.setattr(journey, "capsule_scope", lambda path: (report, {}))
    config = tmp_path / "idle.toml"
    config.write_text("[mining]\nenabled=false\n")
    medium = tmp_path / "recovery"
    medium.write_bytes(b"synthetic recovery medium")
    dispatch = SimpleNamespace(targets=[peer.target_host], first_install_capsule="fixture",
                               artifact_dir=tmp_path / "backup", recovery_image=medium,
                               install_config=config, known_hosts=medium, yes=True,
                               assume_origin=forced, confirm_non_fan_install=acknowledged)
    with pytest.raises(SystemExit) as stopped:
        cli.run_am2_capsule_install(dispatch, None, "json")
    result = json.loads(capsys.readouterr().out)
    assert stopped.value.code == 1 and result["success"] is False
    assert result["errors"][0]["message"] == braiins_2610_layout.refusal_text()
    assert peer.commands == []
    assert not dispatch.artifact_dir.exists()


@pytest.mark.parametrize("phase,changed", [("stock8_committed_boot_pending", True),
                                            ("stock8_stage2_invoked", True),
                                            ("stock8_committed_boot_pending", False),
                                            ("stock8_stage2_invoked", False)])
def test_committed_stock8_resume_never_invokes_install(tmp_path, monkeypatch, phase, changed):
    """Read-only observation and durable phase doubles around the actual journey branch."""
    from types import SimpleNamespace
    from dcent_toolbox.core import am2_install_journey as journey
    from tests.test_am2_install_journey_sources import NoIO, STOCK, retained, resume, scope_double, write_retained

    local = SimpleNamespace(capsule=tmp_path / "capsule", config=tmp_path / "idle.toml",
                            session=tmp_path / "session.json", peer=NoIO())
    local.capsule.write_bytes(b"synthetic scope")
    local.config.write_text("[mining]\nenabled=false\n")
    scope_double(monkeypatch, local, (STOCK,))
    state, session = retained(local, STOCK)
    state.update(state=phase, previous_boot="recovery-boot")
    write_retained(local, state, session)
    monkeypatch.setattr(journey, "use_recovery_client_key", lambda *args: None)
    monkeypatch.setattr(journey, "_unit", lambda *args: "later-boot" if changed else "recovery-boot")
    actions = []
    def check(*args):
        actions.append("verify")
        if actions.count("verify") == 1:
            raise Am2FirstInstallError("installed proof unavailable")
        return {"state": "installed_idle_verified"}
    def status(*args, action, recovery_boot, **kwargs):
        assert recovery_boot is True
        actions.append(action)
        assert action == "status"
        return {"state": "committed"}
    monkeypatch.setattr(journey, "verify_installed_idle", check)
    monkeypatch.setattr(journey, "resume_am2_stock8_first_install", status)
    monkeypatch.setattr(journey, "_reboot_and_wait", lambda *args: actions.append("reboot"))
    if changed:
        with pytest.raises(Am2FirstInstallError, match="boot changed after stage2"):
            resume(local)
        assert actions == ["verify"]
    else:
        assert resume(local)["state"] == "installed_idle_verified"
        assert actions == ["verify", "status", "reboot", "verify"]


@pytest.mark.parametrize("origin", ["classic", "stock8"])
def test_direct_executor_refuses_unsigned_enabled_starter(origin, monkeypatch, tmp_path):
    from hashlib import sha256
    from types import SimpleNamespace
    from dcent_toolbox.core import am2_first_install_executor as classic, am2_stock8_executor as stock

    config = tmp_path / "starter.toml"
    config.write_text("[mining]\nenabled=true\n")
    recovery = tmp_path / "recovery"
    recovery.write_bytes(b"synthetic medium")
    inputs = SimpleNamespace(board_target="am2-s19jpro-zynq", mac="02:00:00:00:00:01",
                             hwid="sim", config=config, capsule=tmp_path / "capsule",
                             artifact_dir=tmp_path / "backup", recovery_image=recovery,
                             recovery_sha256=sha256(recovery.read_bytes()).hexdigest())
    # The capsule and backup checks are modeled as already complete in this
    # layer. Each real executor must still validate the configuration itself.
    if origin == "classic":
        inputs.source_layout = "braiins-dual-ubi-mtd7-mtd8"
        monkeypatch.setattr(classic, "executable_capsule_members", lambda *args: ({}, "a" * 64))
        monkeypatch.setattr(classic, "validate_recovery_inputs", lambda *args: "b" * 64)
        execute = classic.execute_am2_first_install
    else:
        inputs.source_layout = stock.SOURCE
        monkeypatch.setattr(stock, "executable_stock8_members", lambda *args: ({}, "a" * 64))
        execute = stock.execute_am2_stock8_first_install
    session_path = tmp_path / "session.json"
    with pytest.raises(Am2FirstInstallError, match=r"mining.enabled=false"):
        execute(inputs, object(), session_path, confirm=True)
    assert not session_path.exists()
