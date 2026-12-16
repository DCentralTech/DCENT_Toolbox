"""Synthetic capsule and process-boundary fixtures. No signing or external transport."""
from hashlib import sha256
from types import SimpleNamespace
import json

import pytest

from dcent_toolbox.core import am2_first_install_executor as executor
from dcent_toolbox.core import am2_first_install_policy as policy
from dcent_toolbox.core import am2_xil_first_install as contract

STARTER = b'[mining]\nenabled=true\n[pool]\nurl=""\nworker=""\n[thermal]\nfan_max_pwm=30\n'


@pytest.mark.parametrize(("origin", "change", "expected_recipe"), [
    (policy.CLASSIC, None, policy.LOKI),
    (policy.SOURCE_STOCK_8PART, None, policy.LOKI),
    (policy.CLASSIC, "missing-outer-recipe", None),
    (policy.CLASSIC, "another-board", None),
    (policy.CLASSIC, "multi-source", None),
    (policy.CLASSIC, "old-release", None),
    (policy.CLASSIC, "legacy-outer", None),
])
def test_capsule_recipe_policy_scope(origin, change, expected_recipe):
    schema = policy.V1_CAPSULE if change == "legacy-outer" else policy.V2_CAPSULE
    target = "am2-s19pro" if change == "another-board" else policy.XIL
    version = "0.9.0" if change == "old-release" else "0.11.0"
    sources = (origin, contract.SOURCE_LUXOS_DUAL_UBI) if change == "multi-source" else (origin,)
    declared = None if change == "missing-outer-recipe" else policy.LOKI
    if expected_recipe is not None:
        assert policy.capsule_recipe(schema, target, version, sources, declared) == expected_recipe
    else:
        with pytest.raises(ValueError):
            policy.capsule_recipe(schema, target, version, sources, declared)


@pytest.mark.parametrize(("origin", "change", "expected"), [
    (policy.CLASSIC, None, "capsule_ready"),
    (policy.SOURCE_STOCK_8PART, None, "capsule_ready"),
    (policy.CLASSIC, "missing-outer-recipe", "capsule_contract_mismatch"),
    (policy.CLASSIC, "another-board", "capsule_contract_mismatch"),
    (policy.CLASSIC, "multi-source", "capsule_contract_mismatch"),
    (policy.CLASSIC, "old-release", "capsule_contract_mismatch"),
    (policy.CLASSIC, "legacy-outer", "capsule_contract_mismatch"),
    (policy.CLASSIC, "signature", "capsule_signature_untrusted"),
    (policy.CLASSIC, "empty-root", "capsule_contract_mismatch"),
    (policy.CLASSIC, "shadow", "capsule_contract_mismatch"),
    (policy.CLASSIC, "duplicate", "capsule_manifest_invalid"),
])
def test_versioned_outer_package_scope(tmp_path, monkeypatch, origin, change, expected):
    if not hasattr(contract.Am2FirstInstallCapsuleReport, "hardware_recipe"):
        pytest.skip("cross-lane am2_xil_first_install.py V2 hardware_recipe patch pending toolbox-safety integration")
    path = tmp_path / "captured-capsule"
    path.write_bytes(b"synthetic package boundary")
    stage = b"synthetic stage member"
    doc = dict(schema=policy.V2_CAPSULE, package_type=contract.CAPSULE_PACKAGE_TYPE, version="0.11.0",
               board_target=policy.XIL, accepted_source_layouts=[origin], hardware_recipe=policy.LOKI,
               transition_mechanism=(contract.MECHANISM_INACTIVE_SLOT_WRITE if origin == policy.CLASSIC
                                     else contract.MECHANISM_BOOT_CHAIN_REPARTITION),
               post_install_artifact="example.tar", migration_scope="unit",
               checksums={contract.STAGE1_MEMBER: sha256(stage).hexdigest()})
    if change == "missing-outer-recipe":
        del doc["hardware_recipe"]
    elif change == "another-board":
        doc["board_target"] = "am2-s19pro"
    elif change == "multi-source":
        doc["accepted_source_layouts"].append(contract.SOURCE_LUXOS_DUAL_UBI)
    elif change == "old-release":
        doc["version"] = "0.9.0"
    elif change == "legacy-outer":
        doc["schema"] = policy.V1_CAPSULE
    if change == "shadow":
        doc["boardTarget"] = "am2-s19pro"
    if change != "empty-root":
        doc["checksums"]["payload/rootfs"] = sha256(b"synthetic root").hexdigest()
    members = {contract.MANIFEST_MEMBER: json.dumps(doc).encode(), contract.SIGNATURE_MEMBER: bytes(64),
               contract.STAGE1_MEMBER: stage}
    if change != "empty-root":
        members["payload/rootfs"] = b"synthetic root"
    if change == "duplicate":
        members[contract.MANIFEST_MEMBER] = b'{"schema":"first",' + members[contract.MANIFEST_MEMBER][1:]
    monkeypatch.setattr(contract, "_read_capsule_members", lambda _: (members, "a" * 64, 512))
    monkeypatch.setattr(contract, "verify_detached_release_signature",
                        lambda **kwargs: "rejected" if change == "signature" else None)
    result = contract.inspect_am2_first_install_capsule(path)
    assert result.verdict == expected, result.failures
    assert result.persistent_write_authorized is False
    if expected == "capsule_ready":
        assert result.hardware_recipe == policy.LOKI
        assert result.accepted_source_layouts == (origin,)


@pytest.mark.parametrize("fault", [None, "inner-recipe", "generic-board", "changed-starter", "idle-import", "v1"])
def test_signed_root_starter_and_user_input_share_exact_bytes(tmp_path, fault):
    document = dict(manifest_profile="dcentos-runtime-image/v2", version="0.11.0", board_target="am2-s19j",
                    hardware_recipe=policy.LOKI, first_boot_config_sha256=sha256(STARTER).hexdigest())
    files = {policy.STARTER: STARTER}
    if fault == "inner-recipe":
        document["hardware_recipe"] = "board-default"
    elif fault == "generic-board":
        document["board_target"] = "am2-s19pro"
    elif fault == "changed-starter":
        files[policy.STARTER] += b"# swapped after signing\n"
    elif fault == "v1":
        document["manifest_profile"] = "dcentos-runtime-image/v1"
    candidate = tmp_path / "starter"
    candidate.write_bytes(STARTER.replace(b"true", b"false") if fault == "idle-import" else STARTER)

    def check():
        assert policy.verified_starter(document, files, policy.LOKI) == files[policy.STARTER]
        binding = policy.starter_binding(SimpleNamespace(hardware_recipe=policy.LOKI), files)
        return executor.validate_first_install_config(candidate, **binding)
    if fault:
        with pytest.raises(ValueError):
            check()
    else:
        assert check() == STARTER


@pytest.mark.parametrize("origin", [policy.CLASSIC, policy.SOURCE_STOCK_8PART])
def test_normal_journey_requires_live_psu_before_contact(tmp_path, monkeypatch, origin):
    from dcent_toolbox.core import am2_install_journey as journey
    report = SimpleNamespace(hardware_recipe=policy.LOKI, accepted_source_layouts=(origin,))
    monkeypatch.setattr(journey, "capsule_scope", lambda _: (report, {policy.STARTER: STARTER}))
    config, recovery = tmp_path / "config", tmp_path / "recovery"
    config.write_bytes(STARTER)
    recovery.write_bytes(b"private recovery model")
    with pytest.raises(executor.Am2FirstInstallError, match="independent live PSU"):
        journey.execute_install_journey(capsule=tmp_path / "capsule", artifact_dir=tmp_path / "backup",
            recovery_image=recovery, recovery_sha256=None, config=config, transport=object(),
            session_path=tmp_path / "session", confirm=True)
    assert not (tmp_path / "session").exists()
    assert not (tmp_path / "backup").exists()


@pytest.mark.parametrize("origin", [policy.CLASSIC, policy.SOURCE_STOCK_8PART])
@pytest.mark.parametrize("fault", [None, "drift", "bad-receipt", "parser", "old-boot"])
def test_a7_resume_checks_bound_process_without_redeploying(tmp_path, monkeypatch, origin, fault):
    from dcent_toolbox.core import am2_install_journey as journey, am2_stock8_executor as stock
    from dcent_toolbox.core import install_package

    old = "00000000-0000-0000-0000-000000000001"
    current = old if fault == "old-boot" else "00000000-0000-0000-0000-000000000002"
    executable = b"synthetic already-verified non-lab process"
    document = dict(manifest_profile="dcentos-runtime-image/v2", version="0.11.0", board_target="am2-s19j",
                    hardware_recipe=policy.LOKI, first_boot_config_sha256=sha256(STARTER).hexdigest(),
                    daemon_sha256=sha256(executable).hexdigest())
    runtime = journey.runtime
    verified = {policy.STARTER: STARTER, runtime.MANIFEST: json.dumps(document).encode(),
                runtime.DAEMON: executable, runtime.SIGNATURE: b"synthetic boundary"}
    report = SimpleNamespace(board_target=policy.XIL, hardware_recipe=policy.LOKI,
                             accepted_source_layouts=(origin,), capsule_sha256="c" * 64)
    monkeypatch.setattr(journey, "capsule_scope", lambda _: (report, verified))
    monkeypatch.setattr(journey, "use_recovery_client_key", lambda *args: None)
    monkeypatch.setattr(journey, "_unit", lambda *args: current)
    monkeypatch.setattr(install_package, "_load_release_pubkey_bytes", lambda: bytes(32))
    monkeypatch.setattr(runtime, "manifest_document", json.loads)
    monkeypatch.setattr(runtime, "required_files", lambda _: {key: len(data) for key, data in verified.items()})

    def verify(files, key, board, channel, version, recipe):
        assert files == verified
        assert (board, channel, version, recipe) == ("am2-s19j", "beta", "0.11.0", policy.LOKI)
        return document
    monkeypatch.setattr(runtime, "verify_files", verify)
    model_files = {"/" + key: data for key, data in verified.items()}
    daemon = "/" + runtime.DAEMON
    model_files.update({"/proc/12/exe": executable, "/var/run/dcentrald-child.pid": b"12",
                        "/data/dcentrald.toml": STARTER, "/etc/dcentos/board_target": b"am2-s19j",
                        "/proc/12/cmdline": (daemon + "\0--config\0/data/dcentrald.toml\0").encode(),
                        "/proc/12/stat": b"12 (worker) " + b" ".join([b"S"] + [b"0"] * 18 + [b"11"])})
    commands = []

    class Observer:
        target_host = "model"
        def open(self):
            pass

        def close(self):
            pass

        def read_file(self, path, _maximum):
            return model_files[path]

        def run(self, command, _timeout):
            commands.append(command)
            if command.startswith("sha256sum "):
                path = command.split()[1]
                assert path in (daemon, "/proc/12/exe")
                return 0, sha256(model_files[path]).hexdigest() + "  " + path + "\n"
            assert command == daemon + " --check-reset-default"
            if fault == "drift":
                model_files["/proc/12/stat"] += b"0"
            return int(fault == "parser"), ""
    is_stock = origin == policy.SOURCE_STOCK_8PART
    session_path = tmp_path / "session"
    evidence = {"schema": ("dcentos.am2-stock8-stage2-receipt.v1" if is_stock else executor.RECEIPT_SCHEMA),
                "request_sha256": "d" * 64, "reboot_performed": "false", "state": "committed"}
    session = dict(schema=stock.SESSION_SCHEMA if is_stock else executor.TRANSACTION_SCHEMA,
                   state="committed", phase="stage2" if is_stock else "", target_host="model",
                   receipt=evidence, source_layout=origin, board_target=policy.XIL, mac="fixture",
                   capsule_sha256=report.capsule_sha256)
    session["migration_request_sha256" if is_stock else "request_sha256"] = ("b" if fault == "bad-receipt" else "d") * 64
    session_path.write_text(json.dumps(session))
    state = dict(schema=journey.SCHEMA, state="stock8_committed_boot_pending" if is_stock else "new_boot_observed",
                 selected_source_layout=origin, previous_boot=old, reboots=1, capsule_sha256=report.capsule_sha256,
                 config_sha256=sha256(STARTER).hexdigest(),
                 original=dict(board_target=policy.XIL, source_layout=origin, mac="fixture", boot_id=old))
    session_path.with_name("session.journey.json").write_text(json.dumps(state))
    cfg = tmp_path / "starter"
    cfg.write_bytes(STARTER)
    def resume():
        return journey.resume_install_journey(capsule=tmp_path / "capsule", config=cfg, transport=Observer(),
                                              session_path=session_path, confirm=True)
    if fault:
        with pytest.raises(executor.Am2FirstInstallError):
            resume()
        if fault in ("bad-receipt", "old-boot"):
            assert commands == []
    else:
        result = resume()
        assert result["state"] == "installed_a7_starter_verified"
        assert result["verification"]["mining_enabled"] is True
        assert result["verification"]["work_test"] == "not_performed"
        assert commands.count(daemon + " --check-reset-default") == 1


@pytest.mark.parametrize("resume", [True, False])
@pytest.mark.parametrize(("state", "scope"), [
    ("installed_a7_starter_verified", "changed_boot_signed_image_and_enabled_starter_process"),
    ("installed_idle_verified", "changed_boot_signed_image_and_idle_process"),
    ("committed_boot_pending", "committed_boot_pending"),
])
def test_cli_reports_only_the_journey_proof(tmp_path, monkeypatch, capsys, resume, state, scope):
    from dcent_toolbox.cli.commands import am2_install_entry as cli

    placeholder = tmp_path / "ordinary-placeholder"
    placeholder.touch()
    args = SimpleNamespace(targets=["192.0.2.1"], first_install_capsule="capsule", artifact_dir=str(tmp_path),
                           recovery_image="recovery", install_config="config", known_hosts=str(placeholder),
                           yes=True, dry_run=False, resume_first_install=resume)
    monkeypatch.setattr(cli, "enrollment_status", lambda: True)
    monkeypatch.setattr(cli, "ParamikoAm2TargetTransport", lambda *args, **kwargs: object())
    receipt = (dict(state=state, mining_enabled=True, boot_changed=True, hardware_recipe=policy.LOKI,
                    supervised_pid=12, daemon_sha256="a" * 64, config_sha256="b" * 64)
               if state == "installed_a7_starter_verified" else None)
    observed = dict(state=state, verification=receipt, reboots=int(resume), config_sha256="b" * 64)
    monkeypatch.setattr(cli, "resume_install_journey" if resume else "execute_install_journey",
                        lambda **kwargs: observed)
    cli.run_am2_capsule_install(args, None, "json")
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == result["proof_ladder_state"] == state
    assert result["proof_scope"] == scope
    assert result["results"][0]["verification"] == receipt
    if receipt is not None:
        observed["verification"] = None
        with pytest.raises(SystemExit):
            cli.run_am2_capsule_install(args, None, "json")
        refused = json.loads(capsys.readouterr().out)
        assert refused["success"] is False
        assert "A7 process verification is missing" in refused["errors"][0]["message"]
