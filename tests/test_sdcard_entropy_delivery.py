"""Optional file command with explicit TEST stubs; no material or I/O route."""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import sdcard, sdcard_entropy

TRANSACTION = "22222222-2222-4222-8222-222222222222"


def parser():
    value = argparse.ArgumentParser()
    sdcard.register(value.add_subparsers(dest="command"))
    return value


def arguments():
    return ["sdcard", "entropy", "rehearse-file", "--image", "/TEST/original.img",
            "--public-key", "/TEST/trust/public.pem", "--prepared", "/TEST/prepared",
            "--package", "/TEST/claimed-package", "--output", "/TEST/new-output",
            "--version", "0.10.0", "--device-id", "TEST-DECLARATION",
            "--board-target", "am2-s19", "--transaction-id", TRANSACTION]


def summary(plan=False):
    return {"status": "file_delivery_plan_validated" if plan else "private_file_delivery_verified",
            "board_target": "am2-s19", "source_image_sha256": "a"*64,
            "image_bytes": 219152384, "data_bytes": 64*1024**2,
            "physical_device_contact": False, "installation_performed": False,
            "purpose": "ordinary-file-rehearsal-only", "delivery_claim_performed": not plan}


def selected_core(monkeypatch, implementation):
    calls = []

    def declaration(device_id, board_target, transaction_id):
        assert (device_id, board_target, transaction_id) == ("TEST-DECLARATION", "am2-s19", TRANSACTION)
        return {"device_id": device_id, "board_target": board_target, "transaction_id": transaction_id}

    def import_selected(name):
        calls.append(name)
        assert name == "dcent_toolbox.core.native_sd_entropy_delivery"
        return SimpleNamespace(prep=SimpleNamespace(entropy=SimpleNamespace(_declaration=declaration)),
                               rehearse=implementation)

    monkeypatch.setattr(sdcard_entropy.importlib, "import_module", import_selected)
    monkeypatch.setattr(sdcard_entropy.sys, "platform", "linux")
    return calls


@pytest.mark.parametrize("plan", [False, True])
def test_only_selected_file_core_called_with_explicit_authority_and_no_writer(plan, monkeypatch, capsys):
    observed = []

    def rehearsal(**kwargs):
        observed.append(kwargs)
        return summary(plan)

    calls = selected_core(monkeypatch, rehearsal)
    args = parser().parse_args(arguments() + (["--plan"] if plan else []))
    assert args.func(args) == 0
    assert calls == ["dcent_toolbox.core.native_sd_entropy_delivery"]
    assert len(observed) == 1
    actual = observed[0]
    assert actual == {"image": Path("/TEST/original.img"), "target": "am2-s19",
                      "version": "0.10.0", "channel": "beta", "public": Path("/TEST/trust/public.pem"),
                      "prepared": Path("/TEST/prepared"), "package": Path("/TEST/claimed-package"),
                      "declaration": {"device_id": "TEST-DECLARATION", "board_target": "am2-s19",
                                      "transaction_id": TRANSACTION},
                      "output": Path("/TEST/new-output"), "plan": plan}
    output = capsys.readouterr()
    assert json.loads(output.out) == summary(plan) and output.err == ""
    for private in ["TEST-DECLARATION", TRANSACTION, "/TEST/new-output", "/TEST/claimed-package"]:
        assert private not in output.out
    assert not hasattr(args, "device") and not hasattr(args, "tool_pins")


@pytest.mark.parametrize("host", ["win32", "darwin"])
def test_other_host_refuses_before_linux_core_import(host, monkeypatch, capsys):
    def forbidden(_name):
        pytest.fail("selected unsupported host imported Linux core")

    monkeypatch.setattr(sdcard_entropy.importlib, "import_module", forbidden)
    monkeypatch.setattr(sdcard_entropy.sys, "platform", host)
    args = parser().parse_args(arguments())
    assert args.func(args) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert json.loads(output.err) == {"status": "optional_entropy_requires_linux", "installation_performed": False}
    assert TRANSACTION not in output.err


@pytest.mark.parametrize("error", [ValueError, OSError, ImportError, RuntimeError])
def test_selected_route_exception_has_no_private_detail(error, monkeypatch, capsys):
    def failed(**_kwargs):
        raise error("TEST-PRIVATE /TEST/secret-path seed-hash " + "b"*64 + TRANSACTION)

    selected_core(monkeypatch, failed)
    args = parser().parse_args(arguments())
    assert args.func(args) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert json.loads(output.err) == {"status": "optional_file_rehearsal_incomplete",
                                      "error_type": error.__name__, "installation_performed": False,
                                      "physical_device_contact": False}
    for private in ["TEST-PRIVATE", "/TEST/secret-path", "b"*64, TRANSACTION]:
        assert private not in output.err


def test_import_error_before_core_load_is_sanitized(monkeypatch, capsys):
    def failed(_name):
        raise ImportError("TEST-PRIVATE missing /TEST/secret-module")

    monkeypatch.setattr(sdcard_entropy.importlib, "import_module", failed)
    monkeypatch.setattr(sdcard_entropy.sys, "platform", "linux")
    assert parser().parse_args(arguments()).func(parser().parse_args(arguments())) == 1
    output = capsys.readouterr()
    assert output.out == "" and "TEST-PRIVATE" not in output.err
    assert json.loads(output.err)["error_type"] == "ImportError"


@pytest.mark.parametrize("change", ["extra-private", "nonobject", "physical-int", "image-bool",
                                   "image-overflow", "image-underflow", "hash-invalid", "wrong-status", "claim-int"])
def test_unexpected_public_result_refused_without_serializing_it(change, monkeypatch, capsys):
    result = summary()
    if change == "extra-private":
        result["private_digest"] = "c"*64
    elif change == "nonobject":
        result = ["TEST-PRIVATE"]
    else:
        key, value = {"physical-int": ("physical_device_contact", 0),
                      "image-bool": ("image_bytes", True), "image-overflow": ("image_bytes", 1024**3),
                      "image-underflow": ("image_bytes", 64*1024**2),
                      "hash-invalid": ("source_image_sha256", "/TEST/private-hash"),
                      "wrong-status": ("status", "TEST-PRIVATE"),
                      "claim-int": ("delivery_claim_performed", 1)}[change]
        result[key] = value
    selected_core(monkeypatch, lambda **_kwargs: result)
    args = parser().parse_args(arguments())
    assert args.func(args) == 1
    output = capsys.readouterr()
    assert output.out == "" and "TEST-PRIVATE" not in output.err and "c"*64 not in output.err
    assert json.loads(output.err)["error_type"] == "ValueError"


@pytest.mark.parametrize("mode", [["entropy", "--help"], ["entropy", "rehearse-file", "--help"]])
def test_help_fund_file_only_boundary_and_explicit_inputs(mode, capsys):
    with pytest.raises(SystemExit) as stopped:
        parser().parse_args(["sdcard", *mode])
    assert stopped.value.code == 0
    text = capsys.readouterr().out
    assert "https://d-central.tech/fund/" in text and "rehears" in text
    if "rehearse-file" in mode:
        for option in ["--image", "--public-key", "--prepared", "--package", "--output", "--plan"]:
            assert option in text
        assert "--device " not in text and "--tool-pins" not in text and "--helper" not in text


@pytest.mark.parametrize("extra", [["--device", "/dev/TEST-NOT-A-DEVICE"],
                                   ["--tool-pins", "/TEST/tools.json"], ["--yes"]])
def test_file_action_has_no_physical_or_generation_option_or_device_abbreviation(extra):
    with pytest.raises(SystemExit) as stopped:
        parser().parse_args(arguments() + extra)
    assert stopped.value.code == 2


@pytest.mark.parametrize("argv,handler,defaults", [
    (["sdcard", "guide"], "run_guide", {"model": "S9"}),
    (["sdcard", "build", "TEST-boot"], "run_build", {"model": "S9", "output": "dcentos-sd.img", "size": 64}),
    (["sdcard", "validate", "TEST-boot"], "run_validate", {"boot_dir": "TEST-boot"}),
    (["sdcard", "write", "TEST-source.img", "--device", "/dev/TEST-NOT-A-DEVICE"],
     "run_write", {"verify": True, "write_yes": False, "platform": "auto", "chunk_size": 4}),
])
def test_old_sd_routes_and_defaults_unchanged_parse_only(argv, handler, defaults):
    args = parser().parse_args(argv)
    assert args.func is getattr(sdcard, handler)
    assert not hasattr(args, "entropy_action")
    assert all(getattr(args, key) == value for key, value in defaults.items())
