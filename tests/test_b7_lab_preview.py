"""Exercise revision-specific Lab admission using only synthetic bytes and recording writers."""
import asyncio
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from dcent_toolbox import core

ROOT = Path(__file__).absolute().parents[2]


def sha(value):
    return hashlib.sha256(value).hexdigest()


@pytest.fixture
def admission(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(ROOT / "dcentos-esp/scripts"))
    monkeypatch.setattr(core, "__path__", [str(ROOT / "dcent-toolbox/src/dcent_toolbox/core"), *core.__path__])
    import lab_preview
    import target_matrix
    from dcent_toolbox.core import esp_lab_preview
    target = target_matrix.find_target(target_matrix.load_manifest(), "bitaxe-ultra")
    image = b"app data;DCENTAXE-RAIL-V1[bitaxe-ultra|scoped-consent-v1];DCENTAXE-REV-V1[bitaxe-ultra|205]"
    factory = b"factory offset" + image
    elf = b"ELF sections" + image
    row = dict(schema=1, tier="experimental", target="bitaxe-ultra", revision="205", controller="Ds4432u",
               profile="normal", features=["bitaxe-ultra"], runtime="mining", route="esp-pool-single",
               layout=target["flash_layout"], build_id="cohort", source="1"*40,
               elf_sha256=sha(elf), update_sha256=sha(image), factory_sha256=sha(factory))
    for name in ["producer", "wp26a", "cutoff_receipt", "first_command_to_share"]:
        row[name + "_sha256"] = sha(name.encode())
    admission_path = tmp_path / "admission.json"
    return SimpleNamespace(check=lab_preview, toolbox=esp_lab_preview, matrix=target_matrix, target=target,
                           row=row, elf=elf, image=image, factory=factory, path=admission_path)


@pytest.mark.parametrize("case", ["valid", "204", "different-board", "wrong-controller", "missing-rail-proof",
                                  "wrong-pin", "different-elf", "different-update", "duplicate-stamp",
                                  "owner-override", "wrong-layout", "family-promotion"])
def test_exact_reviewed_lab_image(admission, case):
    x = admission
    row = copy.deepcopy(x.row)
    image = x.image
    target = dict(x.target)
    if case == "204": row["revision"] = "204"
    if case == "different-board": row["target"] = "bitaxe-supra"
    if case == "wrong-controller": row["controller"] = "Tps546"
    if case == "missing-rail-proof": row.pop("cutoff_receipt_sha256")
    if case == "owner-override": row["features"].append("ds4432u-owner-override")
    if case == "different-update": image += b"x"
    if case == "duplicate-stamp":
        image += b"DCENTAXE-REV-V1[bitaxe-ultra|207]"
        row["update_sha256"] = sha(image)
    if case == "wrong-layout": row["layout"] = "n16r8"
    if case == "family-promotion": target["support_tier"] = "beta"
    raw = json.dumps(row).encode()
    x.path.write_bytes(raw)
    def review():
        record = x.check.load_admission(x.path, sha(raw) if case != "wrong-pin" else "0"*64)
        x.check.check_image(target, x.elf + (b"x" if case == "different-elf" else b""), "elf", record)
        x.check.check_image(target, image, "update", record)
        return x.check.catalog_entry(record)
    assert not x.matrix.package_eligible(x.target)
    if case == "valid":
        entry = review()
        assert entry["electricalFlag"] == "--accept-ds4432u-risk"
        assert entry["tier"] == "Experimental" and entry["revision"] == "205"
    else:
        with pytest.raises(ValueError):
            review()


@pytest.mark.parametrize("case", ["valid", "other-port", "other-revision", "other-role",
                                  "changed-image", "missing-manifest", "removed-catalog", "wrong-catalog",
                                  "unsigned", "declined", "missing-electrical", "signature-failed"])
def test_verified_factory_scope_reaches_only_the_selected_usb_writer(admission, tmp_path, monkeypatch, case):
    x = admission
    entry = x.check.catalog_entry(x.row)
    if case == "wrong-catalog":
        entry["revision"] = "207"
    manifest = SimpleNamespace(board_target="bitaxe-ultra", data={} if case == "removed-catalog" else {"labPreview":entry})
    gate = SimpleNamespace(manifest=manifest if case != "missing-manifest" else None,
                           manifest_verified=case != "unsigned")
    src = ROOT / "dcent-toolbox/src/dcent_toolbox/transport/esptool_flash.py"
    spec = importlib.util.spec_from_file_location("b7_recorded_usb", src)
    usb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(usb)
    captured = []
    async def write(port, path, *_):
        captured.append((port, Path(path).read_bytes()))
        return True, "recorded"
    monkeypatch.setattr(usb, "_write_usb_image", write)
    image = tmp_path / "factory.bin"
    image.write_bytes(x.factory)
    permit = None
    if case in ("removed-catalog", "unsigned", "wrong-catalog", "missing-manifest"):
        with pytest.raises(ValueError):
            x.toolbox.verified_entry(x.factory, gate, "factory")
    else:
        known = x.toolbox.verified_entry(x.factory, gate, "factory")
        fields = x.toolbox.decision(known, "factory", "fixture-port", "207" if case == "other-revision" else "205", case != "declined")
        if fields["lab_acknowledged"]:
            permit = fields["lab_scope"]
    if case == "other-role": permit = permit.replace("@factory@", "@update@")
    if case == "changed-image": image.write_bytes(b"x" + x.factory)
    if "lab_scope" not in src.read_text():
        pytest.skip("requires unmerged cross-lane toolbox-safety/esptool_flash.py patch (lab_scope)")
    from dcent_toolbox.core import firmware_validator
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    gate.ok = case != "signature-failed"
    monkeypatch.setattr(firmware_validator, "validate_dcentaxe_esp_flash", lambda path, **kwargs: gate)
    electrical = electrical_warning(gate, "factory", "fixture-port", board_version="205",
                                    runtime_target="bitaxe-ultra", payload_digest=x.row["factory_sha256"])
    electrical_scope = None if case == "missing-electrical" else electrical.scope
    ok, _ = asyncio.run(usb.usb_flash("other" if case == "other-port" else "fixture-port", str(image),
                                      expected_digest=x.row["factory_sha256"], lab_scope=permit,
                                      lab_electrical_scope=electrical_scope))
    assert ok == (case == "valid")
    assert captured == ([("fixture-port", x.factory)] if ok else [])


@pytest.mark.parametrize("shell", ["posix", "powershell"])
def test_packager_refuses_unreviewed_lab_input_before_artifact_generation(admission, tmp_path, shell):
    import shutil
    import subprocess

    x = admission
    scripts = ROOT / "dcentos-esp/scripts"
    x.path.write_text(json.dumps(x.row))
    output = tmp_path / "out"
    env = {"PATH": "/usr/bin:/bin", "PYTHON": sys.executable, "DCENTAXE_LAB_ADMISSION": str(x.path),
           "DCENTAXE_LAB_SHA256": "0"*64, "DCENTAXE_BUILD_PRODUCER": str(tmp_path / "producer"),
           "DOTNET_CLI_TELEMETRY_OPTOUT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1",
           "XDG_CACHE_HOME": str(tmp_path / "cache"), "XDG_CONFIG_HOME": str(tmp_path / "config")}
    if shell == "posix":
        if "DCENTAXE_LAB_ADMISSION" not in (scripts / "package-firmware.sh").read_text():
            pytest.skip("requires unmerged cross-lane esp-safety/package-firmware.sh patch (DCENTAXE_LAB_ADMISSION)")
        command = ["sh", str(scripts / "package-firmware.sh"), str(tmp_path), "bitaxe-ultra", "0.3.1", str(output)]
    else:
        if "DCENTAXE_LAB_ADMISSION" not in (scripts / "package-firmware.ps1").read_text():
            pytest.skip("requires unmerged cross-lane esp-safety/package-firmware.ps1 patch (DCENTAXE_LAB_ADMISSION)")
        native = Path("/snap/powershell/current/opt/powershell/pwsh")
        program = str(native) if native.is_file() else shutil.which("pwsh")
        if not program:
            pytest.skip("PowerShell unavailable")
        command = [program, "-NoProfile", "-NonInteractive", "-File", str(scripts / "package-firmware.ps1"),
                   "-TargetDir", str(tmp_path), "-BoardTarget", "bitaxe-ultra", "-Version", "0.3.1",
                   "-OutDir", str(output), "-Python", sys.executable]
    run = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
    assert run.returncode != 0
    assert "independent revision admission digest mismatch" in (run.stdout + run.stderr)
    assert not list(output.glob("*.bin"))


@pytest.mark.parametrize("case", ["plan", "decline", "other-revision", "no-electrical", "execute"])
def test_usb_wizard_reviews_exact_revision_and_separate_electrical_ack(admission, tmp_path, monkeypatch, case):
    from dcent_toolbox.core import firmware_validator as fv
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    from dcent_toolbox.transport import esptool_flash

    x = admission
    axe_path = ROOT / "dcent-toolbox/src/dcent_toolbox/tui/tools/wrappers/axe.py"
    if "esp_lab_preview" not in axe_path.read_text():
        pytest.skip("requires unmerged cross-lane toolbox-safety/axe.py patch (esp_lab_preview)")
    spec = importlib.util.spec_from_file_location("dcent_toolbox.tui.tools.wrappers.b7_axe",
        axe_path)
    wizard = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, wizard)
    spec.loader.exec_module(wizard)
    entry = x.check.catalog_entry(x.row)
    manifest = SimpleNamespace(board_target="bitaxe-ultra", data={"labPreview":entry},
                               factory_payload={"sha256":entry["factorySha256"]})
    gate = SimpleNamespace(ok=True, manifest_verified=True, manifest=manifest, detail="recorded validation")
    monkeypatch.setattr(fv, "validate_dcentaxe_esp_flash", lambda *args, **kwargs: gate)
    monkeypatch.setattr(wizard, "_validate_dcentaxe_usb_factory_payload", lambda _: (True, "recorded validation"))
    image = tmp_path / "factory.bin"
    image.write_bytes(x.factory)
    warning = electrical_warning(gate, "factory", "fixture-port", board_version="205", payload_digest=entry["factorySha256"])
    args = {"port":"fixture-port", "firmware":str(image), "pcb_revision":"207" if case == "other-revision" else "205",
            "accept_ds4432u_risk":() if case == "no-electrical" else warning.scope,
            "accept_risk":case not in ("plan", "decline")}
    calls = []
    async def record(port, path, **kwargs):
        calls.append((port, kwargs))
        assert Path(path).read_bytes() == x.factory
        return True, "recorded"
    monkeypatch.setattr(esptool_flash, "usb_flash", record)
    logs = []
    result = asyncio.run(wizard._run_axe_flash_usb(targets=[], args=args, plan_only=case == "plan", on_log=logs.append))
    assert len(calls) == int(case == "execute")
    assert result.ok == (case in ("plan", "execute"))
    if case == "plan":
        assert result.rows[0]["lab_tier"] == "Experimental"
        assert result.rows[0]["lab_acknowledged"] is False
    if case == "execute":
        assert calls[0][1]["lab_electrical_scope"] == warning.scope
        assert entry["factorySha256"] in calls[0][1]["lab_scope"]
        assert any("redacted dcent support bundle" in line for line in logs)
