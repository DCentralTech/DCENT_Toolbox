# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G10 one-file packaging readiness. No published download, no --yes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.cli.commands import package as package_cmd
from dcent_toolbox.core.packaging_readiness import (
    FUND_URL,
    PACKAGING_STATUS_ADVERTISED_URL,
    PACKAGING_STATUS_BINARY_PRESENT,
    PACKAGING_STATUS_REFUSED,
    PACKAGING_STATUS_SPEC_BLOCKED,
    PACKAGING_STATUS_SPEC_INCOMPLETE,
    PACKAGING_STATUS_UNPUBLISHED,
    REQUIRED_HIDDENIMPORTS,
    assess_packaging_readiness,
    invented_download_urls_in,
    toolbox_project_root,
)


INVENTED = "https://github.com/DCentralTech/DCENT_OS/releases"
INVENTED_TOOLBOX = "https://github.com/DCentralTech/DCENT_Toolbox/releases/download/v1/dcent.exe"


def test_invented_github_release_urls_are_detected():
    found = invented_download_urls_in(
        f"Get firmware: {INVENTED} and {INVENTED_TOOLBOX}"
    )
    assert INVENTED in found
    assert INVENTED_TOOLBOX in found


def test_api_github_version_check_is_not_a_download_ad():
    text = "https://api.github.com/repos/DCentralTech/DCENT_OS/releases/latest"
    assert invented_download_urls_in(text) == ()


def test_checkout_does_not_advertise_unpublished_download():
    ready = assess_packaging_readiness()
    assert ready.advertised_urls == ()
    assert ready.status == PACKAGING_STATUS_UNPUBLISHED
    assert ready.spec_ok is True
    assert ready.entry_ok is True
    assert ready.onefile_ok is True
    assert ready.hiddenimports_ok is True
    assert ready.fund_link_ok is True
    assert ready.python_runtime_required is True
    assert ready.customer_downloadable is False
    assert ready.published_url is None
    assert ready.url_status == "unpublished"
    assert ready.execution_allowed is False
    assert ready.download is False
    assert ready.destructive is False
    assert "--yes" not in ready.next_action
    assert "github.com" not in ready.reason.lower()
    payload = ready.to_dict()
    assert payload["customer_downloadable"] is False
    assert payload["published_url"] is None
    assert payload["execution_allowed"] is False


def test_north_star_modules_are_required_hiddenimports():
    for name in (
        "dcent_toolbox.cli.commands.prepare",
        "dcent_toolbox.cli.commands.artifact",
        "dcent_toolbox.cli.commands.fund",
        "dcent_toolbox.core.device_capabilities",
        "dcent_toolbox.core.artifact_catalog",
        "dcent_toolbox.core.lan_discovery",
        "dcent_toolbox.core.stock_s19_first_install",
        "dcent_toolbox.core.artifact_fetch",
    ):
        assert name in REQUIRED_HIDDENIMPORTS
    ready = assess_packaging_readiness()
    assert ready.missing_hiddenimports == ()
    assert ready.hiddenimports_ok is True


def test_fund_url_is_the_canonical_support_link():
    fund = toolbox_project_root() / "src" / "dcent_toolbox" / "cli" / "commands" / "fund.py"
    assert FUND_URL in fund.read_text(encoding="utf-8")


def test_advertised_unpublished_url_fail_closes():
    ready = assess_packaging_readiness(
        advertised_texts=[f"Get firmware: {INVENTED}"],
    )
    assert ready.status == PACKAGING_STATUS_ADVERTISED_URL
    assert INVENTED in ready.advertised_urls
    assert ready.customer_downloadable is False
    assert ready.download is False
    assert ready.execution_allowed is False


def test_operator_download_url_is_refused():
    ready = assess_packaging_readiness(advertised_download_url=INVENTED_TOOLBOX)
    assert ready.status == PACKAGING_STATUS_REFUSED
    assert ready.published_url is None
    assert ready.download is False
    assert ready.url_status == "refused"
    assert INVENTED_TOOLBOX in ready.advertised_urls
    assert ready.python_runtime_required is True
    assert "--yes" not in ready.next_action


def test_tiny_local_binary_is_not_a_onefile(tmp_path: Path):
    fake = tmp_path / "dcent.exe"
    fake.write_bytes(b"MZ")
    ready = assess_packaging_readiness(local_binary=fake)
    assert ready.status == PACKAGING_STATUS_SPEC_BLOCKED
    assert ready.binary_present is True
    assert ready.size_ok is False
    assert ready.python_runtime_required is True
    assert ready.customer_downloadable is False


def test_nul_blob_in_budget_still_requires_python(tmp_path: Path):
    """Critic HIGH: 6 MiB of NULs must not claim Launch-without-Python."""

    fake = tmp_path / "junk.bin"
    fake.write_bytes(b"\0" * (6 * 1024 * 1024))
    ready = assess_packaging_readiness(local_binary=fake)
    assert ready.status == PACKAGING_STATUS_SPEC_BLOCKED
    assert ready.binary_present is True
    assert ready.size_ok is True
    assert ready.magic_ok is False
    assert ready.python_runtime_required is True
    assert ready.customer_downloadable is False
    assert ready.download is False


def test_mz_blob_in_budget_still_requires_python(tmp_path: Path):
    fake = tmp_path / "dcent.exe"
    fake.write_bytes(b"MZ" + b"\0" * (6 * 1024 * 1024 - 2))
    ready = assess_packaging_readiness(local_binary=fake)
    assert ready.status == PACKAGING_STATUS_BINARY_PRESENT
    assert ready.magic_ok is True
    assert ready.size_ok is True
    assert ready.python_runtime_required is True
    assert ready.published_url is None
    assert ready.customer_downloadable is False
    assert ready.download is False


def test_missing_entry_blocks_spec(tmp_path: Path):
    ready = assess_packaging_readiness(project_root=tmp_path)
    assert ready.status == PACKAGING_STATUS_SPEC_BLOCKED
    assert ready.entry_ok is False
    assert ready.spec_ok is False
    assert ready.python_runtime_required is True


def test_incomplete_hiddenimports_fail_closed(tmp_path: Path):
    spec_dir = tmp_path / "packaging" / "pyinstaller"
    spec_dir.mkdir(parents=True)
    src = tmp_path / "src" / "dcent_toolbox"
    src.mkdir(parents=True)
    (src / "__main__.py").write_text("def main():\n    return 0\n", encoding="utf-8")
    fund = src / "cli" / "commands"
    fund.mkdir(parents=True)
    (fund / "fund.py").write_text(
        f'HUB_URL = "{FUND_URL}"\n', encoding="utf-8"
    )
    (spec_dir / "dcent.spec").write_text(
        """
_DATA_SOURCES = []
hiddenimports = ["dcent_toolbox.cli.app"]
exe = EXE()
""",
        encoding="utf-8",
    )
    ready = assess_packaging_readiness(project_root=tmp_path)
    assert ready.status in {
        PACKAGING_STATUS_SPEC_INCOMPLETE,
        PACKAGING_STATUS_SPEC_BLOCKED,
    }
    assert ready.spec_ok is False
    assert ready.customer_downloadable is False
    assert "prepare" in " ".join(ready.missing_hiddenimports)


def test_stale_maintainer_spec_fail_closes(tmp_path: Path):
    """Critic HIGH: readiness must grade packaging/pyinstaller.spec too."""

    spec_dir = tmp_path / "packaging" / "pyinstaller"
    spec_dir.mkdir(parents=True)
    src = tmp_path / "src" / "dcent_toolbox"
    src.mkdir(parents=True)
    (src / "__main__.py").write_text("def main():\n    return 0\n", encoding="utf-8")
    (src / "dummy.bin").write_bytes(b"x")
    fund = src / "cli" / "commands"
    fund.mkdir(parents=True)
    (fund / "fund.py").write_text(f'HUB_URL = "{FUND_URL}"\n', encoding="utf-8")
    hidden = ",\n    ".join(repr(name) for name in REQUIRED_HIDDENIMPORTS)
    (spec_dir / "dcent.spec").write_text(
        f"""
_DATA_SOURCES = [("dcent_toolbox/dummy.bin", "dcent_toolbox")]
hiddenimports = [
    {hidden}
]
exe = EXE()
""",
        encoding="utf-8",
    )
    (tmp_path / "packaging" / "pyinstaller.spec").write_text(
        """
hiddenimports = ["dcent_toolbox.cli.app"]
""",
        encoding="utf-8",
    )
    ready = assess_packaging_readiness(project_root=tmp_path)
    assert ready.status == PACKAGING_STATUS_SPEC_INCOMPLETE
    assert ready.hiddenimports_ok is False
    assert "prepare" in " ".join(ready.missing_hiddenimports)
    assert ready.python_runtime_required is True
    assert ready.customer_downloadable is False


def test_cli_package_readiness_json(capsys):
    ns = argparse.Namespace(
        package_action="readiness",
        binary=None,
        url=None,
        output_format="json",
    )
    rc = package_cmd.run_readiness(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == PACKAGING_STATUS_UNPUBLISHED
    assert payload["published_url"] is None
    assert payload["customer_downloadable"] is False
    assert payload["execution_allowed"] is False
    assert payload["download"] is False
    assert payload["destructive"] is False
    assert "--yes" not in (payload.get("next_action") or "")
    assert payload["advertised_urls"] == []


def test_cli_package_readiness_refuses_url(capsys):
    ns = argparse.Namespace(
        package_action="readiness",
        binary=None,
        url=INVENTED_TOOLBOX,
        output_format="json",
    )
    rc = package_cmd.run_readiness(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == PACKAGING_STATUS_REFUSED
    assert payload["download"] is False
    assert INVENTED_TOOLBOX in payload["advertised_urls"]
    assert payload["python_runtime_required"] is True


def test_install_simple_json_includes_packaging(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert "packaging" in payload
    pack = payload["packaging"]
    assert pack["status"] == PACKAGING_STATUS_UNPUBLISHED
    assert pack["customer_downloadable"] is False
    assert pack["published_url"] is None
    assert pack["execution_allowed"] is False
    assert pack["download"] is False
    assert "--yes" not in (pack.get("next_action") or "")
    assert payload["capability"]["identity"]["board_target"] == "am1-s9"
