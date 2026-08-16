"""CLI coverage for the host-only BCB100 evidence plan."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import package


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="output_format", action="store_const", const="json")
    subparsers = parser.add_subparsers(dest="command", required=True)
    package.register(subparsers)
    return parser


def test_missing_corpus_is_typed_no_contact_refusal(tmp_path, capsys) -> None:
    args = _parser().parse_args(
        ["--json", "package", "bcb100-evidence", "--corpus-root", str(tmp_path)]
    )

    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["board_target"] == "bcb100-s19jpro"
    assert result["state"] == "evidence-refused"
    assert result["artifact_generation_authorized"] is False
    assert result["external_media_write_authorized"] is False
    assert result["raw_device_reachable"] is False
    assert result["device_contact"] == "none"
    assert result["network_contact"] == "none"
