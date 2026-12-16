from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.cli.commands import package


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_cv1835_variant_inventory_cli_is_no_contact_json(capsys) -> None:
    rc = package.run_cv1835_variant_evidence(
        argparse.Namespace(corpus_root=REPO_ROOT, output_format="json")
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["raw_device_reachable"] is False
    assert payload["install_authorized"] is False
    assert payload["recovery_write_authorized"] is False
    covered = {row["model"] for row in payload["model_coverage"]}
    assert covered == {
        "Antminer S19 (88)",
        "Antminer S19 (126)",
        "Antminer S19 Pro",
        "Antminer S19J",
        "Antminer S19j+",
        "Antminer S19j XP",
        "Antminer S19k Pro",
        "Antminer S19 XP",
        "Antminer T19",
        "Antminer T21",
        "Antminer S21",
    }
    for row in payload["model_coverage"]:
        if row["model"] in {"Antminer S19 (88)", "Antminer S19 (126)", "Antminer S19J", "Antminer S19j+"}:
            assert len(row["runtime_artifact_ids"]) == 1
            assert row["recovery_bundle_ids"] == []


def test_cv1835_variant_inventory_cli_refuses_missing_corpus(tmp_path, capsys) -> None:
    rc = package.run_cv1835_variant_evidence(
        argparse.Namespace(corpus_root=tmp_path, output_format="json")
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert payload["state"] == "evidence-refused"
    assert payload["device_contact"] == "none"
    assert payload["install_authorized"] is False
