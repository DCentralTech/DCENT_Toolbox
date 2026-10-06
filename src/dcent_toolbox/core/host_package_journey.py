# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Review and carry local loader identities into the installed host-file operations."""
from __future__ import annotations

from pathlib import Path

from . import classic_aml_loader, nopic_aml_loader

MODELS = {
    "Classic AML (S19j Pro)": "am3-s19jpro-aml",
    "A126 (S19j Pro A)": "am3-s19jproa",
    "Plus120 (S19j Pro+)": "am3-s19jproplus",
}
ACTIONS = ("inspect", "prepare-host", "update", "recovery")
SCHEMA = "dcentos.host_package_journey.v1"


def _consumer(target):
    if target == "am3-s19jpro-aml":
        return classic_aml_loader
    if target in ("am3-s19jproa", "am3-s19jproplus"):
        return nopic_aml_loader
    raise ValueError("Choose the exact Classic, A126 or Plus120 package target")


def _path(value, label):
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ValueError(f"{label} folder is required")
    return str(Path(value).absolute())


def _observe(consumer, target, action, source, original):
    if action == "recovery":
        transaction = consumer.inspect_transaction(source, expected_target=target)
        if transaction["transaction"]["operation"] != "update":
            raise ValueError("Recovery needs a completed host update containing the original package")
        return {"transaction": transaction["transaction"], "commit": transaction["commit"]}
    observed = {"candidate": consumer.inspect_package(source, expected_target=target)["package"]}
    if action == "update":
        observed["original"] = consumer.inspect_package(original, expected_target=target)["package"]
    return observed


def plan_host_package(*, board_target, action, source, output=None, original=None):
    """Inspect actual inputs and retain their identities without creating output."""
    consumer = _consumer(board_target)
    if action not in ACTIONS:
        raise ValueError("Choose inspect, prepare-host, update or recovery")
    source = _path(source, "Source")
    if action != "update" and original:
        raise ValueError("An original package is used only for update")
    original = _path(original, "Original") if action == "update" else None
    if action == "inspect" and output:
        raise ValueError("Inspect does not use an output folder")
    output = _path(output, "New output") if action != "inspect" else None
    if output:
        # Use the accepted consumer's bounded path primitive; the transaction
        # repeats these checks immediately before creating its new directory.
        destination = consumer.reader._plain_path(output)
        if destination.exists():
            raise ValueError("Choose a new output folder that does not exist")
        if not destination.parent.is_dir():
            raise ValueError("The output parent folder must already exist")
        for path in (source, original):
            if path and (destination == Path(path) or Path(path) in destination.parents):
                raise ValueError("Output must be outside the input folders")
    observed = _observe(consumer, board_target, action, source, original)
    return {"schema": SCHEMA, "board_target": board_target, "action": action,
            "source": source, "output": output, "original": original, "observed": observed}


def execute_host_package(plan, *, fault=None):
    """Recheck the displayed plan, then run only the accepted local file consumer."""
    if not isinstance(plan, dict) or set(plan) != {
        "schema", "board_target", "action", "source", "output", "original", "observed"
    } or plan["schema"] != SCHEMA:
        raise ValueError("Inspect the package in the review screen before continuing")
    request = {k: plan[k] for k in ("board_target", "action", "source", "output", "original")}
    if plan_host_package(**request) != plan:
        raise ValueError("Package inputs changed since review; inspect them again")
    target, action = plan["board_target"], plan["action"]
    consumer = _consumer(target)
    if action == "inspect":
        return consumer.inspect_package(plan["source"], expected_target=target)

    def checkpoint(name):
        if fault:
            fault(name)
        # Preserve the observed source and original across the consumer's
        # publication seams as well as its own internal file readbacks.
        if _observe(consumer, target, action, plan["source"], plan["original"]) != plan["observed"]:
            raise ValueError("Package inputs changed during the host operation")

    if action == "recovery":
        result = consumer.recover_host(
            plan["source"], plan["output"], expected_target=target,
            expected_original_sha256=plan["observed"]["transaction"]["original"]["sha256"],
            fault=checkpoint,
        )
    else:
        result = consumer.prepare_host(
            plan["source"], plan["output"], expected_target=target,
            original=plan["original"],
            expected_original_sha256=plan["observed"].get("original", {}).get("sha256"),
            fault=checkpoint,
        )
    checkpoint("journey_completed")
    if action == "recovery":
        final = consumer.inspect_package(plan["output"], expected_target=target)
        if final["package"] != result["package"]:
            raise ValueError("Recovered output changed before completion")
    else:
        final = consumer.inspect_transaction(plan["output"], expected_target=target)
        if final["transaction"] != result["transaction"] or final["commit"] != result["commit"]:
            raise ValueError("Prepared output changed before completion")
    return result


def describe_plan(plan):
    """Plain text for the existing TUI review panel; paths are never shell code."""
    lines = [f"Local DCENT_OS package: {plan['board_target']}",
             f"Action: {plan['action']}", f"Source folder: {plan['source']}"]
    if plan["original"]:
        lines.append(f"Original folder: {plan['original']}")
    if plan["output"]:
        lines.append(f"New host folder: {plan['output']}")
    lines += ["Package identities were read automatically and will be checked again.",
              "This operation prepares or restores local files. It does not install or boot a miner.",
              "Loader command text is inspected as data and is never executed."]
    return "\n".join(lines)


def next_step(plan):
    if plan["action"] == "update":
        return "To undo this host update, choose recovery and select the new host folder as Source."
    if plan["action"] == "prepare-host":
        return "The verified seven-file package is in the candidate subfolder. Keep the complete host folder."
    if plan["action"] == "recovery":
        return "The original seven files have been restored into the new host folder."
    return "Choose prepare-host and a new output folder to retain a verified local package."
