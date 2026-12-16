# SPDX-License-Identifier: GPL-3.0-only
"""Ordinary dcent install entry for a signed AM2 first-install capsule."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
from pathlib import Path

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, ParamikoAm2TargetTransport, execute_am2_first_install,
)
from dcent_toolbox.core.am2_install_entry import prepare_install_entry, _validate_config_and_recovery
from dcent_toolbox.core.am2_install_journey import (
    capsule_scope, execute_install_journey, resume_install_journey,
)
from dcent_toolbox.core.beta_enrollment import status as enrollment_status
from dcent_toolbox.core.am2_stock8_executor import Am2Stock8Inputs, execute_am2_stock8_first_install


def run_am2_capsule_install(args, console, output_format: str) -> None:
    targets = list(getattr(args, "targets", None) or [])
    result = {"success": False, "mode": "am2_first_install", "state": "blocked",
              "proof_scope": "not_target_contacted", "proof_ladder_state": "not_started",
              "plans": [], "results": [], "errors": []}
    try:
        if len(targets) != 1:
            raise Am2FirstInstallError("first-install capsule requires one exact miner IP")
        ipaddress.ip_address(targets[0])
        if any(getattr(args, name, False) for name in
               ("runtime_only", "revert_to_stock", "auto_unlock", "from_stock", "simple", "list_routes")):
            raise Am2FirstInstallError("first-install capsule cannot be combined with another install mode")
        if getattr(args, "image", None) or getattr(args, "firmware", None) or getattr(args, "route", None):
            raise Am2FirstInstallError("select the first-install capsule without another image or route")
        required = ("artifact_dir", "recovery_image", "install_config", "known_hosts")
        missing = ["--" + name.replace("_", "-") for name in required if not getattr(args, name, None)]
        if missing:
            raise Am2FirstInstallError("required inputs: " + ", ".join(missing))
        if not Path(args.known_hosts).is_file():
            raise Am2FirstInstallError("pinned SSH known_hosts file is missing")
        artifact_dir = Path(args.artifact_dir)
        capsule, config = Path(args.first_install_capsule), Path(args.install_config)
        recovery = Path(args.recovery_image)
        session_path = Path(getattr(args, "install_session", None) or
                            artifact_dir / "dcent-am2-first-install-session.json")
        confirmed = bool(getattr(args, "yes", False)) and not bool(getattr(args, "dry_run", False))
        resume = bool(getattr(args, "resume_first_install", False))
        if not confirmed:
            if artifact_dir.exists():
                inputs = prepare_install_entry(capsule=capsule, artifact_dir=artifact_dir,
                    recovery_image=recovery, recovery_sha256=getattr(args, "recovery_sha256", None), config=config)
                target, source, mac = inputs.board_target, inputs.source_layout, inputs.mac
                sources = (source,)
            else:
                report, expected_files = capsule_scope(capsule)
                from dcent_toolbox.core.am2_first_install_policy import starter_binding
                _validate_config_and_recovery(recovery, getattr(args, "recovery_sha256", None), config,
                                              **starter_binding(report, expected_files))
                sources = report.accepted_source_layouts
                source = sources[0] if len(sources) == 1 else "not_observed"
                target, mac = report.board_target, "not_observed"
            result["plans"] = [{"ip": targets[0], "board_target": target, "source_layout": source,
                "accepted_source_layouts": list(sources),
                "mac": mac, "session": str(session_path), "reboot_performed": False,
                "state": "dry_run_ready", "proof_scope": "not_target_contacted",
                "detail": "Authenticated local inputs. Deployment requires matching source, recovery material and hardware admission. A retained transaction binds subsequent installed-image verification."}]
            result.update(success=True, state="dry_run_ready" if getattr(args, "dry_run", False) else "confirmation_required",
                proof_ladder_state="dry_run_ready" if getattr(args, "dry_run", False) else "confirmation_required")
            ladder = "dry_run_ready" if getattr(args, "dry_run", False) else "confirmation_required"
            result.update(success=True, state=ladder, proof_ladder_state=ladder)
        else:
            if not enrollment_status():
                raise Am2FirstInstallError("beta risk acknowledgement required: dcent beta enroll --accept-risk")
            transport = ParamikoAm2TargetTransport(targets[0], Path(args.known_hosts),
                password=getattr(args, "password", None), key_filename=getattr(args, "identity_file", None))
            result["proof_scope"] = "execution_attempted_only"
            if resume:
                journey = resume_install_journey(capsule=capsule, config=config, transport=transport,
                    session_path=session_path, confirm=True)
            else:
                journey = execute_install_journey(capsule=capsule, artifact_dir=artifact_dir,
                    recovery_image=recovery, recovery_sha256=getattr(args, "recovery_sha256", None),
                    config=config, transport=transport, session_path=session_path, confirm=True,
                    confirm_non_fan_install=bool(getattr(args, "confirm_non_fan_install", False)),
                    stop_after_commit=bool(getattr(args, "first_install_stop_after_commit", False)))
            verified = journey["state"] == "installed_idle_verified"
            proof = "changed_boot_signed_image_and_idle_process" if verified else "committed_boot_pending"
            detail = ("Installed signed image and exact mining-off process verified; firstlight census and bounded work remain separate."
                if verified else "Target commit verified; reboot and image verification remain pending in the retained journey.")
            if journey["state"] == "installed_a7_starter_verified":
                from dcent_toolbox.core.am2_first_install_policy import LOKI
                verification = journey.get("verification")
                if (not isinstance(verification, dict) or verification.get("state") != journey["state"]
                        or verification.get("mining_enabled") is not True or verification.get("boot_changed") is not True
                        or verification.get("hardware_recipe") != LOKI or not verification.get("supervised_pid")
                        or not verification.get("daemon_sha256") or not verification.get("config_sha256")
                        or verification["config_sha256"] != journey.get("config_sha256")):
                    raise Am2FirstInstallError("A7 process verification is missing or differs from the retained journey")
                proof = "changed_boot_signed_image_and_enabled_starter_process"
                detail = "Verified the installed signed image, supervised process and empty-pool A7 starter. Pool work requires a separate observation."
            result.update(success=True, state=journey["state"], proof_ladder_state=journey["state"], proof_scope=proof)
            # Complete original environment and SSH custody stay in private
            # host state. Structured terminal output is a bounded allowlist.
            result["results"] = [{"ip": targets[0], "state": journey["state"], "session": str(session_path),
                "reboot_performed": journey.get("reboots", 0) > 0,
                "verification": journey.get("verification"), "detail": detail}]
    except Exception as error:
        result["errors"] = [{"ip": targets[0] if len(targets) == 1 else "", "state": "blocked", "message": str(error)}]
    if output_format == "json":
        print(json.dumps(result, indent=2))
    elif output_format == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=("ip", "success", "mode", "state", "proof_scope", "detail"))
        writer.writeheader()
        detail = "; ".join(row["message"] for row in result["errors"])
        writer.writerow({"ip": targets[0] if len(targets) == 1 else "", "success": result["success"],
                         "mode": result["mode"], "state": result["state"], "proof_scope": result["proof_scope"],
                         "detail": detail or "See retained first-install journey and its bounded verification state."})
        print(output.getvalue(), end="")
    else:
        console.print(f"AM2 first install: {result['state']}")
        for row in result["plans"]:
            console.print(f"  {row['board_target']} from {row['source_layout']} on {row['ip']}")
            console.print(f"  Session: {row['session']}")
        for row in result["results"]:
            console.print("  " + row["detail"])
            if row.get("recovery_client_key_path"):
                console.print("  Reconnect key: " + str(row["recovery_client_key_path"]), markup=False)
        for error in result["errors"]:
            console.print("  " + error["message"])
    if not result["success"]:
        raise SystemExit(1)
