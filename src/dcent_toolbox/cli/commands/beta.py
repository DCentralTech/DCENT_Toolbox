# SPDX-License-Identifier: GPL-3.0-only
"""Local beta enrollment; no device or network access."""
import argparse
import json

from dcent_toolbox.core import beta_enrollment


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("beta", help="Enroll once in beta software risk; manage local enrollment")
    parser.add_argument("operation", choices=("enroll", "status", "revoke"))
    parser.add_argument("--accept-risk", action="store_true", help="Accept the displayed beta risk policy")
    parser.set_defaults(func=run)


def run(args) -> None:
    operation = args.operation
    failure = None
    try:
        if operation == "enroll":
            beta_enrollment.enroll(accept_risk=args.accept_risk)
        elif operation == "revoke":
            beta_enrollment.revoke()
    except (OSError, ValueError) as error:
        failure = str(error)
    enrolled = beta_enrollment.status()
    result = {"state": "enrolled" if enrolled else "not_enrolled", "device_contact": "none",
              "network_contact": "none", "risk_text": beta_enrollment.RISK_TEXT,
              "operation_consent_required": True, "upload_authorized": False}
    if failure:
        result["error"] = failure
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps(result, indent=2))
    else:
        print(beta_enrollment.RISK_TEXT)
        print("Beta enrollment: " + result["state"])
        if failure:
            print(failure)
    if failure:
        raise SystemExit(1)
