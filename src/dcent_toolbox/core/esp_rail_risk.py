"""Electrical acknowledgement for a specific ESP writer, target and payload."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .board_catalog import iter_esp_rail_profiles, lookup_esp_board_version
from .install_risk import RiskWarning, resolve_acknowledgement


FLAG = "--accept-ds4432u-risk"
ELECTRICAL_RISK = ("Core voltage may exceed the requested value. Software has not verified the actual "
                   "rail voltage or a reliable cutoff on this revision.")
WARNING = ("DS4432U electrical risk: a 1.20 V command can leave the rail at its resistor-defined "
           "voltage, estimated at 1.46–1.50 V. There is no measured VCORE on this path. Ultra 204 "
           "has no verified rail cut. Experimental. If the mining software crashes, this board may keep supplying power to the hashboards. "
           f"{ELECTRICAL_RISK} Installation grants no mining consent. Older "
           "images may energize the rail. Retain AxeOS if the board revision is uncertain.")
REPORT = "Report the board revision and digest at https://github.com/DCentralTech/DCENT_OS/issues or collect a dcent support bundle."


def add_ds4432u_argument(parser):
    parser.add_argument(FLAG, action="append", default=[], metavar="SCOPE",
                        help="Accept DS4432U electrical risk for the device and digest printed in the plan. Repeat per device.")


def ds_revisions(board_target):
    return tuple(r.board_version for r in iter_esp_rail_profiles()
                 if r.board_target == board_target and r.power_controller == "Ds4432u")


@dataclass(frozen=True)
class ElectricalWarning(RiskWarning):
    scope: str = ""

    @property
    def summary(self):
        return WARNING

    def how_to_proceed(self):
        return f"Keep AxeOS installed or acknowledge this image with {FLAG} {self.scope}"

    def fields(self):
        return {"risk_warning": self.summary, "risk_acknowledged": self.acknowledged,
                "risk_scope": self.scope, "risk_flag": FLAG}

    def detail(self):
        return " ".join(self.render_lines())


def image_digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def electrical_warning(gate, role, device, *, accepted=(), image=None,
                       runtime_target=None, board_version=None, verified_tps_revision=None, payload_digest=None):
    """Only validated signed family identity may exempt a package. Raw input is uncertain."""
    manifest = (
        getattr(gate, "manifest", None)
        if gate is not None and getattr(gate, "ok", False) and getattr(gate, "manifest_verified", False)
        else None
    )
    family = manifest.board_target if manifest else "unverified"
    rev = lookup_esp_board_version(str(board_version), board_target=family if manifest else None) if board_version else None
    consistent_revision = rev and family == runtime_target == rev.board_target
    if manifest and (not runtime_target or runtime_target == family):
        if consistent_revision and rev.power_controller == "Tps546" and verified_tps_revision == board_version:
            return None
        if not ds_revisions(family) and any(r.board_target == family for r in iter_esp_rail_profiles()):
            return None
    if payload_digest is None:
        if manifest:
            payload = manifest.update_payload if role == "update" else manifest.factory_payload
            payload_digest = payload["sha256"]
        else:
            payload_digest = image_digest(image)
    route = {"update": "ota-update", "factory": "usb-factory"}[role]
    scope = f"ds-install-v2@{device}@{family}@{board_version or 'unknown'}@{route}@{payload_digest}"
    warning = ElectricalWarning(board_target=family, tier="lab_only", scope=scope, risks=(WARNING,),
                                recovery=("Keep the original firmware and USB recovery route available.",),
                                extra=(REPORT,))
    tokens = [accepted] if isinstance(accepted, str) else accepted or ()
    return resolve_acknowledgement(warning, accept_risk=scope in tokens, interactive=False)
