# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the stock on-ramp pipeline (S1-S6 + S3/S7 gates).

Campaign ``antminer-universal-onramp-20260825``, lane
``stock-onramp-implemented``. All tests are host-only: every device
surface is a :class:`FakeStockTransport` — no real sockets, no live miner
contact. Pins the fail-closed arms of STOCK_ONRAMP_BLUEPRINT:

* unknown stock (marker/label) ⇒ ``unknown_stock_refused``;
* signed-artifact gate (Ed25519 mandatory, board-target exact match);
* verified quiesce stop (3 zero-hashrate polls) before anything stages;
* the separate C4 authorization token — absent from every default path;
* plan-first / dry-run-default semantics.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import stock_onramp as so
from dcent_toolbox.core.stock_onramp_backup import Ed25519DevSigner
from tests.test_stock_onramp_backup import sample_gather_output


# ---------------------------------------------------------------------------
# Fake transport (fixtures only — never a real socket)
# ---------------------------------------------------------------------------


def _zero_summary() -> dict:
    return {"SUMMARY": [{"MHS av": 0.0}]}


def _hashing_summary() -> dict:
    return {"SUMMARY": [{"MHS av": 512.3}]}


class FakeStockTransport:
    """Deterministic in-memory StockTransport.

    ``accepted_logins`` maps ``(user, password)`` → True for the S6 class
    probes; ``summaries`` is the scripted cgminer poll sequence (last entry
    repeats).
    """

    def __init__(
        self,
        *,
        host: str = "192.168.1.50",
        surfaces: set[str] | None = None,
        cpuinfo_marker: str = "Amlogic",
        model: str = "Antminer S21",
        web_label: str = "FR20240411",
        ssh_ok: bool = True,
        summaries: list | None = None,
        sleep_accepted: bool = True,
        accepted_logins: dict | None = None,
        gather_output: str | None = None,
        ssh_user: str = "root",
        ssh_password: str = "operator-secret",
    ) -> None:
        self.host = host
        self.target = so.TargetSpec(
            host=host, ssh_user=ssh_user, ssh_password=ssh_password
        )
        self.surfaces = surfaces if surfaces is not None else {
            "cgminer_api",
            "stock_web",
            "ssh",
        }
        self.cpuinfo_marker = cpuinfo_marker
        self.model = model
        self.web_label = web_label
        self.ssh_ok = ssh_ok
        self.summaries = summaries if summaries is not None else [_zero_summary()]
        self.sleep_accepted = sleep_accepted
        self.accepted_logins = accepted_logins if accepted_logins is not None else {}
        self.gather_output = gather_output if gather_output is not None else (
            sample_gather_output("amlogic")
        )
        self.sleep_requests: list = []
        self._summary_cursor = 0

    # -- StockTransport surface ----------------------------------------
    def probe_surfaces(self) -> set[str]:
        return set(self.surfaces)

    def cgminer_summary(self):
        if not self.summaries:
            return None
        index = min(self._summary_cursor, len(self.summaries) - 1)
        self._summary_cursor += 1
        return self.summaries[index]

    def web_system_info(self):
        if "stock_web" not in self.surfaces:
            return None
        return {
            "system_filesystem_version": self.web_label,
            "pools": [{"url": "stratum+tcp://pool.example.com:3333"}],
        }

    def ssh_command(self, command: str, timeout: float = 10.0):
        if "GATHER_BACKUP_DONE" in command:
            return self.gather_output
        if "/proc/cpuinfo" in command:
            return f"processor\t: 0\nHardware\t: {self.cpuinfo_marker}\n"
        if "CONF_MINER_TYPE" in command:
            return self.model
        if command.strip() == "id":
            return "uid=0(root) gid=0(root)" if self.ssh_ok else None
        return ""

    def ssh_host_key_fingerprint(self):
        return "SHA256:fixedfakehostkey0000000000000000000000000000000"

    def apply_sleep_mode(self, request) -> bool:
        self.sleep_requests.append(request)
        return self.sleep_accepted

    def ssh_login(self, user: str, password: str) -> bool:
        if (user, password) in self.accepted_logins:
            return True
        return bool(self.ssh_ok) and (
            user == self.target.ssh_user and password == self.target.ssh_password
        )


def _fake_prober(reachable: dict[tuple[str, int], bool]):
    def probe(host: str, port: int) -> bool:
        return reachable.get((host, port), False)

    return probe


# ---------------------------------------------------------------------------
# S1 — discover
# ---------------------------------------------------------------------------


def test_s1_discover_full_surface_set():
    prober = _fake_prober({("10.0.0.5", 4028): True, ("10.0.0.5", 80): True, ("10.0.0.5", 22): True})
    hosts = so.discover_stock_candidates(["10.0.0.5"], prober)
    assert len(hosts) == 1
    assert hosts[0].surfaces == frozenset({"cgminer_api", "stock_web", "ssh"})
    assert hosts[0].reachable_services == {
        "cgminer_api": 4028,
        "stock_web": 80,
        "ssh": 22,
    }


def test_s1_discover_partial_reachability_recorded_not_fatal():
    prober = _fake_prober({("10.0.0.6", 80): True})
    hosts = so.discover_stock_candidates(["10.0.0.6"], prober)
    assert hosts[0].surfaces == frozenset({"stock_web"})


def test_s1_discover_empty_result_is_valid():
    hosts = so.discover_stock_candidates(["10.0.0.9"], _fake_prober({}))
    assert hosts[0].surfaces == frozenset()


def test_s1_discover_never_implies_installability():
    hosts = so.discover_stock_candidates(["10.0.0.5"], _fake_prober({}))
    assert not hasattr(hosts[0], "installable")


# ---------------------------------------------------------------------------
# S2 — fingerprint
# ---------------------------------------------------------------------------


def test_s2_label_parsing_accepts_documented_fr_forms():
    assert so.parse_stock_label("FR20240411") == "FR20240411"
    assert so.parse_stock_label("FR-3.1.0") == "FR3.1.0"
    assert so.parse_stock_label("fr 2.0") == "FR2.0"
    assert so.parse_stock_label(" firmware frv1.2 ") == "FR1.2"


@pytest.mark.parametrize("garbage", ["", None, "unknown", "Fri Mar 15 2024", "fr"])
def test_s2_label_parsing_refuses_garbage(garbage):
    assert so.parse_stock_label(garbage) is None


@pytest.mark.parametrize(
    ("marker", "family"),
    [
        ("Amlogic", "amlogic"),
        ("Cvitek CV1835", "cv1835"),
        ("BeagleBoard AM335x", "am3-bb"),
        ("Xilinx Zynq-7020", "am2"),
        ("Teckvia-Xilinx", "tvxilinx"),
    ],
)
def test_s2_marker_allowlist_maps_all_five_families(marker, family):
    assert so.classify_board_marker(marker) == family


def test_s2_teckvia_wins_over_bare_xilinx():
    assert so.classify_board_marker("Teckvia-Xilinx Zynq") == "tvxilinx"


@pytest.mark.parametrize("unknown", ["", None, "Allwinner A64", "Rockchip RK3308"])
def test_s2_unknown_marker_is_none_never_promoted(unknown):
    assert so.classify_board_marker(unknown) is None


def test_s2_fingerprint_happy_amlogic():
    transport = FakeStockTransport()
    fp = so.fingerprint_stock_host("192.168.1.50", transport)
    assert fp.refused is False
    assert fp.board_family == "amlogic"
    assert fp.board_target == "amlogic-stock"
    assert fp.stock_label == "FR20240411"
    assert fp.os_type == "stock"
    assert fp.installable is True
    assert fp.host_key_fp.startswith("SHA256:")
    assert fp.surfaces == frozenset({"cgminer_api", "stock_web", "ssh"})


def test_s2_fingerprint_unknown_marker_refuses():
    transport = FakeStockTransport(cpuinfo_marker="Allwinner A64")
    fp = so.fingerprint_stock_host("192.168.1.51", transport)
    assert fp.refused is True
    labels = [c.label for c in fp.findings]
    assert so.UNKNOWN_STOCK_REFUSED in labels
    assert fp.board_family == "unknown"
    assert fp.installable is False


def test_s2_fingerprint_unparseable_label_refuses():
    transport = FakeStockTransport(web_label="unparseable-version-string")
    fp = so.fingerprint_stock_host("192.168.1.52", transport)
    assert fp.refused is True
    assert any(c.label == so.UNKNOWN_STOCK_REFUSED for c in fp.findings)


def test_s2_fingerprint_web_unreachable_refuses():
    transport = FakeStockTransport(surfaces={"cgminer_api", "ssh"})
    fp = so.fingerprint_stock_host("192.168.1.53", transport)
    assert fp.refused is True


def test_s2_fingerprint_ssh_unreachable_refuses():
    transport = FakeStockTransport(surfaces={"cgminer_api", "stock_web"})
    fp = so.fingerprint_stock_host("192.168.1.54", transport)
    assert fp.refused is True


def test_s2_fingerprint_blocked_family_gets_signpost_not_writer():
    transport = FakeStockTransport(cpuinfo_marker="Cvitek CV1835")
    fp = so.fingerprint_stock_host("192.168.1.55", transport)
    assert fp.refused is False
    assert fp.board_family == "cv1835"
    assert fp.installable is False
    assert "evidence-gap" in fp.signpost or "no admitted" in fp.signpost


def test_s2_xilinx_s9_model_refines_to_am1():
    transport = FakeStockTransport(cpuinfo_marker="Xilinx Zynq-7010", model="Antminer S9")
    fp = so.fingerprint_stock_host("192.168.1.56", transport)
    assert fp.board_family == "am1"


def test_s2_xilinx_s19_model_stays_am2():
    transport = FakeStockTransport(cpuinfo_marker="Xilinx Zynq-7020", model="Antminer S19j Pro")
    fp = so.fingerprint_stock_host("192.168.1.57", transport)
    assert fp.board_family == "am2"


# ---------------------------------------------------------------------------
# S4 — quiesce
# ---------------------------------------------------------------------------


def test_s4_sleep_builder_requires_pools_snapshot_first():
    with pytest.raises(ValueError, match="pools snapshot"):
        so.build_sleep_mode_request(None)


def test_s4_sleep_builder_shape():
    request = so.build_sleep_mode_request({"pools": []})
    assert request.endpoint == "/cgi-bin/set_miner_conf.cgi"
    assert request.fields["bitmain-work-mode"] == "1"
    assert request.mode == "sleep"


def test_s4_hashrate_zero_observation_is_tri_state():
    assert so.hashrate_is_zero({"SUMMARY": [{"MHS av": 0.0}]}) is True
    assert so.hashrate_is_zero({"SUMMARY": [{"MHS av": 400.1}]}) is False
    assert so.hashrate_is_zero(None) is None
    assert so.hashrate_is_zero({"SUMMARY": [{"nomhs": True}]}) is None


def test_s4_verified_stop_requires_three_consecutive_zero_polls():
    zero = {"SUMMARY": [{"MHS av": 0}]}
    hashing = {"SUMMARY": [{"MHS av": 90.5}]}
    assert so.evaluate_verified_stop([zero, zero, zero]) == (True, 3)
    assert so.evaluate_verified_stop([zero, zero]) == (False, 2)
    assert so.evaluate_verified_stop([zero, hashing, zero, zero, zero]) == (True, 3)
    assert so.evaluate_verified_stop([zero, None, zero, zero]) == (False, 2)


def test_s4_run_quiesce_confirms_after_verified_stop():
    summaries = [
        {"SUMMARY": [{"MHS av": 480.0}]},
        {"SUMMARY": [{"MHS av": 0.0}]},
        {"SUMMARY": [{"MHS av": 0.0}]},
        {"SUMMARY": [{"MHS av": 0.0}]},
    ]
    transport = FakeStockTransport(summaries=summaries)
    receipt = so.run_quiesce(transport, pools_snapshot={"pools": [{"url": "x"}]})
    assert receipt.sleep_confirmed is True
    assert receipt.state == "sleep_confirmed"
    assert receipt.hashrate_zero_polls >= so.QUIESCE_ZERO_HASHRATE_POLLS_REQUIRED
    assert transport.sleep_requests, "the sleep request was rendered and applied"


def test_s4_run_quiesce_unverified_stop_blocks():
    transport = FakeStockTransport(
        summaries=[{"SUMMARY": [{"MHS av": 100.0}]}] * so.QUIESCE_MAX_POLLS,
        sleep_accepted=True,
    )
    receipt = so.run_quiesce(transport, pools_snapshot={"pools": []})
    assert receipt.sleep_confirmed is False
    assert receipt.state == so.STATE_NOT_CONFIRMED
    assert "operator-authorized" in receipt.note
    assert "never" in receipt.note and "automatically" in receipt.note


def test_s4_run_quiesce_sleep_write_rejected_blocks():
    transport = FakeStockTransport(sleep_accepted=False)
    receipt = so.run_quiesce(transport, pools_snapshot={"pools": []})
    assert receipt.sleep_confirmed is False
    assert receipt.state == so.STATE_NOT_CONFIRMED


def test_s4_pools_snapshot_travels_in_receipt():
    pools = {"pools": [{"url": "stratum+tcp://pool.example.com:3333"}]}
    transport = FakeStockTransport()
    receipt = so.run_quiesce(transport, pools_snapshot=pools)
    assert receipt.pools_snapshot == pools


# ---------------------------------------------------------------------------
# S6 — credentials-first branch
# ---------------------------------------------------------------------------


def test_s6_class_a_operator_credentials_need_no_unlock():
    transport = FakeStockTransport(ssh_ok=True)
    decision = so.resolve_class_a_operator_credentials(transport.target, transport)
    assert decision.auth is not None
    assert decision.auth.credential_class == so.CREDENTIAL_CLASS_A_OPERATOR
    assert decision.auth.privileges.startswith("authenticated SSH session")


def test_s6_class_a_rejected_credentials_block():
    transport = FakeStockTransport(ssh_ok=False)
    decision = so.resolve_class_a_operator_credentials(transport.target, transport)
    assert decision.auth is None
    assert decision.state == so.STATE_BLOCKED


def test_s6_class_a_missing_credentials_ask_for_confirmation():
    transport = FakeStockTransport()
    target = so.TargetSpec(host=transport.host)  # no credentials supplied
    decision = so.resolve_class_a_operator_credentials(target, transport)
    assert decision.auth is None
    assert decision.state == so.STATE_CONFIRMATION_REQUIRED


def test_s6_class_b_requires_ownership_attestation():
    transport = FakeStockTransport()
    decision = so.resolve_class_b_known_defaults(
        transport.target, transport, owned_unit_attestation=False
    )
    assert decision.auth is None
    assert decision.state == so.STATE_OWNERSHIP_ATTESTATION_REQUIRED


def test_s6_class_b_owned_unit_with_known_default_succeeds():
    candidates = so.known_default_candidates()
    user, password = candidates[0]
    transport = FakeStockTransport(accepted_logins={(user, password): True})
    decision = so.resolve_class_b_known_defaults(
        transport.target, transport, owned_unit_attestation=True
    )
    assert decision.auth is not None
    assert decision.auth.credential_class == so.CREDENTIAL_CLASS_B_KNOWN_DEFAULTS


def test_s6_class_b_exhausted_does_not_fall_through_to_c():
    transport = FakeStockTransport(ssh_ok=False)
    decision = so.resolve_class_b_known_defaults(
        transport.target, transport, owned_unit_attestation=True
    )
    assert decision.auth is None
    assert decision.state == so.STATE_BLOCKED
    assert "class C is NOT attempted automatically" in decision.detail


def test_s6_known_default_cycle_includes_observed_web_default_once():
    cycle = so.known_default_candidates()
    assert cycle.count(so.OBSERVED_STOCK_WEB_DEFAULT_CANDIDATE) == 1


def test_s6_class_c_is_a_documented_refusal_stub():
    decision = so.refuse_class_c_recovery_enabler("FR20231010")
    assert decision.auth is None
    assert decision.state == so.STATE_RECOVERY_ENABLER_REFUSED
    assert "UART/SD" in decision.detail
    assert "not implemented by design" in decision.detail


def test_s6_class_c_never_produces_an_enabler_receipt():
    decision = so.refuse_class_c_recovery_enabler("")
    assert decision.auth is None or decision.auth.enabler_receipt == ""


def test_s6_resolve_authentication_orders_a_first():
    transport = FakeStockTransport(ssh_ok=True)
    decision = so.resolve_authentication(
        transport.target,
        transport,
        credential_class=so.CREDENTIAL_CLASS_A_OPERATOR,
        owned_unit_attestation=False,
    )
    assert decision.auth is not None
    assert decision.auth.attempted_classes == [so.CREDENTIAL_CLASS_A_OPERATOR]


# ---------------------------------------------------------------------------
# S3 — plan / authorize gate
# ---------------------------------------------------------------------------


def _plan_kwargs(fingerprint=None, **overrides):
    fingerprint = fingerprint or so.fingerprint_stock_host(
        "192.168.1.50", FakeStockTransport()
    )
    kwargs = {
        "fingerprint": fingerprint,
        "artifact_digest": "a" * 64,
        "credential_class": so.CREDENTIAL_CLASS_A_OPERATOR,
        "owned_unit_attestation": False,
        "evidence_gap_ack": None,
    }
    kwargs.update(overrides)
    return kwargs


def test_s3_plan_happy_path_is_dry_run_ready():
    plan = so.render_from_stock_plan(**_plan_kwargs())
    assert plan.proof_ladder_state == so.STATE_DRY_RUN_READY
    assert plan.route_id == "from-stock:amlogic"
    assert so.CONTACT_C1_READ_PROBE in plan.contact_classes
    assert so.CONTACT_C2_CONFIG_WRITE in plan.contact_classes
    assert so.CONTACT_C3_FILE_STAGING in plan.contact_classes
    assert so.CONTACT_C4_PERSISTENT_WRITE not in plan.contact_classes


def test_s3_plan_c4_authorization_absent_from_default_path():
    plan = so.render_from_stock_plan(**_plan_kwargs())
    assert plan.c4_authorization is None
    assert plan.to_json_dict()["c4_authorization_present"] is False


def test_s3_plan_refused_fingerprint_grants_no_contact_classes():
    fingerprint = so.fingerprint_stock_host(
        "192.168.1.51", FakeStockTransport(cpuinfo_marker="Allwinner A64")
    )
    plan = so.render_from_stock_plan(**_plan_kwargs(fingerprint=fingerprint))
    assert plan.proof_ladder_state == so.STATE_BLOCKED
    assert plan.contact_classes == []


def test_s3_plan_blocked_family_blocked():
    fingerprint = so.fingerprint_stock_host(
        "192.168.1.55", FakeStockTransport(cpuinfo_marker="Cvitek CV1835")
    )
    plan = so.render_from_stock_plan(**_plan_kwargs(fingerprint=fingerprint))
    assert plan.proof_ladder_state == so.STATE_BLOCKED


def test_s3_plan_evidence_gap_target_requires_verbatim_per_action_ack():
    fingerprint = so.fingerprint_stock_host("192.168.1.78", FakeStockTransport(host="192.168.1.78"))
    plan = so.render_from_stock_plan(**_plan_kwargs(fingerprint=fingerprint))
    assert plan.proof_ladder_state == so.STATE_CONFIRMATION_REQUIRED
    expected = so.evidence_gap_ack_expected("192.168.1.78")
    assert expected == "INSTALL EVIDENCE-GAP 192.168.1.78"
    plan2 = so.render_from_stock_plan(
        **_plan_kwargs(fingerprint=fingerprint, evidence_gap_ack=expected)
    )
    assert plan2.proof_ladder_state == so.STATE_DRY_RUN_READY


def test_s3_plan_class_b_requires_attestation():
    plan = so.render_from_stock_plan(
        **_plan_kwargs(credential_class=so.CREDENTIAL_CLASS_B_KNOWN_DEFAULTS)
    )
    assert plan.proof_ladder_state == so.STATE_CONFIRMATION_REQUIRED
    plan2 = so.render_from_stock_plan(
        **_plan_kwargs(
            credential_class=so.CREDENTIAL_CLASS_B_KNOWN_DEFAULTS,
            owned_unit_attestation=True,
        )
    )
    assert plan2.proof_ladder_state == so.STATE_DRY_RUN_READY


def test_s3_plan_class_c_refused_even_with_attestation():
    plan = so.render_from_stock_plan(
        **_plan_kwargs(
            credential_class=so.CREDENTIAL_CLASS_C_RECOVERY_ENABLER,
            owned_unit_attestation=True,
        )
    )
    assert plan.proof_ladder_state == so.STATE_RECOVERY_ENABLER_REFUSED


def test_s3_c4_token_is_deterministic_and_bound_to_plan():
    plan = so.render_from_stock_plan(**_plan_kwargs())
    token = so.issue_c4_authorization_token(plan)
    assert token.startswith("c4-")
    assert so.issue_c4_authorization_token(plan) == token
    assert so.c4_authorization_matches(plan, token) is True
    assert so.c4_authorization_matches(plan, "c4-" + "0" * 24) is False
    assert so.c4_authorization_matches(plan, None) is False


def test_s3_c4_token_changes_with_artifact_digest():
    plan_a = so.render_from_stock_plan(**_plan_kwargs(artifact_digest="a" * 64))
    plan_b = so.render_from_stock_plan(**_plan_kwargs(artifact_digest="b" * 64))
    assert so.issue_c4_authorization_token(plan_a) != so.issue_c4_authorization_token(
        plan_b
    )


# ---------------------------------------------------------------------------
# S7 intake — signed-artifact verification gate (blueprint F-2)
# ---------------------------------------------------------------------------


def _write_signed_artifact(
    tmp_path: Path,
    *,
    board_target: str = "amlogic-stock",
    version: str = "0.1.0",
    sign: bool = True,
    tamper_payload: bool = False,
    payload_name: str = "dcent_rootfs-v0.1.0.ubifs",
) -> tuple[Path, str]:
    artifact_dir = tmp_path / "artifact"
    artifact_dir.mkdir()
    payload = b"UBI#" + b"\x00" * 64
    payload_path = artifact_dir / payload_name
    payload_path.write_bytes(payload)
    manifest = {
        "board_target": board_target,
        "version": version,
        "payloads": [
            {
                "name": payload_name,
                "sha256": hashlib.sha256(
                    b"TAMPERED" if tamper_payload else payload
                ).hexdigest(),
            }
        ],
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    (artifact_dir / "MANIFEST.json").write_bytes(manifest_bytes)
    public_hex = ""
    if sign:
        key = Ed25519PrivateKey.generate()
        signature = key.sign(manifest_bytes)
        (artifact_dir / "MANIFEST.sig").write_text(signature.hex(), encoding="utf-8")
        public_hex = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        (artifact_dir / "release_ed25519.pub").write_text(public_hex, encoding="utf-8")
    return artifact_dir, public_hex


def test_s7_artifact_gate_signed_artifact_verifies(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    gate = so.validate_from_stock_artifact(
        artifact_dir, expected_board_target="amlogic-stock"
    )
    assert gate.ok is True
    assert gate.manifest_verified is True
    assert gate.lab_override_used is False
    assert gate.board_target == "amlogic-stock"
    assert gate.version == "0.1.0"
    assert gate.artifact_digest


def test_s7_artifact_gate_wrong_board_target_refuses(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path, board_target="am2-stock")
    gate = so.validate_from_stock_artifact(
        artifact_dir, expected_board_target="amlogic-stock"
    )
    assert gate.ok is False
    assert "does not exactly match" in gate.detail


def test_s7_artifact_gate_unsigned_refuses_then_lab_override_rescues(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path, sign=False)
    gate = so.validate_from_stock_artifact(artifact_dir)
    assert gate.ok is False
    assert "lab-override only" in gate.detail
    override = so.validate_from_stock_artifact(
        artifact_dir, accept_unsigned_lab_only=True
    )
    assert override.ok is True
    assert override.lab_override_used is True
    assert override.manifest_verified is False
    assert so.FROM_STOCK_ARTIFACT_UNSIGNED_WARNING.startswith("UNSIGNED ARTIFACT")


def test_s7_artifact_gate_tampered_payload_refuses_content_triggered(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path, tamper_payload=True)
    gate = so.validate_from_stock_artifact(artifact_dir)
    assert gate.ok is False
    assert "sha256 mismatch" in gate.detail


def test_s7_artifact_gate_missing_signature_files_refuse(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    (artifact_dir / "MANIFEST.sig").unlink()
    gate = so.validate_from_stock_artifact(artifact_dir)
    assert gate.ok is False
    assert "MANIFEST.sig" in gate.detail


def test_s7_artifact_gate_bogus_signature_refuses(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    (artifact_dir / "MANIFEST.sig").write_text("ab" * 64, encoding="utf-8")
    gate = so.validate_from_stock_artifact(artifact_dir)
    assert gate.ok is False
    assert "signature verification failed" in gate.detail


def test_s7_artifact_gate_missing_manifest_directory_refuses(tmp_path):
    gate = so.validate_from_stock_artifact(tmp_path / "does-not-exist")
    assert gate.ok is False


def test_s7_artifact_gate_pinned_key_mismatch_refuses(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    other = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    gate = so.validate_from_stock_artifact(
        artifact_dir, pinned_pubkey_hex=other
    )
    assert gate.ok is False
    assert "pinned trust key" in gate.detail


def test_s7_artifact_gate_pinned_key_match_verifies(tmp_path):
    artifact_dir, pub = _write_signed_artifact(tmp_path)
    gate = so.validate_from_stock_artifact(artifact_dir, pinned_pubkey_hex=pub)
    assert gate.ok is True


# ---------------------------------------------------------------------------
# Pipeline — plan + gated execute
# ---------------------------------------------------------------------------


def _dev_signer():
    key = Ed25519PrivateKey.generate()
    return Ed25519DevSigner(key)


def test_pipeline_plan_happy_path_renders_dry_run_plan(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    transport = FakeStockTransport()
    result = so.plan_from_stock_run(
        transport=transport, artifact_dir=artifact_dir
    )
    assert result.state == so.STATE_DRY_RUN_READY
    assert result.proof_ladder_state == so.STATE_DRY_RUN_READY
    assert result.plan is not None
    assert result.plan.route_id == "from-stock:amlogic"
    assert result.contact_classes_performed == [so.CONTACT_C1_READ_PROBE]
    assert result.fingerprint.board_family == "amlogic"


def test_pipeline_plan_unknown_stock_refuses_before_artifact(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    transport = FakeStockTransport(cpuinfo_marker="Rockchip RK3308")
    result = so.plan_from_stock_run(
        transport=transport, artifact_dir=artifact_dir
    )
    assert result.state == so.STATE_UNKNOWN_STOCK_REFUSED
    assert result.proof_ladder_state == so.STATE_BLOCKED
    assert result.plan is None


def test_pipeline_plan_unverified_artifact_refuses(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path, sign=False)
    transport = FakeStockTransport()
    result = so.plan_from_stock_run(
        transport=transport, artifact_dir=artifact_dir
    )
    assert result.state == "artifact_refused"
    assert result.proof_ladder_state == so.STATE_BLOCKED


def _happy_plan(transport, artifact_dir):
    result = so.plan_from_stock_run(
        transport=transport, artifact_dir=artifact_dir
    )
    assert result.state == so.STATE_DRY_RUN_READY
    return result.plan


def test_pipeline_execute_requires_confirmation_before_any_contact(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    result = so.execute_from_stock_run(
        plan, transport=transport, confirmed=False
    )
    assert result.state == so.STATE_CONFIRMATION_REQUIRED
    assert result.contact_classes_performed == []
    assert transport.sleep_requests == []


def test_pipeline_execute_without_c4_token_refuses_at_the_write_gate(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    signer = _dev_signer()
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization=None,
        manifest_signer=signer,
        manifest_pubkey_hex=signer.public_key_hex(),
    )
    # S4 + S5 ran (contact performed), but C4 is refused without the token.
    assert result.state == so.STATE_CONFIRMATION_REQUIRED
    assert so.CONTACT_C3_FILE_STAGING in result.contact_classes_performed
    assert "separate explicit" in result.detail
    assert "--yes does not cover it" in result.detail
    assert result.quiesce is not None and result.quiesce.sleep_confirmed is True


def test_pipeline_execute_with_c4_token_defers_to_artifacts_lane(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    signer = _dev_signer()
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    token = so.issue_c4_authorization_token(plan)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization=token,
        manifest_signer=signer,
        manifest_pubkey_hex=signer.public_key_hex(),
    )
    assert result.state == so.NAND_WRITE_DEFERRED_STATE
    assert "not implemented in this tranche" in result.detail
    assert "no persistent write was performed" in result.detail


def test_pipeline_execute_wrong_c4_token_refuses(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    signer = _dev_signer()
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization="c4-" + "9" * 24,
        manifest_signer=signer,
        manifest_pubkey_hex=signer.public_key_hex(),
    )
    assert result.state == so.STATE_CONFIRMATION_REQUIRED


def test_pipeline_execute_unverified_quiesce_blocks_before_staging(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    signer = _dev_signer()
    summaries = [{"SUMMARY": [{"MHS av": 250.0}]}] * so.QUIESCE_MAX_POLLS
    transport = FakeStockTransport(summaries=summaries)
    plan = _happy_plan(transport, artifact_dir)
    token = so.issue_c4_authorization_token(plan)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization=token,
        manifest_signer=signer,
        manifest_pubkey_hex=signer.public_key_hex(),
    )
    assert result.state == so.STATE_NOT_CONFIRMED
    assert result.quiesce.sleep_confirmed is False
    assert so.CONTACT_C3_FILE_STAGING not in result.contact_classes_performed


def test_pipeline_execute_unsigned_backup_manifest_fails_closed(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    token = so.issue_c4_authorization_token(plan)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization=token,
        # No signer: capture is unsigned → §2.6 verifier refuses.
    )
    assert result.state == "backup_manifest_invalid"
    assert result.proof_ladder_state == so.STATE_BLOCKED


def test_pipeline_execute_rejected_credentials_block(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    transport = FakeStockTransport(ssh_ok=False)
    plan = _happy_plan(transport, artifact_dir)
    result = so.execute_from_stock_run(
        plan, transport=transport, confirmed=True
    )
    assert result.state == so.STATE_BLOCKED
    assert result.auth is None


def test_pipeline_execute_wrong_c4_token_never_claims_write(tmp_path):
    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    signer = _dev_signer()
    transport = FakeStockTransport()
    plan = _happy_plan(transport, artifact_dir)
    result = so.execute_from_stock_run(
        plan,
        transport=transport,
        confirmed=True,
        c4_authorization=None,
        manifest_signer=signer,
        manifest_pubkey_hex=signer.public_key_hex(),
    )
    assert "write_verified_readback" not in result.detail
    assert result.state != "success"


# ---------------------------------------------------------------------------
# CLI surface — dcent install --from-stock (stub wiring, no network)
# ---------------------------------------------------------------------------


def _cli_namespace(**overrides):
    import argparse

    ns = argparse.Namespace(
        targets=["192.168.1.50"],
        firmware="",
        credential_class=so.CREDENTIAL_CLASS_A_OPERATOR,
        owned_unit=False,
        c4_authorization=None,
        from_stock=True,
        dry_run=False,
        yes=False,
        acknowledge_evidence_gap=None,
        ssh_user=None,
        ssh_password=None,
    )
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def _patch_live_transport(monkeypatch, fake):
    monkeypatch.setattr(so, "LiveStockTransport", lambda target: fake)


def test_cli_requires_exactly_one_target(monkeypatch, capsys):
    from dcent_toolbox.cli.commands.install_from_stock import handle_from_stock
    from rich.console import Console

    handle_from_stock(_cli_namespace(targets=[]), Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "input_error"
    assert "exactly one target host" in payload["detail"]


def test_cli_requires_local_artifact(monkeypatch, capsys):
    from dcent_toolbox.cli.commands.install_from_stock import handle_from_stock
    from rich.console import Console

    handle_from_stock(_cli_namespace(firmware=""), Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "input_error"
    assert "nothing" in payload["detail"] and "downloaded" in payload["detail"]


def test_cli_plan_only_by_default_without_yes(monkeypatch, capsys, tmp_path):
    from dcent_toolbox.cli.commands.install_from_stock import handle_from_stock
    from rich.console import Console

    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    fake = FakeStockTransport()
    _patch_live_transport(monkeypatch, fake)
    handle_from_stock(
        _cli_namespace(firmware=str(artifact_dir)), Console(), "json"
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == so.STATE_DRY_RUN_READY
    assert payload["mode"] == "plan"
    assert payload["plan"]["route_id"] == "from-stock:amlogic"
    assert payload["c4_authorization_token_issued"].startswith("c4-")
    assert payload["plan"]["c4_authorization_present"] is False
    assert fake.sleep_requests == []


def test_cli_class_c_refused_in_help_and_state(monkeypatch, capsys, tmp_path):
    from dcent_toolbox.cli.commands.install_from_stock import handle_from_stock
    from rich.console import Console

    artifact_dir, _pub = _write_signed_artifact(tmp_path)
    fake = FakeStockTransport()
    _patch_live_transport(monkeypatch, fake)
    handle_from_stock(
        _cli_namespace(
            firmware=str(artifact_dir),
            credential_class=so.CREDENTIAL_CLASS_C_RECOVERY_ENABLER,
            owned_unit=True,
        ),
        Console(),
        "json",
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["proof_ladder_state"] == so.STATE_RECOVERY_ENABLER_REFUSED


def test_cli_flags_registered_on_install_parser():
    import argparse

    from dcent_toolbox.cli.commands.install import register

    top = argparse.ArgumentParser()
    sub = top.add_subparsers(dest="cmd")
    register(sub)
    ns = top.parse_args(
        [
            "install",
            "--from-stock",
            "192.168.1.50",
            "-f",
            "C:/artifacts/amlogic",
            "--credential-class",
            "B_known_defaults",
            "--owned-unit",
            "--c4-authorization",
            "c4-test",
        ]
    )
    assert ns.from_stock is True
    assert ns.credential_class == so.CREDENTIAL_CLASS_B_KNOWN_DEFAULTS
    assert ns.owned_unit is True
    assert ns.c4_authorization == "c4-test"


def test_cli_help_text_uses_unlock_vocabulary():
    import argparse

    from dcent_toolbox.cli.commands.install import register

    top = argparse.ArgumentParser()
    sub = top.add_subparsers(dest="cmd")
    register(sub)
    helptext = top._subparsers._group_actions[0].choices["install"].format_help()
    assert "--from-stock" in helptext
    forbidden = "ex" + "ploit"
    assert forbidden not in helptext.lower()


# ---------------------------------------------------------------------------
# Terminology — no third-party security vocabulary in new operator surfaces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source",
    [
        Path(so.__file__),
        Path(__import__("dcent_toolbox.core.stock_onramp_backup", fromlist=["x"]).__file__),
        Path(__import__("dcent_toolbox.cli.commands.install_from_stock", fromlist=["x"]).__file__),
    ],
)
def test_terminology_no_forbidden_word_in_new_modules(source: Path):
    text = source.read_text(encoding="utf-8").lower()
    forbidden = "ex" + "ploit"
    assert forbidden not in text, f"forbidden terminology in {source}"
