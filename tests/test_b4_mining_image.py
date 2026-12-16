"""Mutation checks for two B4 handoff decisions on synthetic transcripts."""
import json
from copy import deepcopy
from hashlib import sha256

import pytest

from .b4_share_oracle import credited_headers, rebuild_share
from .test_b4_share_oracle import VECTORS


def verify_share_trace(case, artifact, trace):
    if trace["artifact_sha256"] != sha256(artifact).hexdigest():
        raise ValueError("artifact mismatch")
    if trace["out_of_mask"]["outbound"] != [] or trace["out_of_mask"]["credits"] != 0:
        raise ValueError("forbidden outbound submit or credit")
    accepted = set()
    rolled = False
    for request, pool_accepted in trace["wire"]:
        try:
            header = rebuild_share(case, request)
        except ValueError as error:
            if str(error) == "outside negotiated mask":
                raise ValueError("out-of-mask submit reached the wire") from error
            if pool_accepted:
                raise ValueError("pool credited an invalid submission")
            continue
        if not pool_accepted or header in accepted:
            raise ValueError("rejected payable share or duplicate credit")
        accepted.add(header)
        if len(request["params"]) == 6:
            base = int(case["notify"]["params"][5], 16)
            rolled |= int(request["params"][5], 16) != 0 and int.from_bytes(header[:4], "little") != base
    if len(accepted) < 3 or not rolled:
        raise ValueError("three distinct credits and a nonzero negotiated roll required")


def verify_boot_trace(channel, artifact, boot, budget_kib, components, trial):
    if channel == "lab-preview":
        return
    if channel not in {"experimental", "beta"}:
        raise ValueError("unknown channel")
    if (not boot or boot["boot_input_sha256"] != sha256(artifact).hexdigest()
            or boot.get("trial") != trial or not boot.get("early_init_observed")
            or set(components) != {"loader", "kernel", "dtb", "daemon"}
            or boot.get("observed_components") != components
            or boot["substituted"] or not boot["started_packaged_daemon"]
            or boot["api_status"] != 200 or not 0 < boot["rss_kib"] <= budget_kib):
        raise ValueError("exact boot required")


def test_candidate_trace_mutations():
    case = json.loads((VECTORS / "complete_v1_job.json").read_text())
    case["set_difficulty"] = case["fractional_control"]["set_difficulty"]
    artifact = b"synthetic component fixture"
    req = case["fractional_control"]["submit"]
    def paid(field):
        result = []
        for nonce in range(10000):
            msg = deepcopy(req)
            msg["params"][4:] = [f"{nonce:08x}", field]
            try:
                rebuild_share(case, msg)
            except ValueError:
                continue
            result.append((msg, True))
            if len(result) == 3:
                return result
        raise AssertionError("fixture lacks three actual hits")

    trace = {"artifact_sha256": sha256(artifact).hexdigest(), "wire": paid("00004000"),
             "out_of_mask": {"outbound": [], "credits": 0}}
    verify_share_trace(case, artifact, trace)
    requests = [{"side": "miner", "message": req | {"id": index}} for index, (req, _) in enumerate(trace["wire"])]
    replies = [{"side": "pool", "message": {"id": index, "result": True, "error": None}}
               for index in reversed(range(len(requests)))]
    wire = requests + replies
    assert credited_headers(case, wire) == {rebuild_share(case, req) for req, _ in trace["wire"]}
    duplicate = {"side": "miner", "message": requests[0]["message"] | {"id": 3}}
    refusal = {"side": "pool", "message": {"id": 3, "result": False, "error": [22, "duplicate", None]}}
    assert len(credited_headers(case, wire + [duplicate, refusal])) == 3
    for malformed in (wire[:-1], wire + [replies[0]], requests[:1] * 2,
                      wire + [duplicate, {"side":"pool", "message":{"id":3,"result":True}}],
                      [requests[0], {"side":"pool", "message":{"id":0,"result":"true"}}]):
        with pytest.raises(ValueError):
            credited_headers(case, malformed)
    bad = deepcopy(requests[0])
    bad["message"]["params"][5] = "80000000"
    with pytest.raises(ValueError, match="out-of-mask submission reached"):
        credited_headers(case, [bad, refusal])
    forged = deepcopy(req)
    forged["params"][1] = "foreign-job"
    outside = deepcopy(req)
    outside["params"][5] = "00008000"
    for fault in (
        {"wire": [*trace["wire"], (outside, False)]}, {"wire": trace["wire"][:1]}, {"wire": paid("00000000")},
        {"wire": [*trace["wire"], (forged, True)]}, {"artifact_sha256": "0" * 64},
        {"wire": [*trace["wire"], trace["wire"][0]]},
        {"out_of_mask": {"outbound": [forged], "credits": 0}},
    ):
        with pytest.raises(ValueError):
            verify_share_trace(case, artifact, trace | fault)


def test_experimental_requires_exact_boot():
    artifact = b"synthetic boot input"
    components = {n: sha256(n.encode()).hexdigest() for n in ["loader", "kernel", "dtb", "daemon"]}
    trial = "current-run"
    boot = {"trial": trial, "early_init_observed": True, "observed_components": components, "boot_input_sha256": sha256(artifact).hexdigest(), "substituted": False,
            "started_packaged_daemon": True, "api_status": 200, "rss_kib": 512}
    for channel in ("experimental", "beta"):
        verify_boot_trace(channel, artifact, boot, 512, components, trial)
        for fault in (None, boot | {"substituted": True}, boot | {"rss_kib": 513},
                      boot | {"boot_input_sha256": "0" * 64}, boot | {"api_status": 503},
                      boot | {"early_init_observed": False}, boot | {"trial": "older-run"},
                      boot | {"observed_components": components | {"kernel": "0" * 64}}):
            with pytest.raises(ValueError, match="exact boot"):
                verify_boot_trace(channel, artifact, fault, 512, components, trial)
    verify_boot_trace("lab-preview", artifact, None, 512, components, trial)


def test_effective_defaults_and_receipt_membership():
    """Join declared sources in both directions without granting a packaged default."""
    import tomllib
    from pathlib import Path
    from dcent_toolbox.core.s23_hydro_model_media import S19J_PRO_NOPIC_MODELS, S19J_PRO_PLUS_NOPIC
    from .test_b4_update_evidence import RECORDS

    root = Path(__file__).resolve().parents[2] / "dcentos"
    expected = json.loads((RECORDS / "image_cases.json").read_text())
    fixture = {}
    for group in ("native", "management_cards"):
        for target, revisions in expected[group].items():
            assert target not in fixture
            assert revisions and len(set(revisions)) == len(revisions)
            fixture[target] = set(revisions)
    polarity = json.loads((root / "contracts/hardware/amlogic-gpio437.json").read_text())
    profiles = {r["board_target"]: r["hashboard_names"] for r in polarity["profiles"]}
    policy = json.loads((root / "docs/architecture/board_runtime_policy.json").read_text())
    policy_targets = {r["board_target"] for r in policy["targets"]}
    producers = {}
    for config in (root / "br2_external_dcentos/board/amlogic").glob("*/rootfs-overlay/etc/dcentrald.toml"):
        table = tomllib.loads(config.read_text())
        target = table.get("platform", {}).get("board_target")
        if target is None:
            # Legacy base S21 and S21 Pro have no [platform] in these overlays.
            target = config.parents[2].name
            assert target in {"am3-s21", "am3-s21pro"}
        assert target in policy_targets and target not in producers
        assert type(table["mining"]["enabled"]) is bool
        producers[target] = set(profiles[target])
    assert set(producers) == set(expected["native"])
    for model in [S19J_PRO_PLUS_NOPIC, *S19J_PRO_NOPIC_MODELS]:
        assert model.target not in producers
        producers[model.target] = {model.model_variant}

    def check(actual):
        if actual != fixture:
            raise ValueError("packaged target/revision roster mismatch")
    check(producers)
    missing = dict(producers)
    missing.pop(S19J_PRO_PLUS_NOPIC.target)
    with pytest.raises(ValueError, match="roster mismatch"):
        check(missing)
    with pytest.raises(ValueError, match="roster mismatch"):
        check(producers | {S19J_PRO_PLUS_NOPIC.target: {"BHB42631"}})
