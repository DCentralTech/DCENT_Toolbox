"""Recreate both synthetic series and run the internal producer against the pinned captures."""
import hashlib
import json
import runpy
import subprocess
import sys
from decimal import Decimal
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / "projects/dcentos/scripts"
PRODUCER = ROOT / "tools/trackb/b10/scorecard/generate_scorecard.py"
FIXTURES = PRODUCER.parent / "fixtures"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def series(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    runpy.run_path(str(FIXTURES / "generate_balanced.py"))["main"](tmp_path)
    for line in (FIXTURES / "CONTROL-INPUTS.sha256").read_text().splitlines():
        digest, name = line.split()
        assert sha(tmp_path / name) == digest, name
    return tmp_path


def produce(path, observation=None):
    series = path / "series.json"
    policy = path / "policy.json"
    policy.write_text(json.dumps({"minimum_goodput_ratio": "0.99", "series_sha256": sha(series),
                                  "scorer_sources": json.loads((FIXTURES / "scorer-sources.json").read_bytes()),
                                  "order_sha256": sha(path / "preregistered-order.json"),
                                  "observation_sha256": observation}))
    return json.loads(subprocess.check_output(
        [sys.executable, PRODUCER, series, policy, sha(policy)], text=True
    ))


def test_comparison_controls(series):
    from compare_wall_work import compare

    directory = FIXTURES / "single"
    pair = compare(directory / "pair.json", directory / "conditions.json",
                   directory / "reference", directory / "candidate")
    assert pair["status"] == "compared"
    change = Decimal(pair["observed_window_metrics"]["candidate_change_percent"]["j_per_accepted_th"])
    assert abs(change + 10) < Decimal("1e-25")
    balanced = produce(series / "counterbalanced")["comparison"]
    assert balanced["equal_unit_weighted_ratio"]["geometric_mean_ratio"] == 1.0
    assert [p["first_in_time"] for p in balanced["pairs"]] == ["reference", "candidate"]
    assert [Decimal(p["candidate_to_reference_j_per_th_ratio"]).quantize(Decimal(".001"))
            for p in balanced["pairs"]] == [Decimal(".900"), Decimal("1.111")]
    biased = produce(series / "same-order")["comparison"]
    assert biased["status"] == "unscored"
    assert biased["reasons"] == ["pair-1:series_order_plan_first_run_mismatch"]


def test_scorecard_eligibility(series):
    report = produce(series / "counterbalanced")
    assert report["comparison"]["status"] == "compared"
    assert report["public_eligible"] is False
    assert any(s.endswith(":missing_interval") for s in report["statistical_issues"])
    assert "missing_cadence_and_window_plan" in report["statistical_issues"]
    assert all(Decimal(r) == 1 for r in report["goodput_ratios"].values())
    print("B10-SCORECARD", json.dumps(report))


@pytest.mark.parametrize("mismatch", ["scorer", "order", "capture"])
def test_comparison_digest_mismatch(series, mismatch):
    case = series / "counterbalanced"
    assert produce(case)["comparison"]["status"] == "compared"
    policy = case / "policy.json"
    data = json.loads(policy.read_bytes())
    if mismatch == "scorer":
        data["scorer_sources"]["acoustic_bench.py"] = "0" * 64
    elif mismatch == "order":
        data["order_sha256"] = "0" * 64
    else:
        meter = case / "pair-0/candidate/meter.csv"
        lines = meter.read_text().splitlines()
        timestamp, watts = lines[1].split(",")
        lines[1] = f"{timestamp},{int(watts) + 1}"
        meter.write_text("\n".join(lines) + "\n")
    policy.write_text(json.dumps(data))
    result = subprocess.run([sys.executable, PRODUCER, case / "series.json", policy, sha(policy)],
                            capture_output=True, text=True)
    assert result.returncode == 2
    assert result.stdout == ""
    expected = {"scorer": "WP-38 scorer source", "order": "recorded manifest digest",
                "capture": "meter CSV does not match its capture digest"}
    assert expected[mismatch] in result.stderr


@pytest.mark.parametrize("case", ["favorable", "crossing", "inferior-goodput", "cropped"])
def test_series_decision(case, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    from compare_wall_work import CONDITIONS_SCHEMA, POLICY_SCHEMA
    from score_wall_work import normalize_bench_ledger
    from test_compare_wall_work import PairedWallWorkTests
    from test_score_wall_work import receipt_ledger

    helper = PairedWallWorkTests()
    helper.root = tmp_path
    helper.conditions = {"schema": CONDITIONS_SCHEMA}
    helper.pair = {"schema": POLICY_SCHEMA}
    order = ("reference", "candidate") * 2
    unit = helper.policy_series(order, candidate_duration=5000 if case == "cropped" else 10000)
    helper.series_order(order, unit)
    (tmp_path / "order.json").rename(tmp_path / "preregistered-order.json")
    _, _, _, cadence = helper.observation_plan(window=5000, exact=10000)
    series = tmp_path / "series.json"
    manifest = json.loads(series.read_bytes())
    for index, binding in enumerate(manifest["pairs"]):
        directory = tmp_path / binding["directory"]
        pair_file = directory / "pair.json"
        pair = json.loads(pair_file.read_bytes())
        side = directory / "candidate"
        meter_file = side / "meter.json"
        meter = json.loads(meter_file.read_bytes())
        samples = side / "meter.csv"
        if case in ("crossing", "inferior-goodput"):
            power = 8_000_000 if case == "crossing" and index % 2 else 1_000_000
            header, *rows = samples.read_text().splitlines()
            samples.write_text(header + "\n" + "".join(f"{r.split(',')[0]},{power}\n" for r in rows))
            meter["samples_sha256"] = sha(samples)
            pair["candidate"]["meter_manifest_sha256"] = helper.encode(meter_file, meter)
        if case == "inferior-goodput":
            run = meter["run"]
            raw = receipt_ledger(run, "stratum-v2", [
                ("submit", 10, {"epoch": "session", "share_id": "1", "assigned_difficulty": None}),
                ("outcome", 100, {"epoch": "session", "share_ids": ["1"], "kind": "accepted", "raw_credit": 2000}),
                ("end", 11000, {}),
            ])
            capture = side / "original-pool-capture.txt"
            capture.write_bytes(raw)
            pool = normalize_bench_ledger(raw, run) | {"capture_sha256": sha(capture)}
            pair["candidate"]["pool_manifest_sha256"] = helper.encode(side / "pool.json", pool)
        binding["pair_manifest_sha256"] = helper.encode(pair_file, pair)
    helper.encode(series, manifest)
    report = produce(tmp_path, observation=cadence)
    assert report["public_eligible"] is False
    if case == "cropped":
        assert report["comparison"]["status"] == "unscored"
        assert any("window_not_exact_duration" in reason for reason in report["statistical_issues"])
    else:
        assert report["comparison"]["status"] == "compared"
        issues = report["statistical_issues"]
        if case == "favorable":
            assert issues == []
        elif case == "crossing":
            assert issues == [f"{unit}:upper_bound_at_or_above_one"]
        else:
            assert issues == [f"pair-{i}:inferior_goodput" for i in range(4)]
    print("B10-DECISION", case, report["comparison"]["status"], report["statistical_issues"])


def test_export_withholds_unqualified_claim(tmp_path):
    """Run the real staged README, scorecard block and final WP-31 claims checker."""
    release_base = "5e4b400a0ee1535866765daf39a4f971031b92b6"
    policy = ROOT / "tools/public-release"
    preview = json.loads((FIXTURES / "wp31-export.json").read_bytes())
    # The lane starts at 3468be36d before WP-31 merged into integration-0110 (2e99520c4).
    # Require the exact resolved WP-31 release bytes once merged.
    if sha(policy / "export-dcent-os.sh") == "fb9332e4169f49d77aa6111da59ce9b0a270909fd5874e199be801d54db1f58d":
        pytest.skip("requires merged WP-31 release bytes (integration-0110 2e99520c4)")
    for name, expected in preview["sha256"].items():
        assert sha(policy / name) == expected, f"re-qualify WP-31 release bytes for {name}"

    repo = tmp_path / "repo"
    scorecards = repo / "docs/superiority"
    scorecards.mkdir(parents=True)
    files = {"SCORECARD.md": b"Synthetic fixture. [Fund](https://d-central.tech/fund/)\n",
             "scorecard.json": b'{"public_eligible":false,"evidence_class":"S"}\n'}
    for name, raw in files.items():
        (scorecards / name).write_bytes(raw)

    def base_file(name):
        return subprocess.check_output(["git", "show", release_base + ":tools/public-release/" + name], cwd=ROOT)

    def stage(script, landing, dest, start):
        extras = dest.parent / (dest.name + "-extras")
        extras.mkdir()
        (extras / "README.md").write_bytes(landing)
        dest.mkdir(exist_ok=True)
        copy = 'cp "$EXTRAS/README.md" "$DEST/README.md"'
        assert script.count(copy) == 1
        assert script.count(start) == 1
        block = script[script.index(start):script.index("# ---- gate: trust-seat claims honesty")]
        code = 'REPO_ROOT=$1; EXTRAS=$2; DEST=$3\nrun_stage() {\n' + copy + "\n" + block + "\n}\nrun_stage"
        return subprocess.run(["bash", "-eu", "-o", "pipefail", "-c", code, "stage", repo, extras, dest],
                              env={"PATH": "/usr/bin:/bin"}, text=True, capture_output=True)

    base = tmp_path / "base"
    base_readme = base_file("dcent-os-mirror-extras/README.md")
    base_exporter = base_file("export-dcent-os.sh").decode()
    result = stage(base_exporter, base_readme, base, "# ---- gate: superiority scorecard rides")
    assert result.returncode == 0, result.stderr
    assert "PASS: superiority scorecard shipped" in result.stdout
    for name, raw in files.items():
        assert (base / "docs/superiority" / name).read_bytes() == raw
    assert (base / "README.md").read_bytes() == base_readme
    assert b"(docs/superiority/SCORECARD.md)" in base_readme

    candidate = tmp_path / "candidate"
    script = (policy / "export-dcent-os.sh").read_text()
    landing = (policy / "dcent-os-mirror-extras/README.md").read_bytes()
    result = stage(script, landing, candidate, "# D25 excludes the generated scorecard")
    assert result.returncode == 0, result.stderr
    assert all(not (candidate / "docs/superiority" / name).exists() for name in files)
    assert (candidate / "README.md").read_bytes() == landing
    assert b"scorecard" not in landing.lower()

    # Supply a benign WP-26a catalog so the exporter's final RG-38 invocation
    # reaches its claims/link scan. Its production assessment stays independent.
    checker = 'python3 -IB "$policy/check_export_claims.py" "$DEST"'
    assert script.count(checker) == 1
    esp_targets_src = ROOT / "projects/dcentos-esp/esp-targets.json"
    esp_targets_data = json.loads(esp_targets_src.read_text())
    ds_ids = sorted(row["board_target"] for row in esp_targets_data["targets"] if row.get("ds4432u"))
    assessment = tmp_path / "pins/WP-26a"
    assessment.mkdir(parents=True)
    (assessment / "DS4432U_TARGETS.txt").write_text("\n".join(ds_ids) + "\n")
    (assessment.parent / "INTEROP-ALLOWLIST.txt").write_text("")
    targets = candidate / "DCENT_OS_ESP/esp-targets.json"
    targets.parent.mkdir()
    targets.write_bytes(esp_targets_src.read_bytes())

    def check():
        return subprocess.run(["bash", "-eu", "-c", 'policy=$1; DEST=$2\n' + checker, "claims", policy, candidate],
                              env={"PATH": "/usr/bin:/bin", "DCENT_EXPORT_RELEASE_DIR": str(assessment.parent)},
                              capture_output=True, text=True)

    clean = check()
    assert clean.returncode == 0, clean.stderr
    for name, raw in files.items():
        planted = candidate / "docs/superiority" / name
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_bytes(raw)
        rejected = check()
        assert rejected.returncode == 1
        assert f"docs/superiority/{name}: scorecard-or-comparison-artifact" in rejected.stderr
        planted.unlink()
    with (candidate / "README.md").open("ab") as page:
        page.write(b"\n[evidence](docs/superiority/SCORECARD.md)\n")
    rejected = check()
    assert rejected.returncode == 1
    assert "README.md: scorecard-or-comparison-link" in rejected.stderr
    print("B10-EXPORT-EXCLUSION release base shipped both S fixtures and linked; combined WP-31 withheld both, "
          "scanned the staged README, and rejected each independent reintroduction.")


@pytest.mark.parametrize("sparse", [False, True], ids=["full", "boundary-only"])
def test_inherited_cadence(tmp_path, monkeypatch, sparse):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    from compare_wall_work import compare, read_observation_plan

    runpy.run_path(str(FIXTURES / "generate_cadence.py"))["prepare"](tmp_path, sparse)
    inputs = [tmp_path / name for name in ("pair.json", "conditions.json", "reference", "candidate")]
    loose = compare(*inputs)
    assert loose["status"] == "compared"
    change = Decimal(loose["observed_window_metrics"]["candidate_change_percent"]["j_per_accepted_th"])
    assert change == (-10 if sparse else 0)
    plan = read_observation_plan(FIXTURES / "observation-plan.json",
                                 "42812f9f1573fbcb36edeec0699c63064da104bb984699a0810bf1473ca01f0d")
    strict = compare(*inputs, observation_plan=plan)
    assert strict["status"] == ("unscored" if sparse else "compared")
    assert strict["reasons"] == (["candidate:observation_plan_meter_gap_exceeded"] if sparse else [])
    observed = strict["observation_plan"]["observed"]["candidate"]
    assert observed["meter_max_gap_ms"] == (10000 if sparse else 5000)
    assert observed["meter_sample_count"] == (2 if sparse else 3)
    assert observed["settled_window_ms"] == 10000
    pins = {p.relative_to(tmp_path).as_posix(): sha(p) for p in sorted(tmp_path.rglob("*")) if p.is_file()}
    print("B10-CADENCE", json.dumps({"sparse": sparse, "status": strict["status"], "sha256": pins}))
