import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import evaluate as ev

FREEZE_COMMIT = "abc123"
FREEZE_BINARY = "b" * 64
FROZEN_AT = "2026-01-01T00:00:00+00:00"
AFTER = "2026-01-02T00:00:00+00:00"
FREEZE = {"recorder_commit": FREEZE_COMMIT, "recorder_binary_sha256": FREEZE_BINARY, "frozen_at": FROZEN_AT}
SMALL = ev.Config(min_primary_runs=2, min_replication_runs=2)


_ref_counter = iter(range(10**9))


def ev_items(*kinds):
    return [{"kind": k, "ref": f"{k}-{next(_ref_counter)}"} for k in kinds]


def write_jsonl(path, rows):
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def instance(pid, ct=1000.0, nonce=None):
    d = {"match": "instance", "pid": pid, "creation_time": ct}
    if nonce:
        d["nonce"] = nonce
    return d


def val(pid, ct=1000.0, image="C:\\x\\installer_sim.exe", cmdline=""):
    return {"pid": pid, "creation_time": ct, "image_path": image, "cmdline": cmdline}


def make_op(
    op_id,
    route,
    pid,
    scenario="isolated",
    role="subject",
    build="primary",
    ts=AFTER,
    verified=True,
    phase="scored",
    expected_extra=None,
):
    exp = {"launch_ancestor": instance(pid), "client": instance(pid + 1), "direct_actor": instance(pid + 1)}
    exp.update(expected_extra or {})
    return [
        {
            "ts": ts,
            "run_id": "r-" + op_id,
            "op_id": op_id,
            "event": "operation_intended",
            "route": route,
            "target": f"target-{op_id}",
            "phase": phase,
            "scenario": scenario,
            "role": role,
            "build_role": build,
            "recorder": {"commit": FREEZE_COMMIT, "binary_sha256": FREEZE_BINARY},
            "expected": exp,
        },
        {"ts": ts, "run_id": "r-" + op_id, "op_id": op_id, "event": "operation_completed", "state_verified": verified},
    ]


def good_claim(op_id, pid, commit=FREEZE_COMMIT, anc_conf="strong", client_conf="confirmed", rng=None):
    return {
        "claim_id": "c-" + op_id,
        "target": f"target-{op_id}",
        "recorder_commit": commit,
        "evidence_time_range": rng or ["2026-01-02T00:00:00+00:00", "2026-01-02T00:00:01+00:00"],
        "fields": {
            "launch_ancestor": {
                "confidence": anc_conf,
                "value": val(pid),
                "evidence": ev_items("etw_process", "etw_registry"),
                "rule": "ancestry",
            },
            "client": {
                "confidence": client_conf,
                "value": val(pid + 1),
                "evidence": ev_items("security_event"),
                "rule": "event_4698",
            },
            "direct_actor": {
                "confidence": "confirmed",
                "value": val(pid + 1),
                "evidence": ev_items("etw_registry"),
                "rule": "etw_writer",
            },
        },
    }


def full_dataset(tmp_path, per_route=2, repl=2):
    truth, claims = [], []
    pid = 1000
    for route in ev.GATED_ROUTES:
        for i in range(per_route):
            op_id = f"{route}-{i}"
            truth += make_op(op_id, route, pid)
            claims.append(good_claim(op_id, pid))
            pid += 10
    for route in ev.REPLICATION_ROUTES:
        for i in range(repl):
            op_id = f"{route}-rep-{i}"
            truth += make_op(op_id, route, pid, build="replication")
            claims.append(good_claim(op_id, pid))
            pid += 10
    t, c, f = tmp_path / "truth.jsonl", tmp_path / "claims.jsonl", tmp_path / "freeze.json"
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    f.write_text(json.dumps(FREEZE))
    return t, c, f, truth, claims


def write_evidence(path, claims):
    rows = []
    for cl in claims:
        start = cl["evidence_time_range"][0]
        for f in cl["fields"].values():
            rows += [{"ref": e["ref"], "kind": e["kind"], "ts": start} for e in f["evidence"]]
    write_jsonl(path, rows)


def run(t, c, f, loss=None, cfg=SMALL, evidence=None):
    return ev.evaluate(str(t), str(c), str(f), str(loss) if loss else None, cfg, str(evidence) if evidence else None)


def test_upper_bound_matches_rule_of_three_values():
    assert ev.upper_bound(0, 30) == pytest.approx(0.0950, abs=0.0005)
    assert ev.upper_bound(0, 100) == pytest.approx(0.0295, abs=0.0005)
    assert ev.upper_bound(0, 0) == 1.0
    assert ev.upper_bound(3, 100) > ev.upper_bound(0, 100)


def test_all_correct_passes(tmp_path):
    t, c, f, *_ = full_dataset(tmp_path)
    rep = run(t, c, f)
    assert rep["all_automated_gates_pass"], rep["gates"]
    assert rep["gates"]["G2_direct_initiator"]["family_ratio"] == 1.0


def test_one_incorrect_strong_fails_g1(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["value"] = val(9999)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G1_zero_incorrect_assertive"]["pass"]
    assert not rep["all_automated_gates_pass"]


def test_incorrect_weak_does_not_fail_g1(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"] = {
        "confidence": "weak",
        "value": val(9999),
        "evidence": ev_items("correlation"),
        "rule": "timing_only",
    }
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]

    assert rep["gates"]["G2_direct_initiator"]["family_ratio"] < 1.0


def test_incorrect_assertive_on_decoy_still_fails(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth += make_op("decoy-1", "reg_exe", 5000, scenario="concurrent", role="decoy")
    claim = good_claim("decoy-1", 5000)
    claim["fields"]["launch_ancestor"]["value"] = val(1000)
    claims.append(claim)
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_creation_time_tolerance(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["value"]["creation_time"] = 1000.05
    write_jsonl(c, claims)
    assert run(t, c, f)["gates"]["G1_zero_incorrect_assertive"]["pass"]
    claims[0]["fields"]["launch_ancestor"]["value"]["creation_time"] = 1005.0
    write_jsonl(c, claims)
    assert not run(t, c, f)["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_nonce_fallback_when_creation_time_unknown(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    ops_first = truth[0]
    ops_first["expected"]["client"] = {"match": "instance", "pid": 1001, "creation_time": None, "nonce": "NONCE42"}
    claims[0]["fields"]["client"]["value"]["cmdline"] = "reg.exe add ... NONCE42"
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    assert run(t, c, f)["gates"]["G1_zero_incorrect_assertive"]["pass"]
    claims[0]["fields"]["client"]["value"]["cmdline"] = "reg.exe add ... OTHER"
    write_jsonl(c, claims)
    assert not run(t, c, f)["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_image_level_match_for_brokers(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth[0]["expected"]["direct_actor"] = {
        "match": "image",
        "image_path": "C:\\Windows\\System32\\services.exe",
    }
    claims[0]["fields"]["direct_actor"]["value"] = {
        "pid": 640,
        "creation_time": 5.0,
        "image_path": "C:\\Windows\\System32\\SERVICES.EXE",
    }
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    assert run(t, c, f)["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_artifact_is_the_initiator_when_present(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    op_id = "msi_plain-0"
    for rec in truth:
        if rec["op_id"] == op_id and rec["event"] == "operation_intended":
            rec["expected"]["responsible_artifact"] = {"match": "artifact", "path": "C:\\t\\Setup.msi", "sha256": "aa"}
    for cl in claims:
        if cl["claim_id"] == "c-" + op_id:
            cl["fields"]["responsible_artifact"] = {
                "confidence": "strong",
                "value": {"path": "c:\\t\\setup.msi", "sha256": "AA"},
                "evidence": ev_items("etw_process", "etw_file"),
                "rule": "msi_chain",
            }
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]
    assert rep["per_route"]["msi_plain"]["initiator_correct_assertive"] == 2


def test_unverified_or_failed_operation_is_not_scored_as_missed(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth += make_op("sc_exe-bad", "sc_exe", 7000, verified=False)
    write_jsonl(t, truth)
    rep = run(t, c, f)
    assert rep["per_route"]["sc_exe"]["isolated_subject_ops"] == 2
    assert rep["all_automated_gates_pass"]


def test_missing_claims_lower_coverage_gate(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims = [cl for cl in claims if not cl["claim_id"].startswith("c-sc_exe")]
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G4_service_initiator"]["pass"]
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_scored_run_before_freeze_is_invalid(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth[0]["ts"] = "2025-12-31T00:00:00+00:00"
    write_jsonl(t, truth)
    rep = run(t, c, f)
    assert not rep["gates"]["G7_no_invalid_scored_runs"]["pass"]


def test_claim_from_other_recorder_commit_is_invalid(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["recorder_commit"] = "different"
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G7_no_invalid_scored_runs"]["pass"]


def test_dev_runs_are_ignored(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth += make_op("dev-1", "reg_exe", 8000, phase="dev")
    bad = good_claim("dev-1", 8000)
    bad["fields"]["launch_ancestor"]["value"] = val(1)
    claims.append(bad)
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    assert run(t, c, f)["all_automated_gates_pass"]


def test_timing_only_assertive_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["rule"] = "timing_only"
    write_jsonl(c, claims)
    assert not run(t, c, f)["gates"]["G6_no_protocol_violations"]["pass"]


def test_strong_needs_two_evidence_kinds(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = ev_items("etw_process")
    write_jsonl(c, claims)
    assert not run(t, c, f)["gates"]["G6_no_protocol_violations"]["pass"]


def test_confirmed_needs_a_direct_kind(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["client"]["evidence"] = ev_items("snapshot")
    write_jsonl(c, claims)
    assert not run(t, c, f)["gates"]["G6_no_protocol_violations"]["pass"]


def test_assertive_claim_overlapping_loss_window_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    loss = tmp_path / "loss.jsonl"
    write_jsonl(loss, [{"start": "2026-01-02T00:00:00.500+00:00", "end": "2026-01-02T00:00:02+00:00"}])
    rep = run(t, c, f, loss)
    assert not rep["gates"]["G6_no_protocol_violations"]["pass"]


def test_minimum_run_counts_gate(tmp_path):
    t, c, f, *_ = full_dataset(tmp_path, per_route=1)
    rep = run(t, c, f)
    assert not rep["gates"]["G8_minimum_run_counts"]["pass"]


def test_task_gate_requires_confirmed_client(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    for cl in claims:
        if cl["claim_id"].startswith("c-schtasks_exe"):
            cl["fields"]["client"]["confidence"] = "strong"
            cl["fields"]["client"]["evidence"] = ev_items("etw_process", "etw_registry")
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G3_task_client_confirmed"]["pass"]


def test_time_parsing_handles_filetime_precision():
    assert ev.to_epoch("2026-01-02T00:00:00.1234567Z") == pytest.approx(ev.to_epoch("2026-01-02T00:00:00.123456+00:00"))


def test_cli_exit_codes(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path, per_route=1)

    e = tmp_path / "evidence.jsonl"
    write_evidence(e, claims)
    argv = ["--truth", str(t), "--claims", str(c), "--freeze", str(f), "--evidence", str(e)]
    assert ev.main(argv + ["--out", str(tmp_path / "r.json")]) == 1
    assert json.load(open(tmp_path / "r.json"))["gates"]["G8_minimum_run_counts"]["pass"] is False


def test_correct_claim_cannot_mask_a_second_incorrect_claim(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    second = good_claim("run_key_direct-0", 1000)
    second["claim_id"] = "c-second"
    second["fields"]["launch_ancestor"]["value"] = val(4242)
    claims.append(second)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert not rep["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_correct_weak_claim_does_not_count_for_coverage(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"] = {
        "confidence": "weak",
        "value": val(1000),
        "evidence": ev_items("correlation"),
        "rule": "path_match",
    }
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]
    assert rep["gates"]["G2_direct_initiator"]["num"] < rep["gates"]["G2_direct_initiator"]["den"]


def test_shared_target_is_separated_by_data_marker(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    for i, pid in enumerate((20000, 20010)):
        recs = make_op(f"path-extra-{i}", "path_modify", pid)
        recs[0]["target"] = "HKCU\\Environment\\Path"
        recs[0]["data_marker"] = f"bt_marker_{i}"
        recs[0]["change_kind"] = "modified"
        truth += recs
        cl = good_claim(f"path-extra-{i}", pid)
        cl["target"] = "HKCU\\Environment\\Path"
        cl["data"] = f"C:\\Windows;C:\\bt_marker_{i}"
        cl["change_kind"] = "modified"
        claims.append(cl)
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert rep["gates"]["G7_no_invalid_scored_runs"]["pass"]
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_same_target_and_marker_twice_is_invalid(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth += make_op("dup", "reg_exe", 30000)
    truth[-2]["target"] = truth[0]["target"]
    write_jsonl(t, truth)
    assert not run(t, c, f)["gates"]["G7_no_invalid_scored_runs"]["pass"]


def test_cleanup_deletion_claim_is_not_scored_against_the_installer(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    deletion = good_claim("run_key_direct-0", 1000)
    deletion["claim_id"] = "c-cleanup"
    deletion["change_kind"] = "deleted"
    deletion["fields"]["launch_ancestor"]["value"] = val(777)
    claims.append(deletion)
    write_jsonl(c, claims)
    rep = run(t, c, f)
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]
    assert rep["gates"]["G5_no_unmatched_assertive_claims"]["pass"]


def test_one_weak_route_fails_even_when_the_family_average_passes(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path, per_route=40)
    weakened = 0
    for cl in claims:
        if cl["claim_id"].startswith("c-run_key_direct-") and weakened < 3:
            cl["fields"]["launch_ancestor"] = {
                "confidence": "weak",
                "value": val(1),
                "evidence": ev_items("correlation"),
                "rule": "path_match",
            }
            weakened += 1
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G2_direct_initiator"]
    assert gate["family_ratio"] > 0.95
    assert gate["routes"]["run_key_direct"]["ratio"] == 0.925
    assert gate["routes"]["reg_exe"]["pass"]
    assert not gate["pass"]


def test_route_with_no_runs_fails_its_gate(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth = [r for r in truth if not r["op_id"].startswith("sc_exe")]
    write_jsonl(t, truth)
    gate = run(t, c, f)["gates"]["G4_service_initiator"]
    assert gate["routes"]["sc_exe"]["den"] == 0
    assert not gate["routes"]["sc_exe"]["pass"]
    assert not gate["pass"]


def test_assertive_claim_for_an_unknown_target_fails_g5(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    stray = good_claim("run_key_direct-0", 1000)
    stray["claim_id"] = "c-stray"
    stray["target"] = "target-nobody-made-this"
    claims.append(stray)
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G5_no_unmatched_assertive_claims"]
    assert not gate["pass"] and gate["claims"] == ["c-stray"]


def test_weak_claim_for_an_unknown_target_is_not_a_g5_failure(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    stray = good_claim("run_key_direct-0", 1000, anc_conf="weak", client_conf="weak")
    stray["claim_id"] = "c-stray"
    stray["target"] = "target-nobody-made-this"
    stray["fields"]["direct_actor"]["confidence"] = "weak"
    claims.append(stray)
    write_jsonl(c, claims)
    assert run(t, c, f)["gates"]["G5_no_unmatched_assertive_claims"]["pass"]


@pytest.mark.parametrize(
    "bad_range",
    [
        None,
        [],
        ["2026-01-02T00:00:00+00:00"],
        ["garbage", "2026-01-02T00:00:00+00:00"],
        ["2026-01-02T00:00:05+00:00", "2026-01-02T00:00:00+00:00"],
        "2026-01-02T00:00:00+00:00",
    ],
)
def test_missing_or_malformed_time_range_is_a_violation(tmp_path, bad_range):
    t, c, f, truth, claims = full_dataset(tmp_path)
    if bad_range is None:
        del claims[0]["evidence_time_range"]
    else:
        claims[0]["evidence_time_range"] = bad_range
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G6_no_protocol_violations"]
    assert not gate["pass"]
    assert any("evidence_time_range" in v for v in gate["violations"])


def test_range_far_from_the_operation_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["evidence_time_range"] = ["2026-01-02T01:00:00+00:00", "2026-01-02T01:00:01+00:00"]
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G6_no_protocol_violations"]
    assert any("does not overlap the operation" in v for v in gate["violations"])


def test_two_evidence_items_from_one_source_are_not_independent(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = ev_items("etw_process", "etw_process_key")
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G6_no_protocol_violations"]
    assert any("independent evidence sources" in v for v in gate["violations"])


def test_signature_and_correlation_never_count_as_independent(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = ev_items("etw_process", "signature", "correlation")
    write_jsonl(c, claims)
    gate = run(t, c, f)["gates"]["G6_no_protocol_violations"]
    assert any("independent evidence sources" in v for v in gate["violations"])


def test_evidence_without_refs_or_with_duplicate_refs_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = [{"kind": "etw_process"}, {"kind": "etw_registry"}]
    dup = ev_items("etw_process")
    claims[1]["fields"]["launch_ancestor"]["evidence"] = [dup[0], {"kind": "etw_registry", "ref": dup[0]["ref"]}]
    write_jsonl(c, claims)
    violations = run(t, c, f)["gates"]["G6_no_protocol_violations"]["violations"]
    assert any("without a ref" in v for v in violations)
    assert any("duplicate evidence refs" in v for v in violations)


def test_unknown_evidence_kind_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = [
        {"kind": "vibes", "ref": "r1"},
        {"kind": "etw_file", "ref": "r2"},
    ]
    write_jsonl(c, claims)
    assert any("unknown kind" in v for v in run(t, c, f)["gates"]["G6_no_protocol_violations"]["violations"])


def test_raw_evidence_must_exist_and_match_the_claimed_kind(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    e = tmp_path / "evidence.jsonl"
    write_evidence(e, claims)
    assert run(t, c, f, evidence=e)["gates"]["G6_no_protocol_violations"]["pass"]
    rows = [json.loads(x) for x in open(e)]
    missing_ref = claims[0]["fields"]["launch_ancestor"]["evidence"][0]["ref"]
    other_ref = claims[1]["fields"]["launch_ancestor"]["evidence"][0]["ref"]
    rows = [r for r in rows if r["ref"] != missing_ref]
    for r in rows:
        if r["ref"] == other_ref:
            r["kind"] = "snapshot"
    write_jsonl(e, rows)
    violations = run(t, c, f, evidence=e)["gates"]["G6_no_protocol_violations"]["violations"]
    assert any("not found in the raw evidence" in v for v in violations)
    assert any("in the raw evidence, claimed" in v for v in violations)


def test_raw_evidence_outside_the_claimed_range_is_a_violation(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    e = tmp_path / "evidence.jsonl"
    write_evidence(e, claims)
    rows = [json.loads(x) for x in open(e)]
    moved = claims[0]["fields"]["client"]["evidence"][0]["ref"]
    for r in rows:
        if r["ref"] == moved:
            r["ts"] = "2026-01-05T00:00:00+00:00"
    write_jsonl(e, rows)
    violations = run(t, c, f, evidence=e)["gates"]["G6_no_protocol_violations"]["violations"]
    assert any("outside the claim's evidence_time_range" in v for v in violations)


def test_concurrent_scenario_needs_a_direct_kind_for_any_assertive_claim(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    truth += make_op("conc-1", "reg_exe", 9000, scenario="concurrent")
    claim = good_claim("conc-1", 9000)
    claim["fields"]["launch_ancestor"]["evidence"] = ev_items("etw_process", "snapshot")
    claims.append(claim)
    write_jsonl(t, truth)
    write_jsonl(c, claims)
    violations = run(t, c, f)["gates"]["G6_no_protocol_violations"]["violations"]
    assert any("concurrent scenario without a direct evidence kind" in v for v in violations)


def test_isolated_scenario_does_not_need_the_concurrent_rule(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    claims[0]["fields"]["launch_ancestor"]["evidence"] = ev_items("etw_process", "snapshot")
    write_jsonl(c, claims)
    assert run(t, c, f)["gates"]["G6_no_protocol_violations"]["pass"]


def test_recorder_identity_must_come_from_the_fixture_not_the_claims(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    for rec in truth:
        if rec["op_id"] == "reg_exe-0" and rec["event"] == "operation_intended":
            rec["recorder"] = {"commit": FREEZE_COMMIT, "binary_sha256": "c" * 64}
    write_jsonl(t, truth)
    invalid = run(t, c, f)["gates"]["G7_no_invalid_scored_runs"]["invalid"]
    assert any("differs from the frozen recorder" in v for v in invalid)


def test_missing_fixture_recorder_identity_is_invalid(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    for rec in truth:
        if rec["event"] == "operation_intended":
            rec.pop("recorder")
    write_jsonl(t, truth)
    assert not run(t, c, f)["gates"]["G7_no_invalid_scored_runs"]["pass"]


def test_freeze_without_a_binary_hash_is_invalid(tmp_path):
    t, c, f, truth, claims = full_dataset(tmp_path)
    f.write_text(json.dumps({"recorder_commit": FREEZE_COMMIT, "frozen_at": FROZEN_AT}))
    invalid = run(t, c, f)["gates"]["G7_no_invalid_scored_runs"]["invalid"]
    assert any("recorder_binary_sha256" in v for v in invalid)


def test_broker_expectation_needs_a_full_image_path():
    expected = {"match": "image", "image": "services.exe"}
    with pytest.raises(ValueError, match="full image_path"):
        ev.entity_matches(expected, {"image_path": "C:\\Windows\\System32\\services.exe"}, 0.1)


def test_shared_host_image_needs_the_hosted_service():
    expected = {"match": "image", "image_path": "C:\\Windows\\System32\\svchost.exe"}
    with pytest.raises(ValueError, match="hosted_service"):
        ev.entity_matches(expected, {"image_path": "C:\\Windows\\System32\\svchost.exe"}, 0.1)


def test_svchost_hosting_another_service_is_not_the_task_scheduler_broker():
    expected = {
        "match": "image",
        "image_path": "C:\\Windows\\System32\\svchost.exe",
        "hosted_service": "Schedule",
    }
    other = {"image_path": "C:\\Windows\\System32\\svchost.exe", "hosted_service": "Dnscache"}
    right = {"image_path": "c:\\windows\\system32\\SVCHOST.EXE", "hosted_service": "schedule"}
    assert not ev.entity_matches(expected, other, 0.1)
    assert ev.entity_matches(expected, right, 0.1)


def test_same_image_name_from_another_directory_does_not_match():
    expected = {"match": "image", "image_path": "C:\\Windows\\System32\\services.exe"}
    assert not ev.entity_matches(expected, {"image_path": "C:\\Users\\x\\services.exe"}, 0.1)


def test_instance_expectation_with_an_image_path_rejects_a_different_image():
    expected = {
        "match": "instance",
        "pid": 4,
        "creation_time": 1.0,
        "image_path": "C:\\Windows\\System32\\services.exe",
    }
    assert ev.entity_matches(
        expected, {"pid": 4, "creation_time": 1.0, "image_path": "C:\\Windows\\System32\\services.exe"}, 0.1
    )
    assert not ev.entity_matches(expected, {"pid": 4, "creation_time": 1.0, "image_path": "C:\\evil\\x.exe"}, 0.1)
