import hashlib
import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "eval"))
sys.path.insert(0, os.path.dirname(__file__))
import evaluate as ev
import fixture as fx

FIXTURE = os.path.join(os.path.dirname(__file__), "fixture.py")


def make_recorder_repo(tmp_path):
    repo = tmp_path / "recorder"
    repo.mkdir()
    binary = repo / "recorder.bin"
    binary.write_bytes(b"recorder build")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "recorder.bin"], check=True)
    subprocess.run(git + ["commit", "-q", "-m", "recorder"], check=True)
    commit = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    return repo, binary, commit, hashlib.sha256(binary.read_bytes()).hexdigest()


def run_fixture(tmp_path, runs=3, phase="scored", seed=7, with_freeze=True, freeze_overrides=None, dirty=False):
    repo, binary, commit, digest = make_recorder_repo(tmp_path)
    if dirty:
        (repo / "recorder.bin").write_bytes(b"changed after commit")
    freeze = tmp_path / "freeze.json"
    body = {"recorder_commit": commit, "recorder_binary_sha256": digest, "frozen_at": "2020-01-01T00:00:00+00:00"}
    body.update(freeze_overrides or {})
    freeze.write_text(json.dumps(body))
    cmd = [
        sys.executable,
        FIXTURE,
        "orchestrate",
        "--routes",
        "selftest_file",
        "--runs",
        str(runs),
        "--phase",
        phase,
        "--seed",
        str(seed),
        "--outdir",
        str(tmp_path / "out"),
        "--workdir",
        str(tmp_path / "work"),
    ]
    if with_freeze:
        cmd += ["--freeze", str(freeze), "--recorder-binary", str(binary), "--recorder-repo", str(repo)]
    return subprocess.run(cmd, capture_output=True, text=True), freeze


def read_truth(tmp_path):
    return [json.loads(x) for x in open(tmp_path / "out" / "truth.jsonl") if x.strip()]


def oracle_claims(truth, commit, wrong_pid=False):
    ref_ids = iter(range(10**6))
    ops = {}
    for r in truth:
        ops.setdefault(r["op_id"], {"expected": {}})
        if r["event"] == "operation_intended":
            ops[r["op_id"]]["intended"] = r
            ops[r["op_id"]]["expected"].update(r["expected"])
    claims = []
    for op_id, op in ops.items():
        fields = {}
        for name, conf, kinds in (
            ("launch_ancestor", "strong", ["etw_process", "etw_file"]),
            ("client", "confirmed", ["security_event"]),
            ("direct_actor", "confirmed", ["etw_file"]),
        ):
            e = op["expected"][name]
            pid = e["pid"] + (1 if wrong_pid else 0)
            fields[name] = {
                "confidence": conf,
                "rule": "oracle",
                "evidence": [{"kind": k, "ref": f"{k}-{next(ref_ids)}"} for k in kinds],
                "value": {"pid": pid, "creation_time": e["creation_time"], "image_path": "x", "cmdline": e["nonce"]},
            }
        t = op["intended"]["ts"]
        claims.append(
            {
                "claim_id": "c-" + op_id,
                "target": op["intended"]["target"],
                "recorder_commit": commit,
                "change_kind": "created",
                "evidence_time_range": [t, t],
                "fields": fields,
            }
        )
    return claims


def commit_of(freeze):
    return json.load(open(freeze))["recorder_commit"]


def evaluate_with(tmp_path, claims, freeze):
    c = tmp_path / "claims.jsonl"
    c.write_text("".join(json.dumps(x) + "\n" for x in claims))
    return ev.evaluate(str(tmp_path / "out" / "truth.jsonl"), str(c), str(freeze))


def test_pipeline_truth_is_consistent_with_evaluator(tmp_path):
    res, freeze = run_fixture(tmp_path)
    assert res.returncode == 0, res.stderr
    truth = read_truth(tmp_path)
    assert sum(r["event"] == "operation_intended" for r in truth) == 3
    assert sum(r["event"] == "operation_completed" for r in truth) == 3
    rep = evaluate_with(tmp_path, oracle_claims(truth, commit_of(freeze)), freeze)
    d = rep["per_route"]["selftest_file"]
    assert d["ops"] == 3 and d["incorrect_assertive"] == 0
    assert rep["gates"]["G1_zero_incorrect_assertive"]["pass"]
    assert rep["gates"]["G6_no_protocol_violations"]["pass"]
    assert rep["gates"]["G7_no_invalid_scored_runs"]["pass"]


def test_wrong_pid_is_caught_end_to_end(tmp_path):
    res, freeze = run_fixture(tmp_path)
    assert res.returncode == 0, res.stderr
    rep = evaluate_with(tmp_path, oracle_claims(read_truth(tmp_path), commit_of(freeze), wrong_pid=True), freeze)
    assert not rep["gates"]["G1_zero_incorrect_assertive"]["pass"]


def test_intent_is_written_before_the_child_acts(tmp_path):
    res, _ = run_fixture(tmp_path, runs=1)
    assert res.returncode == 0, res.stderr
    order = [(r["op_id"], r["event"]) for r in read_truth(tmp_path)]
    events = [e for _, e in order]
    assert events.index("operation_intended") < events.index("operation_done") < events.index("operation_completed")
    assert events[-1] == "cleanup_completed"


def test_truth_identifies_the_child_not_the_orchestrator(tmp_path):
    res, _ = run_fixture(tmp_path, runs=1)
    assert res.returncode == 0, res.stderr
    intended = next(r for r in read_truth(tmp_path) if r["event"] == "operation_intended")
    assert intended["expected"]["launch_ancestor"]["pid"] != intended["orchestrator"]["pid"]
    assert intended["expected"]["client"] == intended["expected"]["launch_ancestor"]


def test_scored_runs_require_a_freeze_file(tmp_path):
    res, _ = run_fixture(tmp_path, with_freeze=False)
    assert res.returncode != 0
    assert "freeze" in (res.stderr + res.stdout).lower()


def test_windows_routes_refuse_to_run_elsewhere(tmp_path):
    if sys.platform == "win32":
        return
    res = subprocess.run(
        [
            sys.executable,
            FIXTURE,
            "orchestrate",
            "--routes",
            "run_key_direct",
            "--outdir",
            str(tmp_path / "o"),
            "--workdir",
            str(tmp_path / "w"),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0 and "windows" in (res.stderr + res.stdout).lower()


def test_cleanup_removes_the_planted_artifact(tmp_path):
    res, _ = run_fixture(tmp_path, runs=2)
    assert res.returncode == 0, res.stderr
    leftovers = [f for f in os.listdir(tmp_path / "work") if f.startswith("bt_")]
    assert leftovers == []


def test_truth_records_the_recorder_measured_by_the_fixture(tmp_path):
    res, freeze = run_fixture(tmp_path, runs=1)
    assert res.returncode == 0, res.stderr
    frozen = json.load(open(freeze))
    intended = next(r for r in read_truth(tmp_path) if r["event"] == "operation_intended")
    assert intended["recorder"] == {
        "commit": frozen["recorder_commit"],
        "binary_sha256": frozen["recorder_binary_sha256"],
    }


def test_scored_run_refuses_a_recorder_that_differs_from_the_freeze(tmp_path):
    res, _ = run_fixture(tmp_path, freeze_overrides={"recorder_binary_sha256": "0" * 64})
    assert res.returncode != 0
    assert "does not match freeze" in (res.stderr + res.stdout)


def test_scored_run_refuses_a_dirty_recorder_repository(tmp_path):
    res, _ = run_fixture(tmp_path, dirty=True)
    assert res.returncode != 0
    assert "uncommitted" in (res.stderr + res.stdout)


def test_a_lying_claims_commit_cannot_launder_a_different_recorder(tmp_path):
    res, freeze = run_fixture(tmp_path)
    assert res.returncode == 0, res.stderr
    truth = read_truth(tmp_path)
    for r in truth:
        if r["event"] == "operation_intended":
            r["recorder"]["binary_sha256"] = "f" * 64
    with open(tmp_path / "out" / "truth.jsonl", "w") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in truth))
    rep = evaluate_with(tmp_path, oracle_claims(truth, commit_of(freeze)), freeze)
    assert not rep["gates"]["G7_no_invalid_scored_runs"]["pass"]


@pytest.fixture
def fake_windows_processes(monkeypatch):
    system32 = fx.system32_image("services.exe")

    def fake_identity(pid, with_hash=False):
        return {"pid": pid, "creation_time": 123.5, "image_path": system32, "parent_pid": 4, "cmdline": ""}

    class FakeProc:
        info = {"pid": 640, "exe": system32}

    monkeypatch.setattr(fx, "identity", fake_identity)
    monkeypatch.setattr(fx.psutil, "process_iter", lambda attrs: [FakeProc()], raising=False)


def test_broker_expectation_names_the_exact_instance_and_full_path(fake_windows_processes):
    expected = fx.broker_expectation("services.exe", None)
    assert expected["match"] == "instance" and expected["pid"] == 640
    assert expected["image_path"] == fx.system32_image("services.exe")


def test_broker_expectation_without_a_running_instance_falls_back_to_the_full_path(monkeypatch):
    monkeypatch.setattr(fx.psutil, "process_iter", lambda attrs: [], raising=False)
    expected = fx.broker_expectation("services.exe", None)
    assert expected == {"match": "image", "image_path": fx.system32_image("services.exe")}


def test_svchost_expectation_always_names_the_hosted_service(monkeypatch):
    monkeypatch.setattr(
        fx.psutil, "win_service_get", lambda name: (_ for _ in ()).throw(AttributeError()), raising=False
    )
    expected = fx.broker_expectation("svchost.exe", "Schedule")
    assert expected["match"] == "image" and expected["hosted_service"] == "Schedule"
    assert ev.entity_matches(
        expected, {"image_path": fx.system32_image("svchost.exe"), "hosted_service": "Schedule"}, 0.1
    )
