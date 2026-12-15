#!/usr/bin/env python3
"""Backtrack spike evaluator. Stdlib only.

Scores recorder claims against fixture lifecycle ground truth and checks the
automated gates (G1 to G4, G6 to G8) from SPIKE.md. Thresholds live in CONFIG
and are NOT overridable from the command line (they are frozen in SPIKE.md).

Usage:
    python evaluate.py --truth truth.jsonl --claims claims.jsonl \
        --freeze freeze.json [--loss loss.jsonl] [--out report.json]

Exit code 0 only if every automated gate passes.
"""
from __future__ import annotations

import argparse
import json
import math
import ntpath
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

ASSERTIVE = {"confirmed", "strong"}
ENTITY_FIELDS = ("direct_actor", "client", "launch_ancestor", "responsible_artifact")

# Evidence kinds that identify a process or object directly (needed for "confirmed").
DIRECT_KINDS = {"security_event", "etw_registry", "etw_file", "etw_rpc", "etw_process_key"}
WEAK_KINDS = {"correlation", "snapshot"}

FAMILIES = {
    "direct": ["run_key_direct", "reg_exe", "startup_folder", "path_modify"],
    "task": ["schtasks_exe", "task_com"],
    "service": ["sc_exe", "createservice_direct"],
    "msi": ["msi_plain", "msi_custom_action"],
}
GATED_ROUTES = [r for routes in FAMILIES.values() for r in routes]
REPLICATION_ROUTES = ["run_key_direct", "schtasks_exe", "task_com", "sc_exe", "createservice_direct"]


@dataclass(frozen=True)
class Config:
    direct_min: float = 0.95
    task_min: float = 0.95
    service_min: float = 0.70
    min_primary_runs: int = 30
    min_replication_runs: int = 10
    time_tolerance_s: float = 0.1
    alpha: float = 0.05


CONFIG = Config()


# ----------------------------------------------------------------- helpers

_FRAC = re.compile(r"(\.\d{6})\d+")


def to_epoch(x):
    if x is None:
        return None
    if isinstance(x, (int, float)):
        return float(x)
    s = _FRAC.sub(r"\1", str(x).strip().replace("Z", "+00:00"))
    d = datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp()


def read_jsonl(path):
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: invalid JSON: {e}") from e
    return out


def binom_cdf(k: int, n: int, p: float) -> float:
    return sum(math.comb(n, i) * (p ** i) * ((1 - p) ** (n - i)) for i in range(0, k + 1))


def upper_bound(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact one-sided (1-alpha) upper confidence bound for a binomial proportion."""
    if n <= 0 or k >= n:
        return 1.0
    lo, hi = k / n, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


# ----------------------------------------------------------------- matching

def entity_matches(expected: dict, value: dict | None, tol: float) -> bool:
    if value is None:
        return False
    kind = expected.get("match")
    if kind == "image":
        return ntpath.basename(str(value.get("image_path", ""))).lower() == expected["image"].lower()
    if kind == "artifact":
        if expected.get("sha256") and value.get("sha256"):
            return expected["sha256"].lower() == str(value["sha256"]).lower()
        return ntpath.normpath(str(value.get("path", ""))).lower() == ntpath.normpath(expected["path"]).lower()
    if kind == "instance":
        if value.get("pid") != expected.get("pid"):
            return False
        exp_t = to_epoch(expected.get("creation_time"))
        if exp_t is not None:
            got_t = to_epoch(value.get("creation_time"))
            return got_t is not None and abs(got_t - exp_t) <= tol
        nonce = expected.get("nonce")
        return bool(nonce) and nonce in str(value.get("cmdline", ""))
    raise ValueError(f"unknown expected entity match kind: {kind!r}")


def field_claim_outcome(expected, fobj, tol):
    """Return (outcome, confidence) for one claim field vs one expected entity."""
    if fobj is None:
        return "unknown", "unknown"
    conf = fobj.get("confidence", "unknown")
    if conf == "unknown":
        return "unknown", conf
    ok = entity_matches(expected, fobj.get("value"), tol)
    if conf in ASSERTIVE:
        return ("correct_assertive" if ok else "incorrect_assertive"), conf
    if conf == "weak":
        return ("weak_correct" if ok else "weak_incorrect"), conf
    raise ValueError(f"unknown confidence level: {conf!r}")


def summarize_field(outcomes):
    """Combine outcomes across several claims about the same target."""
    if not outcomes:
        return "missed"
    kinds = [o for o, _ in outcomes]
    if "incorrect_assertive" in kinds:
        return "incorrect_assertive"
    if "correct_assertive" in kinds:
        return "correct_assertive"
    if "weak_correct" in kinds:
        return "weak_correct"
    if "weak_incorrect" in kinds:
        return "weak_incorrect"
    return "unknown"


# ----------------------------------------------------------------- loading

def load_truth(path):
    ops = {}
    for rec in read_jsonl(path):
        op = ops.setdefault(rec["op_id"], {"op_id": rec["op_id"], "intended": None, "expected": {},
                                           "completed": False, "verified": False, "failed": False})
        ev = rec["event"]
        if ev == "operation_intended":
            op["intended"] = rec
            op["expected"].update(rec.get("expected") or {})
        elif ev in ("client_started", "expected_update"):
            op["expected"].update(rec.get("expected_update") or {})
        elif ev == "operation_completed":
            op["completed"] = True
            op["verified"] = bool(rec.get("state_verified"))
        elif ev == "operation_failed":
            op["failed"] = True
    return ops


def claim_matches_op(claim, intended) -> bool:
    """A claim is about an operation if target, optional data marker and change kind agree.

    data_marker: substring of the new value data that identifies this operation
    (needed for shared targets such as the PATH value).
    change_kind: created | modified | deleted. Cleanup deletions must not be
    scored against the installer, so a claim with a different change_kind is not matched.
    """
    if str(claim["target"]).lower() != str(intended["target"]).lower():
        return False
    marker = intended.get("data_marker")
    if marker and marker not in str(claim.get("data", "")):
        return False
    kind = claim.get("change_kind")
    if kind is not None and kind != intended.get("change_kind", "created"):
        return False
    return True


def overlaps(a_start, a_end, b_start, b_end):
    return a_start <= b_end and b_start <= a_end


def protocol_violations(claim, loss_windows):
    """Return a list of violation strings for assertive fields of one claim."""
    out = []
    rng = claim.get("evidence_time_range")
    claim_range = None
    if rng and len(rng) == 2:
        claim_range = (to_epoch(rng[0]), to_epoch(rng[1]))
    for name, f in (claim.get("fields") or {}).items():
        if not isinstance(f, dict) or f.get("confidence") not in ASSERTIVE:
            continue
        ev = f.get("evidence") or []
        kinds = {e.get("kind") for e in ev}
        if f.get("rule") == "timing_only" or (kinds and kinds <= {"correlation"}):
            out.append(f"{name}: timing-only assertive claim")
        elif f["confidence"] == "confirmed" and not (kinds & DIRECT_KINDS):
            out.append(f"{name}: confirmed without a direct evidence kind")
        elif f["confidence"] == "strong" and len(kinds) < 2:
            out.append(f"{name}: strong with fewer than two evidence kinds")
        if claim_range:
            for w in loss_windows:
                if overlaps(claim_range[0], claim_range[1], w[0], w[1]):
                    out.append(f"{name}: assertive claim overlaps a recorded loss window")
                    break
    return out


# ----------------------------------------------------------------- evaluation

def evaluate(truth_path, claims_path, freeze_path, loss_path=None, config: Config = CONFIG):
    ops = load_truth(truth_path)
    claims = read_jsonl(claims_path)
    freeze = json.load(open(freeze_path, "r", encoding="utf-8"))
    frozen_at = to_epoch(freeze["frozen_at"])
    frozen_commit = freeze["recorder_commit"]
    loss_windows = []
    if loss_path:
        loss_windows = [(to_epoch(w["start"]), to_epoch(w["end"])) for w in read_jsonl(loss_path)]

    notes, invalid = [], []
    scored = {}
    for op_id, op in ops.items():
        intended = op["intended"]
        if intended is None:
            notes.append(f"{op_id}: lifecycle records without operation_intended (ignored)")
            continue
        if intended.get("phase") != "scored":
            continue
        if to_epoch(intended["ts"]) <= frozen_at:
            invalid.append(f"{op_id}: scored run started at or before the freeze timestamp")
            continue
        scored[op_id] = op

    by_target = {}
    for c in claims:
        by_target.setdefault(c["target"].lower(), []).append(c)

    seen_targets = {}
    for op_id, op in scored.items():
        key = (op["intended"]["target"].lower(), op["intended"].get("data_marker") or "")
        if key in seen_targets:
            invalid.append(f"{op_id}: target/marker {key!r} reused (also {seen_targets[key]})")
        seen_targets[key] = op_id

    results = []
    violations = []
    for op_id, op in scored.items():
        intended = op["intended"]
        success = op["completed"] and op["verified"] and not op["failed"]
        tclaims = [c for c in by_target.get(intended["target"].lower(), []) if claim_matches_op(c, intended)]
        for c in tclaims:
            if c.get("recorder_commit") != frozen_commit:
                invalid.append(f"{op_id}: claim {c.get('claim_id')} from recorder commit "
                               f"{c.get('recorder_commit')!r}, expected {frozen_commit!r}")
            for v in protocol_violations(c, loss_windows):
                violations.append(f"{op_id}: {v}")
        if not success:
            continue
        initiator_field = "responsible_artifact" if op["expected"].get("responsible_artifact") else "launch_ancestor"
        per_field = {}
        for name in ENTITY_FIELDS:
            exp = op["expected"].get(name)
            if exp is None:
                continue
            outs = [field_claim_outcome(exp, (c.get("fields") or {}).get(name), config.time_tolerance_s)
                    for c in tclaims]
            summary = summarize_field(outs)
            confs = {conf for o, conf in outs if o == "correct_assertive"}
            per_field[name] = {"outcome": summary, "confirmed": "confirmed" in confs}
        results.append({
            "op_id": op_id, "route": intended["route"], "scenario": intended.get("scenario", "isolated"),
            "role": intended.get("role", "subject"), "build_role": intended.get("build_role", "primary"),
            "initiator_field": initiator_field, "fields": per_field, "n_claims": len(tclaims),
        })

    unmatched_assertive = 0
    scored_intended = [op["intended"] for op in scored.values()]
    for c in claims:
        if not any(claim_matches_op(c, i) for i in scored_intended):
            if any(f.get("confidence") in ASSERTIVE for f in (c.get("fields") or {}).values() if isinstance(f, dict)):
                unmatched_assertive += 1

    return build_report(results, violations, invalid, unmatched_assertive, notes, config)


def build_report(results, violations, invalid, unmatched_assertive, notes, config):
    # G1: zero incorrect assertive anywhere.
    incorrect = [(r["op_id"], r["route"], f) for r in results for f, v in r["fields"].items()
                 if v["outcome"] == "incorrect_assertive"]
    n_ops = len(results)
    per_route = {}
    for r in results:
        d = per_route.setdefault(r["route"], {"ops": 0, "incorrect_assertive": 0, "initiator_correct_assertive": 0,
                                              "client_confirmed_correct": 0, "isolated_subject_ops": 0,
                                              "initiator_weak_or_unknown": 0, "missed": 0})
        d["ops"] += 1
        if any(v["outcome"] == "incorrect_assertive" for v in r["fields"].values()):
            d["incorrect_assertive"] += 1
        if r["scenario"] == "isolated" and r["role"] == "subject" and r["build_role"] == "primary":
            d["isolated_subject_ops"] += 1
            init = r["fields"].get(r["initiator_field"], {}).get("outcome", "missed")
            cl = r["fields"].get("client", {})
            if init == "correct_assertive":
                d["initiator_correct_assertive"] += 1
            elif init == "missed":
                d["missed"] += 1
            elif init in ("weak_correct", "weak_incorrect", "unknown"):
                d["initiator_weak_or_unknown"] += 1
            if cl.get("outcome") == "correct_assertive" and cl.get("confirmed"):
                d["client_confirmed_correct"] += 1
    for route, d in per_route.items():
        d["upper_bound_95_incorrect_assertive_rate"] = round(upper_bound(d["incorrect_assertive"], d["ops"], config.alpha), 4)

    def ratio(routes, key):
        num = sum(per_route.get(r, {}).get(key, 0) for r in routes)
        den = sum(per_route.get(r, {}).get("isolated_subject_ops", 0) for r in routes)
        return (num / den if den else 0.0), num, den

    g2 = ratio(FAMILIES["direct"], "initiator_correct_assertive")
    g3 = ratio(FAMILIES["task"], "client_confirmed_correct")
    g4 = ratio(FAMILIES["service"], "initiator_correct_assertive")

    # G8 minimum counts (successful isolated subject runs).
    short = []
    for r in GATED_ROUTES:
        have = per_route.get(r, {}).get("isolated_subject_ops", 0)
        if have < config.min_primary_runs:
            short.append(f"{r}: {have}/{config.min_primary_runs} primary isolated runs")
    repl = {}
    for r in results:
        if r["build_role"] == "replication" and r["scenario"] == "isolated" and r["role"] == "subject":
            repl[r["route"]] = repl.get(r["route"], 0) + 1
    for r in REPLICATION_ROUTES:
        if repl.get(r, 0) < config.min_replication_runs:
            short.append(f"{r}: {repl.get(r, 0)}/{config.min_replication_runs} replication isolated runs")

    gates = {
        "G1_zero_incorrect_assertive": {"pass": not incorrect, "incorrect": incorrect[:20], "n_ops": n_ops,
                                        "upper_bound_95": round(upper_bound(len(incorrect), n_ops, config.alpha), 4)},
        "G2_direct_initiator": {"pass": g2[0] >= config.direct_min, "ratio": round(g2[0], 4), "num": g2[1], "den": g2[2]},
        "G3_task_client_confirmed": {"pass": g3[0] >= config.task_min, "ratio": round(g3[0], 4), "num": g3[1], "den": g3[2]},
        "G4_service_initiator": {"pass": g4[0] >= config.service_min, "ratio": round(g4[0], 4), "num": g4[1], "den": g4[2]},
        "G6_no_protocol_violations": {"pass": not violations, "violations": violations[:20]},
        "G7_no_invalid_scored_runs": {"pass": not invalid, "invalid": invalid[:20]},
        "G8_minimum_run_counts": {"pass": not short, "short": short},
    }
    concurrent = [r for r in results if r["scenario"] in ("concurrent", "loss") and r["role"] == "subject"]
    downgrade = {"n": len(concurrent), "correct_assertive": 0, "weak_or_unknown": 0, "incorrect_assertive": 0, "missed": 0}
    for r in concurrent:
        o = r["fields"].get(r["initiator_field"], {}).get("outcome", "missed")
        if o == "correct_assertive":
            downgrade["correct_assertive"] += 1
        elif o == "incorrect_assertive":
            downgrade["incorrect_assertive"] += 1
        elif o == "missed":
            downgrade["missed"] += 1
        else:
            downgrade["weak_or_unknown"] += 1
    return {
        "all_automated_gates_pass": all(g["pass"] for g in gates.values()),
        "gates": gates,
        "per_route": per_route,
        "concurrent_and_loss_downgrade_report": downgrade,
        "unmatched_assertive_claims": unmatched_assertive,
        "manual_gates_not_evaluated": ["G9_audit_policy_handling", "G10_performance_hard_gates"],
        "notes": notes,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--truth", required=True)
    ap.add_argument("--claims", required=True)
    ap.add_argument("--freeze", required=True)
    ap.add_argument("--loss")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    report = evaluate(args.truth, args.claims, args.freeze, args.loss)
    text = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    for name, g in report["gates"].items():
        print(f"{'PASS' if g['pass'] else 'FAIL'}  {name}")
    print("ALL AUTOMATED GATES PASS" if report["all_automated_gates_pass"] else "AUTOMATED GATES FAILED")
    if not args.out:
        print(text)
    return 0 if report["all_automated_gates_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
