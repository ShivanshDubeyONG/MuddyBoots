# Backtrack feasibility spike

Read `SPIKE.md` first. It is the frozen contract (v2.0). This repo holds the evidence harness, not the product.

## Status (Phase 1)

| Piece | State |
|---|---|
| `SPIKE.md` criteria | committed before any recorder code |
| `eval/evaluate.py` | done, 27 tests, mutation-checked (6 mutants, 2 survived, 2 tests added, all caught) |
| `fixture/fixture.py` | orchestrator + installer_sim protocol tested on Linux with the `selftest_file` route |
| Windows routes in the fixture | WRITTEN, NEVER RUN: run_key_direct, reg_exe, startup_folder, schtasks_exe, sc_exe, path_modify |
| task_com, createservice_direct, msi_plain, msi_custom_action | not written (Phase 3/4) |
| Recorder (ETW, Security log, snapshots) | not started (Phase 2) |

## Run the tests

    pip install pytest psutil
    python -m pytest -q

## Windows VM first run (next action)

    pip install psutil
    python fixture/fixture.py orchestrate --routes run_key_direct reg_exe startup_folder --runs 2 --phase dev

Run it elevated for `sc_exe` and for `auditpol` in `environment.json`. Expect small Windows-specific bugs: the Windows
routes have not executed once. Fix them in dev runs. Dev runs never count.

## Scored runs

    python fixture/fixture.py orchestrate --routes ... --runs 30 --phase scored --seed <fresh> --freeze freeze.json
    python eval/evaluate.py --truth runs/latest/truth.jsonl --claims claims.jsonl --freeze freeze.json [--loss loss.jsonl]

`freeze.json`: `{"recorder_commit": "<git hash>", "frozen_at": "<ISO time>"}`. Write it only after the attribution rules are committed.

## Contract the recorder must emit (`claims.jsonl`, one JSON object per line)

    {
      "claim_id": "...",
      "target": "HKCU\\Software\\...\\Run\\bt_<nonce>",   // key path, file path, task path, or service name
      "data": "new value data, if any",                  // used with the PATH-style data_marker
      "change_kind": "created | modified | deleted",
      "recorder_commit": "<git hash>",
      "evidence_time_range": ["<ISO>", "<ISO>"],
      "fields": {
        "direct_actor":          {"confidence": "confirmed|strong|weak|unknown", "value": {...}, "evidence": [{"kind": "..."}], "rule": "..."},
        "client":                { ... },
        "launch_ancestor":       { ... },
        "responsible_artifact":  { ... }
      }
    }

`value` for a process: `{"pid", "creation_time" (epoch seconds or ISO), "image_path", "cmdline"}`.
`value` for an artifact: `{"path", "sha256"}`.

Evidence kinds: `security_event`, `etw_registry`, `etw_file`, `etw_rpc`, `etw_process_key` (direct), `etw_process`, `snapshot`, `signature`, `correlation`.

- `confirmed` needs at least one direct kind.
- `strong` needs at least two distinct kinds.
- `rule: "timing_only"` can never be confirmed or strong.
- Report deletions (including the fixture's own cleanup) with `change_kind: "deleted"`. They are reported, not scored.
- Lost-event windows go to `loss.jsonl` as `{"start": ..., "end": ...}`. Assertive claims overlapping one fail G6.

## Known gaps (do not forget)

- Concurrent, decoy and loss-injection scenarios: the truth schema and evaluator support them; the fixture does not yet generate them.
- Replication build and Windows 10 informational runs: manual (record environment.json for each).
- Manual gates G9 (audit policy save/restore) and G10 (performance) are not automated.
