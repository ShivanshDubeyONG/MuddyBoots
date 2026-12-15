# Plan

## 1. Where things stand

| Item | State |
|---|---|
| Idea and scope | agreed |
| `SPIKE.md` v2.0 plus Amendments 1 and 2 | frozen; criteria change only through its amendments log, and never after the first scored run |
| Evaluator | [tested on Linux only — 54 evaluator tests pass] |
| Fixture | protocol [tested on Linux only] through one cross-platform route; six Windows routes written, never run; four routes not implemented yet |
| Recorder | not started |
| Technical feasibility | unproven |
| Full project | conditional on the spike |

Concept rating: 7.5/10, conditional. The ceiling is high only if causal attribution works and the app ships safe and downloadable.

## 2. Spike phases

Time-box: at most 14 focused working days. If scored evaluation has not started by day 10, or is not finished by day 14, the spike fails.

| Phase | Work | State |
|---|---|---|
| 1 | VM, fixture with lifecycle ground truth, evaluator, committed criteria | criteria committed; evaluator tested on Linux only; fixture partial (see section 1) |
| 2 | recorder baseline: ETW process and registry, Security log reader, snapshot collector | not started |
| 3 | direct and task routes, then the early tripwire | not started |
| 4 | service and MSI routes, strategies S1 to S3 on development runs, concurrency work | not started |
| 5 | choose the frozen strategy, commit, build, write `freeze.json` with the binary hash, generate fresh seeds | not started |
| 6 | scored evaluation: isolated, concurrent, PID churn, loss injection, second Windows 11 build | not started |
| 7 | performance and audit-policy checks, report, go or no-go | not started |

Routes still to write in the fixture: `task_com`, `createservice_direct`, `msi_plain`, `msi_custom_action`. The fixture also needs concurrent, decoy and loss-injection scenarios.

### Next actions

1. Create a Windows 11 VM with a snapshot. Record edition, version, build and revision.
2. Install Python and run the three direct routes from the README in development mode. Fix Windows-specific bugs; development runs never count.
3. Decide the recorder language.
4. Start Phase 2.

### Early tripwire (end of Phase 3)

Stop unless all of these hold:

- Direct registry events resolve to readable targets.
- Exact process instances are reconstructed without PID confusion.
- Fixture lifecycle truth matches successful operations.
- Snapshot reconciliation catches a deliberately missed live event.
- Ten basic direct-route trials produce zero wrong strong or confirmed claims.
- Event loss is detected and downgrades attribution.

### Outcome

- All gates pass: build the product (section 3).
- Any gate fails or the time-box expires: stop and write the negative result. Choose the next project from scratch; no fallback is preselected.

## 3. Product build after a pass (8 weeks)

Starts only after the spike passes. Four gates must hold for release: causality (attribution works on real changes), safety (crash-safe, conflict-checked undo), human value (a normal person understands what changed and whether undo is safe), trust (installable with confidence).

| Weeks | Deliverable |
|---|---|
| 1 | recorder service hardened from the spike code; SQLite store and data model; bounded buffers and rotation |
| 2 | watchers and attribution rules for Run, RunOnce, Startup folder, tasks, services, PATH |
| 3 | audit-policy manager with record, restore and conflict handling |
| 4 | undo engine: plans, journal, compare-before-write, crash recovery, verification |
| 5 | desktop app: Install Watch and the evidence timeline |
| 6 | undo preview and confirm flow; report-only guidance for unsupported changes |
| 7 | installer with UAC and audit-policy disclosure, reproducible build, checksums; real-installer validation (about 20 ordinary installers, reported as reviewed reference evidence) |
| 8 | the demo, documentation, first three real users |

### Scope cuts, in order

1. Proxy and hosts monitoring.
2. Entry-level PATH undo (keep whole-value restore).
3. Undo of undo.
4. Second UI polish pass.

Never cut: the unknown state, per-field confidence, compare-before-write, the journal.

### Demo script

1. Start Install Watch.
2. Run the supplied harmless messy installer.
3. Watch it add a task, a service, a startup entry and a PATH value.
4. Open the causal chain.
5. Preview undo.
6. Interrupt Backtrack during undo.
7. Restart and recover from the journal.
8. Verify the machine returned to its previous state.

Do not publish anything about the project before the spike passes.

### Deferred

Pricing, accounts, team management, cloud features, browser settings, Defender exclusions, DNS, default-app rollback, any LLM, Windows 10 as a primary platform.

## 4. Engineering rules

- Avoid comments that repeat the code. Document non-obvious Windows behaviour, safety assumptions, invariants, and reasons behind decisions.
- No empty or placeholder files and no empty directories. Create a directory when its first real file exists.
- No unused code or imports. Run `ruff check --select F,E9` and `black -l 120` before committing Python.
- Every evaluator change comes with a test that fails without the change.
- Never edit `SPIKE.md` criteria except through a dated amendment before the first scored run.
- Development runs and scored runs stay separate. Scored runs only after `freeze.json` exists.
- Record the Windows build and audit policy for every environment used.
- One small commit per logical change. The first commit of any phase states what it is for.
