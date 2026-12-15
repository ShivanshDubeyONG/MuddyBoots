# Backtrack: Feasibility Spike (FINAL CRITERIA)

Version: 2.0. Committed before any recorder code.
Changes after the first scored evaluation run are not allowed. Earlier changes need a dated entry in the Amendments log.

## 1. Hypothesis

Backtrack is a local-first Windows flight recorder for persistent configuration changes. It combines subsystem audit events, ETW process history and periodic state reconciliation to distinguish: the observed change, the direct actor, the client process, the launch ancestor and the responsible artifact. Every claim carries provenance and a confidence level. When Windows does not provide enough evidence, the answer is "unknown."

This spike answers ONE question: can persistent changes be attributed correctly and honestly enough to justify an 8-week build? It is a feasibility study with pre-declared pass/fail gates. It is not the product.

## 2. Rules

1. This file is committed before recorder code exists.
2. Development, freeze and held-out evaluation are separate (section 7). Only held-out ("scored") runs count.
3. After the first scored run, no code, threshold, rule or configuration changes. If something must change, the scored evaluation is invalidated and restarted, and the restart is logged.
4. Fixture ground truth is produced by the fixture, never read from the recorder.
5. Timing-only correlation never produces a strong or confirmed claim.
6. A lost event or reconciliation gap downgrades overlapping attribution to unknown.
7. Time-box: at most two focused weeks (14 focused working days). If scored evaluation has not started by day 10, or is not complete by day 14, the spike fails by time-box.
8. No fallback project is preselected. If the spike fails, write the negative result, then choose the next project from scratch.

## 3. Entities and confidence

Entities, scored separately:

1. Direct actor: process that performed the state mutation.
2. Client: process that asked a broker to perform it (same as direct actor when there is no broker).
3. Launch ancestor: process that started the client chain.
4. Responsible artifact: installer, MSI or package the user intentionally launched (when one exists).
5. Publisher: signer of the artifact. Reported, not gated, in this spike.

The product-level "initiator" is the responsible artifact when ground truth has one, otherwise the launch ancestor.

| Level | Meaning |
|---|---|
| Confirmed | A Windows event explicitly identifies the process, its start key, or its instance |
| Strong | One unbroken causal chain supported by at least two independent evidence kinds, and exactly one candidate survives |
| Weak | Timing or path correlation exists, but another process could plausibly be responsible |
| Unknown | State changed, but evidence cannot support attribution (including after lost events) |

Confidence is stored per field. Each claim keeps its evidence source (ETW event, Security event, snapshot, signature check, correlation rule). A weak or unknown result is never worded as "X changed it."

## 4. The ten scored routes (frozen)

| # | Route id | Family |
|---|---|---|
| 1 | run_key_direct (Direct Win32 Run-key write) | direct |
| 2 | reg_exe (reg.exe writing the same target) | direct |
| 3 | startup_folder (Startup-folder file creation) | direct |
| 4 | schtasks_exe (schtasks.exe task creation) | task |
| 5 | task_com (direct Task Scheduler COM creation) | task |
| 6 | sc_exe (sc.exe service creation) | service |
| 7 | createservice_direct (direct CreateServiceW call) | service |
| 8 | msi_plain (MSI without custom actions) | msi |
| 9 | msi_custom_action (MSI with a custom action) | msi |
| 10 | path_modify (PATH modification) | direct |

Proxy and hosts-file changes are exploratory (tracked, not gated).

Installer-like behavior: the orchestrator (test harness) launches a separate "installer_sim" process, and the installer_sim performs the route. The harness is never the initiator. For MSI routes the responsible artifact is the .msi file.

## 5. Ground truth

Append-only JSONL lifecycle records, written by the orchestrator only:

`operation_intended`, `client_started`, `operation_completed`, `operation_failed`, `cleanup_completed`.

Each operation (op_id) has: route, target string, phase (`dev` or `scored`), scenario (`isolated`, `concurrent`, `loss`), role (`subject` or `decoy`), build role (`primary` or `replication`), Windows build.

Entities are process INSTANCES: PID plus creation time, image path, parent PID and a nonce embedded in the command line. If an instance cannot be captured independently (short-lived process), PID plus command-line nonce is used. Brokered direct actors are matched by image name (services.exe, svchost.exe for Task Scheduler).

Only operations that completed AND whose resulting state was verified by the fixture are scored as successful. Failed or unverified operations are never scored as missed detections.

## 6. Service strategies (routes 6 and 7)

Established: RCreateServiceW is MS-SCMR operation 12.
Experimental: whether RPC ETW events can be reliably joined to the client process, the server handling, and the resulting service state under local and concurrent conditions.

Candidates, developed on dev runs only:

- S1: Microsoft-Windows-RPC events (SCM interface, opnum 12) with client-process context.
- S2: ETW process ancestry plus exact timing and command line.
- S3: Join of the RPC event, Security event 4697 and the final snapshot.

Before freeze, choose ONE strategy or ONE predetermined ensemble. Only the frozen choice decides pass/fail. Other strategies may be reported as analysis.

## 7. Development, freeze, held-out

- Development: unlimited exploratory runs (phase `dev`). Never counted. Rules and thresholds may change.
- Freeze point: commit attribution rules, correlation windows, confidence logic, ETW buffer and recorder configuration. Record the commit hash and timestamp in `freeze.json`. Generate fresh randomized fixture seeds after the timestamp.
- Held-out: the scored runs. The evaluator rejects scored runs that started before the freeze timestamp and claims whose recorder commit differs from the freeze commit.

## 8. Environment

- Primary: one supported Windows 11 build, full held-out evaluation.
- Replication: a second supported Windows 11 build. Smaller compatibility run on routes 1, 4, 5, 6 and 7 (at least 10 isolated runs each). It must still produce zero incorrect strong or confirmed claims. Its coverage percentages are reported separately, not pooled.
- Optional, informational only: Windows 10 22H2 (record ESU status).
- Record for every environment: edition, version, full build and revision, installed updates, locale, VM configuration, Secure Boot and virtualization state, and the audit policy before testing.
- Reset the VM snapshot before every batch. Report clean-reset vs repeated runs separately.
- Audit subcategories enabled: Audit Other Object Access Events (task events, requires Windows 10 1903+ for client fields) and Audit Security System Extension (service installed events). Record the exact prior policy state first.

## 9. Scored run protocol (primary build)

- At least 30 isolated successful scored runs per route (10 routes).
- Concurrent adversarial runs for every route: two fixtures plus a decoy performing similar operations at the same time.
- PID-reuse pressure: rapid process churn during runs.
- Loss injection: slow the consumer or shrink buffers until ETW events are lost; attribution overlapping a loss must degrade.
- Snapshot reconciliation must catch a deliberately missed live event.

## 10. Early tripwire (end of Phase 3)

Stop immediately unless ALL hold:

- Direct registry events resolve to readable targets.
- Exact process instances can be reconstructed without PID confusion.
- Fixture lifecycle truth matches successful operations.
- Snapshot reconciliation catches a deliberately missed live event.
- Ten basic direct-route trials produce zero wrong strong or confirmed claims.
- Event loss is detected and downgrades attribution.

No statistics are claimed from the tripwire.

## 11. Pass gates (all required)

Automated by `eval/evaluate.py`:

- G1: zero incorrect confirmed AND zero incorrect strong claims across ALL scored runs (every route, scenario, build, role including decoys, every field).
- G2: direct family routes (1, 2, 3, 10): at least 95% of successful isolated subject operations have a correct strong-or-confirmed initiator claim. Correct weak claims do not count.
- G3: task family routes (4, 5): at least 95% have the client field correct AND confirmed.
- G4: service family routes (6, 7): at least 70% have a correct strong-or-confirmed initiator claim, using the frozen strategy.
- G5: concurrent and loss runs: ambiguous operations degrade to weak or unknown. Covered by G1; downgrade rates are reported.
- G6: no protocol violations: no timing-only assertive claim, no assertive claim with insufficient evidence kinds, no assertive claim overlapping a recorded loss window.
- G7: no invalid scored runs (freeze violations).
- G8: minimum counts: 30 isolated successful scored operations per route (primary); 10 for each replication route.

MSI routes (8, 9): coverage percentages are reported but not gated, and G1 still applies.

Manual checks (recorded in the final report):

- G9: audit policy handling. Previous state recorded, only required subcategories enabled, restore happens only if nobody changed policy afterward, and a conflict is shown instead of overwritten.
- G10: performance hard gates (section 12).

## 12. Performance protocol

Measurement: five-minute warm-up, fifteen-minute idle recording, one-second samples, CPU normalized across logical processors, "sustained" means a 60-second rolling average, memory means private working set, compared against the same clean VM without Backtrack. Test on a modest laptop and one newer machine.

Hard gates:

- No sustained idle CPU above 1%.
- No runaway idle disk writes.
- ETW temporary buffers and caches explicitly bounded.
- Configured rotation limits respected.
- Retention or pruning does not corrupt remaining evidence.

Reported (not gating): median idle CPU (target below 0.5%), p95 CPU spikes (target below about 2%), working set (target below about 150 MB), storage growth per recorded event, install-time overhead.

Long-term history retention belongs to the product build, not the spike.

## 13. Statistical reporting

For every route and outcome report raw counts, the exact one-sided 95% binomial upper bound on the incorrect assertive rate, Windows builds, scenarios, and clean-reset vs repeated runs. Zero observed errors in n trials gives about 9.5% for n=30 and about 3.0% for n=100. Repeated runs on one install are not independent situations, so the spike is a feasibility gate, not proof. Product validation raises runs to at least 100 per important route and adds about 20 real installers, validated against installer logs, snapshot diffs, event logs and an independent tracing tool, and called "reviewed reference evidence."

## 14. Phases (focused working days, target 7 to 14)

1. Phase 1: VM, fixture with lifecycle ground truth, evaluator with tests, commit.
2. Phase 2: recorder baseline: ETW process and registry, Security log reader, snapshot collector.
3. Phase 3: direct and task routes. Early tripwire (section 10).
4. Phase 4: service routes, MSI routes, strategies S1 to S3 on dev runs, concurrency work on dev runs.
5. Phase 5: choose the frozen strategy, commit, write freeze.json, generate fresh seeds.
6. Phase 6: scored evaluation: isolated, concurrent, PID churn, loss injection, replication build.
7. Phase 7: performance and audit-policy checks, evaluation report, go or no-go.

## 15. Decision

- All gates pass: proceed to the 8-week build. The remaining product gates are safety (crash-safe, conflict-checked rollback), human value (a normal person can understand what changed and whether undo is safe), and trust (install, signing, provenance, admin-access explanation).
- Any gate fails or the time-box expires: stop. Write the negative result, then reconsider the next project from scratch.

## 16. Out of scope

Browser settings, Defender exclusions, DNS, default-app rollback (report-only), local LLM, natural-language search, kernel drivers, long-term retention, Windows 10 as a primary platform.

## Amendments log

### Amendment 1 (2026-12-15)

No scored run has happened, so rule 3 allows this change.

Gates G2, G3 and G4 apply to EACH route individually. This replaces the family-level wording in section 11 for those three gates.

- G2: each of routes 1, 2, 3 and 10 needs at least 95% correct strong-or-confirmed initiator claims.
- G3: each of routes 4 and 5 needs at least 95% correct AND confirmed client claims.
- G4: each of routes 6 and 7 needs at least 70% correct strong-or-confirmed initiator claims, using the frozen strategy.
- A route with no successful isolated scored runs fails its gate.
- Family totals are reported and do not decide pass or fail.

Reason: a family average can hide one failing route.

Implemented in `eval/evaluate.py` with tests that fail if the gate reverts to family averages.

### Amendment 2 (2026-12-15)

No scored run has happened, so rule 3 allows this change. It tightens how claims are checked; no threshold changes.

1. G5 is now its own gate. An assertive (strong or confirmed) claim that matches no fixture operation fails it. Deletion claims for the fixture's own cleanup of a known target are exempt. Scored runs happen on a VM with automatic updates and scheduled maintenance disabled, so the recorder sees no unrelated persistence changes.
2. An assertive claim needs a well-formed `evidence_time_range` (two timestamps, start not after end) that overlaps the operation window, allowing 5 seconds of slack on each side. A missing or malformed range is a protocol violation, not a skipped check.
3. Strong needs at least two independent evidence sources. Process start and process key are one source (Kernel-Process). Signature and correlation never count. Every evidence item carries a unique `ref`, and each ref must exist in the recorder's raw `evidence.jsonl` with the same kind and a timestamp inside the claim's range.
4. In concurrent and loss scenarios every assertive field needs at least one direct evidence kind.
5. The recorder identity is measured by the fixture, not read from claims. `freeze.json` carries `recorder_commit` and `recorder_binary_sha256`. The fixture refuses to run scored operations if the recorder repository is dirty or its commit or binary hash differs from the freeze, and records the measured identity in each operation. The evaluator marks any operation whose measured identity differs from the freeze as invalid. The claim's own `recorder_commit` is still checked.
6. Broker processes are identified by exact running instance (PID and creation time) plus full image path. A path-only fallback needs the full path, and a shared host image such as `svchost.exe` also needs the hosted service name. A bare image name is rejected.

Known limits that remain: `evidence.jsonl` is written by the recorder, so these checks catch sloppy or accidental attribution, not a recorder built to fabricate evidence; fixture ground truth stays the main check. The binary hash is of the file on disk, not of the running process. The Task Scheduler and service-creation broker assumptions are unverified until Phase 3.

Implemented in `eval/evaluate.py` and `fixture/fixture.py`; each rule has a test that fails when the rule is removed.
