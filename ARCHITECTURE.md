# Architecture

Status tags: [tested on Linux only] tests pass on Linux and nothing has run on Windows, [written] code exists but has never run on Windows, [not implemented] absent, [unproven] design only. A passing test shows the tested behaviour works, not that the component is semantically complete.

## 1. Principles

1. Record causes, not guesses. Every claim carries its evidence and a confidence level.
2. Unknown is a valid answer. Lost events and ambiguity downgrade claims to weak or unknown.
3. Local only. No account, no upload.
4. Reverse only what can be reversed safely, and only if the setting still matches what Backtrack observed.
5. Narrow scope: selected persistence points, not the whole machine.

## 2. Entities and confidence

Each change is described by separate fields, each with its own confidence and evidence:

| Field | Meaning |
|---|---|
| Observed change | the setting that changed |
| Direct actor | process that performed the mutation |
| Client | process that asked a broker to perform it (same as the direct actor when there is no broker) |
| Launch ancestor | process that started the client chain |
| Responsible artifact | installer, MSI or package the user launched, when one exists |
| Publisher | signer of that artifact (reported, not gated in the spike) |

The product-level "initiator" is the responsible artifact when one exists, otherwise the launch ancestor.

| Level | Meaning |
|---|---|
| Confirmed | a Windows event explicitly identifies the process, its start key or its instance |
| Strong | one unbroken chain supported by at least two independent evidence kinds, with exactly one surviving candidate |
| Weak | timing or path correlation only; another process could plausibly be responsible |
| Unknown | the change is observed but the evidence cannot support attribution, including after lost events |

Weak and unknown results are never worded as "X changed it." Timing-only correlation never produces strong or confirmed.

## 3. Components

| Component | Responsibility | Privilege | State |
|---|---|---|---|
| Recorder service | owns ETW sessions and event-log readers, writes raw evidence | elevated | [unproven] |
| ETW sessions | process start and end, registry, file, RPC events | elevated | [unproven] |
| Event-log readers | Security (task and service audit events) and Service Control Manager | elevated | [unproven] |
| Snapshot collector | periodic state of the watched persistence points | elevated | [unproven] |
| Reconciler | diffs snapshots against live events; flags changes the live path missed | elevated | [unproven] |
| Attribution engine | builds claims from evidence under frozen rules | service | [unproven] |
| Store | SQLite: evidence, claims, snapshots, journal, audit-policy state | service | [unproven] |
| Undo engine | previews and applies reversals through a journal | elevated | [unproven] |
| Audit-policy manager | records prior audit policy, enables only required subcategories, restores safely | elevated | [unproven] |
| Desktop app | Install Watch and the evidence timeline | user | [unproven] |
| Fixture and evaluator | ground truth and scoring for the spike | user, elevated for some routes | evaluator [tested on Linux only — 54 evaluator tests pass], fixture protocol [tested on Linux only], six Windows routes [written], four routes [not implemented] |

Trust boundary: the desktop app runs as the user and talks to the recorder service over a local channel. Only the service writes the store and applies undo. The channel must authenticate the caller; its design is open.

## 4. Data flow

1. The recorder service captures raw events into a bounded buffer and writes them to the store as evidence.
2. The snapshot collector records the current state of each watched persistence point at a fixed interval and on demand.
3. The reconciler compares each snapshot with the previous one. A difference with no matching live event becomes a change with attribution unknown.
4. For each detected change the attribution engine gathers candidate evidence, applies the frozen rules per field, and writes one claim with per-field confidence and evidence links.
5. The desktop app reads claims and renders the chronological timeline. It never infers causes itself.
6. An undo request creates a plan. After preview and confirmation the undo engine executes it through the journal.

## 5. Evidence sources and what they give

| Source | Gives | Limit |
|---|---|---|
| ETW process events | process start and end with a start key, parent, image | loses events if the consumer cannot keep up [unproven under load] |
| ETW registry events | registry operations tied to a process | events can carry a key object that must be resolved to a path through open-key events |
| Security event 4698 (task created) | client process ID, parent process ID and process start key on Windows 10 1903 and later | needs the Audit Other Object Access Events subcategory enabled before the change |
| Security event 4697 (service installed) | service name, file, type, start type, account, logon ID | lists no requesting process; needs Audit Security System Extension |
| RPC ETW events | SCM calls; RCreateServiceW is MS-SCMR opnum 12 | the specification has no client parameter; joining client call, server handling and resulting service is the open experiment |
| Snapshots | ground truth about final state | no cause |
| Image hash and signature | artifact identity and publisher | observed at event time only |

Audit events exist only if auditing was enabled before the change. Backtrack cannot attribute earlier changes.

Windows protects default-app associations (a hash on UserChoice and a protection driver), so default apps are report-only.

## 6. Attribution design

- Direct registry and file routes: the direct actor comes from the ETW event; the launch ancestor comes from walking the process tree by start key to the first process that is not the client; the artifact comes from the ancestor's image path and signature. Strong requires two independent kinds.
- Task routes: the client comes from event 4698 and is confirmed. The initiator is derived from the client's ancestry.
- Service routes: three strategies are developed on development runs only. S1: RPC events with client context. S2: process ancestry with exact timing and command line. S3: a join of the RPC event, event 4697 and the final snapshot. One strategy, or one fixed ensemble, is frozen before scoring.
- Concurrency: if more than one candidate survives, the claim is weak or unknown.
- Loss: any claim whose evidence window overlaps a recorded loss is weak or unknown.

## 7. Data model (SQLite)

| Table | Purpose |
|---|---|
| evidence | raw event or snapshot fact, source kind, timestamp, process instance |
| process_instances | PID, creation time, start key, image path, hash, signer, parent |
| changes | observed change: target, change kind, before and after value, detected time |
| claims | one per change; recorder commit, rule version |
| claim_fields | per field: value, confidence, rule |
| claim_evidence | links between claim fields and evidence rows |
| snapshots | collected state per watched persistence point |
| loss_windows | start and end of detected event loss |
| undo_plans | planned steps with expected pre- and post-state |
| journal | append-only step records for undo and recovery |
| audit_policy_state | policy before Backtrack changed it, and what it set |

SQLite runs in WAL mode. Retention and pruning are product work and must not corrupt remaining evidence.

## 8. Undo engine [unproven]

Reversible kinds planned for v1:

| Change | Undo |
|---|---|
| Run or RunOnce value created | delete the value; restore the previous value if one was modified |
| Startup-folder file created | delete the file, keeping a copy in the journal |
| Scheduled task created | disable it (delete only with the exported task XML saved) |
| Service created | set start type to disabled; deleting is manual |
| PATH modified | restore the previous whole value only if the current value equals the recorded post-change value |
| Proxy, hosts file, default apps | report-only |

Protocol per plan:

1. Write the plan with each step's expected pre-state and post-state.
2. Show the preview. Nothing changes before confirmation.
3. For each step: append an intent record and fsync, re-read the current state and abort the step on any mismatch, apply, verify the post-state, append a done record.
4. On startup scan for plans with intent records and no done record. If the current state equals the pre-state, the step is safe to retry or drop. If it equals the post-state, mark it done. Anything else is reported as a conflict, never overwritten.
5. Undo of the undo is a plan built from the journal.

## 9. Audit-policy manager [unproven]

1. Record the exact prior policy.
2. Enable only the two required subcategories and tell the user what changed.
3. Monitor Security log capacity and event loss.
4. On uninstall, restore the prior state only if nobody changed it afterward. If the current policy differs from what Backtrack set, show the conflict instead of overwriting an administrator's later choice.

## 10. Recorder contract

The attribution engine writes one JSON object per change, one per line (`claims.jsonl`), and the spike evaluator reads the same format.

    {
      "claim_id": "string",
      "target": "key path, file path, task path or service name",
      "data": "new value data, if any",
      "change_kind": "created | modified | deleted",
      "recorder_commit": "git hash",
      "evidence_time_range": ["ISO time", "ISO time"],
      "fields": {
        "direct_actor": {"confidence": "confirmed | strong | weak | unknown", "value": {}, "evidence": [{"kind": "string"}], "rule": "string"},
        "client": {},
        "launch_ancestor": {},
        "responsible_artifact": {}
      }
    }

- A process value is `{"pid", "creation_time" (epoch seconds or ISO), "image_path", "cmdline"}`; a broker process value may add `hosted_service`. An artifact value is `{"path", "sha256"}`.
- Every evidence item is `{"kind", "ref"}`. `ref` is unique within the field and names a record in `evidence.jsonl`, which the recorder exports as one `{"ref", "kind", "ts"}` object per line. The evaluator checks that each ref exists, has the claimed kind, and has a timestamp inside the claim's `evidence_time_range`.
- Evidence kinds: direct kinds `security_event`, `etw_registry`, `etw_file`, `etw_rpc`, `etw_process_key`; other kinds `etw_process`, `snapshot`, `signature`, `correlation`.
- Independent sources are counted by provider, not by kind: `etw_process` and `etw_process_key` are the same source, and `signature` and `correlation` never count.
- Confirmed needs at least one direct kind. Strong needs at least two independent sources. In concurrent and loss scenarios any assertive field needs a direct kind. The rule `timing_only` can never be confirmed or strong.
- An assertive claim needs a valid `evidence_time_range` that overlaps the operation. A missing or malformed range is a violation.
- An assertive claim that matches no fixture operation fails gate G5. Deletions, including the fixture's own cleanup, use `change_kind: "deleted"` and are exempt.
- Loss windows are written to `loss.jsonl` as `{"start": ..., "end": ...}`. An assertive claim overlapping one fails the gate.
- The recorder's identity for scoring is measured by the fixture (repository commit and binary hash) and compared with `freeze.json`. The claim's own `recorder_commit` is a secondary check.

## 11. Technology

| Area | Choice | Alternative | Note |
|---|---|---|---|
| Recorder language | undecided | C# with Microsoft's TraceEvent library; Rust; C++ | decide before Phase 2 and do not change afterwards. C# has the least ETW plumbing to write; the cost is learning it inside the time-box |
| Store | SQLite, WAL mode | flat files | transactional journaling is the point |
| Desktop UI | WPF or WinUI, chosen after the spike | web UI in a shell | the main view is an evidence timeline, not a dashboard |
| Fixture and evaluator | Python | none | spike tooling only |
| Distribution | installer with explicit UAC and audit-policy disclosure; reproducible builds and checksums first, code signing later | none | an elevated recorder looks like malware without strong provenance |

## 12. Failure modes

| Failure | Behavior |
|---|---|
| ETW events lost | record a loss window; overlapping claims become weak or unknown; reconciliation flags the missed change |
| PID reuse | identify processes by start key, or by PID plus creation time; never PID alone |
| Two installers at once | ambiguous candidates give weak or unknown |
| Crash during undo | the journal decides retry, done or conflict on restart |
| Setting changed after observation | undo aborts the step and reports a conflict |
| Auditing off before a change | attribution unknown; the app says why |
| Security log full or rotated | detect and report; treat as loss |

## 13. Open questions

1. Can RPC events be joined reliably to the client, the server handling and the resulting service under concurrency? This decides the project.
2. Recorder language.
3. How the desktop app authenticates to the recorder service.
4. Whether ETW buffer settings can keep loss rare at idle CPU under 1%.
5. Whether MSI custom actions can be attributed to the MSI as the responsible artifact.
