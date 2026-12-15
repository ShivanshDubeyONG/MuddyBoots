# Muddy Boots

Backtrack is a local-first Windows app that tells you which persistent setting changed, which software caused it, and whether the change can be undone safely.

Your computer started behaving strangely. Backtrack shows what changed and who did it, and reverses only that change instead of resetting the whole PC.

## The problem

Windows programs make changes that survive restarts: they add themselves to startup, create scheduled tasks, install background services, edit PATH and drop files in the Startup folder. Task Manager shows what is running now, not when a change happened or which installer caused it. System Restore rewinds far more than the one change you care about.

## What the app will do

**Install Watch.** Click "Watch installation", run an installer normally, and get a timeline of the persistent changes it made. For each change Backtrack separates the setting that changed, the process that performed the write, the client that requested it, the launch ancestor, the responsible installer, the evidence, and a confidence level: confirmed, strong, weak or unknown.

**Change timeline.** After installation Backtrack keeps recording selected persistence points: Run and RunOnce entries, Startup-folder files, scheduled tasks, services and PATH. It does not record the screen or watch personal files, and it only knows causes for changes made after the recorder was installed.

**Safe undo.** For supported changes Backtrack previews the exact reversal, checks that nothing else touched the setting since, journals every step, verifies the result and recovers after a crash. Unsupported changes stay report-only.

Everything stays on the computer.

## Where it is different

Autoruns shows current startup locations. AutoStartConfirm detects startup changes. WinLedger compares snapshots and offers conservative rollback. Sandbox tools isolate programs before changes land. Backtrack's claimed gap is causal attribution: not "this service appeared" but "this installer launched this helper, which asked Windows to create this service." A basic monitor blames `services.exe`. Backtrack tries to rebuild the chain, and says unknown when the evidence cannot support one.

That gap is unproven beyond a README-level reading of WinLedger.

## What it is not

Not an antivirus, registry cleaner, optimiser, sandbox, whole-machine versioning tool or chatbot.

## Status

The product is not built. The feasibility spike decides whether it will be.

| Piece | State |
|---|---|
| Spike criteria (`SPIKE.md`) | frozen, one amendment |
| Evaluator (`eval/`) | [tested on Linux only — 54 evaluator tests pass] |
| Fixture protocol (`fixture/`) | [tested on Linux only] with one cross-platform route |
| Fixture, six Windows routes (Run key, reg.exe, Startup folder, schtasks.exe, sc.exe, PATH) | written, never run |
| Fixture, four routes (Task Scheduler COM, direct CreateServiceW, MSI plain, MSI custom action) | not implemented yet |
| Recorder | not started |
| Service-creation attribution | unproven |
| Safe undo, desktop UI | not started |

Concept rating: 7.5/10, conditional on the spike.

## Documents

- `SPIKE.md`: the frozen feasibility contract and its amendments log.
- `ARCHITECTURE.md`: components, evidence sources, data model, undo engine, recorder contract.
- `PLAN.md`: spike phases, the build plan after a pass, scope cuts, engineering rules.

## Run the tests

    pip install -r requirements.txt
    python -m pytest -q

## Run the fixture on a Windows VM

Use a VM with a snapshot. Run elevated if you include `sc_exe`.

    python fixture/fixture.py orchestrate --routes run_key_direct reg_exe startup_folder --runs 2 --phase dev

Output goes to `runs/latest/`: `truth.jsonl` and `environment.json`.

## Scored runs and scoring

1. Commit the recorder's attribution rules in its own repository, build it, and write `freeze.json`:

        {"recorder_commit": "<git hash>", "recorder_binary_sha256": "<sha256 of the built binary>", "frozen_at": "<ISO time>"}

2. Run the fixture with `--phase scored --seed <fresh seed> --freeze freeze.json --recorder-binary <path> --recorder-repo <path>`. The fixture measures the recorder itself and refuses a dirty repository or a mismatch with the freeze.
3. Score:

        python eval/evaluate.py --truth runs/latest/truth.jsonl --claims claims.jsonl --evidence evidence.jsonl --freeze freeze.json [--loss loss.jsonl]

The command exits 0 only if every automated gate passes. The claims, evidence and loss formats are in `ARCHITECTURE.md`.
