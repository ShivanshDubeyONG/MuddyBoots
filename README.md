# Muddy Boots

Backtrack is a local-first Windows app that tells you which persistent setting changed, which software caused it, and whether the change can be undone safely.

Your computer started behaving strangely. Backtrack shows what changed and who did it, and reverses only that change instead of resetting the whole PC.

## The problem

Windows programs make changes that survive restarts: they add themselves to startup, create scheduled tasks, install background services, edit PATH and drop files in the Startup folder. Task Manager shows what is running now, not when a change happened or which installer caused it. System Restore rewinds far more than the one change you care about.


3. Score:

        python eval/evaluate.py --truth runs/latest/truth.jsonl --claims claims.jsonl --evidence evidence.jsonl --freeze freeze.json [--loss loss.jsonl]

The command exits 0 only if every automated gate passes. The claims, evidence and loss formats are in `ARCHITECTURE.md`.
