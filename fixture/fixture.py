#!/usr/bin/env python3
"""Backtrack spike fixture: orchestrator + installer_sim.

The ORCHESTRATOR (test harness) launches a separate INSTALLER_SIM child process
that performs the route. The harness is never the initiator. The orchestrator is
the only writer of ground truth (append-only JSONL).

Flow per operation:
  1. spawn child (blocked, waiting for "go"), capture its process instance
  2. append operation_intended (before anything is mutated)
  3. send "go"; child performs the route and prints JSON events (client_started...)
  4. orchestrator appends the child's events, then verifies resulting state itself
  5. append operation_completed / operation_failed, clean up, append cleanup_completed

Status:
  * Routes run_key_direct, reg_exe, startup_folder, schtasks_exe, sc_exe, path_modify
    are implemented for Windows. THEY HAVE NOT BEEN RUN ON WINDOWS YET.
  * Route selftest_file is cross-platform. It exists to test the orchestrator/child
    protocol and the truth schema against the evaluator (see test_pipeline.py).
  * task_com, createservice_direct, msi_plain, msi_custom_action: Phase 3/4.
  * Concurrent and decoy scenarios: Phase 4 (the truth schema already supports them).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
import subprocess
import sys
import time
from datetime import datetime, timezone

import psutil

IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    import winreg  # type: ignore

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
IMPLEMENTED = ["run_key_direct", "reg_exe", "startup_folder", "schtasks_exe", "sc_exe", "path_modify"]
NOT_YET = ["task_com", "createservice_direct", "msi_plain", "msi_custom_action"]
SELFTEST = ["selftest_file"]


# ------------------------------------------------------------------ identity and truth writing

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_of(path: str):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def identity(pid: int, with_hash: bool = False) -> dict:
    """Process-instance identity: PID + creation time + image + parent + command line."""
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            d = {"pid": pid, "creation_time": p.create_time(), "image_path": p.exe(),
                 "parent_pid": p.ppid(), "cmdline": " ".join(p.cmdline())}
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        # Short-lived process: fall back to PID + command-line nonce (set by the caller).
        d = {"pid": pid, "creation_time": None, "image_path": None, "parent_pid": None, "cmdline": ""}
    if with_hash and d.get("image_path"):
        d["image_sha256"] = sha256_of(d["image_path"])
    return d


def expected_instance(ident: dict, nonce: str) -> dict:
    return {"match": "instance", "pid": ident["pid"], "creation_time": ident["creation_time"], "nonce": nonce}


class Truth:
    """Append-only JSONL writer, flushed and fsynced per record."""

    def __init__(self, path: str):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._fh = open(path, "a", encoding="utf-8")

    def emit(self, **rec):
        rec.setdefault("ts", now_iso())
        self._fh.write(json.dumps(rec) + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def close(self):
        self._fh.close()


# ------------------------------------------------------------------ route definitions

def plan(route: str, nonce: str, workdir: str) -> dict:
    """Return target string, optional data marker/change kind, and broker expectations."""
    name = f"bt_{nonce}"
    if route == "run_key_direct":
        return {"target": rf"HKCU\{RUN_KEY}\{name}", "change_kind": "created", "client": "self", "broker": None}
    if route == "reg_exe":
        return {"target": rf"HKCU\{RUN_KEY}\{name}", "change_kind": "created", "client": "reg.exe", "broker": None}
    if route == "startup_folder":
        d = os.path.join(os.environ.get("APPDATA", workdir), "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
        return {"target": os.path.join(d, name + ".cmd"), "change_kind": "created", "client": "self", "broker": None}
    if route == "schtasks_exe":
        # Task Scheduler runs inside svchost.exe (verify in Phase 3).
        return {"target": "\\" + name, "change_kind": "created", "client": "schtasks.exe", "broker": "svchost.exe"}
    if route == "sc_exe":
        return {"target": name, "change_kind": "created", "client": "sc.exe", "broker": "services.exe"}
    if route == "path_modify":
        return {"target": r"HKCU\Environment\Path", "data_marker": name, "change_kind": "modified",
                "client": "self", "broker": None}
    if route == "selftest_file":
        return {"target": os.path.join(workdir, name + ".txt"), "change_kind": "created", "client": "self", "broker": None}
    raise SystemExit(f"route not implemented yet: {route}")


# ------------------------------------------------------------------ child (installer_sim)

def child_emit(**rec):
    print(json.dumps(rec), flush=True)


def spawn_client(argv: list, nonce: str, is_direct_actor: bool) -> int:
    """Start a client process, capture its instance immediately, wait for it, report it.

    If the client itself mutates state (reg.exe), it is also the direct actor. If it asks a
    broker (schtasks.exe -> Task Scheduler, sc.exe -> services.exe) the direct actor is the
    broker, expected by image name, and is set by the orchestrator.
    """
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ident = identity(p.pid)  # creation_time is None if the process already exited; nonce is the fallback
    inst = expected_instance(ident, nonce)
    update = {"client": inst}
    if is_direct_actor:
        update["direct_actor"] = inst
    child_emit(event="client_started", expected_update=update, observed=ident)
    rc = p.wait()
    child_emit(event="client_exited", returncode=rc)
    return rc


def run_child(route: str, nonce: str, workdir: str) -> int:
    name = f"bt_{nonce}"
    sys.stdin.readline()  # wait for "go" so the orchestrator can write operation_intended first
    p = plan(route, nonce, workdir)
    if route == "run_key_direct":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, rf"C:\Windows\System32\cmd.exe /c rem {name}")
    elif route == "reg_exe":
        spawn_client(["reg.exe", "add", rf"HKCU\{RUN_KEY}", "/v", name, "/t", "REG_SZ", "/d",
                      rf"C:\Windows\System32\cmd.exe /c rem {name}", "/f"], nonce, is_direct_actor=True)
    elif route == "startup_folder":
        os.makedirs(os.path.dirname(p["target"]), exist_ok=True)
        with open(p["target"], "w", encoding="utf-8") as fh:
            fh.write(f"@echo off\nrem {name}\n")
    elif route == "schtasks_exe":
        spawn_client(["schtasks.exe", "/Create", "/TN", name, "/TR", rf"C:\Windows\System32\cmd.exe /c rem {name}",
                      "/SC", "ONCE", "/ST", "23:59", "/F"], nonce, is_direct_actor=False)
    elif route == "sc_exe":
        spawn_client(["sc.exe", "create", name, "binPath=", r"C:\Windows\System32\cmd.exe", "start=", "demand"], nonce, is_direct_actor=False)
    elif route == "path_modify":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            try:
                cur, _ = winreg.QueryValueEx(k, "Path")
            except FileNotFoundError:
                cur = ""
            winreg.SetValueEx(k, "Path", 0, winreg.REG_EXPAND_SZ, (cur + ";" if cur else "") + rf"C:\{name}")
    elif route == "selftest_file":
        with open(p["target"], "w", encoding="utf-8") as fh:
            fh.write(name)
    else:
        raise SystemExit(f"route not implemented yet: {route}")
    child_emit(event="operation_done")
    return 0


# ------------------------------------------------------------------ orchestrator-side verification and cleanup

def verify_state(route: str, nonce: str, plan_: dict) -> bool:
    """Independent check that the planned persistent change really exists."""
    name = f"bt_{nonce}"
    try:
        if route in ("run_key_direct", "reg_exe"):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
                winreg.QueryValueEx(k, name)
            return True
        if route in ("startup_folder", "selftest_file"):
            return os.path.exists(plan_["target"])
        if route == "schtasks_exe":
            return subprocess.run(["schtasks.exe", "/Query", "/TN", name], capture_output=True).returncode == 0
        if route == "sc_exe":
            return subprocess.run(["sc.exe", "query", name], capture_output=True).returncode == 0
        if route == "path_modify":
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                cur, _ = winreg.QueryValueEx(k, "Path")
            return name in cur
    except (OSError, FileNotFoundError):
        return False
    return False


def cleanup(route: str, nonce: str, plan_: dict) -> bool:
    name = f"bt_{nonce}"
    try:
        if route in ("run_key_direct", "reg_exe"):
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        elif route in ("startup_folder", "selftest_file"):
            os.remove(plan_["target"])
        elif route == "schtasks_exe":
            subprocess.run(["schtasks.exe", "/Delete", "/TN", name, "/F"], capture_output=True, check=True)
        elif route == "sc_exe":
            subprocess.run(["sc.exe", "delete", name], capture_output=True, check=True)
        elif route == "path_modify":
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                                winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
                cur, _ = winreg.QueryValueEx(k, "Path")
                parts = [x for x in cur.split(";") if name not in x]
                winreg.SetValueEx(k, "Path", 0, winreg.REG_EXPAND_SZ, ";".join(parts))
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


# ------------------------------------------------------------------ orchestrator

def run_operation(truth: Truth, route: str, rng: random.Random, args, run_id: str, op_index: int):
    nonce = f"{rng.getrandbits(48):012x}"
    workdir = os.path.abspath(args.workdir)
    os.makedirs(workdir, exist_ok=True)
    pl = plan(route, nonce, workdir)
    op_id = f"{run_id}-{op_index}"

    child = subprocess.Popen([sys.executable, os.path.abspath(__file__), "child", "--route", route,
                              "--nonce", nonce, "--workdir", workdir],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    child_ident = identity(child.pid, with_hash=True)
    expected = {"launch_ancestor": expected_instance(child_ident, nonce)}
    if pl["client"] == "self":
        expected["client"] = expected["launch_ancestor"]
        expected["direct_actor"] = expected["launch_ancestor"]
    else:
        # The client instance is not known until the child starts it; client_started fills it in.
        if pl["broker"]:
            expected["direct_actor"] = {"match": "image", "image": pl["broker"]}

    intended = dict(event="operation_intended", run_id=run_id, op_id=op_id, route=route, target=pl["target"],
                    change_kind=pl["change_kind"], phase=args.phase, scenario=args.scenario, role="subject",
                    build_role=args.build_role, windows_build=args.windows_build, seed=args.seed,
                    nonce=nonce, orchestrator=identity(os.getpid(), with_hash=True), expected=expected)
    if "data_marker" in pl:
        intended["data_marker"] = pl["data_marker"]
    truth.emit(**intended)  # written BEFORE the child is allowed to mutate anything

    child.stdin.write("go\n")
    child.stdin.flush()
    for line in child.stdout:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        truth.emit(run_id=run_id, op_id=op_id, **rec)
    child.wait()
    child_ok = child.returncode == 0

    verified = child_ok and verify_state(route, nonce, pl)
    if verified:
        truth.emit(run_id=run_id, op_id=op_id, event="operation_completed", state_verified=True)
    else:
        truth.emit(run_id=run_id, op_id=op_id, event="operation_failed",
                   error=f"child_returncode={child.returncode}, state_verified={verified}")
    ok = cleanup(route, nonce, pl)
    truth.emit(run_id=run_id, op_id=op_id, event="cleanup_completed", ok=ok)
    return verified


def record_environment(path: str):
    info = {"ts": now_iso(), "platform": platform.platform(), "version": platform.version(),
            "machine": platform.machine(), "python": sys.version}
    if IS_WINDOWS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                for v in ("ProductName", "DisplayVersion", "CurrentBuildNumber", "UBR", "EditionID"):
                    try:
                        info[v] = winreg.QueryValueEx(k, v)[0]
                    except FileNotFoundError:
                        pass
        except OSError:
            pass
        r = subprocess.run(["auditpol.exe", "/get", "/category:*"], capture_output=True, text=True)
        info["auditpol_before"] = r.stdout if r.returncode == 0 else f"auditpol failed: {r.stderr.strip()}"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=2)


def orchestrate(args) -> int:
    if args.phase == "scored":
        if not args.freeze or not os.path.exists(args.freeze):
            raise SystemExit("scored runs require --freeze freeze.json (commit rules, then freeze, then score)")
        frozen_at = datetime.fromisoformat(json.load(open(args.freeze))["frozen_at"]).timestamp()
        if time.time() <= frozen_at:
            raise SystemExit("freeze timestamp is in the future")
        if args.seed is None:
            raise SystemExit("scored runs need a fresh --seed generated after the freeze")
    seed = args.seed if args.seed is not None else random.SystemRandom().getrandbits(32)
    args.seed = seed
    rng = random.Random(seed)
    routes = args.routes
    for r in routes:
        if r in NOT_YET:
            raise SystemExit(f"{r} is not implemented yet (Phase 3/4)")
        if r not in IMPLEMENTED + SELFTEST:
            raise SystemExit(f"unknown route {r}")
        if r in IMPLEMENTED and not IS_WINDOWS:
            raise SystemExit(f"{r} needs Windows")
    os.makedirs(args.outdir, exist_ok=True)
    record_environment(os.path.join(args.outdir, "environment.json"))
    truth = Truth(os.path.join(args.outdir, "truth.jsonl"))
    run_id = f"run-{int(time.time())}-{seed}"
    n_ok = n_bad = 0
    idx = 0
    for _ in range(args.runs):
        for route in routes:
            idx += 1
            if run_operation(truth, route, rng, args, run_id, idx):
                n_ok += 1
            else:
                n_bad += 1
    truth.close()
    print(f"done: {n_ok} verified, {n_bad} failed/unverified. truth: {os.path.join(args.outdir, 'truth.jsonl')}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("orchestrate")
    o.add_argument("--routes", nargs="+", required=True)
    o.add_argument("--runs", type=int, default=1, help="repetitions of the full route list")
    o.add_argument("--phase", choices=["dev", "scored"], default="dev")
    o.add_argument("--scenario", choices=["isolated", "concurrent", "loss"], default="isolated")
    o.add_argument("--build-role", choices=["primary", "replication"], default="primary")
    o.add_argument("--windows-build", default=platform.version())
    o.add_argument("--seed", type=int)
    o.add_argument("--freeze")
    o.add_argument("--outdir", default="runs/latest")
    o.add_argument("--workdir", default="runs/work")
    c = sub.add_parser("child")
    c.add_argument("--route", required=True)
    c.add_argument("--nonce", required=True)
    c.add_argument("--workdir", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "child":
        return run_child(args.route, args.nonce, args.workdir)
    return orchestrate(args)


if __name__ == "__main__":
    sys.exit(main())
