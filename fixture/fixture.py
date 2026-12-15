from __future__ import annotations

import argparse
import hashlib
import json
import ntpath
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
    import winreg

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
IMPLEMENTED = ["run_key_direct", "reg_exe", "startup_folder", "schtasks_exe", "sc_exe", "path_modify"]
NOT_YET = ["task_com", "createservice_direct", "msi_plain", "msi_custom_action"]
SELFTEST = ["selftest_file"]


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
    try:
        p = psutil.Process(pid)
        with p.oneshot():
            d = {
                "pid": pid,
                "creation_time": p.create_time(),
                "image_path": p.exe(),
                "parent_pid": p.ppid(),
                "cmdline": " ".join(p.cmdline()),
            }
    except (psutil.NoSuchProcess, psutil.AccessDenied):

        d = {"pid": pid, "creation_time": None, "image_path": None, "parent_pid": None, "cmdline": ""}
    if with_hash and d.get("image_path"):
        d["image_sha256"] = sha256_of(d["image_path"])
    return d


def expected_instance(ident: dict, nonce: str) -> dict:
    return {"match": "instance", "pid": ident["pid"], "creation_time": ident["creation_time"], "nonce": nonce}


class Truth:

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


def system32_image(image: str) -> str:
    return ntpath.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", image)


def broker_expectation(image: str, hosted_service: str | None) -> dict:
    # Assumption, unverified until Phase 3: the Task Scheduler service host (svchost.exe hosting
    # "Schedule") is the process that registers a task, and services.exe is the one that creates a
    # service. The expectation names the exact running instance so that other svchost.exe or
    # services.exe look-alikes cannot match, and falls back to the full path only if the instance
    # cannot be found.
    path = system32_image(image)
    pid = None
    if hosted_service:
        try:
            pid = psutil.win_service_get(hosted_service).pid()
        except (psutil.NoSuchProcess, AttributeError):
            pid = None
    else:
        for proc in psutil.process_iter(["pid", "exe"]):
            if ntpath.normcase(proc.info["exe"] or "") == ntpath.normcase(path):
                pid = proc.info["pid"]
                break
    if pid:
        ident = identity(pid)
        if ident["creation_time"] and ntpath.normcase(ident["image_path"] or "") == ntpath.normcase(path):
            return {
                "match": "instance",
                "pid": pid,
                "creation_time": ident["creation_time"],
                "image_path": path,
                "hosted_service": hosted_service,
            }
    expectation = {"match": "image", "image_path": path}
    if hosted_service:
        expectation["hosted_service"] = hosted_service
    return expectation


def git_output(repo: str, *args: str) -> str:
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed in {repo}: {result.stderr.strip()}")
    return result.stdout.strip()


def recorder_identity(binary: str, repo: str) -> dict:
    # Measured by the fixture from the recorder's build output and repository, never taken from the
    # recorder's own claims. A dirty working tree is refused because the commit would not describe
    # the code that was built.
    if git_output(repo, "status", "--porcelain"):
        raise SystemExit(f"recorder repository {repo} has uncommitted changes")
    digest = sha256_of(binary)
    if digest is None:
        raise SystemExit(f"cannot read recorder binary {binary}")
    return {"commit": git_output(repo, "rev-parse", "HEAD"), "binary_sha256": digest}


def plan(route: str, nonce: str, workdir: str) -> dict:
    name = f"bt_{nonce}"
    if route == "run_key_direct":
        return {"target": rf"HKCU\{RUN_KEY}\{name}", "change_kind": "created", "client": "self", "broker": None}
    if route == "reg_exe":
        return {"target": rf"HKCU\{RUN_KEY}\{name}", "change_kind": "created", "client": "reg.exe", "broker": None}
    if route == "startup_folder":
        d = os.path.join(
            os.environ.get("APPDATA", workdir), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"
        )
        return {"target": os.path.join(d, name + ".cmd"), "change_kind": "created", "client": "self", "broker": None}
    if route == "schtasks_exe":

        return {
            "target": "\\" + name,
            "change_kind": "created",
            "client": "schtasks.exe",
            "broker": ("svchost.exe", "Schedule"),
        }
    if route == "sc_exe":
        return {"target": name, "change_kind": "created", "client": "sc.exe", "broker": ("services.exe", None)}
    if route == "path_modify":
        return {
            "target": r"HKCU\Environment\Path",
            "data_marker": name,
            "change_kind": "modified",
            "client": "self",
            "broker": None,
        }
    if route == "selftest_file":
        return {
            "target": os.path.join(workdir, name + ".txt"),
            "change_kind": "created",
            "client": "self",
            "broker": None,
        }
    raise SystemExit(f"route not implemented yet: {route}")


def child_emit(**rec):
    print(json.dumps(rec), flush=True)


def spawn_client(argv: list, nonce: str, is_direct_actor: bool) -> int:
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ident = identity(p.pid)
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
    sys.stdin.readline()
    p = plan(route, nonce, workdir)
    if route == "run_key_direct":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, rf"C:\Windows\System32\cmd.exe /c rem {name}")
    elif route == "reg_exe":
        spawn_client(
            [
                "reg.exe",
                "add",
                rf"HKCU\{RUN_KEY}",
                "/v",
                name,
                "/t",
                "REG_SZ",
                "/d",
                rf"C:\Windows\System32\cmd.exe /c rem {name}",
                "/f",
            ],
            nonce,
            is_direct_actor=True,
        )
    elif route == "startup_folder":
        os.makedirs(os.path.dirname(p["target"]), exist_ok=True)
        with open(p["target"], "w", encoding="utf-8") as fh:
            fh.write(f"@echo off\nrem {name}\n")
    elif route == "schtasks_exe":
        spawn_client(
            [
                "schtasks.exe",
                "/Create",
                "/TN",
                name,
                "/TR",
                rf"C:\Windows\System32\cmd.exe /c rem {name}",
                "/SC",
                "ONCE",
                "/ST",
                "23:59",
                "/F",
            ],
            nonce,
            is_direct_actor=False,
        )
    elif route == "sc_exe":
        spawn_client(
            ["sc.exe", "create", name, "binPath=", r"C:\Windows\System32\cmd.exe", "start=", "demand"],
            nonce,
            is_direct_actor=False,
        )
    elif route == "path_modify":
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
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


def verify_state(route: str, nonce: str, plan_: dict) -> bool:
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
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
            ) as k:
                cur, _ = winreg.QueryValueEx(k, "Path")
                parts = [x for x in cur.split(";") if name not in x]
                winreg.SetValueEx(k, "Path", 0, winreg.REG_EXPAND_SZ, ";".join(parts))
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def run_operation(truth: Truth, route: str, rng: random.Random, args, run_id: str, op_index: int):
    nonce = f"{rng.getrandbits(48):012x}"
    workdir = os.path.abspath(args.workdir)
    os.makedirs(workdir, exist_ok=True)
    pl = plan(route, nonce, workdir)
    op_id = f"{run_id}-{op_index}"

    child = subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "child", "--route", route, "--nonce", nonce, "--workdir", workdir],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    child_ident = identity(child.pid, with_hash=True)
    expected = {"launch_ancestor": expected_instance(child_ident, nonce)}
    if pl["client"] == "self":
        expected["client"] = expected["launch_ancestor"]
        expected["direct_actor"] = expected["launch_ancestor"]
    else:

        if pl["broker"]:
            expected["direct_actor"] = broker_expectation(*pl["broker"])

    recorder = recorder_identity(args.recorder_binary, args.recorder_repo) if args.phase == "scored" else None
    intended = dict(
        event="operation_intended",
        run_id=run_id,
        op_id=op_id,
        route=route,
        target=pl["target"],
        change_kind=pl["change_kind"],
        phase=args.phase,
        scenario=args.scenario,
        role="subject",
        build_role=args.build_role,
        windows_build=args.windows_build,
        seed=args.seed,
        nonce=nonce,
        orchestrator=identity(os.getpid(), with_hash=True),
        recorder=recorder,
        expected=expected,
    )
    if "data_marker" in pl:
        intended["data_marker"] = pl["data_marker"]
    truth.emit(**intended)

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
        truth.emit(
            run_id=run_id,
            op_id=op_id,
            event="operation_failed",
            error=f"child_returncode={child.returncode}, state_verified={verified}",
        )
    ok = cleanup(route, nonce, pl)
    truth.emit(run_id=run_id, op_id=op_id, event="cleanup_completed", ok=ok)
    return verified


def record_environment(path: str):
    info = {
        "ts": now_iso(),
        "platform": platform.platform(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python": sys.version,
    }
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
        if not args.recorder_binary or not args.recorder_repo:
            raise SystemExit("scored runs need --recorder-binary and --recorder-repo")
        frozen = json.load(open(args.freeze))
        measured = recorder_identity(args.recorder_binary, args.recorder_repo)
        if measured["commit"] != frozen.get("recorder_commit") or measured["binary_sha256"] != frozen.get(
            "recorder_binary_sha256"
        ):
            raise SystemExit("the recorder build does not match freeze.json (commit or binary hash)")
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
    ap = argparse.ArgumentParser(description="Spike fixture: orchestrator and installer_sim.")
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
    o.add_argument("--recorder-binary")
    o.add_argument("--recorder-repo")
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
