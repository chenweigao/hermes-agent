"""PROOF (#141458, throwaway wine2e-install branch): `hermes gateway ensure` from the installed
``hermes.exe`` under an agent host's job that forbids breakaway, with a fresh per-task
``HERMES_HOME`` (a borrowing data root: its first launch syncs and RELAUNCHES onto the store
interpreter).

Host shape (Multica daemon / agent host): a job with KILL_ON_JOB_CLOSE only, so neither
BREAKAWAY_OK nor SILENT_BREAKAWAY_OK. ``hermes.exe`` (distlib launcher) nests its own
KILL_ON_JOB_CLOSE | SILENT_BREAKAWAY_OK job inside it for the bootstrap interpreter.

Legs, each in its own host job:
  relaunch: first launch under the fresh per-task home (prints "preparing dependencies for this
            data root" = the borrowed sync + relaunch path).
  control:  the same command again (dependencies now current: no relaunch).
"""

from __future__ import annotations

import ctypes
import json
import subprocess
import threading
import time
from ctypes import wintypes

import pytest

from tests.e2e.core.windows._helpers import Run, _decode
from tests.e2e.core.windows_update._machine import REQUIRES_OPT_IN, Journey, fail_with, new_machine
from tests.fakes.fake_llm_provider import FakeLLMServer, write_hermes_home

pytestmark = [pytest.mark.platforms("windows"), pytest.mark.integration,
              pytest.mark.live_system_guard_bypass, REQUIRES_OPT_IN]

_RELAUNCH_MARK = "preparing dependencies for this data root"


class _Basic(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD)]


class _Extended(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _Basic), ("IoInfo", ctypes.c_ulonglong * 6),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


def _k32():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.SetInformationJobObject.restype = wintypes.BOOL
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.AssignProcessToJobObject.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.CloseHandle.restype = wintypes.BOOL
    return k


def _host_job(k) -> int:
    job = k.CreateJobObjectW(None, None)
    assert job, ctypes.get_last_error()
    info = _Extended()
    info.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE only: no breakaway of any kind
    assert k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)), ctypes.get_last_error()
    return job


def _ensure_under_host_job(m, task_home, label: str) -> Run:
    """``hermes.exe gateway ensure --json`` started suspended, bound to the host job, resumed."""
    from hermes_cli.update_lock import resume_suspended_child

    k = _k32()
    job = _host_job(k)
    m._seq += 1
    log = m.logs / f"{m._seq:02d}-{label}.log"
    chunks: list[bytes] = []
    started = time.monotonic()
    proc = subprocess.Popen([str(m.hermes_exe), "gateway", "ensure", "--json", "--timeout", "120"],
                            cwd=m.profile, env=m.env({"HERMES_HOME": str(task_home)}),
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            creationflags=0x00000004)  # CREATE_SUSPENDED
    m._spawned.append(proc)
    assert k.AssignProcessToJobObject(job, int(proc._handle)), ctypes.get_last_error()
    resume_suspended_child(proc)

    def pump() -> None:
        with log.open("w", encoding="utf-8") as fh:
            for raw in iter(proc.stdout.readline, b""):
                chunks.append(raw)
                fh.write(f"[{time.monotonic() - started:7.1f}s] {_decode(raw).rstrip()}\n")
                fh.flush()

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    try:
        code = proc.wait(timeout=1200)
    except subprocess.TimeoutExpired:
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=60, check=False)
        code = -1
    reader.join(timeout=20)
    run = Run(code, _decode(b"".join(chunks)), "")
    run.job = job  # type: ignore[attr-defined]  # closed (kill-on-close) at teardown
    return run


def _verdict(run: Run) -> dict:
    for line in reversed(run.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except ValueError:
                continue
    return {}


_DIAG = r'''
import json, os, sys
from pathlib import Path
root = Path(sys.argv[1]); sys.path.insert(0, str(root))
out = {"exe": sys.executable, "prefix": sys.prefix, "base_prefix": sys.base_prefix}
try:
    from pm import environments as e
    from hermes_cli.steward import read_install_stamp
    from hermes_constants import _get_platform_default_hermes_home
    import pm
    out.update(installs_root=str(e.installs_root()), key=e.install_key(root),
               default_home=str(_get_platform_default_hermes_home()),
               owner=str(e.owning_home_root(root)), stamp=read_install_stamp(root),
               current=pm.venv_is_current(project_root=root), named=str(e.named_install_state_dir()),
               cands=[str(c) for c in (root.parent, _get_platform_default_hermes_home())
                      if (c / "installs" / e.install_key(root) / "facts.json").is_file()])
except Exception as exc:
    out["error"] = repr(exc)
print(json.dumps(out, default=str))
print("CONDS", json.dumps({"git": (root / ".git").exists(), "pyproject": (root / "pyproject.toml").is_file(),
      "lazy": os.environ.get("HERMES_DISABLE_LAZY_INSTALLS"), "env_hermes": sorted(k for k in os.environ if k.upper().startswith("HERMES")),
      "root_list": sorted(p.name for p in root.iterdir())[:80]}))
trace = []
def prof(frame, event, arg):
    f = frame.f_code.co_filename
    if event == "return" and ("venv_sync" in f or "environments" in f):
        trace.append(f"{os.path.basename(f)}:{frame.f_code.co_name}:{frame.f_lineno} -> {arg!r}"[:300])
sys.argv = [str(root.parent / "bin" / "hermes.exe"), "gateway", "ensure", "--json"]
from hermes_cli import venv_sync as v
sys.setprofile(prof)
try:
    res = v.prepare_launch(root, sys.argv[1:])
except BaseException as exc:
    res = repr(exc)
sys.setprofile(None)
print("PREPARE", res)
print("\n".join(trace[-60:]))
'''


def _diag(m, task_home) -> str:
    from hermes_cli._launchers import _launcher_python

    py = _launcher_python(m.hermes_exe)
    listing = {str(p.relative_to(m.hermes_home)): p.is_file()
               for p in (m.hermes_home / "installs").glob("*/facts.json")} if (m.hermes_home / "installs").is_dir() else {}
    try:
        r = subprocess.run([str(py), "-I", "-c", _DIAG, str(m.install_dir)], env=m.env({"HERMES_HOME": str(task_home)}),
                           capture_output=True, timeout=120)
        probe = _decode(r.stdout + r.stderr)[-12000:]
    except Exception as exc:
        probe = repr(exc)
    return json.dumps({"launcher_python": str(py), "facts": listing, "probe": probe})


@pytest.fixture(scope="module")
def journey(tmp_path_factory):
    jobs: list[int] = []
    with FakeLLMServer() as srv:
        m = new_machine(tmp_path_factory.mktemp("pzrb"), srv.base_url, label="pzrb", system_git=True)
        j = Journey(m)
        try:
            run = m.install()
            j.step("install", lambda: j.require("install", run.returncode == 0, f"install.ps1 exited {run.returncode}", run))
            if j.ok("install"):
                task_home = m.profile / "task-home"
                write_hermes_home(task_home, srv.base_url)
                (task_home / ".skip_upstream_prompt").write_text("", encoding="utf-8")
                with m.gateway_phase():
                    for leg in ("relaunch", "control"):
                        r = j.step(leg, lambda leg=leg: _ensure_under_host_job(m, task_home, f"ensure-{leg}"))
                        if not isinstance(r, BaseException):
                            jobs.append(r.job)
                            print("RESULT " + json.dumps({
                                "leg": leg, "rc": r.returncode, "relaunched": _RELAUNCH_MARK in r.stdout,
                                "verdict": _verdict(r)}), flush=True)
                            (m.logs / f"RESULT-{leg}.json").write_text(json.dumps(
                                {"rc": r.returncode, "relaunched": _RELAUNCH_MARK in r.stdout,
                                 "verdict": _verdict(r)}, indent=1), encoding="utf-8")
                    m.kill_owned()
                d = _diag(m, task_home)
                print("RESULT diag " + d, flush=True)
                (m.logs / "RESULT-diag.json").write_text(d, encoding="utf-8")
            yield j
        finally:
            k = _k32()
            for job in jobs:
                k.CloseHandle(job)
            m.teardown()


def test_relaunched_client_starts_gateway_under_no_breakaway_host(journey: Journey) -> None:
    r = journey["relaunch"]
    v = _verdict(r)
    assert _RELAUNCH_MARK in r.stdout, fail_with(journey.machine, "leg did not take the relaunch path", r)
    assert r.returncode == 0 and "windows_breakaway_unavailable" not in r.stdout, fail_with(
        journey.machine, f"relaunched `gateway ensure` under a no-breakaway host job: rc={r.returncode} "
                         f"verdict={v}", r)


def test_control_unrelaunched_client_starts_gateway(journey: Journey) -> None:
    r = journey["control"]
    v = _verdict(r)
    assert r.returncode == 0, fail_with(journey.machine, f"control (no relaunch) ensure: rc={r.returncode} "
                                                         f"verdict={v}", r)
