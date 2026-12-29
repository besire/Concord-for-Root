"""Audit only our own offline Linux build descendants. Never attach to running PIDs.

The optional PATH traps also fail the audit if a tool lookup runs a shell
script and ignores its failure. Save executable names and counts, never
arguments, paths, environment contents or private test output.
"""

from collections import Counter
import ctypes
import json
import os
from pathlib import Path
from shutil import which
import signal
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ("go", "gofmt", "cgo", "gccgo", "gomobile", "gobind", "gopls", "goimports")
# Constants from Linux's uapi/linux/ptrace.h
TRACEME, CONT, SETOPTIONS = 0, 7, 0x4200
TRACEFORK, TRACEVFORK, TRACECLONE, TRACEEXEC = 2, 4, 8, 16
EXITKILL, EVENT_EXEC, WALL = 1 << 20, 4, 0x40000000


def trace(args, env):
    libc = ctypes.CDLL(None, use_errno=True)

    def control(command, pid=0, value=0):
        if libc.ptrace(command, pid, 0, value) < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))

    process = os.fork()
    if not process:
        try:
            control(TRACEME)
            os.kill(os.getpid(), signal.SIGSTOP)
            os.execvpe(args[0], args, env)
        finally:
            os._exit(127)
    names = Counter()
    code = None
    dying = set()
    _, state = os.waitpid(process, 0)
    if not os.WIFSTOPPED(state):
        raise RuntimeError("unable to trace the build child")
    control(
        SETOPTIONS, process, TRACEFORK | TRACEVFORK | TRACECLONE | TRACEEXEC | EXITKILL
    )
    control(CONT, process)
    while True:
        try:
            pid, state = os.waitpid(-1, WALL)
        except ChildProcessError:
            break
        if pid in dying:
            if not (os.WIFEXITED(state) or os.WIFSIGNALED(state)):
                raise RuntimeError("unexpected stop after a missing tracee")
            dying.remove(pid)
        if not os.WIFSTOPPED(state):
            if pid == process:
                code = os.waitstatus_to_exitcode(state)
            continue
        event = state >> 16
        if event == EVENT_EXEC:
            exe = Path(os.readlink(f"/proc/{pid}/exe")).name
            names[exe] += 1
        sig = os.WSTOPSIG(state)
        try:
            control(CONT, pid, 0 if event or sig == signal.SIGSTOP else sig)
        except ProcessLookupError:
            # A sibling can send SIGKILL between the stop and PTRACE_CONT.
            # Keep draining waitpid. Only a confirmed terminal status for
            # this exact TID can complete the audit. Never skip an exec.
            dying.add(pid)
    if dying:
        raise RuntimeError("missing exit status for a traced process")
    return names, code


def audit(mode):
    if not __debug__ or sys.platform != "linux":
        raise RuntimeError("use Linux with Python assertions")
    if mode not in ("self-test", "empty", "traps"):
        raise ValueError("expected self-test, empty or traps")
    os.chdir(ROOT)
    work = ROOT / "work"
    with TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ)
        assert env["CARGO_NET_OFFLINE"] == "true"
        marker = Path(tmp) / "invoked"
        assert not any(which(name) for name in TOOLS)
        assert not any(env.get(k) for k in ("GOROOT", "GOPATH", "GOCACHE"))
        assert not (Path.home() / "go").exists()
        if mode != "empty":
            for name in TOOLS:
                script = Path(tmp) / name
                script.write_text(
                    '#!/bin/sh\nprintf "%s\\n" "${0##*/}" >> "$CFR_TRAP"\nexit 97\n'
                )
                script.chmod(0o700)
            env.update(CFR_TRAP=str(marker), PATH=tmp + os.pathsep + env["PATH"])
        if mode == "self-test":
            names, status = trace(
                ["bash", "-c", "( /usr/bin/true; go version ) || :"], env
            )
            assert status == 0 and names["true"] == 1 and names["bash"] >= 1
            assert marker.read_text() == "go\n"
            print("PASS observed nested executable and swallowed trap")
            return
        assert not (work / "target").exists(), "use a clean build tree"
        assert not env.get("CARGO_TARGET_DIR")
        names, status = trace(["bash", "tools/build.sh"], env)
        hits = marker.read_text().splitlines() if marker.exists() else []
        report = dict(
            mode=mode,
            total=sum(names.values()),
            executables=names,
            traps=hits,
            exit=status,
        )
        (work / "build-exec.json").write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n"
        )
        assert status == 0, status
        assert names["rustc"] and names["cargo"] and names["cmake"]
        assert not hits and not set(names).intersection(TOOLS)
        assert not any(name.startswith("go1.") for name in names)
        print(
            "PASS build execution audit",
            mode,
            sum(names.values()),
            "execs,",
            len(names),
            "names",
        )


if __name__ == "__main__":
    audit(*sys.argv[1:])
