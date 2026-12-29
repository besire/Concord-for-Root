"""Pin two alpha.4 recovery faults at real kernel operation boundaries.

Run like recovery_test.py. The controller, supervisor, guardian, bridge and core
are extracted unchanged from the module. Only the fixture's xtables dispatcher
is wrapped. Never run a helper in the host namespace.
"""

import fcntl
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from network_test import (
    app,
    core_pid,
    enter,
    isolated,
    nodes,
    other,
    request,
    selected,
    supervisor_pid,
)
from protection_test import blocked
from recovery_test import guardian_pid, kill_child, session_id, wait_until
from soak_test import wait_stopped

# The IPv4 mangle OUTPUT hook is the last install and first removal. Pause
# before it or between the real kernel change and acknowledgement. Preserve
# argv[0] for all the xtables-multi symlinks.
WRAPPER = """#!/bin/sh
set -eu
tool=${0##*/}
case "$tool $*" in
  'iptables -w 2 -t mangle -I OUTPUT '*|'iptables -w 2 -t mangle -D OUTPUT '*)
    printf '%s %s\\n' "$5" "$PPID" >> /run/hooks
    if [ -f "/run/gate.$5" ]; then
      /bin/rm "/run/gate.$5"
      if [ -f /run/after ]; then
        "/system/bin/real/$tool" "$@"
        applied=yes
      fi
      exec 3< /run/release
      printf '%s\\n' "$PPID" > /run/writer
      read -r answer <&3
      exec 3<&-
      case "$answer" in
        reject) exit 1 ;;
        proceed) if [ "${applied:-}" = yes ]; then exit 0; fi ;;
        *) exit 2 ;;
      esac
    fi ;;
esac
exec "/system/bin/real/$tool" "$@"
"""


def wrap_xtables(d):
    assert os.getpid() == 1 and d.is_absolute()
    base = d / "system/bin"
    real = base / "real"
    real.mkdir()
    (base / "iptables").rename(real / "iptables")
    for name in ("iptables-restore", "ip6tables", "ip6tables-restore"):
        assert os.readlink(base / name) == "iptables"
        (real / name).symlink_to("iptables")
    (base / "iptables").write_text(WRAPPER)
    (base / "iptables").chmod(0o755)
    os.mkfifo(d / "run/release", 0o600)


@contextmanager
def gate(d, operation, response, *, after=False):
    # The open writer is independent of control.lock. In particular, never
    # wait for a blocked status call before releasing the guardian.
    run = d / "run"
    (run / "writer").unlink(missing_ok=True)
    if after:
        (run / "after").touch()
    (run / f"gate.{operation}").touch()
    fd = os.open(run / "release", os.O_RDWR | os.O_NONBLOCK)
    try:
        yield
    finally:
        os.write(fd, response.encode() + b"\n")
        os.close(fd)
        (run / "after").unlink(missing_ok=True)


def locked(path):
    with path.open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def read(home, name):
    return json.loads((home / name).read_bytes())


def recoveries(home):
    return [e["ok"] for e in read(home, "events.json") if e["action"] == "recover"]


def final_hook_step(state):
    # One mangle batch, a route, a rule and three hooks per data family.
    target = state["Target"]
    dual = target.get("ipv6", False)
    device = target.get("dns") == "device"
    return 6 + 6 * int(dual) + (4 if dual else 9) * int(device)


def wait_at_hook(d, home):
    marker = d / "run/writer"
    wait_until(lambda: marker.exists() and marker.stat().st_size)
    assert locked(home / "supervisor.lock") and locked(home / "network.lock")
    state = read(home, "capture.json")
    assert state["Batch"] and not state["Ready"]
    assert state["Count"] == final_hook_step(state)
    return int(marker.read_text()), state["ID"]


def hooks(d):
    return [row.split()[0] for row in (d / "run/hooks").read_text().splitlines()]


def assert_released(home):
    wait_stopped()
    for name in ("capture.json", "recovering.json", "control.sock", "started"):
        assert not (home / name).exists(), name
    assert not locked(home / "supervisor.lock") and not locked(home / "network.lock")


def check_scope(home, guard):
    if guard is not None:
        assert (home / "protection.json").read_bytes() == guard
        blocked(selected)
        blocked(selected, True)
    else:
        request(selected, False, False, quiet=True)
    request(other, False, False, quiet=True)


def manual_failure(d, runtime, snapshot, initial, *, timeout):
    run, _, _, _, home, _, _ = runtime
    with ThreadPoolExecutor(1) as pool:
        with gate(d, "-I", "reject", after=timeout):
            start = pool.submit(run, "start", fail=True)
            _, ident = wait_at_hook(d, home)
            state = read(home, "capture.json")
            step = final_hook_step(state)
            assert not (home / "enabled").exists()
            tables = snapshot()
            assert f"-j CFR_{ident}_L" in tables[0]
            hooked = any(
                row.startswith("-A OUTPUT ") and row.endswith(" -j CFR_" + ident + "_U")
                for row in tables[0].splitlines()
            )
            assert hooked == timeout
            if timeout:
                # Keep the writer blocked after success until ctl's own
                # five-second deadline kills it and undoes this exact hook.
                start.result(timeout=12)
        assert start.result(timeout=12) == {
            "error": f"第 {step} 步 iptables 安装失败，检查内核与规则冲突"
        }
    assert_released(home)
    assert not (home / "enabled").exists() and not recoveries(home)
    assert not (home / "protection.next").exists()
    assert not (home / "protection.json").exists() and snapshot() == initial
    assert hooks(d) == (["-I", "-D"] if timeout else ["-I"])
    print(
        "PASS manual activation rollback without intent or block, applied before timeout:",
        timeout,
    )


def interrupted_restore(d, runtime, previous, guard):
    run, _, _, mod, home, prefix, env = runtime
    before = core_pid(home)
    with gate(d, "-D", "proceed", after=True):
        with subprocess.Popen(
            [*prefix[:-1], mod / "bin/ctl", "restore"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as action:
            try:
                assert wait_at_hook(d, home) == (action.pid, previous)
                assert locked(home / "control.lock")
            finally:
                action.kill()
                action.wait(timeout=3)
    # A real detached hook was not acknowledged. Repeating its deletion is
    # safe. With no remaining writer this is a genuine interrupted restore.
    state = run("status")
    assert state["enabled"] and state["running"] and state["canReapply"]
    assert state["networkFault"] == "上次接管未完成，请重新应用已保存的范围。"
    assert not (home / "capture.json").exists() and core_pid(home) == before
    assert hooks(d) == ["-I", "-D", "-D"]
    check_scope(home, guard)
    state = run("restore")
    assert state["running"] and state["outbound"] == "B" and "networkFault" not in state
    assert core_pid(home) == before and session_id(home) not in (previous, None)
    assert not (home / "interrupted").exists() and not recoveries(home)
    request(selected, True, None if guard else False, node=True, quiet=True)
    request(other, False, False, quiet=True)
    print(
        "PASS interrupted restore after kernel deletion, retry with same core and node B"
    )


def retry_failure(d, runtime, previous, guard, initial, snapshot):
    _, _, _, _, home, _, _ = runtime
    old_core = core_pid(home)
    with gate(d, "-I", "reject"):
        kill_child(home, "core")
        _, new_id = wait_at_hook(d, home)
        assert previous != new_id and core_pid(home) != old_core
        assert (home / "enabled").read_bytes() == b"1\n"
        assert len(read(home, "recoveries.json")) == 1 and not recoveries(home)
        # These must be the new child's listeners, not just an extant PID.
        pid = core_pid(home)
        sockets = set()
        for fd in Path(f"/proc/{pid}/fd").iterdir():
            try:
                sockets.add(os.readlink(fd))
            except FileNotFoundError:
                # Short-lived API connections can close between list and read.
                pass
        for proto, state in (("tcp", "0A"), ("udp", "07")):
            rows = Path("/proc/net", proto).read_text().splitlines()[1:]
            ports = {
                int(fields[1].split(":")[1], 16)
                for fields in map(str.split, rows)
                if fields[3] == state and f"socket:[{fields[9]}]" in sockets
            }
            assert 17892 in ports and 11053 not in ports
        assert hooks(d) == ["-I", "-D", "-I"]
    wait_until(lambda: recoveries(home) == [False])
    # A: alpha.4 erroneously clears the saved switch and abandons the budget.
    # After the fix require a second attempt, [False, True], and node B.
    assert_released(home)
    assert not (home / "enabled").exists()
    assert len(read(home, "recoveries.json")) == 1 and recoveries(home) == [False]
    assert (home / "fault").read_text() == "自动重启失败，请检查端口、配置和应用范围"
    assert hooks(d) == ["-I", "-D", "-I"]
    check_scope(home, guard)
    if guard is None:
        assert snapshot() == initial
    else:
        assert all("CFR_" not in part for part in snapshot())
    print("REPRO A one failed recovery install clears enabled, 1/3 used, no retry")


def cleanup_window(d, runtime, previous, guard, refresh, *, foreground=None):
    run, _, _, mod, home, prefix, env = runtime
    guardian = guardian_pid(supervisor_pid(core_pid(home)))
    assert guardian > 1
    pending = home / "interrupted"
    with ThreadPoolExecutor(3) as pool:
        queries = []
        with gate(d, "-D", "proceed"):
            kill_child(home, "supervisor")
            assert wait_at_hook(d, home) == (guardian, previous)
            assert not pending.exists()
            if refresh:
                if foreground is not None:
                    # The browser requests a real bridge read on visibility
                    # change. Accept the request here, reply after release.
                    foreground()
                # Direct CLI and bridge clients overlap the same cleanup.
                queries.append(pool.submit(run, "status"))
                for _ in range(2):
                    queries.append(
                        pool.submit(
                            subprocess.check_output,
                            [*prefix[:-1], mod / "bin/ctl", "status"],
                            stderr=subprocess.PIPE,
                            env=env,
                            timeout=12,
                        )
                    )
                # B: alpha.4 writes the marker before waiting for network.lock.
                wait_until(pending.is_file, seconds=2)
                assert pending.read_text() == "上次接管未完成，请重新应用已保存的范围。"
            assert not (home / "recoveries.json").exists()
            assert not (home / "recovering.json").exists()
            assert (home / "enabled").exists() and hooks(d) == ["-I", "-D"]
        for query in queries:
            answer = query.result(timeout=12)
            status = json.loads(answer) if isinstance(answer, bytes) else answer
            assert status["enabled"] and not status["running"]
    if refresh:
        # After the fix this path must match the no-query control below.
        assert_released(home)
        assert pending.exists() and (home / "enabled").exists()
        assert not (home / "recoveries.json").exists() and not recoveries(home)
        assert hooks(d) == ["-I", "-D"]
        check_scope(home, guard)
        print("REPRO B status marks live teardown interrupted, 0/3 used, no restart")
        return queries[0].result()
    wait_until(lambda: session_id(home) not in (None, previous), seconds=20)
    wait_until(lambda: recoveries(home) == [True])
    assert not pending.exists() and (home / "enabled").exists()
    assert len(read(home, "recoveries.json")) == 1
    assert hooks(d) == ["-I", "-D", "-I"]
    if guard is not None:
        assert (home / "protection.json").read_bytes() == guard
    request(selected, True, None if guard else False, node=True, quiet=True)
    request(other, False, False, quiet=True)
    print("PASS identical teardown without status recovers node B once, 1/3 used")


def double_loss(home, guard):
    original = core_pid(home)
    supervisor = supervisor_pid(original)
    first = kill_child(home, "guardian")
    wait_until(lambda: guardian_pid(supervisor) not in (0, first))
    assert core_pid(home) == original
    assert kill_child(home, "guardian") != first
    wait_until(lambda: (home / "fault").exists())
    assert_released(home)
    assert (home / "fault").read_text() == "恢复进程不可用，已停止服务，请检查系统限制"
    assert (home / "enabled").exists() and not (home / "recoveries.json").exists()
    assert not recoveries(home)
    check_scope(home, guard)
    print("PASS a second guardian loss within one minute stops safely without a retry")


def replaced_lease(home, guard):
    # Hold only the user-command lock. The guardian must still clean and
    # create a new lease. Replace it before allowing delayed work to proceed.
    pending = home / "recovering.json"
    with (home / "control.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pid = supervisor_pid(core_pid(home))
        assert os.getpid() == 1 and pid > 1
        os.kill(pid, signal.SIGTERM)
        wait_until(pending.is_file)
        assert (
            not (home / "capture.json").exists()
            and not (home / "control.sock").exists()
        )
        assert (home / "fault").read_text() == "监督进程已退出，请重新启动代理。"
        lease = read(home, "recovering.json")
        assert len(lease["ID"]) == 32
        lease["ID"] = "f" * 32 if lease["ID"] != "f" * 32 else "0" * 32
        temp = home / "replacement"
        temp.write_text(json.dumps(lease))
        temp.replace(pending)
    wait_stopped()
    assert read(home, "recovering.json") == lease
    assert (home / "enabled").exists() and not (home / "recoveries.json").exists()
    assert not recoveries(home) and not (home / "control.sock").exists()
    check_scope(home, guard)
    print(
        "PASS SIGTERM cleanup independent of user lock, stale worker leaves new lease intact"
    )


def parallel_stop(d, runtime, previous):
    run, _, _, _, home, _, _ = runtime
    with ThreadPoolExecutor(2) as pool:
        with gate(d, "-D", "proceed"):
            kill_child(home, "supervisor")
            assert wait_at_hook(d, home)[1] == previous
            stops = [pool.submit(run, "stop") for _ in range(2)]
            wait_until(lambda: not (home / "enabled").exists(), seconds=2)
            assert locked(home / "control.lock") and locked(home / "network.lock")
            assert not any(s.done() for s in stops)
        for task in stops:
            state = task.result(timeout=12)
            assert not state["enabled"] and not state["running"]
    assert_released(home)
    assert hooks(d) == ["-I", "-D"] and not recoveries(home)
    assert (
        not (home / "recoveries.json").exists()
        and not (home / "protection.json").exists()
    )
    assert [(row["action"], row["ok"]) for row in read(home, "events.json")[-2:]] == [
        ("stop", True)
    ] * 2
    print(
        "PASS concurrent stops cancel intent during teardown, one removal and no retry"
    )


def exhausted_budget(d, home, guard):
    # A persistent failure *before* starting the child already preserves
    # intent on alpha.4. Keep it separate from the late install fault A.
    # The persisted Unix seconds describe the budget window. Wall time can
    # step backwards in WSL, so time each backoff on the monotonic clock at
    # the budget write, before validation and event logging add latency.
    def next_attempt():
        try:
            log = read(home, "recoveries.json")
        except FileNotFoundError:
            return None
        return log if len(log) > len(previous) else None

    previous = []
    intervals = []
    with socket.socket() as holder:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        started = time.monotonic()
        kill_child(home, "core")
        wait_until((home / "recovering.json").is_file)
        lease = read(home, "recovering.json")
        holder.bind(("127.0.0.1", 19091))
        holder.listen()
        for count, seconds in enumerate((1, 3, 10), 1):
            deadline = time.monotonic() + seconds + 8
            attempts = wait_until(next_attempt, seconds=seconds + 8)
            now = time.monotonic()
            intervals.append(round(now - started, 3))
            assert now - started >= seconds, (seconds, intervals)
            assert len(attempts) == count and attempts[:-1] == previous
            assert type(attempts[-1]) is int and abs(attempts[-1] - time.time()) < 60
            previous, started = attempts, now
            wait_until(
                lambda: recoveries(home) == [False] * count, seconds=deadline - now
            )
            assert (home / "enabled").exists() and not (home / "control.sock").exists()
            assert hooks(d) == ["-I", "-D"]
            if count < 3:
                wait_until((home / "recovering.json").is_file)
                assert read(home, "recovering.json") == lease
                check_scope(home, guard)
        assert_released(home)
    assert (home / "fault").read_text() == "已暂停自动重启，请检查端口和配置后手动启动"
    assert (home / "enabled").exists() and recoveries(home) == [False] * 3
    check_scope(home, guard)
    print(
        "PASS occupied API exhausts three failed attempts on one lease and keeps intent, intervals_s",
        intervals,
    )


def blocked_teardown(d, home, previous, guard, xt):
    # Keep an external reference to a detached chain. No new generation
    # may attach over the failed inverse operation, even with budget left.
    chain = "CFR_" + previous + "_U"
    xt("-t", "mangle", "-N", "RETAIN")
    xt("-t", "mangle", "-A", "RETAIN", "-j", chain)
    try:
        kill_child(home, "supervisor")
        fault = home / "fault"
        wait_until(
            lambda: (
                fault.exists()
                and fault.read_text() == "异常退出后仍有规则待清理，请点停止重试"
            )
        )
        wait_stopped()
        journal = read(home, "capture.json")
        assert (
            not journal["Ready"] and journal["Count"] == 1 and journal["ID"] == previous
        )
        assert (home / "enabled").exists() and not (home / "recoveries.json").exists()
        assert not (home / "recovering.json").exists() and not recoveries(home)
        assert hooks(d) == ["-I", "-D"]
        check_scope(home, guard)
    finally:
        xt("-t", "mangle", "-D", "RETAIN", "-j", chain)
        xt("-t", "mangle", "-X", "RETAIN")
    print(
        "PASS guardian leaves a blocked inverse operation for stop without starting a new generation"
    )


def setup_capture(d, runtime, v6):
    _, send, *_ = runtime
    wrap_xtables(d)
    send("import", nodes)
    scope = dict(
        network="apps",
        mode="include",
        enabled=True,
        allow=[app["package"]],
        deny=["test.concord.control"],
        dns="system",
    )
    if v6:
        scope["protect"] = True
    send("access", json.dumps(scope))
    send("preferences", '{"autoRestart":true}')


def test(d):
    with isolated(d) as (runtime, snapshot, v6, xt, _):
        run, send, _, _, home, _, _ = runtime
        initial = snapshot()
        setup_capture(d, runtime, v6)
        for timeout in (False, True):
            (d / "run/hooks").unlink(missing_ok=True)
            manual_failure(d, runtime, snapshot, initial, timeout=timeout)
        for scenario in (
            "restore",
            "retry",
            "control",
            "refresh",
            "guardians",
            "lease",
            "stop",
            "budget",
            "blocked",
        ):
            (d / "run/hooks").unlink()
            run("clear-history")
            assert run("start")["capture"]["count"] == 1
            try:
                assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
                previous = session_id(home)
                assert previous and hooks(d) == ["-I"]
                guard = (home / "protection.json").read_bytes() if v6 else None
                request(selected, True, None if guard else False, node=True, quiet=True)
                if scenario == "restore":
                    interrupted_restore(d, runtime, previous, guard)
                elif scenario == "retry":
                    retry_failure(d, runtime, previous, guard, initial, snapshot)
                elif scenario == "guardians":
                    double_loss(home, guard)
                elif scenario == "lease":
                    replaced_lease(home, guard)
                elif scenario == "stop":
                    parallel_stop(d, runtime, previous)
                elif scenario == "budget":
                    exhausted_budget(d, home, guard)
                elif scenario == "blocked":
                    blocked_teardown(d, home, previous, guard, xt)
                else:
                    assert scenario in ("control", "refresh")
                    cleanup_window(d, runtime, previous, guard, scenario == "refresh")
            finally:
                assert not run("stop")["enabled"]
                assert_released(home)
                assert snapshot() == initial
                for key in (
                    "recoveries.json",
                    "interrupted",
                    "protection.json",
                    "fault",
                ):
                    assert not (home / key).exists()
        print("PASS all isolated policies restored after explicit stop")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        # Use the fixed assertions for current ZIPs. test() retains the historical reproducer.
        from recovery_fixed_test import test as current_test
        current_test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/recovery_window_test.py")
