"""Candidate-side tests for A/B. Keep the alpha.4 reproducer unchanged.

All other fault scenarios call the original functions with the original limits
and independent kernel snapshots. No device, package or controller is patched.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from network_test import (
    core_pid,
    enter,
    exchange,
    isolated,
    other,
    request,
    selected,
    supervisor_pid,
)
from protection_test import blocked
from recovery_test import guardian_pid, kill_child, session_id, wait_until
from recovery_window_test import (
    assert_released,
    blocked_teardown,
    check_scope,
    cleanup_window,
    double_loss,
    exhausted_budget,
    gate,
    hooks,
    interrupted_restore,
    locked,
    manual_failure,
    parallel_stop,
    read,
    recoveries,
    replaced_lease,
    setup_capture,
    wait_at_hook,
)
from soak_test import processes


def listeners(home):
    # Check ownership, not just an open port or a nonempty control socket.
    pid = core_pid(home)
    sockets = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    for proto, state in (("tcp", "0A"), ("udp", "07")):
        rows = Path("/proc/net", proto).read_text().splitlines()[1:]
        ports = {
            int(fields[1].split(":")[1], 16)
            for fields in map(str.split, rows)
            if fields[3] == state and f"socket:[{fields[9]}]" in sockets
        }
        assert 17892 in ports and 11053 not in ports


def recovered(d, home, ids, guard, events, expected_hooks):
    wait_until(lambda: session_id(home) not in (None, *ids), seconds=20)
    wait_until(lambda: recoveries(home) == events)
    wait_until(lambda: not (home / "recovering.json").exists())
    assert not (home / "interrupted").exists() and not (home / "fault").exists()
    assert (home / "enabled").read_bytes() == b"1\n"
    assert len(read(home, "recoveries.json")) == len(events)
    assert hooks(d) == expected_hooks
    if guard is not None:
        assert (home / "protection.json").read_bytes() == guard
    request(selected, True, None if guard else False, node=True, quiet=True)
    request(other, False, False, quiet=True)


def partial_install_scope(home, guard):
    # System DNS has no interception. Protection must already block both ports.
    assert (home / "protection.json").read_bytes() == guard
    blocked(selected)
    blocked(selected, True)
    request(other, False, False, quiet=True)


def retry_install(d, runtime, previous, guard, initial, snapshot, scenario):
    run, _, _, mod, home, _, _ = runtime
    ids = {previous}
    pids = {core_pid(home)}
    intent = (home / "enabled").stat()
    lease = None
    previous_budget = []
    expected = ["-I", "-D"]
    started = time.monotonic()
    for count, delay in enumerate((1, 3, 10), 1):
        with gate(d, "-I", "reject"):
            if count == 1:
                kill_child(home, "core")
            _, ident = wait_at_hook(d, home)
            assert time.monotonic() - started >= delay
            assert ident not in ids
            ids.add(ident)
            pid = core_pid(home)
            assert pid not in pids
            pids.add(pid)
            assert (home / "enabled").read_bytes() == b"1\n"
            budget = read(home, "recoveries.json")
            assert len(budget) == count and budget[:-1] == previous_budget
            assert recoveries(home) == [False] * (count - 1)
            previous_budget = budget
            if lease is None:
                lease = read(home, "recovering.json")
            assert read(home, "recovering.json") == lease
            listeners(home)
            expected.append("-I")
            assert hooks(d) == expected
            if guard is not None:
                partial_install_scope(home, guard)
            started = time.monotonic()
        wait_until(lambda: recoveries(home) == [False] * count)
        wait_until(lambda: not locked(home / "control.lock"))
        assert (home / "enabled").read_bytes() == b"1\n"
        assert os.path.samestat(intent, (home / "enabled").stat())
        assert read(home, "recoveries.json") == budget
        for name in ("control.sock", "started", "capture.json", "protection.next"):
            assert not (home / name).exists()
        assert not locked(home / "supervisor.lock") and not locked(
            home / "network.lock"
        )
        assert hooks(d) == expected
        assert all(pid not in processes() for pid in pids)
        if guard is None:
            assert snapshot() == initial
        else:
            assert all("CFR_" not in table for table in snapshot())
        if count == 3:
            assert_released(home)
            assert (
                home / "fault"
            ).read_text() == "已暂停自动重启，请检查端口和配置后手动启动"
            check_scope(home, guard)
            print(
                "PASS A three rejected installations exhaust the budget without erasing intent"
            )
            return
        assert (
            home / "fault"
        ).read_text() == "自动重启失败，请检查端口、配置和应用范围"
        assert read(home, "recovering.json") == lease
        check_scope(home, guard)
        if scenario == "stop_retry":
            assert not run("stop")["enabled"]
            assert_released(home)
            assert not (home / "recoveries.json").exists()
            assert hooks(d) == expected and recoveries(home) == [False]
            print("PASS A explicit stop during the second backoff prevents revival")
            return
        if scenario == "disable_retry":
            disabled = d / mod.relative_to("/") / "disable"
            disabled.touch()
            try:
                wait_until(lambda: not (home / "recovering.json").exists())
                assert_released(home)
                assert read(home, "recoveries.json") == budget
                assert hooks(d) == expected and recoveries(home) == [False]
                assert (home / "enabled").exists()
                check_scope(home, guard)
                print("PASS A disabled module refuses further work on a live lease")
            finally:
                disabled.unlink()
            return
        if scenario == "retry":
            recovered(d, home, ids, guard, [False, True], [*expected, "-I"])
            assert core_pid(home) not in pids
            assert os.path.samestat(intent, (home / "enabled").stat())
            print(
                "PASS A rejected install, original intent, then new session on B after two charges"
            )
            return
        assert scenario == "persistent"


def refresh_under_load(d, runtime, previous, guard, *, foreground=None):
    run, _, _, mod, home, prefix, env = runtime
    guardian = guardian_pid(supervisor_pid(core_pid(home)))
    assert guardian > 1
    pending = home / "interrupted"

    def state():
        return {
            path.name: (path.stat().st_mtime_ns, path.read_bytes())
            for path in home.iterdir()
            if path.is_file() and not path.name.endswith(".lock")
        }

    with ThreadPoolExecutor(3) as pool:
        with gate(d, "-D", "proceed"):
            kill_child(home, "supervisor")
            assert wait_at_hook(d, home) == (guardian, previous)
            assert not pending.exists()
            before = state()
            if foreground is not None:
                foreground()
            queries = [pool.submit(run, "status")]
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
            # Release the private pipe after a fixed interval. Never wait
            # for a client to return in order to unblock the guardian.
            time.sleep(1)
            assert all(query.done() for query in queries)
            assert not pending.exists()
            assert state() == before
            assert not (home / "recoveries.json").exists()
            assert not (home / "recovering.json").exists()
            assert (home / "enabled").exists() and hooks(d) == ["-I", "-D"]
            assert wait_at_hook(d, home) == (guardian, previous)
        for query in queries:
            answer = query.result(timeout=12)
            status = json.loads(answer) if isinstance(answer, bytes) else answer
            assert status["enabled"] and not status["running"]
            if guard is not None:
                assert status["protection"]["blocked"]
    recovered(d, home, {previous}, guard, [True], ["-I", "-D", "-I"])
    print(
        "PASS B three observational reads during rollback, one restart on B as in the control"
    )
    return queries[0].result()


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
            "persistent",
            "stop_retry",
            "disable_retry",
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
                elif scenario in ("retry", "persistent", "stop_retry", "disable_retry"):
                    retry_install(
                        d, runtime, previous, guard, initial, snapshot, scenario
                    )
                elif scenario == "refresh":
                    refresh_under_load(d, runtime, previous, guard)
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
                    assert scenario == "control"
                    cleanup_window(d, runtime, previous, guard, False)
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
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/recovery_fixed_test.py")
