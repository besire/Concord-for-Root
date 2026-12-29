"""Track each failed supervisor through both live guardian backoffs."""

from pathlib import Path
import sys
import tempfile
import time

from network_test import core_pid, enter, isolated, supervisor_pid
from recovery_fixed_test import recovered
from recovery_test import guardian_pid, kill_child, session_id, wait_until
from recovery_window_test import (
    assert_released,
    gate,
    locked,
    recoveries,
    setup_capture,
    wait_at_hook,
)
from soak_test import processes


def check(d):
    with isolated(d) as (runtime, snapshot, v6, _, _):
        run, send, _, _, home, _, _ = runtime
        initial = snapshot()
        setup_capture(d, runtime, v6)
        assert run("start")["capture"]["count"] == 1
        try:
            assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
            guard = (home / "protection.json").read_bytes() if v6 else None
            guardian = guardian_pid(supervisor_pid(core_pid(home)))
            assert guardian > 1
            ids = {session_id(home)}
            failed = set()
            for attempt, delay in enumerate((3, 10), 1):
                with gate(d, "-I", "reject"):
                    if attempt == 1:
                        kill_child(home, "core")
                    _, session = wait_at_hook(d, home)
                    assert session not in ids
                    ids.add(session)
                    child = supervisor_pid(core_pid(home))
                    assert (
                        int(processes()[child][3]) == guardian and child not in failed
                    )
                    failed.add(child)
                wait_until(lambda: recoveries(home) == [False] * attempt)
                wait_until(lambda: not locked(home / "control.lock"))
                assert not locked(home / "supervisor.lock")
                # Observe while the original guardian still owns its lease.
                # PID 1 must not hide a zombie by adopting it after that exit.
                for pause in (0.1, delay / 2):
                    time.sleep(pause)
                    table = processes()
                    assert table[guardian][2] != "Z"
                    assert (home / "recovering.json").exists()
                    assert recoveries(home) == [False] * attempt
                    for pid in failed:
                        assert pid not in table, (pid, table[pid][1:4], guardian, delay)
                    assert not any(
                        row[1:4] == ["(ctl)", "Z", str(guardian)]
                        for row in table.values()
                    )
                print(
                    f"PASS guardian alive and failed supervisors reaped during {delay}s backoff"
                )
            recovered(
                d,
                home,
                ids,
                guard,
                [False, False, True],
                ["-I", "-D", "-I", "-I", "-I"],
            )
            assert supervisor_pid(core_pid(home)) not in failed
        finally:
            assert not run("stop")["enabled"]
            assert_released(home)
            assert snapshot() == initial
        print("PASS third generation on B and exact cleanup after explicit stop")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        check(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/recovery_reap_test.py")
