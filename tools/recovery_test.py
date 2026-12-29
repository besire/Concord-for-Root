"""Process loss and bounded recovery against a pinned ARM64 module, without a WebUI."""

import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import time

from network_test import (
    app,
    direct_nodes,
    core_pid,
    enter,
    isolated,
    nodes,
    other,
    request,
    selected,
    supervisor_pid,
)


def wait_until(predicate, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError(f"not observed within {seconds}s: {predicate}")


def guardian_pid(parent):
    assert os.getpid() == 1 and parent > 1
    for path in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = path.read_text().split()
            if int(fields[3]) != parent or fields[1] != "(ctl)":
                continue
            args = (path.parent / "cmdline").read_bytes().split(b"\0")
            if b"guardian" in args:
                return int(fields[0])
        except FileNotFoundError:
            continue
    return 0


def kill_child(home, what):
    assert os.getpid() == 1
    core = core_pid(home)
    parent = supervisor_pid(core)
    pid = {"core": core, "supervisor": parent, "guardian": guardian_pid(parent)}[what]
    assert pid > 1
    os.kill(pid, signal.SIGKILL)
    return pid


def session_id(home):
    try:
        state = json.loads((home / "capture.json").read_bytes())
    except FileNotFoundError:
        return None
    return state["ID"] if state["Ready"] else None


def require_private_port(home):
    with socket.create_connection(("127.0.0.1", 17891), 2) as conn:
        conn.sendall(bytes([5, 1, 0]))
        assert conn.recv(2, socket.MSG_WAITALL) == bytes([5, 255])
    with socket.create_connection(("127.0.0.1", 17891), 2) as conn:
        conn.sendall(b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        assert b" 407 " in conn.recv(256)
    pwd = (home / "mixed.secret").read_bytes()
    assert len(pwd) == 64 and pwd != (home / "secret").read_bytes()
    assert (home / "mixed.secret").stat().st_mode & 0o777 == 0o600
    return pwd


def test(d):
    with isolated(d) as (runtime, snapshot, *_):
        run, send, _, mod, home, _, _ = runtime
        start = snapshot()
        plan = dict(
            network="apps",
            enabled=True,
            mode="include",
            allow=[app["package"]],
            deny=[],
            dns=app["dns"],
        )
        assert send("import", direct_nodes)["configured"]
        send("access", json.dumps(plan))
        pref = json.dumps(dict(privateProxy=True, autoRestart=True, resume=False))
        assert send("preferences", pref)["settings"]["privateProxy"]
        send("access", json.dumps({**plan, "network": "loopback"}), fail=True)
        state = run("start")
        assert state["running"] and state["capture"]["count"] == 1
        send("preferences", '{"privateProxy":false}', fail=True)
        request(selected, True, True)
        request(other, False, True)
        secret = require_private_port(home)
        assert run("probe")["running"]
        send("import", nodes)
        send("choose", json.dumps({"group": "PROXY", "name": "B"}))
        assert require_private_port(home) == secret
        request(selected, True, True, node=True)
        assert secret not in json.dumps(run("status")).encode()
        print(
            "PASS authenticated mixed port, no anonymous SOCKS/HTTP, self-check, scope and reload"
        )

        old_core = core_pid(home)
        parent = supervisor_pid(old_core)
        old = kill_child(home, "guardian")
        wait_until(lambda: guardian_pid(parent) not in (0, old))
        assert core_pid(home) == old_core
        request(selected, True, True, node=True)
        print("PASS one guardian loss is re-armed without a core restart")

        for loss in ["supervisor", "core", "supervisor"]:
            previous = session_id(home)
            assert previous
            then = time.monotonic()
            kill_child(home, loss)
            request(other, False, None, quiet=True)
            try:
                wait_until(lambda: session_id(home) not in (None, previous), seconds=30)
            except AssertionError:
                print(
                    "Interrupted recovery", sorted(path.name for path in home.iterdir())
                )
                for key in [
                    "fault",
                    "events.json",
                    "recoveries.json",
                    "recovering.json",
                ]:
                    if (home / key).exists():
                        print(key, (home / key).read_text())
                raise
            # Observe traffic before any controller request.
            request(selected, True, True, node=True)
            request(other, False, True, quiet=True)
            assert require_private_port(home) == secret
            print(
                "PASS unattended restart",
                loss,
                "elapsed_ms",
                round(1000 * (time.monotonic() - then)),
            )
        kill_child(home, "core")
        wait_until(
            lambda: (
                (home / "fault").exists()
                and "暂停自动重启" in (home / "fault").read_text()
            )
        )
        assert not (home / "recovering.json").exists() and snapshot() == start
        request(selected, False, False)
        results = [
            ev["ok"] for ev in run("history")["events"] if ev["action"] == "recover"
        ]
        assert results == [True] * 3, results
        assert not run("stop")["enabled"]
        print(
            "PASS fourth crash stops automatic retries, restores direct and records the three recoveries"
        )

        assert run("start")["running"]
        kill_child(home, "supervisor")
        wait_until(lambda: (home / "recovering.json").exists())
        assert not run("stop")["enabled"]
        time.sleep(1.6)
        assert not (home / "control.sock").exists() and snapshot() == start
        assert not run("status")["running"]
        print("PASS stop cancels a delayed restart")

        assert run("start")["running"]
        assert run("pause")["paused"]
        kill_child(home, "core")
        wait_until(
            lambda: (home / "fault").exists() and not (home / "control.sock").exists()
        )
        time.sleep(1.6)
        assert snapshot() == start and not (home / "recovering.json").exists()
        assert not run("stop")["running"]
        print("PASS a paused session is not silently reattached")

        assert run("start")["running"]
        marker = d / mod.relative_to("/") / "disable"
        kill_child(home, "core")
        wait_until(lambda: (home / "recovering.json").exists())
        marker.touch()
        wait_until(lambda: not (home / "recovering.json").exists())
        assert not run("status")["running"]
        run("start", fail=True)
        assert not run("stop")["enabled"]
        marker.unlink()
        assert snapshot() == start
        print("PASS a module disable marker prevents stale delayed work")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/recovery_test.py")
