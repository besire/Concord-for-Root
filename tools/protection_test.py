"""Fail-closed tests in the disposable Android ARM64 network fixture."""

import json
import os
from pathlib import Path
import socket
import sys
import tempfile

from network_test import (
    app,
    direct_nodes,
    core_pid,
    enter,
    execute,
    isolated,
    nodes,
    other,
    request,
    request6,
    selected,
)
from recovery_test import kill_child, wait_until, session_id


def blocked(uid, v6=False, ports=(32001, 53)):
    family, target = (
        (socket.AF_INET6, "2001:db8:20::2") if v6 else (socket.AF_INET, "198.18.0.2")
    )
    for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        for port in ports:
            os.seteuid(uid)
            try:
                probe = socket.socket(family, kind)
            finally:
                os.seteuid(0)
            with probe:
                probe.settimeout(0.4)
                try:
                    probe.connect((target, port))
                    probe.sendall(b"blocked")
                except (PermissionError, TimeoutError):
                    continue
                raise AssertionError(
                    ("unexpected successful egress", uid, kind, target, port)
                )


def test(d):
    with isolated(d) as (runtime, snapshot, v6, xt, xt6):
        run, send, _, mod, home, prefix, env = runtime
        before = snapshot()
        plan = dict(
            network="apps",
            mode="include",
            enabled=True,
            allow=[app["package"]],
            deny=[],
            dns=app["dns"],
            protect=True,
        )

        def access(update=None, fail=False):
            return send("access", json.dumps({**plan, **(update or {})}), fail=fail)

        send("import", direct_nodes)
        for bad in [
            {"network": "loopback"},
            {"enabled": False},
            {"mode": "exclude"},
            {"allow": []},
            {"filter": {"skipQuic": True}},
            {"filter": {"cidrs": "198.18.0.0/16"}},
        ]:
            access(bad, fail=True)
        access()
        assert snapshot() == before
        if not v6:
            result = run("start", fail=True)
            assert "IPv6" in result["error"]
            assert not (home / "protection.next").exists() and snapshot() == before
            assert "protection" not in run("status")
            access({"protect": False, "dns": "system"})
            assert run("start")["capture"]["count"] == 1
            access(fail=True)
            request(selected, True, False)
            assert not run("stop")["running"] and snapshot() == before
            print(
                "PASS missing IPv6 protection support fails atomically, unprotected IPv4 still available"
            )
            return
        result = run("start")
        assert result["protection"] == dict(count=1, blocked=False)
        original = core_pid(home)
        request(selected, True, True)
        request(selected, True, None, "198.18.23.2")
        blocked(selected, True, ports=(32001,))
        request(other, False, True)
        request6(other, False)
        request6(selected, False, "fd00:20::2")
        print("PASS IPv4 forwarded, unhandled IPv6 blocked, control and LAN preserved")
        guard = home / "protection.json"
        old = json.loads(guard.read_bytes())["ID"]
        hooks = ("OUTPUT", "PREROUTING", "INPUT")
        for chain in hooks:
            xt("-t", "mangle", "-I", chain, "-j", "OTHER_MODULE")
        assert not run("inspect")["protection"]["blocked"]
        assert json.loads(guard.read_bytes())["ID"] == old
        for chain in hooks:
            xt("-t", "mangle", "-D", chain, "-j", "OTHER_MODULE")
        xt6("-t", "mangle", "-A", "OTHER_V6", "-j", "ACCEPT")
        xt6("-t", "mangle", "-I", "POSTROUTING", "-j", "OTHER_V6")
        request6(selected, False)
        assert not run("inspect")["protection"]["blocked"]
        blocked(selected, True, ports=(32001,))
        xt6("-t", "mangle", "-D", "POSTROUTING", "-j", "OTHER_V6")
        xt6("-t", "mangle", "-D", "OTHER_V6", "-j", "ACCEPT")
        old = json.loads(guard.read_bytes())["ID"]
        print("PASS self-check puts protection before a foreign ACCEPT chain")
        xt6(
            "-t",
            "mangle",
            "-D",
            "POSTROUTING",
            "-j",
            f"CFB_{old}_U",
        )
        request6(selected, False)
        assert not run("inspect")["protection"]["blocked"]
        assert json.loads(guard.read_bytes())["ID"] != old
        blocked(selected, True, ports=(32001,))
        assert all(f"CFB_{old}_" not in table for table in snapshot())
        print("PASS self-check reconciles missing guard hook on both families")

        access({"allow": [app["package"], "test.concord.control"]})
        request(other, True, True)
        blocked(other, True, ports=(32001,))
        package_manager = d / "system/bin/cmd"
        saved = package_manager.read_bytes()
        session = json.loads((home / "capture.json").read_bytes())["ID"]
        package_manager.write_bytes(
            saved.replace(app["package"].encode(), b"test.concord.reassigned")
        )
        try:
            checked = run("inspect")
            assert checked["capture"]["missing"] == [app["package"]]
            assert checked["protection"] == dict(count=1, blocked=False)
            request(selected, False, True)
            request6(selected, False)
            request(other, True, True)
            blocked(other, True, ports=(32001,))
            package_manager.write_bytes(saved.replace(b"uid:10100", b"uid:19999"))
            assert run("inspect")["protection"] == dict(count=2, blocked=False)
            request(19999, True, True)
            request(selected, False, True)
            assert json.loads((home / "capture.json").read_bytes())["ID"] == session
        finally:
            package_manager.write_bytes(saved)
        assert run("inspect")["protection"] == dict(count=2, blocked=False)
        request(selected, True, True)
        request(other, True, True)
        print("PASS recycled UID released without losing protection of other apps")
        access({"allow": ["test.concord.control"]})
        blocked(other, True, ports=(32001,))
        request(selected, False, True)
        request6(selected, False)
        access({"ipv6": True})
        request6(selected, True)
        request(selected, True, True)
        request(other, False, True)
        assert core_pid(home) == original
        print("PASS hot list changes and dual stack with one supervisor")

        access({"dns": ""})
        blocked(selected, ports=(53,))
        request(other, False, False)
        access()
        run("reload")
        # Keep the priority occupied so the route watcher cannot repair the loss
        # before inspect and the egress checks.
        busy = ("pref", "9000", "lookup", "main")
        execute("ip", "-4", "rule", "add", *busy)
        execute("ip", "-4", "rule", "del", "pref", "9000", "lookup", "17892")
        blocked(selected, ports=(32001,))
        run("inspect", fail=True)
        blocked(selected)
        blocked(selected, True)
        request(other, False, False)
        assert run("status")["protection"]["blocked"]
        execute("ip", "-4", "rule", "del", *busy)
        assert not run("restore")["protection"]["blocked"]
        request(selected, True, True)
        print(
            "PASS absent route and failed validation do not dismantle the independent block"
        )

        access({"protect": False})
        assert "protection" not in run("status")
        request6(selected, False)
        access()
        assert run("pause")["paused"] and snapshot() == before
        request(selected, False, False)
        assert run("resume")["protection"]["count"] == 1
        assert run("restart")["protection"]["count"] == 1
        assert core_pid(home) != original
        print("PASS explicit disable, pause, resume and restart")

        for name in ("disable", "remove"):
            marker = d / mod.relative_to("/") / name
            marker.touch()
            wait_until(lambda: not (home / "control.sock").exists())
            state = run("status")
            assert state["enabled"] and not state["running"]
            assert "capture" not in state and "protection" not in state
            assert snapshot() == before
            marker.unlink()
            assert not run("status")["running"]
            assert run("start")["protection"]["count"] == 1
        print("PASS live disable and removal release all rules and retain boot intent")

        send("import", nodes)
        send("choose", json.dumps(dict(group="PROXY", name="B")))
        for target in ("core", "supervisor"):
            request(selected, True, True, node=True)
            kill_child(home, target)
            wait_until(lambda: not (home / "capture.json").exists())
            blocked(selected)
            blocked(selected, True)
            request(other, False, False)
            assert run("status")["protection"] == dict(count=1, blocked=True)
            access({"protect": False}, fail=True)
            assert not run("start")["protection"]["blocked"]
            print("PASS", target, "loss stays blocked, explicit start restores")

        send("preferences", '{"autoRestart":true}')
        previous = session_id(home)
        kill_child(home, "supervisor")
        wait_until(lambda: (home / "recovering.json").exists())
        blocked(selected)
        request(other, False, False)
        wait_until(lambda: session_id(home) not in (None, previous), 20)
        request(selected, True, True, node=True)
        assert "protection" not in run("stop")
        assert snapshot() == before
        print(
            "PASS blocked during automatic recovery, original node restored and explicit stop releases"
        )

        send("preferences", '{"autoRestart":false}')
        assert run("start")["protection"]["count"] == 1
        kill_child(home, "supervisor")
        wait_until(lambda: not (home / "capture.json").exists())
        blocked(selected)
        assert not run("stop")["running"] and snapshot() == before
        request(selected, False, False)
        print("PASS direct stop from an interrupted protected session")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/protection_test.py")
