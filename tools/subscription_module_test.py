"""Start from empty storage and exercise only the current Android ZIP."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
from threading import Event
from types import SimpleNamespace

from module_contract_test import check_package, installer, script
from network_test import (
    app,
    core_pid,
    enter,
    isolated,
    nodes,
    other,
    request,
    request6,
    selected,
    without_extensions,
)
from recovery_test import require_private_port
from subscription_cli_test import Subscription, endpoint
from subscription_links_test import samples, PASSWORD, UUID
from subscription_race_test import STALE


def test(d):
    with (
        isolated(d) as (runtime, snapshot, v6, *_),
        endpoint(SimpleNamespace(root=d)) as (server, url),
    ):
        run, send, _, _, home, _, env = runtime
        env["SSL_CERT_FILE"] = "/ca.pem"
        initial = snapshot()
        check_package(d, runtime)
        installer(d, runtime)
        assert script(runtime, "service.sh") is None
        fresh = run("status")
        assert not any(fresh[key] for key in ("configured", "enabled", "running"))
        assert fresh["access"].get("ipv6", False) == v6
        ip6 = d / "system/bin/ip6tables"
        hidden = ip6.rename(ip6.with_suffix(".off"))
        assert not run("status")["access"].get("ipv6")
        hidden.rename(ip6)
        link = json.dumps({"link": url + "/first", "name": "First"})
        server.profile = b"socks5://host:1080#OK\nss://broken"
        assert "第 2 行" in send("add", link, fail=True)["error"]
        assert not run("status")["configured"] and snapshot() == initial
        assert not (home / "active.yaml").exists()
        assert not list((home / "inbox").iterdir())
        server.profile = b64encode(nodes.encode())
        added = send("add", link)
        assert added["configured"] and not added["running"] and not added["enabled"]
        assert len(added["profiles"]) == 1 and added["profiles"][0]["nodes"] == 2
        assert snapshot() == initial
        target = next(a for a in run("apps")["apps"] if a["uid"] == selected)
        assert target["package"] == app["package"]
        print(
            "PASS fresh boot off, failed import leaves no profile, successful retry stays off"
        )
        # Only B has a working upstream. Never choose again between first
        # launch and the first application requests.
        view = run("groups")
        assert view["groups"]["PROXY"]["now"] == "A"
        choice = json.dumps(
            {"group": "PROXY", "name": "B", "revision": view["revision"]}
        )
        planned = send("choose", choice)
        assert planned["planned"] == {"name": "B"}
        assert not planned["enabled"] and not planned["running"]
        assert not (home / "control.sock").exists() and snapshot() == initial
        assert "变化" in send("choose", choice, fail=True)["error"]
        server.profile = nodes.replace("name: B,", "name: C,").encode()
        changed = send("sync", json.dumps({"id": added["active"]}))
        assert changed["selectionChanges"] == [{"group": "PROXY", "previous": "B", "now": "A"}]
        assert changed["planned"] == {"name": "A"} and snapshot() == initial
        run("rollback")
        server.profile = nodes.encode()
        with without_extensions(d, "addrtype", "CT"):
            try:
                default = run("start")
                capture = {"users": [0], "excluded": 0, "dns": ""}
                if v6:
                    capture["ipv6"] = True
                    request6(selected, True, node=True)
                assert default["running"] and default["capture"] == capture
                assert (
                    not default["access"]["enabled"]
                    and run("status")["access"]["network"] == "apps"
                )
                assert default["outbound"] == "B" and "planned" not in default
                request(selected, True, False, node=True)
                request(other, True, False, node=True)
            finally:
                run("stop")
        assert snapshot() == initial
        print(
            "PASS stopped selection survives a rejected update, first TCP and UDP use B, system DNS untouched without addrtype or CT"
        )
        send(
            "access",
            json.dumps(
                dict(
                    network="apps",
                    enabled=True,
                    mode="include",
                    allow=[target["package"]],
                    deny=[],
                    dns=app["dns"],
                )
            ),
        )
        send("preferences", '{"privateProxy":true}')
        assert run("start")["running"]
        try:
            secret = require_private_port(home)
            pid = core_pid(home)
            assert run("status")["outbound"] == "B"
            request(selected, True, True, node=True)
            request(other, False, True)
            current = json.dumps({"id": added["active"]})
            server.profile = b"proxies: []"
            assert "error" in send("sync", current, fail=True)
            assert run("status")["outbound"] == "B" and core_pid(home) == pid
            request(selected, True, True, node=True)
            server.profile = nodes.encode()
            assert send("sync", current)["outbound"] == "B"
            assert run("groups")["order"] == ["PROXY", "GLOBAL"]
            assert core_pid(home) == pid and snapshot() != initial
            print(
                "PASS fresh app selection, selected TCP/UDP and DNS survive a failed and a good update"
            )
            server.requests.clear()
            server.profile = b64encode("\n".join(samples()).encode())
            state = send(
                "add", json.dumps({"link": url + "/hop/1", "viaCurrent": True})
            )
            assert state["running"] and state["profiles"][-1]["viaCurrent"]
            assert len(state["group"]["all"]) == len(samples())
            assert core_pid(home) == pid and require_private_port(home) == secret
            assert [p for p, _ in server.requests] == ["/hop/1", "/hop/0"]
            assert (home / "profiles.json").stat().st_mode & 0o777 == 0o600
            for field in (PASSWORD, UUID, secret.decode(), url):
                assert field not in json.dumps(state)
            print(
                "PASS ARM64 authenticated SOCKS subscription and Base64 conversion through the real ZIP"
            )
            entered, release = Event(), Event()

            class Slow(Subscription):
                def do_GET(self):
                    entered.set()
                    assert release.wait(12)
                    super().do_GET()

            server.RequestHandlerClass = Slow
            original = (home / "active.yaml").read_bytes()
            index = (home / "profiles.json").read_bytes()
            with ThreadPoolExecutor(max_workers=1) as pool:
                job = pool.submit(
                    send, "sync", json.dumps({"id": state["active"]}), True
                )
                try:
                    assert entered.wait(5)
                    assert run("status")["running"]
                    paused = run("pause")
                    assert (
                        paused["paused"]
                        and paused["running"]
                        and "capture" not in paused
                    )
                    assert not job.done() and snapshot() == initial
                finally:
                    release.set()
                assert job.result(timeout=8) == {"error": STALE}
            assert not (home / "download.pending").exists()
            assert (home / "active.yaml").read_bytes() == original
            assert (home / "profiles.json").read_bytes() == index
            assert run("resume")["capture"]["count"] == 1
            print(
                "PASS ARM64 pause released all capture rules before the download finished"
            )
        finally:
            stopped = run("stop")
            assert not stopped["enabled"] and not stopped["running"]
        assert snapshot() == initial
        assert not list((home / "inbox").iterdir())
        assert script(runtime, "service.sh") is None
        assert (
            run("status")["active"] == state["active"] and not run("status")["running"]
        )
        request(selected, False, False)
        assert script(runtime, "uninstall.sh") == {"removed": True}
        assert not home.exists() and snapshot() == initial
        print(
            "PASS stop survives boot, no rules left and uninstall removes the private directory"
        )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/subscription_module_test.py")
