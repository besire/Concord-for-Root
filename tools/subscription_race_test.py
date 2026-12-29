"""Hold a real loopback HTTPS response open while issuing other CLI commands."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from threading import Event
from time import monotonic
from unittest.mock import patch
import os
import signal
import time

from ctl_fixture import LOOPBACK, controller, core_pid, file_snapshot, offline
from smoke import nodes
from subscription_cli_test import CONNECT_FAILED, Subscription, endpoint, trust

STALE = "状态已变化，本次更新已取消"


@contextmanager
def stalled(ctl, server, action, data, error=STALE):
    entered, release = Event(), Event()

    class Slow(Subscription):
        def do_GET(self):
            entered.set()
            assert release.wait(12)
            super().do_GET()

    with ThreadPoolExecutor(max_workers=1) as workers:
        server.RequestHandlerClass = Slow
        job = workers.submit(ctl, action, data, error=error)
        try:
            assert entered.wait(4), action
            assert (ctl.home / "download.pending").is_file()
            yield
        finally:
            server.RequestHandlerClass = Subscription
            release.set()
        job.result(timeout=6)
    assert not (ctl.home / "download.pending").exists()


def snapshot(ctl):
    return [file_snapshot(ctl.home / n) for n in ("active.yaml", "profiles.json")]


def check(ctl, server, url):
    trust(ctl)
    ctl("access", LOOPBACK)
    other = ctl("sample")["active"]
    active = ctl("fetch", url + "/a")["active"]
    ctl("start")
    req = {"id": active}
    initial = core_pid(ctl.home)
    server.profile = nodes.replace("name: A", "name: C").encode()
    with stalled(ctl, server, "sync", req, None):
        assert ctl("status", timeout=1)["running"]
        assert ctl("groups", timeout=1)["groups"]["PROXY"]["now"] == "A"
    assert ctl("status")["group"]["all"] == ["C", "B"]
    assert core_pid(ctl.home) == initial
    print("PASS status and group reads during download, then hot apply")

    with stalled(ctl, server, "sync", req):
        t = monotonic()
        assert not ctl("stop", timeout=2)["running"]
        elapsed = monotonic() - t
        assert elapsed < 1, elapsed
        stopped = snapshot(ctl)
    assert snapshot(ctl) == stopped
    s = ctl("status")
    assert not s["running"] and not s["enabled"]
    print(f"PASS stop in {elapsed:.3f}s before releasing HTTPS, no stale commit")

    ctl("start")
    server.profile = nodes.encode()
    with stalled(ctl, server, "sync", req):
        q = ctl("rules", {})
        rule = {"type": "DOMAIN", "value": "demo.test", "target": "DIRECT"}
        ctl("override", dict(id=active, revision=q["revision"], custom=[rule]))
        ctl("activate", {"id": other})
        ctl("activate", req)
        saved = snapshot(ctl)
    assert (
        snapshot(ctl) == saved and ctl("rules", {})["custom"][0]["value"] == "demo.test"
    )
    with stalled(ctl, server, "sync", req):
        ctl("activate", {"id": other})
        ctl("activate", req)
        saved = snapshot(ctl)
    assert snapshot(ctl) == saved
    print("PASS A to B to A invalidates delayed sync, preserving overrides")

    with stalled(ctl, server, "sync", req):
        server.RequestHandlerClass = Subscription
        server.profile = nodes.replace("name: A", "name: Latest").encode()
        assert ctl("sync", req)["outbound"] == "Latest"
        saved = snapshot(ctl)
        history = ctl("history")
        server.profile = nodes.encode()
    assert snapshot(ctl) == saved and ctl("history") == history
    assert ctl("status")["outbound"] == "Latest"
    print("PASS a newer sync wins even when the original response arrives last")

    with stalled(ctl, server, "add", {"link": url + "/new"}):
        ctl("choose", {"group": "PROXY", "name": "B"})
        saved = snapshot(ctl)
    assert snapshot(ctl) == saved and ctl("status")["outbound"] == "B"
    server.profile = nodes.replace("name: B", "name: E").encode()
    result = ctl("sync", req)
    assert result["outbound"] == "A"
    assert result["selectionChanges"] == [{"group": "PROXY", "previous": "B", "now": "A"}]
    ctl("stop")
    ctl("rollback")
    ctl("choose", {"group": "PROXY", "name": "B", "revision": ctl("groups")["revision"]})
    stopped = ctl("sync", req)
    assert stopped["planned"] == {"name": "A"}
    assert stopped["selectionChanges"] == result["selectionChanges"]
    assert ctl("groups")["groups"]["PROXY"]["now"] == "A"
    assert ctl("start")["outbound"] == "A"
    ctl("stop")
    ctl("rollback")
    saved = snapshot(ctl)
    print("PASS removed selection falls back live, while stopped and on the next start")

    with stalled(ctl, server, "sync", req):
        revision = ctl("groups")["revision"]
        choose = {"group": "PROXY", "name": "Latest", "revision": revision}
        result = ctl("choose", choose, timeout=2)
        assert result["planned"] == {"name": "Latest"} and not result["running"]
    assert snapshot(ctl) == saved
    assert ctl("status")["planned"] == {"name": "Latest"}
    choose.update(name="B", revision=ctl("groups")["revision"])
    assert ctl("choose", choose)["planned"] == {"name": "B"}
    print(
        "PASS choosing while stopped cancels a pending subscription without starting a service"
    )

    ctl("preferences", {"autoRestart": True})
    server.profile = nodes.encode()
    ctl("start")
    original = core_pid(ctl.home)
    with stalled(ctl, server, "edit", dict(req, name="替换", link=url + "/late")):
        os.kill(original, signal.SIGKILL)
        until = monotonic() + 7
        while monotonic() < until:
            s = ctl("status", timeout=2)
            if (
                s.get("running")
                and s.get("outbound") == "B"
                and core_pid(ctl.home) != original
            ):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("recovery blocked by HTTPS")
    assert snapshot(ctl) == saved and ctl("status")["outbound"] == "B"
    print("PASS independent recovery completes before pending edit returns")
    marker = ctl.home / "download.pending"
    marker.mkdir()
    assert not ctl("stop")["running"]
    marker.rmdir()
    print("PASS damaged pending marker cannot block teardown")
    with stalled(ctl, server, "fetch", url + "/late"):
        assert ctl("uninstall")["removed"]
    assert not ctl.home.exists()
    print("PASS uninstall removes data, late result does not recreate it")


def planned(ctl, server, url):
    trust(ctl)
    ctl("access", LOOPBACK)
    server.profile = nodes.encode()
    first = ctl("fetch", url + "/first")["active"]
    before = (ctl.home / "active.yaml").read_bytes()
    view = ctl("groups")
    old = dict(group="PROXY", name="B", revision=view["revision"])
    second = ctl("fetch", url + "/second")["active"]
    assert first != second and (ctl.home / "active.yaml").read_bytes() == before
    ctl("choose", old, error="配置、选择或服务状态已变化，请刷新后重试")
    assert not (ctl.home / "runtime/selected.bin").exists()
    view = ctl("groups")
    assert view["groups"]["PROXY"]["now"] == "A"
    ctl("choose", dict(old, name="A", revision=view["revision"]))
    server.profile = (
        nodes + "proxy-groups: [{name: PROXY, type: select, proxies: [B, A]}]\n"
    ).encode()
    result = ctl("sync", {"id": second})
    assert not result["running"] and result["planned"] == {"name": "A"}
    assert ctl("groups")["groups"]["PROXY"]["all"] == ["B", "A"]
    assert ctl("start")["outbound"] == "A"
    print(
        "PASS same YAML, different subscriptions reject late taps, explicit default survives reorder and first start"
    )


def via(ctl, server, url):
    trust(ctl)
    ctl("access", LOOPBACK)
    req = {"link": url + "/hop/1", "viaCurrent": True}
    ctl("add", req, error="请先启动服务再经当前配置更新")
    assert not server.requests
    ctl("sample")
    ctl("start")
    status = ctl("add", req)
    key = status["active"]
    assert status["profiles"][-1]["viaCurrent"]
    assert [row[0] for row in server.requests] == ["/hop/1", "/hop/0"]
    ctl("stop")
    ctl("sync", {"id": key}, error="请先启动服务再经当前配置更新")
    assert len(server.requests) == 2
    ctl("start")
    # Make the live service refuse the loopback destination. A direct retry
    # would succeed and leave a request in the local HTTPS fixture.
    q = ctl("rules", {})
    rule = {"type": "IP-CIDR", "value": "127.0.0.0/8", "target": "REJECT"}
    ctl("override", dict(id=key, revision=q["revision"], custom=[rule]))
    saved = snapshot(ctl)
    ctl("sync", {"id": key}, error=CONNECT_FAILED)
    assert snapshot(ctl) == saved and len(server.requests) == 2
    ctl("edit", {"id": key, "name": "直连更新", "viaCurrent": False})
    ctl("sync", {"id": key})
    assert len(server.requests) == 4
    print("PASS per-subscription routing, redirects and no silent direct retry")


def main():
    for case in (planned, check, via):
        with (
            patch("subscription_cli_test.HTTPServer", ThreadingHTTPServer),
            controller() as ctl,
            endpoint(ctl) as (server, url),
        ):
            case(ctl, server, url)


if __name__ == "__main__":
    offline(main)
