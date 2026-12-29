"""Pin the ctl/core wire contract using private Unix and HTTP sockets.

The PID reported by control.sock really owns both listeners except in the
negative ownership test. Real Concord readback is covered by smoke/settings.
"""

import json
import os
import socket
import subprocess
import sys
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import BaseRequestHandler, UnixStreamServer
from threading import Thread
from urllib.parse import quote

from ctl_fixture import LOOPBACK, controller, encode, file_snapshot, offline
from smoke import nodes


class Control(BaseRequestHandler):
    def handle(self):
        command = self.request.recv(1)
        self.server.commands.append(command)
        self.request.sendall(str(os.getpid()).encode())


class API(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_call(self):
        server = self.server
        authorized = self.headers.get("Authorization") == "Bearer " + server.secret
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        path = self.path.split("?", 1)[0]
        server.calls.append((self.command, self.path, authorized))
        if self.command == "DELETE":
            server.deletes.append((self.client_address, len(server.commands)))
        code, result = server.routes.get((self.command, path), (404, {}))
        if callable(result):
            code, result = result(json.loads(body) if body else None)
        raw = encode(result)
        self.send_response(code)
        if code == 302:
            self.send_header("Location", "/unexpected")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_PATCH = do_PUT = do_DELETE = handle_call


@contextmanager
def serve(server):
    worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    worker.start()
    try:
        yield
    finally:
        server.shutdown()
        worker.join(timeout=2)
        assert not worker.is_alive()


@contextmanager
def simulated(ctl):
    ctl("access", LOOPBACK)
    ctl("import", nodes)
    path = ctl.home / "control.sock"
    with (
        UnixStreamServer(str(path), Control) as control,
        HTTPServer(("127.0.0.1", 19091), API) as api,
    ):
        api.secret = (ctl.home / "secret").read_text()
        control.commands, api.calls, api.routes = [], [], {}
        api.commands, api.deletes = control.commands, []
        try:
            with serve(control), serve(api):
                yield api
            assert control.commands and set(control.commands) == {b"?"}
            assert all(authorized for _, _, authorized in api.calls)
        finally:
            path.unlink(missing_ok=True)


def wrong_owner(ctl, api):
    # Even a responsive supervisor and a listening API are insufficient when
    # another process owns mixed. The HTTP fixture must not see a single request.
    child = """
import socket,sys
s = socket.socket()
s.bind(("127.0.0.1",17891))
s.listen()
print("ready",flush=True)
sys.stdin.read()
"""
    with subprocess.Popen(
        [sys.executable, "-c", child], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as other:
        try:
            assert other.stdout.readline() == b"ready\n"
            state = ctl("status")
            assert state["supervised"] and not state["running"]
            ctl("connections", error="回环端口归属校验失败")
            assert not api.calls
        finally:
            other.stdin.close()
            assert other.wait(timeout=3) == 0
    print("PASS split listener ownership prevents any authenticated request")


def connections(ctl, api):
    route = ("GET", "/connections")
    api.routes[route] = (302, {})
    ctl("connections", error="核心拒绝操作")
    assert api.calls == [("GET", "/connections", True)]
    api.routes[route] = (200, {"connections": None})
    assert ctl("connections") == {"connections": [], "count": 0}
    metadata = {
        "host": "example.test",
        "destinationPort": "443",
        "network": "tcp",
        "type": "Mixed",
    }
    flow = {
        "metadata": {
            **metadata,
            "sourceIP": "private",
            "processPath": "private",
            "uid": 10100,
        },
        "process": "private",
        "user": "private",
        "chains": ["A", "PROXY"],
        "rule": "Match",
        "rulePayload": "",
        "upload": 10,
        "download": 20,
    }
    # Equal timestamps retain their input order even across the truncation point.
    entries = [
        dict(flow, id=str(i), start=f"2026-01-01T00:00:{i % 3:02d}Z")
        for i in range(203)
    ]
    api.routes[route] = (200, {"connections": entries})
    result = ctl("connections")
    assert result["count"] == 203 and len(result["connections"]) == 200
    order = [i for part in (2, 1, 0) for i in range(part, 203, 3)]
    for row, i in zip(result["connections"], order[:200], strict=True):
        expected = {k: v for k, v in entries[i].items() if k not in ("process", "user")}
        assert row == {**expected, "metadata": metadata}
    for req, dst in [
        ({"id": "18446744073709551615"}, "/connections/18446744073709551615"),
        ({"all": True}, "/connections"),
    ]:
        api.routes["DELETE", dst] = (204, b"")
        assert ctl("disconnect", req) == result
        assert api.calls[-2:] == [("DELETE", dst, True), ("GET", "/connections", True)]
    print(
        "PASS no API redirects, stable top 200, field whitelist, exact disconnect and readback"
    )


def diagnostics(ctl, api):
    name = "节点 /?#%"
    path = quote(name, safe="")
    catalog = {
        name: {"name": name, "type": "Socks5"},
        "G": {"name": "G", "type": "URLTest", "all": [name], "fixed": ""},
    }
    api.routes["GET", "/proxies"] = (200, {"proxies": catalog})
    assert not ctl("status")["running"]  # no primary group in the catalog
    single = ("GET", f"/proxies/{path}/delay")
    group = ("GET", "/group/G/delay")
    for status in (503, 504):
        api.routes[single] = (status, {})
        assert ctl("delay", name) == {"delay": 0}
        assert (
            api.calls[-1][1]
            == single[1]
            + "?timeout=2200&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
        )
    api.routes[single] = (200, {"delay": 17, "address": "private"})
    assert ctl("delay", name) == {"delay": 17}
    api.routes[group] = (503, {})
    ctl("group-delay", "G", error="组测速未收到有效响应，请单独重试节点")
    api.routes[group] = (504, {})
    assert ctl("group-delay", "G") == {"delays": {}}
    api.routes[group] = (200, {name: 38})
    assert ctl("group-delay", "G") == {"delays": {name: 38}}
    catalog["G"]["fixed"] = name
    ctl("group-delay", "G", error="当前已固定节点，可单独测速或先恢复自动选择")
    assert api.calls[-1][1] == "/proxies"
    log = ("GET", "/logs")
    line = {"time": "02:04:06", "level": "warn", "message": "certificate private"}
    stream = [dict(line, time="bad"), dict(line, level="trace")] + [line] * 49
    api.routes[log] = (200, b"\n".join(map(encode, stream)))
    assert ctl("log-tail") == {
        "logs": [{"time": "02:04:06", "level": "warn", "category": "证书校验"}] * 48
    }
    api.routes[log] = (200, b"{")
    ctl("log-tail", error="日志读取中断，请重试")
    print(
        "PASS escaped path segments, 503/504 distinction, fixed groups and redacted bounded logs"
    )


def traffic(ctl, api):
    key = "a" * 32
    frames = [
        {"upTotal": i, "downTotal": 2 * i, "up": -1, "raw": "private"}
        for i in range(28)
    ]
    api.routes["GET", "/traffic"] = (200, b"\n".join(map(encode, frames)))
    output = ctl.raw("watch", key)
    assert output.endswith(b"\n")
    assert [json.loads(row) for row in output.splitlines()] == [
        {"up": i, "down": 2 * i} for i in range(24)
    ]
    assert not (ctl.home / ("watch-" + key)).exists()
    for body in (b"{}", b" " * 65536 + encode(frames[0]), b"{"):
        api.routes["GET", "/traffic"] = (200, body)
        partial = ctl.raw("watch", key, code=1)
        if body == b"{}":
            assert json.loads(partial) == {"up": 0, "down": 0}
        else:
            assert partial == b""
        assert not (ctl.home / ("watch-" + key)).exists()
    print(
        "PASS 24-frame traffic projection, short/invalid streams, 64 KiB limit and cleanup"
    )


def edits(ctl, api):
    group = {"name": "PROXY", "type": "Selector", "all": ["A", "B"], "now": "A"}
    config = {"sniffing": True, "mode": "rule", "mixed-port": 17891, "log-level": "warning"}
    api.routes.update(
        {
            ("GET", "/proxies/PROXY"): (200, group),
            ("GET", "/proxies"): (
                200,
                {
                    "proxies": {
                        "PROXY": group,
                        "A": {"history": [{"delay": 91}, {"delay": 32, "time": "private"}]},
                        "B": {"history": [{"delay": 0}]},
                        "GLOBAL": {
                            "all": ["PROXY", "A", "B", "DIRECT"],
                            "now": "PROXY",
                            "type": "Selector",
                            "name": "GLOBAL",
                        },
                    }
                },
            ),
            ("GET", "/configs"): (200, config),
            ("GET", "/connections"): (
                200,
                {
                    "uploadTotal": 70,
                    "downloadTotal": 30,
                    "memory": 50,
                    "connections": [{}],
                },
            ),
        }
    )
    view = ctl("groups")
    assert view["delays"] == {"A": 32, "B": 0} and "history" not in str(view)
    state = ctl("status")
    assert state["settings"]["disconnect"]
    assert state["supervised"] and state["running"] and state["outbound"] == "A"
    assert {k: state[k] for k in ("up", "down", "memory", "connectionCount")} == {
        "up": 70,
        "down": 30,
        "memory": 50,
        "connectionCount": 1,
    }

    def select(req):
        group["now"] = req["name"]
        return 204, b""

    api.routes["PUT", "/proxies/PROXY"] = (0, select)
    flows = [{"id": str(i), "chains": ["A", "PROXY"]} for i in range(203)]
    flows[0]["chains"] = ["DIRECT"]
    flows[1]["chains"] = ["A", "PROXY-OTHER"]
    flows[2]["chains"].append("GLOBAL")
    api.routes["GET", "/connections"] = (200, {"connections": flows})
    for i in range(2, 202):
        api.routes["DELETE", f"/connections/{i}"] = (204, b"")
    api.routes["DELETE", "/connections/202"] = (500, {})
    req = {"group": "PROXY", "name": "B"}
    ctl("choose", req, error="节点已切换，断开旧连接失败")
    assert ctl("status")["outbound"] == "B"
    assert ctl("choose", req)["outbound"] == "B"
    ctl("preferences", {"disconnect": False})
    assert ctl("choose", dict(req, name="A"))["outbound"] == "A"
    assert [path for op, path, _ in api.calls if op == "DELETE"] == [
        f"/connections/{i}" for i in range(2, 203)
    ]
    assert len(set(api.deletes)) == 1  # Same TCP peer and no intervening PID checks.
    print("PASS 201 group-scoped deletes share one verified socket, final 500 reported")

    active = ctl.home / "active.yaml"
    original = file_snapshot(active)
    payloads = []

    def reload(req):
        payloads.append(req["payload"].encode())
        return (204, b"") if payloads[-1] == original[1] else (500, {})

    api.routes["PUT", "/configs"] = (0, reload)
    assert ctl("import", nodes)["running"] and not payloads
    assert ctl("reload")["running"] and payloads == [original[1]]
    ctl("import", nodes.replace("31001", "31003"), error="核心拒绝操作")
    assert len(payloads) == 3 and b"31003" in payloads[1] and payloads[2] == original[1]
    assert (
        file_snapshot(active) == original and not (ctl.home / "profiles.next").exists()
    )
    assert not (ctl.home / "candidate.yaml").exists()

    modes = []

    def patch(req):
        modes.append(req["mode"])
        return 204, b""

    api.routes["PATCH", "/configs"] = (0, patch)
    ctl("mode", "direct", error="出站模式读回不一致")
    assert modes == ["direct", "rule"] and file_snapshot(active) == original
    config["mode"] = "global"
    ctl("mode", "direct", error="模式切换未确认，请刷新或重启")
    assert modes == ["direct", "rule"] * 2 and file_snapshot(active) == original
    print(
        "PASS partial selection success, explicit reload, rejected swap and unconfirmed mode rollback"
    )


def main():
    with controller() as ctl, simulated(ctl) as api:
        wrong_owner(ctl, api)
    for case in (connections, diagnostics, traffic, edits):
        with controller() as ctl, simulated(ctl) as api, socket.socket() as mixed:
            mixed.bind(("127.0.0.1", 17891))
            mixed.listen()
            case(ctl, api)


if __name__ == "__main__":
    offline(main)
