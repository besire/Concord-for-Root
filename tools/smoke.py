"""Run the shipped controller against the Linux build of Concord in an isolated directory."""

import concurrent.futures
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import signal
import select
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "work/concord-linux"
# Only imported by the optional historical comparison scripts.
SHA = "99494c8e2e63b7ffae1751477dd5ea1575e3290777be8824089998cd4cac9369"
nodes = """mixed-port: 6666
external-controller: 0.0.0.0:9999
tun: {enable: true}
proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: B, type: socks5, server: 127.0.0.1, port: 31002}
"""


@contextmanager
def open_echo():
    with (
        socket.socket() as server,
        socket.create_connection(("127.0.0.1", 17891), 3) as client,
    ):
        server.settimeout(3)
        server.bind(("127.0.0.1", 0))
        server.listen()
        client.sendall(bytes([5, 1, 0]))
        assert client.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
        client.sendall(
            bytes([5, 1, 0, 1, 127, 0, 0, 1])
            + server.getsockname()[1].to_bytes(2, "big")
        )
        reply = client.recv(10, socket.MSG_WAITALL)
        assert reply[:2] == bytes([5, 0]), reply
        with server.accept()[0] as peer:
            peer.settimeout(3)
            client.sendall(b"hello")
            assert peer.recv(5, socket.MSG_WAITALL) == b"hello"
            peer.sendall(b"world")
            assert client.recv(5, socket.MSG_WAITALL) == b"world"
            yield server


def echo(ctl=None):
    with open_echo():
        if ctl:
            flows = ctl("connections")["connections"]
            assert any("DIRECT" in f["chains"] and f["rule"] for f in flows), flows
            assert all("sourceIP" not in f["metadata"] for f in flows)


def legacy_fixture(state):
    # Exact semantic shape of the generated alpha.1 policy. The previous
    # version didn't retain the provider's original rules or its address.
    name = "旧节点"
    groups = [
        {
            "name": g,
            "type": "select",
            "proxies": ([name] if g == "PROXY" else ["PROXY", name]),
        }
        for g in ["PROXY", "AI", "Google"]
    ]
    rules = [
        "IP-CIDR," + x + ",DIRECT,no-resolve"
        for x in ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    ]
    rules += [
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,localhost,DIRECT",
    ]
    for group, domains in [
        (
            "AI",
            "gemini.google.com aistudio.google.com generativelanguage.googleapis.com openai.com chatgpt.com anthropic.com claude.ai",
        ),
        (
            "Google",
            "google.com googleapis.com gstatic.com googleusercontent.com youtube.com googlevideo.com",
        ),
        (
            "DIRECT",
            "cn qq.com taobao.com bilibili.com jd.com baidu.com alipay.com weixin.com aliyun.com 163.com",
        ),
    ]:
        rules += ["DOMAIN-SUFFIX," + domain + "," + group for domain in domains.split()]
    rules.append("MATCH,PROXY")
    data = {
        "mixed-port": 17891,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "external-controller": "127.0.0.1:19091",
        "secret": "a" * 64,
        "log-level": "warning",
        "proxies": [
            {"name": name, "type": "socks5", "server": "127.0.0.1", "port": 31002}
        ],
        "proxy-groups": groups,
        "rules": rules,
    }
    state.mkdir()
    (state / "active.yaml").write_text(json.dumps(data, ensure_ascii=False))
    (state / "secret").write_text(data["secret"])
    (state / "enabled").write_text("1")
    return data


def suite(d):
    def ctl(action, data="", fail=False):
        r = subprocess.run(
            [d / "ctl", action], input=data, text=True, capture_output=True, timeout=30
        )
        assert r.returncode == 1 if fail else r.returncode == 0, (
            action,
            r.stdout,
            r.stderr,
        )
        return json.loads(r.stdout)

    state = d / "test-state"

    def pid():
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect(str(state / "control.sock"))
            sock.sendall(b"?")
            return int(sock.recv(32))

    try:
        assert not ctl("boot")["enabled"]
        ctl("start", fail=True)
        ctl(
            "access",
            json.dumps(
                {
                    "network": "loopback",
                    "enabled": False,
                    "mode": "exclude",
                    "allow": [],
                    "deny": [],
                    "dns": "",
                }
            ),
        )
        ctl("sample")
        with socket.socket() as held:
            held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            held.bind(("127.0.0.1", 17891))
            held.listen()
            assert "17891" in ctl("start", fail=True)["error"]
            assert held.getsockname()[1] == 17891
        print("PASS fresh install and port collision")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            assert all(x["running"] for x in pool.map(ctl, ["start"] * 4))
        original = pid()
        assert ctl("probe")["running"]
        key = "db" * 16
        stream = subprocess.Popen(
            [d / "ctl", "watch", key], text=True, stdout=subprocess.PIPE
        )
        try:

            def counters():
                assert select.select([stream.stdout], [], [], 5)[0], (
                    "traffic frame timeout"
                )
                frame = json.loads(stream.stdout.readline())
                assert set(frame) == {"up", "down"} and all(
                    isinstance(x, int) for x in frame.values()
                )
                return frame

            a = counters()
            echo(ctl)
            for _ in range(4):
                b = counters()
                if b["up"] > a["up"] and b["down"] > a["down"]:
                    break
            assert b["up"] > a["up"] and b["down"] > a["down"], (a, b)
            assert ctl("status")["running"] and stream.poll() is None
        finally:
            subprocess.run([d / "ctl", "unwatch", key], timeout=3, check=True)
            assert stream.wait(timeout=4) == 0
        assert not (state / ("watch-" + key)).exists()
        print(
            "PASS scoped foreground traffic stream, concurrent commands, exact cancellation"
        )
        try:
            urllib.request.urlopen("http://127.0.0.1:19091/proxies", timeout=3)
            raise AssertionError("missing auth")
        except urllib.error.HTTPError as e:
            assert e.code == 401
        print("PASS concurrent start, authenticated controller, SOCKS5 duplex")
        assert ctl("import", nodes)["group"]["all"] == ["A", "B"]
        assert (
            ctl("choose", json.dumps({"group": "PROXY", "name": "B"}))["group"]["now"]
            == "B"
        )
        active = state / "active.yaml"
        before = active.stat().st_mtime_ns
        assert (
            "6666" not in active.read_text()
            and "0.0.0.0:9999" not in active.read_text()
        )
        assert ctl("import", nodes)["group"]["now"] == "B"
        for bad in [
            "proxies: []",
            "[",
            "proxies: [1]",
            nodes.replace("type: socks5", "type: wrong"),
            nodes.replace("name: B", "name: A"),
            nodes.replace("type: socks5", "certificate: /x, type: socks5"),
        ]:
            ctl("import", bad, True)
        assert active.stat().st_mtime_ns == before and pid() == original
        assert ctl("status")["group"]["now"] == "B"
        print("PASS hot reload, filtering, duplicates, invalid updates, node switching")
        os.kill(original, signal.SIGKILL)
        for _ in range(50):
            if not (state / "control.sock").exists():
                break
            time.sleep(0.1)
        s = ctl("status")
        assert not s["running"] and s["enabled"] and s["fault"]
        assert ctl("boot")["group"]["now"] == "B"
        assert ctl("rollback")["group"]["now"] == "DIRECT"
        echo()
        nested = (
            nodes
            + """proxy-groups:
  - {name: '地区 / 选择', type: select, proxies: [A, B], hidden: true}
  - {name: '节点入口', type: select, proxies: ['地区 / 选择', DIRECT]}
rules:
  - DOMAIN-SUFFIX,example.org,DIRECT
  - MATCH,节点入口
"""
        )
        state1 = ctl("add", json.dumps({"name": "日常", "content": nested}))
        assert state1["entry"] == "节点入口" and state1["outbound"] == "A"
        assert len(state1["profiles"]) == 3
        groups = ctl("groups")
        assert groups["order"] == ["地区 / 选择", "节点入口", "GLOBAL"]
        assert groups["groups"]["地区 / 选择"]["hidden"]
        assert (
            ctl("choose", json.dumps({"group": "地区 / 选择", "name": "B"}))["outbound"]
            == "B"
        )
        assert ctl("mode", "global")["outbound"] == "B"
        assert (
            ctl("choose", json.dumps({"group": "GLOBAL", "name": "A"}))["outbound"]
            == "A"
        )
        assert ctl("mode", "direct")["outbound"] == "DIRECT"
        assert ctl("mode", "rule")["outbound"] == "B"
        assert "example.org,DIRECT" in active.read_text()
        ctl("import", nested.replace("地区 / 选择', DIRECT", "节点入口', DIRECT"), True)
        assert ctl("status")["outbound"] == "B"
        assert ctl("rollback")["group"]["now"] == "DIRECT"
        assert ctl("activate", json.dumps({"id": state1["active"]}))["outbound"] == "B"
        assert ctl("stop")["configured"]
        assert ctl("start")["outbound"] == "B"
        ctl("remove", json.dumps({"id": state1["active"]}), True)
        assert (
            len(
                ctl("remove", json.dumps({"id": state1["profiles"][0]["id"]}))[
                    "profiles"
                ]
            )
            == 2
        )
        print(
            "PASS multi-profile activation, nested groups, rule/hidden order, hot mode, retention and removal"
        )
        assert not ctl("stop")["enabled"]
        assert not ctl("boot")["enabled"]
        assert not ctl("status")["running"]
        assert ctl("start")["running"]
        ctl("uninstall")
        assert not state.exists()
        print(
            "PASS crash detection, boot, persisted choice, rollback, stop and uninstall"
        )
        legacy = legacy_fixture(state)
        boot = ctl("boot")
        assert boot["access"]["network"] == "loopback" and boot["outbound"] == "旧节点"
        assert ctl("groups")["order"] == ["PROXY", "GLOBAL"]
        assert json.loads((state / "legacy-original.yaml").read_text()) == legacy
        # The same names and policy deliberately supplied later are respected.
        ctl(
            "add",
            json.dumps(
                {"name": "explicit", "content": json.dumps(legacy, ensure_ascii=False)},
                ensure_ascii=False,
            ),
        )
        assert ctl("groups")["order"] == ["PROXY", "AI", "Google", "GLOBAL"]
        ctl("uninstall")
        assert not state.exists()
        print(
            "PASS alpha.1 exact migration, private backup, no scope escalation, explicit user policies retained"
        )
        for action, arg in [
            ("preferences", '{"engine":{"level":"info"}}'),
            ("mode", "global"),
        ]:
            legacy = legacy_fixture(state)
            (state / "enabled").unlink()
            changed = ctl(action, arg)
            assert not changed["running"] and changed["access"]["network"] == "loopback"
            assert json.loads((state / "legacy-original.yaml").read_text()) == legacy
            assert ctl("start")["running"] and ctl("groups")["order"] == [
                "PROXY",
                "GLOBAL",
            ]
            ctl("uninstall")
            assert not state.exists()
        print(
            "PASS settings and mode edits on a stopped alpha.1 installation preserve the original backup and scope"
        )
    finally:
        if state.exists():
            ctl("stop")


if __name__ == "__main__":
    if not HOST.exists():
        raise FileNotFoundError("Build the offline Linux core with tools/core.sh first")
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "work/target"))
    assert HOST.read_bytes() == (target / "release/concord").read_bytes()
    # The controller is now a Cargo package. Require the exact Rust successor
    # of TestSubscriptionLifecycle, including a nonzero executed-test count.
    name = "subscription::tests::lifecycle::subscription_lifecycle"
    result = subprocess.run(
        ["cargo", "test", "--frozen", "--lib", name, "--", "--exact"],
        env={**os.environ, "CFR_TEST_CORE": str(HOST)},
        cwd=ROOT / "controller",
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    print(result.stdout, end="")
    assert "1 passed; 0 failed; 0 ignored" in result.stdout
    print(
        "PASS local HTTPS subscription, active and inactive sync, rollback and private link"
    )
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name, binary in (("concord", HOST), ("ctl", ROOT / "work/ctl")):
            shutil.copyfile(binary, d / name)
            (d / name).chmod(0o700)
        suite(d)
