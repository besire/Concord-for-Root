"""Exercise local settings against a real core. Requests never leave loopback."""

import json
import shutil
import signal
import socket
import subprocess
import os
import tempfile
import time
from pathlib import Path
from smoke import ROOT, HOST, nodes


def suite(folder):
    shutil.copy(ROOT / "work/ctl", folder / "ctl")
    (folder / "concord").symlink_to(HOST)
    state = folder / "test-state"

    def ctl(action, data=None, fail=False):
        text = data if isinstance(data, str) else json.dumps(data)
        p = subprocess.run(
            [folder / "ctl", action],
            text=True,
            input=text,
            timeout=30,
            capture_output=True,
        )
        assert p.returncode == int(fail), (action, p.stdout, p.stderr)
        return json.loads(p.stdout)

    def pid():
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(state / "control.sock"))
            s.sendall(b"?")
            return int(s.recv(20))

    def held(close, keep=False):
        with (
            socket.socket() as upstream,
            socket.create_connection(("127.0.0.1", 28961), 3) as client,
        ):
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            upstream.settimeout(3)
            client.sendall(bytes([5, 1, 0]))
            assert client.recv(2) == bytes([5, 0])
            client.sendall(
                bytes([5, 1, 0, 1, 127, 0, 0, 1])
                + upstream.getsockname()[1].to_bytes(2, "big")
            )
            assert client.recv(10, socket.MSG_WAITALL)[:2] == bytes([5, 0])
            with upstream.accept()[0] as peer:
                client.sendall(b"probe")
                peer.settimeout(3)
                assert peer.recv(5) == b"probe"
                rows = ctl("connections")["connections"]
                assert rows and rows[0]["id"].isdigit(), rows
                ctl("disconnect", {"id": "1/../../configs"}, True)
                close(rows[0]["id"])
                if keep:
                    assert "PROXY" not in rows[0]["chains"]
                    client.sendall(b"still direct")
                    assert peer.recv(12, socket.MSG_WAITALL) == b"still direct"
                    return
                try:
                    assert client.recv(1) == b""
                except ConnectionResetError:
                    pass

    try:
        s = ctl("status")
        assert s["settings"]["resume"] and s["settings"]["timeout"] == 2200
        ctl("access", {**s["access"], "network": "loopback"})
        prefs = {
            "resume": False,
            "disconnect": True,
            "timeout": 4300,
            "site": "cloudflare",
        }
        assert not ctl("preferences", prefs)["settings"]["resume"]
        for bad in [
            {"timeout": 2},
            {"site": "https://127.0.0.1/"},
            {"ports": {"mixed": 11053}},
            {"engine": {"sniff": False, "override": True}},
            {"engine": {"level": "verbose"}},
            {"unknown": 1},
        ]:
            ctl("preferences", bad, True)
        ctl("add", {"name": "本地", "content": nodes})
        with socket.socket() as port:
            port.bind(("127.0.0.1", 28961))
            assert (
                "占用" in ctl("preferences", {"ports": {"mixed": 28961}}, True)["error"]
            )
        ports = {"mixed": 28961, "api": 28962, "tproxy": 28963, "dns": 28964}
        assert ctl("preferences", {"ports": ports})["settings"]["ports"] == ports
        s = ctl("start")
        assert s["running"] and s["address"] == "127.0.0.1:28961"
        initial = pid()
        ctl("preferences", {"ports": {"mixed": 28966}}, True)
        ctl("probe")
        engine = {
            "concurrent": True,
            "unified": True,
            "idle": 70,
            "interval": 21,
            "level": "info",
            "sniff": True,
            "override": True,
        }
        assert ctl("preferences", {"engine": engine})["settings"]["engine"] == engine
        assert ctl("reload")["running"] and pid() == initial
        ctl("probe")
        print(
            "PASS custom ports, collision, validators, live sniffer/TCP/logging/keepalive readback and hot reload"
        )
        q = ctl("rules", {"query": "LOCALHOST"})
        assert len(q["rules"]) == 1 and "PROXY" in q["targets"]
        updates = {
            "id": q["id"],
            "revision": q["revision"],
            "custom": [
                {"type": "DOMAIN-SUFFIX", "value": "demo.test", "target": "PROXY"},
                {
                    "type": "DST-PORT",
                    "value": "53",
                    "target": "REJECT",
                    "disabled": True,
                },
            ],
        }
        ctl(
            "override",
            {**updates, "custom": [{**updates["custom"][0], "target": "NoGroup"}]},
            True,
        )
        ctl("override", updates)
        ctl("override", updates, True)
        active = (state / "active.yaml").read_text()
        assert (
            active.index("demo.test") < active.index("MATCH,")
            and "DST-PORT,53" not in active
        )
        assert "mixed-port: 28961" in active and "tcp-concurrent: true" in active
        assert ctl("rules", {})["custom"] == updates["custom"]
        ctl("rollback")
        assert not ctl("rules", {})["custom"]
        ctl("rollback")
        ctl("edit", {"id": q["id"], "name": "重命名"})
        assert ctl("rules", {})["name"] == "重命名"
        ctl("sample")
        assert not ctl("rules", {})["custom"]
        ctl("activate", {"id": q["id"]})
        assert ctl("rules", {})["custom"] == updates["custom"]
        print(
            "PASS rule ordering, stale editor refusal, search, rollback, renaming, profile isolation"
        )
        held(lambda ident: ctl("disconnect", {"id": ident}))
        held(lambda ident: ctl("disconnect", {"all": True}))
        held(lambda ident: ctl("choose", {"group": "PROXY", "name": "B"}), keep=True)
        assert "logs" in ctl("log-tail")
        assert ctl("restart")["running"] and pid() != initial
        current = pid()
        os.kill(current, signal.SIGKILL)
        for _ in range(60):
            if not (state / "control.sock").exists():
                break
            time.sleep(0.1)
        assert not ctl("boot")["enabled"] and not ctl("status")["running"]
        ctl("preferences", {"resume": True})
        assert ctl("boot")["running"]
        ctl("stop")
        events = ctl("history")["events"]
        assert any(x["action"] == "override" and not x["ok"] for x in events)
        assert all(set(x) == {"at", "action", "ok"} for x in events)
        assert not ctl("clear-history")["events"] and not ctl("history")["events"]
        print(
            "PASS close single/all, preserve direct flow on switch, log sampling, restart, boot preference, history minimization and clearing"
        )
        # Filtered offsets count matches, while the displayed row numbers
        # must continue to refer to the original subscription.
        rules = [
            f"  - DOMAIN,d{n}.{'odd' if n % 2 else 'even'}.test,DIRECT"
            for n in range(246)
        ]
        content = nodes + "rules:\n" + "\n".join(rules) + "\n  - MATCH,PROXY\n"
        ctl("add", {"name": "长规则表", "content": content})
        seq = []
        for offset, count in [(0, 60), (60, 60), (120, 3), (123, 0)]:
            page = ctl("rules", {"query": ".Odd.TEST", "offset": offset})
            assert page["count"] == 247 and page["hits"] == 123
            assert len(page["rules"]) == count
            seq.extend(row["index"] for row in page["rules"])
        assert seq == list(range(2, 247, 2))
        custom = [
            {"type": "DOMAIN", "value": f"test-{i}.local", "target": "REJECT"}
            for i in range(128)
        ]
        ctl(
            "override",
            {"id": page["id"], "revision": page["revision"], "custom": custom},
        )
        current = ctl("rules", {})
        assert current["custom"] == custom
        too_many = custom + [
            {"type": "DOMAIN", "value": "another.test", "target": "REJECT"}
        ]
        ctl(
            "override",
            {"id": page["id"], "revision": current["revision"], "custom": too_many},
            True,
        )
        assert ctl("rules", {})["custom"] == custom
        assert ctl("start")["running"]
        assert "跳过自检" in ctl("probe", fail=True)["error"]
        assert ctl("status")["mode"] == "rule"
        ctl("mode", "direct")
        ctl("probe")
        ctl("stop")
        print(
            "PASS filtered pagination, original row numbers, 128 priority rules and rejected overflow, loopback guarded by routing mode"
        )
    finally:
        ctl("stop")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        suite(Path(d))
