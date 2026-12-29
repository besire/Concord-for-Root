"""Exercise upgrades from the original archived Android modules."""

import json
from hashlib import sha256
from pathlib import Path
import socket
import os
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from module_test import packaged_module, prepare
from source import VERSION
from smoke import ROOT

archives = {
    "alpha.1": (
        "arm64-loopback",
        "cbda6b2df3b31b6dc6c9fae5415cae5b6d7c5c4516c9e2698622ac90c6e25e4f",
    ),
    "alpha.2": (
        "arm64",
        "d63c7c5ce5ac71de22c51594c9559fb429366f41a166e19a3a16831416eb08f5",
    ),
    "alpha.3": (
        "arm64",
        "384d0d6001acd2a6be7a3b9dd286144e95853b2921625ca158d98c92dc2eee46",
    ),
}
current = packaged_module()
source = """proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 31001}
  - {name: B, type: socks5, server: 127.0.0.1, port: 31002}
"""


def upgrade(d, version):
    suffix, digest = archives[version]
    previous = ROOT / f"dist/Concord-for-Root-0.1.0-{version}-{suffix}.zip"
    assert os.getpid() == 1 and list(socket.if_nameindex()) == [(1, "lo")]
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    assert sha256(previous.read_bytes()).hexdigest() == digest
    run, send, launch, mod, home, _, _ = prepare(d, previous)
    assert not run("status")["configured"]
    if version != "alpha.1":
        scope = {
            "network": "loopback",
            "mode": "exclude",
            "enabled": True,
            "allow": ["test.app.one"],
            "deny": ["test.app.two"],
            "dns": "198.18.0.2",
            "ipv6": True,
        }
        if version == "alpha.3":
            scope["filter"] = {"skipQuic": True, "hosts": "192.0.2.25 local.test"}
            send("preferences", json.dumps({"timeout": 3700, "site": "cloudflare"}))
        send("access", json.dumps(scope))
    send("import", source)
    launch(mod / "bridge.sh", "start")
    try:
        if version == "alpha.1":
            assert send("select", "B")["group"]["now"] == "B"
        else:
            assert (
                send("choose", json.dumps({"group": "PROXY", "name": "B"}))["group"][
                    "now"
                ]
                == "B"
            )
        saved = (home / "active.yaml").read_bytes()
        assert (b"Google" in saved and b"AI" in saved) == (version == "alpha.1")
        enabled = (home / "enabled").read_bytes()
    finally:
        run("stop")
    (home / "enabled").write_bytes(enabled)
    # The private data directory survives when the manager replaces the module.
    dest = d / mod.relative_to("/")
    with ZipFile(current) as z:
        z.extractall(dest)
        for entry in z.infolist():
            (dest / entry.filename).chmod(entry.external_attr >> 16 & 0o777)
    launch(mod / "service.sh")
    try:
        state = run("status")
        assert state["enabled"] and state["access"]["network"] == "loopback"
        settings = state["settings"]
        assert not settings["autoRestart"] and not settings["privateProxy"]
        assert "protection" not in state and "recovering" not in state
        if version == "alpha.3":
            assert settings["timeout"] == 3700 and settings["site"] == "cloudflare"
        assert "capture" not in state and not (home / "capture.json").exists()
        assert run("groups")["order"] == ["PROXY", "GLOBAL"]
        if version == "alpha.1":
            assert (home / "legacy-original.yaml").read_bytes() == saved
        else:
            assert (
                state["access"] == scope
                and not (home / "legacy-original.yaml").exists()
            )
            assert (home / "active.yaml").read_bytes() == saved
            assert (
                state["settings"]["resume"]
                and state["settings"]["ports"]["api"] == 19091
            )
        assert state["outbound"] == "B", state["outbound"]
        assert run("probe")["running"]
        print(
            f"PASS real {version} to {VERSION} ZIP upgrade, preserved choice, private data and loopback"
        )
    finally:
        run("stop")
        run("status")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        upgrade(Path(sys.argv[1]), sys.argv[2])
    else:
        for version in archives:
            with tempfile.TemporaryDirectory() as d:
                subprocess.run(
                    [
                        "unshare",
                        "-Urmpnf",
                        "--kill-child",
                        "--mount-proc",
                        sys.executable,
                        "-B",
                        __file__,
                        d,
                        version,
                    ],
                    check=True,
                )
