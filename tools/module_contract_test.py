"""Packaged installer, alpha.4 upgrade and uninstall in network_test's private root.

Run with the same CFR_BUILD, user mapping and backends as network_test.py.
CFR_ALPHA4_ZIP may point to the frozen archive outside the candidate's dist/.
"""

import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

from module_test import packaged_module
from network_test import (
    app,
    core_pid,
    destination,
    enter,
    isolated,
    nodes,
    other,
    request,
    selected,
)
from recovery_test import require_private_port, session_id
from smoke import ROOT
from soak_test import wait_stopped

ALPHA4 = "c4975457f66fcc957319c0d3a96986442805bf15cd63cbc0433fa89d230ebd91"
GEODATA = ("geoip.metadb", "GeoSite.dat")
REQUIRED = (
    "bin/concord",
    "bin/ctl",
    "service.sh",
    "uninstall.sh",
    "bridge.sh",
    "action.sh",
    "webroot/index.html",
    "webroot/ui.css",
    "webroot/app.js",
    "webroot/manager.js",
)


def check_package(d, runtime):
    build = json.loads((ROOT / "dist/build.json").read_bytes())
    assert set(build["files"]) == {"ctl", "concord"}
    installed = d / runtime[3].relative_to("/")
    members = {*REQUIRED, *GEODATA, "customize.sh", "module.prop"}
    licenses = {
        "licenses/concord/LICENSE",
        "licenses/concord/THIRD_PARTY_NOTICES.md",
        "licenses/meta-rules-dat/LICENSE",
    }
    with ZipFile(packaged_module()) as archive:
        assert archive.testzip() is None
        assert archive.namelist() == sorted(members | licenses)
        for item in archive.infolist():
            name = item.filename
            binary = name.startswith("bin/")
            executable = binary or name.endswith(".sh")
            assert item.external_attr >> 16 == (0o100755 if executable else 0o100644)
            assert item.date_time == (2026, 12, 28, 0, 0, 0)
            payload = archive.read(name)
            path = installed / name
            assert payload and payload == path.read_bytes()
            if name in licenses:
                continue
            if name in GEODATA:
                assert sha256(payload).hexdigest() == build["inputs"]["geodata"][name]["sha256"]
                continue
            if not binary:
                assert b"\r" not in payload and b"mockKSU" not in payload
                assert payload == (ROOT / "module" / name).read_bytes()
                continue
            report = subprocess.check_output(
                ["readelf", "-Whld", path], text=True, env={**os.environ, "LC_ALL": "C"}
            )
            assert "AArch64" in report and "/system/bin/linker64" in report
            libs = re.findall(r"Shared library: \[(.*?)\]", report)
            assert libs and set(libs) <= {"libc.so", "libm.so", "libdl.so", "liblog.so"}
            alignments = []
            for row in report.splitlines():
                if row.strip().startswith("LOAD "):
                    fields = row.split()
                    alignment = int(fields[-1], 16)
                    assert alignment >= 16384 and alignment & (alignment - 1) == 0
                    assert (int(fields[2], 16) - int(fields[1], 16)) % alignment == 0
                    alignments.append(alignment)
            assert build["files"][path.name] == dict(
                arch="arm64-v8a",
                min_alignment=min(alignments),
                needed=libs,
                sha256=sha256(payload).hexdigest(),
            )
    print(
        "PASS exact ZIP members, CRC, modes, UI bytes, ELF dependencies and all 16 KiB LOAD offsets"
    )


def installer(d, runtime):
    _, _, _, mod, root, prefix, env = runtime
    home = Path("/") / root.relative_to(d)
    data = home / "runtime"
    installed = d / mod.relative_to("/")
    # Manager callbacks only report their arguments. No package manager,
    # chmod, system property or device is involved in these installer probes.
    callbacks = """
abort() { echo "abort $*"; exit 17; }
set_perm_recursive() { echo "tree $*"; }
set_perm() { echo "file $*"; }
ui_print() { echo "notice $*"; }
. "$MODPATH/customize.sh"
"""

    def check(expected=None, **changes):
        context = {
            **env,
            "MODPATH": str(mod),
            "KSU": "true",
            "ARCH": "arm64",
            "API": "24",
            **changes,
        }
        result = subprocess.run(
            [*prefix, "-c", callbacks],
            env=context,
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert result.returncode == (17 if expected else 0), result.stdout
        lines = result.stdout.splitlines()
        if expected:
            assert lines[-1] == "abort " + expected
            assert not any(row.startswith("notice ") for row in lines)
        else:
            assert lines[:-3] == [
                f"tree {mod} 0 0 0755 0644",
                *(f"file {mod}/{f} 0 0 0755" for f in REQUIRED[:6]),
                f"file {home} 0 0 0700",
                f"file {data} 0 0 0700",
                *(f"file {data}/{f} 0 0 0600" for f in GEODATA),
            ]
            assert "首次安装默认关闭" in lines[-3]
            assert "多用户" in lines[-2] and "IPv6" in lines[-2]
            assert lines[-1].startswith("notice 设置页")
            with ZipFile(packaged_module()) as archive:
                for name in GEODATA:
                    assert not (installed / name).exists()
                    assert (root / "runtime" / name).read_bytes() == archive.read(name)

    check("需要 arm64 Android", ARCH="arm")
    check("需要 Android 7.0 或更高版本", API="23")
    for name in REQUIRED:
        path = installed / name
        moved = path.with_suffix(".missing")
        path.rename(moved)
        try:
            check(
                ("缺少面板文件 " if name.startswith("webroot/") else "缺少文件 ") + name
            )
        finally:
            moved.rename(path)
    check()
    for manager in ({"MAGISK_VER_CODE": "30000"}, {"APATCH": "true"}):
        with ZipFile(packaged_module()) as archive:
            archive.extractall(installed, members=GEODATA)
        check(KSU="", **manager)
    print(
        "PASS installer architecture, API, KernelSU/Magisk/APatch, missing members, permissions and geodata"
    )


def bridge(runtime):
    _, _, _, mod, home, prefix, env = runtime

    def invoke(*args, code=0):
        result = subprocess.run(
            [*prefix, mod / "bridge.sh", *args],
            env=env,
            capture_output=True,
            timeout=10,
        )
        assert result.returncode == code, args[0]
        return result.stdout

    for args in (
        ("uninstall",),
        ("supervise",),
        ("guardian",),
        ("boot",),
        ("import",),
        ("append", "../file", "IQ=="),
        ("append", "ab", "$bad"),
        ("watch", "A" * 32),
        ("unwatch", "aa"),
        ("watch", "a" * 33),
    ):
        assert invoke(*args, code=2) == b""
    assert invoke("unwatch", "a" * 32) == b""
    inbox = home / "inbox"
    assert not list(inbox.iterdir())
    assert invoke("append", "a", "ew==") == b""
    assert (inbox / "a").read_bytes() == b"{"
    assert (inbox / "a").stat().st_mode & 0o777 == 0o600
    assert json.loads(invoke("preferences", "a", code=1)) == {"error": "设置格式不正确"}
    assert not (inbox / "a").exists()
    invoke("append", "f", "IQ==")
    invoke("discard", "f")
    invoke("discard", "f")
    assert not list(inbox.iterdir())
    print(
        "PASS exact bridge exits, short staging IDs, failed request disposal and repeat discard"
    )


def old_install(d, mod):
    frozen = Path(
        os.environ.get(
            "CFR_ALPHA4_ZIP", ROOT / "dist/Concord-for-Root-0.1.0-alpha.4-arm64.zip"
        )
    )
    raw = frozen.read_bytes()
    assert sha256(raw).hexdigest() == ALPHA4, "supply the original alpha.4 archive"
    installed = d / mod.relative_to("/")
    installed.rename(d / "candidate")
    with ZipFile(BytesIO(raw)) as old:
        assert old.testzip() is None
        old.extractall(installed)
        for item in old.infolist():
            (installed / item.filename).chmod(item.external_attr >> 16 & 0o777)
    return installed


def script(runtime, name, code=0):
    _, _, _, mod, _, prefix, env = runtime
    result = subprocess.run(
        [*prefix, mod / name], env=env, capture_output=True, timeout=24
    )
    assert result.returncode == code, (name, result.returncode)
    return json.loads(result.stdout) if result.stdout else None


def upgrade(d, runtime, protected):
    run, send, _, mod, home, _, _ = runtime
    installed = old_install(d, mod)
    scope = dict(
        network="apps",
        mode="include",
        enabled=True,
        allow=[app["package"]],
        deny=["test.concord.control"],
        dns=app["dns"],
    )
    if protected:
        scope["protect"] = True
    send("access", json.dumps(scope))
    prefs = send(
        "preferences", '{"privateProxy":true,"autoRestart":true,"timeout":1300}'
    )["settings"]
    key = send("import", nodes)["active"]
    run("start")
    try:
        assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
        request(selected, True, True, node=True, quiet=True)
        require_private_port(home)
        enabled = (home / "enabled").read_bytes()
    finally:
        run("stop")
    wait_stopped()
    saved = {
        k: (home / k).read_bytes()
        for k in (
            "secret",
            "mixed.secret",
            "active.yaml",
            "profiles.json",
            "access.json",
            "settings.json",
            "events.json",
        )
    }
    installed.rename(d / "alpha4")
    (d / "candidate").rename(installed)
    # Start with a stopped installation, then model a cold boot with intent
    # retained. No old process is alive while the controller file changes.
    assert script(runtime, "service.sh") is None
    stopped = run("status")
    assert not stopped["running"] and not stopped["enabled"]
    assert (
        stopped["active"] == key
        and stopped["access"] == scope
        and stopped["settings"] == prefs
    )
    for name, content in saved.items():
        if name != "events.json":
            assert (home / name).read_bytes() == content, name
    (home / "enabled").write_bytes(enabled)
    (home / "recovering.json").write_text(
        json.dumps({"ID": "e" * 32, "Until": int(time.time()) + 120})
    )
    (home / "recoveries.json").write_text(json.dumps([int(time.time())] * 3))
    for mark in ("disable", "remove"):
        (installed / mark).touch()
        try:
            script(runtime, "service.sh")
            assert (
                not (home / "control.sock").exists()
                and (home / "recovering.json").exists()
            )
            assert (home / "enabled").read_bytes() == enabled
        finally:
            (installed / mark).unlink()
    script(runtime, "service.sh")
    first, session = core_pid(home), session_id(home)
    assert (
        session
        and not (home / "recovering.json").exists()
        and not (home / "recoveries.json").exists()
    )
    script(runtime, "service.sh")
    assert core_pid(home) == first and session_id(home) == session
    state = run("status")
    assert state["running"] and state["enabled"] and state["outbound"] == "B"
    assert (
        state["active"] == key
        and state["access"] == scope
        and state["settings"] == prefs
    )
    assert state["capture"] == {"count": 1, "dns": app["dns"]}
    if protected:
        assert state["protection"] == {"count": 1, "blocked": False}
    request(selected, True, True, node=True, quiet=True)
    request(other, False, False, quiet=True)
    assert require_private_port(home) == saved["mixed.secret"]
    for name, content in saved.items():
        if name != "events.json":
            assert (home / name).read_bytes() == content, name
    events = run("history")["events"]
    assert events[:-3] == json.loads(saved["events.json"])
    assert [(e["action"], e["ok"]) for e in events[-3:]] == [("boot", True)] * 3
    print(
        "PASS alpha.4 stopped/enabled upgrade, both lists, credentials, choice, history and boot budget reset"
    )


def live_scope(runtime):
    run, send, _, _, home, _, _ = runtime
    first, session = core_pid(home), session_id(home)
    scope = run("status")["access"]
    both = {**scope, "allow": sorted([*scope["allow"], "test.concord.control"])}
    # Keep both ends of one transparently intercepted stream open across the
    # UID change. This listener only answers our fixture's single SOCKS target.
    with socket.socket() as node:
        node.bind(("127.0.0.1", 0))
        node.listen()
        node.settimeout(4)
        config = nodes.replace(
            "198.18.0.2, port: 31002", f"127.0.0.1, port: {node.getsockname()[1]}"
        )
        send("import", config)
        assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
        os.seteuid(selected)
        try:
            app_stream = socket.socket()
        finally:
            os.seteuid(0)
        with app_stream:
            app_stream.settimeout(4)
            app_stream.connect(("198.18.0.2", 32001))
            app_stream.sendall(b"before")
            with node.accept()[0] as peer:
                peer.settimeout(4)
                assert peer.recv(3, socket.MSG_WAITALL) == bytes([5, 1, 0])
                peer.sendall(bytes([5, 0]))
                assert (
                    peer.recv(3 + len(destination), socket.MSG_WAITALL)
                    == bytes([5, 1, 0]) + destination
                )
                peer.sendall(bytes([5, 0, 0]) + destination)
                assert peer.recv(6, socket.MSG_WAITALL) == b"before"
                assert send("access", json.dumps(both))["capture"]["count"] == 2
                peer.sendall(b"after")
                assert app_stream.recv(5, socket.MSG_WAITALL) == b"after"
                app_stream.sendall(b"same")
                assert peer.recv(4, socket.MSG_WAITALL) == b"same"
    assert core_pid(home) == first and session_id(home) == session
    assert run("rollback")["outbound"] == "B"
    request(other, True, True, node=True, quiet=True)
    assert send("access", json.dumps(scope))["capture"]["count"] == 1
    assert core_pid(home) == first and session_id(home) == session
    request(selected, True, True, node=True, quiet=True)
    request(other, False, False, quiet=True)
    print(
        "PASS live UID replacement preserves both stream endpoints, core and capture session"
    )


def failed_uninstall(runtime, xt, snapshot, initial):
    _, _, _, _, home, _, _ = runtime
    # A detached external chain still references one private chain. Deleting
    # the module must fail until this reference goes away. Retain retry data.
    chain = "CFR_" + session_id(home) + "_U"
    xt("-t", "mangle", "-N", "EXTERNAL")
    xt("-t", "mangle", "-A", "EXTERNAL", "-j", chain)
    before = core_pid(home)
    guard = home / "protection.json"
    protected = guard.read_bytes() if guard.exists() else None
    assert script(runtime, "uninstall.sh", code=1) == {
        "error": "仍有本模块规则待清理，请重试结束接管"
    }
    journal = json.loads((home / "capture.json").read_bytes())
    assert not journal["Ready"] and journal["Count"] == 1
    assert not (home / "enabled").exists() and (home / "profiles.json").exists()
    assert core_pid(home) == before
    if protected is not None:
        assert guard.read_bytes() == protected
    assert f"-A EXTERNAL -j {chain}" in xt("-t", "mangle", "-S")
    xt("-t", "mangle", "-D", "EXTERNAL", "-j", chain)
    xt("-t", "mangle", "-X", "EXTERNAL")
    (home / "settings.json").write_bytes(b"{")
    for _ in range(2):
        assert script(runtime, "uninstall.sh") == {"removed": True}
        wait_stopped()
        assert not home.exists() and snapshot() == initial
    request(selected, False, False, quiet=True)
    print(
        "PASS refused cleanup retains journal and private state, corrupt settings cannot prevent retry"
    )


def loopback_upgrade(d, runtime, snapshot, initial):
    # Reuse the verified old installation with a fresh data directory. Even
    # a nonempty saved UID list must stay inactive in loopback mode.
    run, send, _, mod, home, _, _ = runtime
    assert not home.exists()
    installed = d / mod.relative_to("/")
    installed.rename(d / "candidate")
    (d / "alpha4").rename(installed)
    scope = dict(
        network="loopback",
        mode="exclude",
        enabled=True,
        allow=[app["package"]],
        deny=["test.concord.control"],
        dns=app["dns"],
    )
    send("access", json.dumps(scope))
    key = send("import", nodes)["active"]
    prefs = send(
        "preferences", '{"resume":false,"autoRestart":true,"engine":{"sniff":true}}'
    )["settings"]
    assert "capture" not in run("start")
    try:
        assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
        intent = (home / "enabled").read_bytes()
    finally:
        run("stop")
    wait_stopped()
    # Both intents match the old controller's exact active YAML. Simulate
    # replacement between writing active.yaml and publishing the two files.
    live = (home / "active.yaml").read_bytes()
    settings = (home / "settings.json").read_bytes()
    index = (home / "profiles.json").read_bytes()
    (home / "profiles.json").rename(home / "profiles.next")
    (home / "settings.json").unlink()
    pending = dict(Digest=sha256(live).hexdigest(), Next=prefs)
    (home / "settings.next").write_text(json.dumps(pending))
    (home / "enabled").write_bytes(intent)
    installed.rename(d / "alpha4")
    (d / "candidate").rename(installed)
    for _ in range(2):
        script(runtime, "service.sh")
        assert not list(home.glob("*.next"))
        assert (home / "settings.json").read_bytes() == settings
        assert (home / "profiles.json").read_bytes() == index
        assert (home / "active.yaml").read_bytes() == live
        state = run("status")
        assert state["enabled"] and not state["running"] and not state["supervised"]
        assert state["active"] == key and state["settings"] == prefs
        assert state["access"] == scope and "capture" not in state
        wait_stopped()
    started = run("start")
    assert started["running"] and started["outbound"] == "B"
    assert "capture" not in started and "protection" not in started
    assert run("probe")["running"] and snapshot() == initial
    for uid in (selected, other):
        request(uid, False, False, quiet=True)
    assert script(runtime, "uninstall.sh") == {"removed": True}
    wait_stopped()
    assert not home.exists() and snapshot() == initial
    print(
        "PASS alpha.4 loopback upgrade replays both intents, honors resume=false and keeps both UIDs direct"
    )


def test(d):
    with isolated(d) as (runtime, snapshot, v6, xt, _):
        initial = snapshot()
        check_package(d, runtime)
        installer(d, runtime)
        bridge(runtime)
        try:
            upgrade(d, runtime, v6)
            live_scope(runtime)
            failed_uninstall(runtime, xt, snapshot, initial)
            loopback_upgrade(d, runtime, snapshot, initial)
        finally:
            if (runtime[4] / "control.sock").exists():
                runtime[0]("stop")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        test(Path(sys.argv[2]))
    else:
        raise SystemExit("usage: python3 -B -u tools/module_contract_test.py")
