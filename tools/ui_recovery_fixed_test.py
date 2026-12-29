"""Confirm the ZIP panel reaches node B after refreshing during cleanup.

Run on Windows like ui_module_test.py. Requires the WSL root namespace
setup of network_test.py and its mapped user's CFR_BUILD cache. Only the
fixed "status" command is accepted by the private browser-to-worker pipe.
"""

import json
import os
import select
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from zipfile import ZipFile

from ui_module_test import BOOTSTRAP, PREFIX, ROOT, packaged_module


def worker(d, reply):
    from network_test import isolated
    from recovery_test import session_id
    from recovery_fixed_test import refresh_under_load
    from recovery_window_test import assert_released, setup_capture

    def read(expected, timeout=24):
        assert select.select([sys.stdin], [], [], timeout)[0], expected
        assert sys.stdin.readline().strip() == expected

    def foreground():
        print("WINDOW", file=reply, flush=True)
        read("status", 2)

    with isolated(d) as (runtime, snapshot, v6, *_):
        run, send, _, mod, home, _, _ = runtime
        start = snapshot()
        archive, digest = packaged_module()
        with ZipFile(archive) as z:
            for filename in z.namelist():
                assert (
                    z.read(filename)
                    == (d / mod.relative_to("/") / filename).read_bytes()
                )
        setup_capture(d, runtime, v6)
        try:
            assert run("start")["running"]
            assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
            guard = (home / "protection.json").read_bytes() if v6 else None
            print("READY", digest, file=reply, flush=True)
            read("status")
            print(json.dumps(run("status")), file=reply, flush=True)
            read("hidden")
            response = refresh_under_load(
                d, runtime, session_id(home), guard, foreground=foreground
            )
            print(json.dumps(response), file=reply, flush=True)
            read("status")
            live = run("status")
            assert live["running"] and live["enabled"] and live["outbound"] == "B"
            assert not live["protection"]["blocked"] and "networkFault" not in live
            print(json.dumps(live), file=reply, flush=True)
        finally:
            run("stop")
            assert_released(home)
            assert snapshot() == start


def drive(pipe, ui, digest):
    from playwright.sync_api import sync_playwright
    from ui_access_test import CALLBACKS

    def write(line):
        pipe.stdin.write(line + "\n")
        pipe.stdin.flush()

    requests = []

    def bridge(cmd):
        requests.append(cmd)
        assert cmd == PREFIX + "status"
        write("status")
        response = pipe.stdout.readline()
        assert json.loads(response)["enabled"]
        return [0, response]

    assert pipe.stdout.readline().strip() == "READY " + digest
    with sync_playwright() as pw, pw.chromium.launch() as browser:
        p = browser.new_page(
            offline=True,
            viewport={"width": 390, "height": 844},
            is_mobile=True,
            has_touch=True,
        )
        errors = []
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.expose_function("bridgeRequest", bridge)
        # No spawn transport here. Hide the visible overview after its very
        # first read. The next status must come from foreground re-entry.
        p.add_init_script(script=BOOTSTRAP + CALLBACKS + "\ndelete window.ksu.spawn;")
        p.goto(ui.as_uri())
        p.locator('#state:has-text("运行中")').wait_for()
        p.evaluate("visible(false)")
        assert requests == [PREFIX + "status"]
        write("hidden")
        assert pipe.stdout.readline().strip() == "WINDOW"
        p.evaluate("visible(true)")
        p.wait_for_function("window.readCount === 2")
        p.locator('#state:has-text("阻断中")').wait_for()
        assert requests == [PREFIX + "status"] * 2 and not errors
        # The second result is the snapshot captured before the guardian
        # was released. Read the recovered generation through the same bridge.
        p.evaluate("visible(false)")
        p.evaluate("visible(true)")
        p.wait_for_function("window.readCount === 3")
        p.locator('#state:has-text("运行中")').wait_for()
        assert requests == [PREFIX + "status"] * 3 and not errors
        p.close()
        print(
            "PASS B visible overview during a protected teardown returns to running on B"
        )


def host():
    if os.name != "nt":
        raise SystemExit(
            "Run from Windows with the same WSL cache as ui_module_test.py"
        )
    wsl = ["wsl.exe", "-d", "Ubuntu-24.04"]
    cache = subprocess.check_output(
        [
            *wsl,
            "-e",
            "bash",
            "-c",
            'printf %s "${CFR_BUILD:-$HOME/.cache/concord-root}"',
        ],
        text=True,
        encoding="utf8",
    )
    cmd = [
        *wsl,
        "-u",
        "root",
        "-e",
        "unshare",
        "--net",
        "env",
        "CFR_BUILD=" + cache,
        "CFR_XTABLES=nft",
        "python3",
        "-B",
        "-u",
        "tools/ui_recovery_fixed_test.py",
        "runner",
    ]
    archive, digest = packaged_module()
    with tempfile.TemporaryDirectory() as temp, ZipFile(archive) as z:
        for name in ("index.html", "ui.css", "manager.js", "app.js"):
            z.extract("webroot/" + name, temp)
        with subprocess.Popen(
            cmd,
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        ) as pipe:
            try:
                drive(pipe, Path(temp) / "webroot/index.html", digest)
            finally:
                pipe.stdin.close()
                assert pipe.wait(timeout=30) == 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        host()
    elif sys.argv[1:] == ["runner"]:
        from network_test import enter

        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        with redirect_stdout(sys.stderr):
            worker(Path(sys.argv[2]), sys.__stdout__)
    else:
        raise SystemExit("usage: python -B -u tools/ui_recovery_fixed_test.py")
