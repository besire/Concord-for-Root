"""Replace alpha.4 with the Rust ZIP and rehearse returning to the saved pair.

Neither package sees the other's live processes or installed network rules.
Only the candidate reads old state. The rollback restores a matching snapshot
taken while the old controller was stopped, including private core state.
"""

import json
from pathlib import Path
import shutil
import sys
import tempfile

from module_contract_test import old_install, script
from network_test import app, enter, isolated, nodes, other, request, selected
from recovery_test import require_private_port
from soak_test import wait_stopped


def test(d):
    with isolated(d) as (runtime, snapshot, v6, *_):
        run, send, _, mod, home, _, _ = runtime
        before = snapshot()
        installed = old_install(d, mod)
        scope = dict(
            network="apps",
            mode="include",
            enabled=True,
            allow=[app["package"]],
            deny=["test.concord.control"],
            dns=app["dns"],
        )
        if v6:
            scope["protect"] = True

        def clean():
            stopped = run("stop")
            assert not stopped["running"] and not stopped["enabled"]
            wait_stopped()
            assert snapshot() == before
            for name in (
                "control.sock",
                "capture.json",
                "protection.json",
                "protection.next",
                "recovering.json",
                "enabled",
            ):
                assert not (home / name).exists(), name
            for uid in (selected, other):
                request(uid, False, False, quiet=True)

        def verify():
            assert script(runtime, "service.sh") is None
            state = run("status")
            assert state["enabled"] and state["running"]
            assert state["outbound"] == "B" and state["access"] == scope
            assert state["active"] == profile and state["settings"] == prefs
            assert require_private_port(home) == private
            if v6:
                assert state["protection"] == {"blocked": False, "count": 1}
            request(selected, True, True, node=True, quiet=True)
            request(other, False, False, quiet=True)

        send("access", json.dumps(scope))
        prefs = send(
            "preferences", '{"privateProxy":true,"autoRestart":true,"timeout":1450}'
        )["settings"]
        profile = send("import", nodes)["active"]
        assert run("start")["running"]
        try:
            assert send("choose", '{"group":"PROXY","name":"B"}')["outbound"] == "B"
            request(selected, True, True, node=True, quiet=True)
            private = require_private_port(home)
            intent = (home / "enabled").read_bytes()
        finally:
            clean()
        (home / "enabled").write_bytes(intent)
        saved = d / "alpha4-data"
        shutil.copytree(home, saved)
        installed.rename(d / "alpha4")
        (d / "candidate").rename(installed)
        try:
            verify()
            assert send("choose", '{"group":"PROXY","name":"A"}')["outbound"] == "A"
            assert (
                send("preferences", '{"timeout":2850}')["settings"]["timeout"] == 2850
            )
            assert (home / "settings.json").read_bytes() != (
                saved / "settings.json"
            ).read_bytes()
        finally:
            clean()
        home.rename(d / "candidate-data")
        installed.rename(d / "candidate")
        saved.rename(home)
        (d / "alpha4").rename(installed)
        try:
            verify()
        finally:
            clean()
        print(
            "PASS alpha.4 to Rust and back, matching stopped snapshot, B, both lists, authentication, original policy restored"
        )


if __name__ == "__main__":
    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    else:
        assert len(sys.argv) == 3 and sys.argv[1] == "inside"
        test(Path(sys.argv[2]))
