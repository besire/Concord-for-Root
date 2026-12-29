"""Compare each command as the first request against fresh private state."""

import os
from pathlib import Path
from tempfile import TemporaryDirectory

from ctl_fixture import LOOPBACK, offline
from equivalence_test import OLD_CTL, Trace, compare, freeze, typed
from smoke import ROOT, SHA, nodes
from source import digest


def cold(trace, count, args):
    snapshot = trace.root / f"initial-{count}"
    assert not trace.home.exists() and not snapshot.exists()
    # The executable chooses test-state relative to itself. Keep every
    # previous invocation's bytes intact while the next command executes.
    if args[0] in ("sample", "import"):
        trace.home.mkdir(mode=0o700)
        path = trace.home / "secret"
        path.write_bytes(b"a" * 64)
        path.chmod(0o600)
    trace.ids.clear()
    trace(*args)
    assert not trace.generation
    if trace.home.exists():
        trace.home.rename(snapshot)


def main():
    work = ROOT / "work"
    old = Path(os.environ["CFR_ALPHA4_CTL"]).resolve()
    assert digest(old) == OLD_CTL and digest(work / "concord") == SHA
    commands = (
        "start restart status sample boot stop rollback probe inspect apps groups "
        "connections reload flush-dns pause resume restore history clear-history "
        "checks log-tail add sync activate remove fetch import access discard choose "
        "unfix mode delay group-delay preferences edit rules override disconnect unknown"
    )
    cases = [(op, "") for op in commands.split()] + [
        ("access", LOOPBACK),
        ("import", nodes),
        ("preferences", {"privateProxy": True}),
        ("mode", "direct"),
        ("watch", "", "1" * 32),
        ("unwatch", "", "1" * 32),
    ]
    assert len(cases) == 46
    expected = None
    for label, ctl, core in [
        ("alpha.4", old, work / "concord"),
        ("Rust with frozen core", work / "ctl", work / "concord"),
        ("Rust with rebuilt core", work / "ctl", work / "concord-linux"),
    ]:
        with TemporaryDirectory() as tmp:
            trace = Trace(Path(tmp), ctl, core, expected)
            for index, item in enumerate(cases):
                cold(trace, index, item)
            if expected is None:
                expected = trace.transcript
            compare(trace.transcript, expected, (label,))
            print(
                "PASS",
                label,
                len(cases),
                "fresh initial states",
                freeze(typed(trace.transcript).encode()),
            )


if __name__ == "__main__":
    offline(main)
