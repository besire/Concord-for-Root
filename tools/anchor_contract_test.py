"""Compare scalar mapping anchors and log timestamps directly with alpha.4."""

import os
from pathlib import Path
import shutil
import socket
from tempfile import TemporaryDirectory

from core_contract_test import simulated
from ctl_fixture import controller, encode, offline
from equivalence_test import OLD_CTL, Trace, compare, freeze, typed
from smoke import ROOT, SHA
from source import digest


def times(binary):
    valid = [
        "9:05:01",
        "0:00:00",
        "23:59:59",
        "01:02:03,1",
        "01:02:03.123456789",
        "09:05:01.123456789012",
    ]
    invalid = ["09:5:01", "09:05:1", "24:00:00", "00:00:60", "12:00:00.", "009:00:00"]
    with controller() as ctl:
        shutil.copy(binary, ctl.bin)
        with simulated(ctl) as api, socket.socket() as mixed:
            mixed.bind(("127.0.0.1", 17891))
            mixed.listen()
            api.routes["GET", "/logs"] = (
                200,
                b"\n".join(
                    encode({"time": t, "level": "warn", "message": "dns"})
                    for t in valid + invalid
                ),
            )
            actual = [item["time"] for item in ctl("log-tail")["logs"]]
            assert actual == valid, actual
            return actual


def anchors(binary, core, baseline):
    cases = [
        ("31001", "port: *p"),
        ('!!int "31001"', "port: *p"),
        ("0x7919", "port: *p"),
        ("'31001'", "port: *p"),
        ("!!str 31001", "port: *p"),
        ("!!int broken", "port: *p"),
        ("true", "port: 31001, udp: *p"),
        ("!!bool 'false'", "port: 31001, udp: *p"),
        ("'true'", "port: 31001, udp: *p"),
        ("ignored", "port: 31001, username: *p"),
    ]
    with TemporaryDirectory() as tmp:
        t = Trace(Path(tmp), binary, core, baseline)
        for n, (key, field) in enumerate(cases):
            t.ids.clear()
            t.home.mkdir(mode=0o700)
            for name, byte in [("secret", b"a"), ("mixed.secret", b"b")]:
                credential = t.home / name
                credential.write_bytes(byte * 64)
                credential.chmod(0o600)
            t(
                "import",
                f"ignored: {{&p {key}: x}}\nproxies: [{{name: A, type: socks5, server: 127.0.0.1, {field}}}]\n",
            )
            assert not t.generation
            if n == 0:
                assert t.transcript[-1]["exit"] == 0
                assert "active.yaml" in t.transcript[-1]["after"]
            t.home.rename(t.root / str(n))
        print(
            "YAML",
            [row["exit"] for row in t.transcript],
            freeze(typed(t.transcript).encode()),
        )
        return t.transcript


def main():
    work = ROOT / "work"
    old = Path(os.environ["CFR_ALPHA4_CTL"]).resolve()
    assert digest(old) == OLD_CTL and digest(work / "concord") == SHA
    assert times(old) == times(work / "ctl")
    print("PASS one-digit hours, subsecond precision, strict minute and second fields")
    baseline = anchors(old, work / "concord", None)
    for core in ("concord", "concord-linux"):
        got = anchors(work / "ctl", work / core, baseline)
        compare(got, baseline, (core,))
    print("PASS anchored keys as aliases, exact CLI response and disk snapshots")


if __name__ == "__main__":
    offline(main)
