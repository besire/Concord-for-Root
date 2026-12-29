"""Pin both full alpha.4 transcripts, including the exact raw selection bytes.

Concord's StringMapFile writes a two-entry Rust HashMap with a per-process
randomized iteration order. Keep the individual differential test intact.
Independently require both reference byte sequences on every combination.
"""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from ctl_fixture import offline
from equivalence_test import ENTRY, OLD_CTL, Trace, compare, freeze, typed
from smoke import ROOT, SHA
from soak_test import wait_stopped
from source import digest


def selection(data):
    return freeze(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode())


EXPECTED = {
    "7a2a548d2d767c7af6b4d7a8c616b534589435bd0f37a49a95a748832535aff4": selection(
        {"PROXY": "B", ENTRY: "DIRECT"}
    ),
    "1d53c008dffa4a6bee50e571f1d8294c36b1ac4aceadfb159bb8f659809584a2": selection(
        {ENTRY: "DIRECT", "PROXY": "B"}
    ),
}


def scenario(ctl, core):
    with TemporaryDirectory() as tmp:
        trace = Trace(Path(tmp), ctl, core, None)
        try:
            transcript = trace.run()
        finally:
            if (trace.home / "control.sock").exists():
                subprocess.run(
                    [trace.bin, "stop"], cwd=tmp, capture_output=True, timeout=15
                )
                wait_stopped()
        key = freeze(typed(transcript).encode())
        assert key in EXPECTED and len(transcript) == 52, key
        for step, record in enumerate(transcript, 1):
            for snapshot in ("before", "after"):
                changed = 40 <= step <= 51 if snapshot == "after" else 41 <= step <= 52
                if changed:
                    assert (
                        record[snapshot]["runtime/selected.bin"]["sha256"]
                        == EXPECTED[key]
                    ), (step, snapshot)
        return key, transcript


def main():
    work = ROOT / "work"
    old = Path(os.environ["CFR_ALPHA4_CTL"]).resolve()
    assert digest(old) == OLD_CTL and digest(work / "concord") == SHA
    reference = {}
    for label, ctl, core in [
        ("alpha.4", old, work / "concord"),
        ("Rust with frozen core", work / "ctl", work / "concord"),
        ("Rust with rebuilt core", work / "ctl", work / "concord-linux"),
    ]:
        counts = Counter()
        for _ in range(20):
            key, trace = scenario(ctl, core)
            if ctl == old and key not in reference:
                reference[key] = trace
            compare(trace, reference[key], (label, key))
            counts[key] += 1
        assert counts.keys() == EXPECTED.keys(), counts
        print(
            "PASS",
            label,
            "20 complete traces, two exact alpha.4 byte orders",
            dict(counts),
        )
    assert reference.keys() == EXPECTED.keys()


if __name__ == "__main__":
    offline(main)
