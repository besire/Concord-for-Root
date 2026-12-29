"""One frozen Linux baseline, then change the controller and the core separately.

Supply the verified alpha.4 Linux ctl as CFR_ALPHA4_CTL and pinned work/concord.
No native component under test is built by this script. Only synthetic inputs
are used. A failed comparison reports the step and field, never file contents.
"""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import time

from ctl_fixture import LOOPBACK, encode, offline, unique_object
from network_test import core_pid, supervisor_pid
from profile_contract_test import CUSTOM, ENTRY, INLINE, REVISION
from recovery_test import guardian_pid
from smoke import ROOT, SHA, nodes
from soak_test import processes, wait_stopped
from source import digest

OLD_CTL = "cb20eb9a7a054212b74f55142e5b433e743d726e978865df90d9ad907412f8c6"


def freeze(raw):
    return sha256(raw).hexdigest()


def typed(obj):
    return json.dumps(obj, sort_keys=True, allow_nan=False, ensure_ascii=False)


def compare(actual, reference, step):
    if type(actual) is not type(reference):
        raise AssertionError((step, "type"))
    if isinstance(actual, dict):
        assert actual.keys() == reference.keys(), (
            step,
            actual.keys() ^ reference.keys(),
        )
        for field in actual:
            compare(actual[field], reference[field], (*step, field))
    elif isinstance(actual, (list, tuple)):
        assert len(actual) == len(reference), (step, "count")
        for index, (got, want) in enumerate(zip(actual, reference, strict=True)):
            compare(got, want, (*step, index))
    else:
        assert actual == reference, step


class Trace:
    def __init__(self, root, controller, concord, reference):
        self.root = root
        self.bin = root / "ctl"
        self.home = root / "test-state"
        shutil.copy(controller, self.bin)
        shutil.copy(concord, root / "concord")
        self.transcript = []
        self.reference = reference
        self.ids = {}
        self.birth = int(time.time())
        self.generation = None

    def recent(self, value):
        assert type(value) is int and self.birth - 2 <= value <= time.time() + 2
        return 0

    def public(self, obj):
        if isinstance(obj, dict):
            result = {}
            for key, value in obj.items():
                if key in ("at", "updated"):
                    result[key] = self.recent(value)
                elif key in ("uptime", "memory"):
                    assert type(value) is int and value >= 0
                    if key == "uptime":
                        assert value <= time.time() - self.birth + 2
                    else:
                        assert value > 0
                    result[key] = 0
                else:
                    result[key] = self.public(value)
            return result
        if isinstance(obj, list):
            return [self.public(row) for row in obj]
        if isinstance(obj, str):
            return self.ids.get(obj, obj)
        return obj

    def stable(self, data):
        for key, replacement in self.ids.items():
            data = data.replace(
                b'"' + key.encode() + b'"', b'"' + replacement.encode() + b'"'
            )
        return data

    def snapshot(self):
        if not self.home.exists():
            return {}
        snapshot = {}
        for path in (self.home, *sorted(self.home.rglob("*"))):
            mode = path.lstat().st_mode
            assert not stat.S_ISLNK(mode)
            row = {"kind": stat.S_IFMT(mode), "mode": stat.S_IMODE(mode)}
            if path.is_file():
                data = path.read_bytes()
                if path.name in ("events.json", "profiles.json"):
                    data = re.sub(
                        rb'("(?:Updated|at)":)(\d+)',
                        lambda m: m[1] + str(self.recent(int(m[2]))).encode(),
                        self.stable(data),
                    )
                elif path.name == "started":
                    data = str(self.recent(int(data))).encode()
                row["sha256"] = freeze(data)
            snapshot[str(path.relative_to(self.home))] = row
        return snapshot

    def generation_check(self, action):
        if not (self.home / "control.sock").exists():
            if self.generation is not None:
                assert action in ("stop", "uninstall")
                wait_stopped()
            self.generation = None
            return False
        core = core_pid(self.home)
        parent = supervisor_pid(core)
        members = (core, parent, guardian_pid(parent))
        assert members[-1] > 1 and set(members) == set(processes())
        tag = tuple(
            (pid, Path(f"/proc/{pid}/stat").read_text().split()[21]) for pid in members
        )
        if self.generation is not None:
            if action == "restart":
                assert all(
                    old != new for old, new in zip(tag, self.generation, strict=True)
                )
            else:
                assert tag == self.generation, action
        self.generation = tag
        return True

    def __call__(self, action, body="", *args):
        request = encode(body)
        command = [self.bin, action, *args]
        before = self.snapshot()
        proc = subprocess.run(
            command, input=request, cwd=self.root, capture_output=True, timeout=24
        )
        assert proc.returncode in (0, 1, 2) and not proc.stderr, action
        assert (
            not proc.stdout
            or proc.stdout.count(b"\n") == 1
            and proc.stdout.endswith(b"\n")
        )
        reply = (
            json.loads(proc.stdout, object_pairs_hook=unique_object)
            if proc.stdout
            else None
        )
        if reply is not None:
            assert type(reply) is dict
            for item in reply.get("profiles", []):
                key = item["id"]
                assert re.fullmatch("[a-f0-9]{16}", key)
                self.ids.setdefault(key, f"profile-{len(self.ids) + 1}")
            if "profiles" in reply:
                index = json.loads((self.home / "profiles.json").read_bytes())
                assert [(x["id"], x["updated"]) for x in reply["profiles"]] == [
                    (x["ID"], x["Updated"]) for x in index["Items"]
                ]
        record = dict(
            argv=[action, *args],
            stdin=freeze(self.stable(request)),
            exit=proc.returncode,
            stdout=self.public(reply),
            stderr=proc.stderr.decode(),
            before=before,
            live=self.generation_check(action),
            after=self.snapshot(),
        )
        if self.reference is not None:
            expected = self.reference[len(self.transcript)]
            compare(record, expected, (len(self.transcript) + 1, action))
        self.transcript.append(record)
        return reply

    def run(self):
        self("status")
        self("status", "", "extra")
        self("unknown")
        self("boot")
        self("watch", "", "0" * 32)
        self("unwatch", "", "0" * 32)
        self("start")
        self("groups")
        self("apps")
        self("status")
        for name, byte in (("secret", b"a"), ("mixed.secret", b"7")):
            path = self.home / name
            path.write_bytes(byte * 64)
            path.chmod(0o600)
        self(
            "access",
            {
                **LOOPBACK,
                "enabled": True,
                "allow": ["com.example.one"],
                "deny": ["com.example.two"],
            },
        )
        self("access", {"network": "apps"})
        self("import", "proxies: []")
        first = self("import", INLINE)["active"]
        self("rules", {})
        self("override", dict(id=first, revision=REVISION, custom=CUSTOM))
        self("override", dict(id=first, revision=REVISION, custom=[]))
        self("preferences", {"timeout": 1150, "engine": {"sniff": True}})
        self("preferences", {"engine": {"override": True, "sniff": False}})
        self("preferences", b'{"site":"google","TiMeOuT":1430}')
        self("mode", "direct")
        self("mode", "rule")
        self("history")
        self("clear-history")
        second = self("add", dict(name="a & b", content=nodes))["active"]
        self("rules", {"id": first, "offset": 1, "limit": 1})
        self("edit", {"id": second, "name": "测试 <二> & 文件"})
        self("sync", {"id": first})
        self("remove", {"id": second})
        self("start")
        self("start")
        self("status")
        self("connections")
        self("groups")
        self("choose", dict(group="PROXY", name="B"))
        self("choose", dict(group="PROXY", name="missing"))
        self("reload")
        self("activate", dict(id=first))
        self("groups")
        self("choose", dict(group=ENTRY, name="DIRECT"))
        self("mode", "global")
        self("mode", "rule")
        self("activate", dict(id=second))
        self("rollback")
        self("restart")
        self("stop")
        self("stop")
        self("boot")
        self("remove", dict(id=second))
        self("sample")
        self("history")
        self("uninstall")
        wait_stopped()
        return self.transcript


def main():
    work = ROOT / "work"
    old = Path(os.environ["CFR_ALPHA4_CTL"]).resolve()
    assert digest(old) == OLD_CTL and digest(work / "concord") == SHA
    baseline = None
    for label, ctl, core in [
        ("alpha.4 reference", old, work / "concord"),
        ("Rust with frozen core", work / "ctl", work / "concord"),
        ("Rust with rebuilt core", work / "ctl", work / "concord-linux"),
    ]:
        with TemporaryDirectory() as tmp:
            harness = Trace(Path(tmp), ctl, core, baseline)
            try:
                transcript = harness.run()
            finally:
                if (harness.home / "control.sock").exists():
                    subprocess.run(
                        [harness.bin, "stop"], cwd=tmp, capture_output=True, timeout=15
                    )
                    wait_stopped()
            if baseline is None:
                baseline = transcript
            assert len(transcript) == len(baseline)
            print(
                "PASS",
                label,
                len(transcript),
                "steps",
                freeze(typed(transcript).encode()),
            )


if __name__ == "__main__":
    offline(main)
