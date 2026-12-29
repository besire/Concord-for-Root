"""Exercise module shell scripts with BusyBox and an isolated /data mapping."""

import base64
from pathlib import Path
import shutil
import json
import subprocess
import tempfile
from arm_smoke import env, q
from smoke import HOST, nodes, ROOT

with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    data = base / "data"
    bb = data / "adb/ksu/bin/busybox"
    bb.parent.mkdir(parents=True)
    shutil.copy(q / "usr/bin/busybox", bb)
    mod = data / "adb/modules/concord_root"
    shutil.copytree(ROOT / "module", mod)
    (mod / "bin").mkdir()
    shutil.copy(ROOT / "work/ctl", mod / "bin/ctl")
    shutil.copy(HOST, mod / "bin/concord")

    def run(script, *args, ok=True):
        p = subprocess.run(
            [q / "usr/bin/proot", "-b", f"{data}:/data", bb, "sh", mod / script, *args],
            env=env,
            text=True,
            capture_output=True,
            timeout=15,
        )
        assert (p.returncode == 0) == ok, (script, p.stdout, p.stderr)
        return p.stdout

    def bridge(*args, **kw):
        return run("bridge.sh", *args, **kw)

    run("service.sh")
    assert not json.loads(bridge("status"))["enabled"]
    bridge("append", "../invalid", "YWJj", ok=False)
    bridge("append", "aa", "$(false)", ok=False)
    bridge("uninstall", ok=False)
    value = nodes.replace("name: A", "name: 香港 A").encode()
    for i in range(0, len(value), 31):
        bridge("append", "abcd", base64.b64encode(value[i : i + 31]).decode())
    assert json.loads(bridge("import", "abcd"))["configured"]
    assert not (data / "adb/concord_root/inbox/abcd").exists()
    bridge("append", "ff", "IQ==")
    bridge("import", "ff", ok=False)
    assert not (data / "adb/concord_root/inbox/ff").exists()
    assert json.loads(bridge("status"))["configured"]
    run("uninstall.sh")
    assert not (mod / "bin/test-state").exists()
    print(
        "PASS BusyBox cold boot, UTF-8 chunks, rejected input, staging cleanup and uninstall"
    )
