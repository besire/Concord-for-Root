"""Run the Android binaries with an isolated AOSP runtime. Requires tools/runtime.sh."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import urllib.request
from smoke import HOST, ROOT, echo

q = Path(os.getenv("CFR_BUILD", Path.home() / ".cache/concord-root")) / "qemu"
work = ROOT / "work"
runner = [
    q / "usr/bin/qemu-aarch64-static",
    "-L",
    q,
    "-E",
    f"LD_LIBRARY_PATH={q}/system/lib64/bionic:{q}/system/lib64",
]
env = {**os.environ, "LD_LIBRARY_PATH": str(q / "usr/lib/x86_64-linux-gnu")}


def main(d):
    (d / "data/adb/concord_root").mkdir(parents=True)
    status = subprocess.check_output(
        [
            q / "usr/bin/proot",
            "-b",
            f"{d}/data:/data",
            *runner,
            work / "ctl-android",
            "status",
        ],
        env=env,
        cwd=d,
    )
    assert json.loads(status)["running"] is False
    # The Linux test build resolves the working directory relative to itself.
    import shutil

    shutil.copy(work / "ctl", d / "ctl")
    (d / "concord").symlink_to(HOST)
    subprocess.run([d / "ctl", "sample"], check=True, cwd=d, stdout=subprocess.DEVNULL)
    profile = d / "test-state/active.yaml"
    token = (d / "test-state/secret").read_text()
    cmd = [*runner, work / "concord-android"]
    report = json.loads(
        subprocess.check_output([*cmd, "-t", "--android", "-c", profile], cwd=d)
    )
    assert not report["warnings"], report
    print("PASS arm64 controller initial status and Android profile check")
    p = subprocess.Popen([*cmd, "run", "-c", profile, "-d", d / "trial"], cwd=d)
    try:
        for _ in range(80):
            if p.poll() is not None:
                raise RuntimeError("core exited early")
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:19091/proxies/PROXY",
                    headers={"Authorization": "Bearer " + token},
                )
                with urllib.request.urlopen(req, timeout=2) as res:
                    assert json.load(res)["now"] == "DIRECT"
                break
            except OSError:
                time.sleep(0.15)
        else:
            raise RuntimeError("controller timeout")
        echo()
        print("PASS Android arm64 controller readback, SOCKS5 duplex")
    finally:
        p.terminate()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    assert p.returncode == 0, p.returncode
    print("PASS arm64 graceful termination")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        main(Path(d))
