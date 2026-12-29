"""Exercise optional loading on real Linux and packaged Android executables."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from ctl_fixture import LOOPBACK
from isolate_fixture import in_chroot
from module_test import packaged_module, prepare
from network_test import core_pid, supervisor_pid
from recovery_test import guardian_pid
from smoke import ROOT, echo
from soak_test import processes, wait_stopped


MESH = """mixed-port: 17891
external-controller: 127.0.0.1:19091
allow-lan: false
log-level: debug
mesh:
  tailscale:
    enable: true
    ephemeral: true
proxies:
  - {name: hop, type: socks5, server: 127.0.0.1, port: 9}
rules:
  - MATCH,DIRECT
"""


def build_probe(directory, android):
    binary = directory / "fixture.so"
    args = [
        "rustc",
        "--edition=2024",
        "--crate-type=cdylib",
        "-C",
        "panic=abort",
        "-O",
        "-o",
        binary,
        ROOT / "tools/loader_fixture.rs",
    ]
    if android:
        args.extend(
            [
                "--target",
                "aarch64-linux-android",
                "-C",
                "linker=" + os.environ["CC_aarch64_linux_android"],
                "-C",
                "link-arg=-Wl,-z,max-page-size=16384",
            ]
        )
    subprocess.run(args, check=True)
    return binary


def mappings(pid):
    data = Path(f"/proc/{pid}/maps").read_bytes()
    assert data and b"libconcord_tsnet" not in data and b"override-probe.so" not in data
    assert b"/libgo.so" not in data and b"/libgccgo" not in data


def exercise(d, android):
    probe = build_probe(d, android)
    if android:
        run, send, _, mod, home, shell, env = prepare(d, packaged_module())
        prefix = shell[:-1]
        root = d
        directory = mod / "bin"
        config = mod / "mesh.yaml"
    else:
        env = dict(os.environ)
        prefix = []
        directory = d / "bin"
        directory.mkdir()
        for src, name in [("ctl", "ctl"), ("concord-linux", "concord")]:
            shutil.copy(ROOT / "work" / src, directory / name)
        root = Path("/")
        config = d / "mesh.yaml"
        home = directory / "test-state"

        def run(action):
            return send(action, "")

        def send(action, data):
            return json.loads(
                subprocess.check_output(
                    [directory / "ctl", action],
                    input=data.encode(),
                    env=env,
                    timeout=20,
                )
            )

    label = "Android" if android else "Linux"

    def local(path):
        return root / path.relative_to("/")

    core = directory / "concord"
    neighbor = directory / "libconcord_tsnet.so"
    override = config.parent / "override-probe.so"
    marker = config.parent / "loaded"
    env.update(CONCORD_TSNET_LIB=str(override), CFR_LOAD_MARKER=str(marker))
    for path in (neighbor, override):
        shutil.copy(probe, local(path))
        positive = dict(env)
        launch = []
        if android:
            launch = ["/bin/qemu", "-E", f"LD_PRELOAD={path}"]
        else:
            positive["LD_PRELOAD"] = str(path)
        version = subprocess.check_output(
            [*prefix, *launch, core, "--version"], env=positive, timeout=10
        )
        assert version.strip() == b"0.1.1"
        assert local(marker).read_bytes() == b"loaded\n"
        local(marker).unlink()
    print("PASS", label, "both load detector controls")

    # Exercise the real optional startup path. The marker also catches a load
    # followed by a failed symbol lookup before the maps snapshot.
    local(config).write_text(MESH)
    for choice in ("override", "neighbor"):
        attempt = dict(env)
        if choice == "neighbor":
            del attempt["CONCORD_TSNET_LIB"]
        with (d / "probe.log").open("wb") as output:
            proc = subprocess.Popen(
                [*prefix, core, "run", "-c", config, "-d", config.parent / choice],
                env=attempt,
                stdout=output,
                stderr=output,
            )
            try:
                deadline = time.monotonic() + 12
                while b"disabled at build time" not in (d / "probe.log").read_bytes():
                    assert proc.poll() is None and time.monotonic() < deadline, (
                        label,
                        choice,
                    )
                    time.sleep(0.04)
                mappings(proc.pid)
                assert not local(marker).exists()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            assert not local(marker).exists()
    print("PASS", label, "mesh startup disabled with override and neighbor")
    send("access", json.dumps(LOOPBACK))
    assert run("sample")["configured"]
    try:
        assert run("start")["running"]
        pid = core_pid(home)
        parent = supervisor_pid(pid)
        guard = guardian_pid(parent)
        assert guard > 1 and set(processes()) == {pid, parent, guard}
        for child in (pid, parent, guard):
            mappings(child)
        echo()
        assert not local(marker).exists()
    finally:
        assert not run("stop")["running"]
        wait_stopped()
    assert not local(marker).exists()
    print("PASS", label, "core, supervisor and guardian mappings, echo, stop")


def main(base):
    for arm in (False, True):
        root = base / ("android" if arm else "linux")
        root.mkdir()
        exercise(root, arm)


if __name__ == "__main__":
    in_chroot(main)
