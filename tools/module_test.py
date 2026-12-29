"""Exercise the actual packaged Android executables and scripts in a disposable /data tree."""

import base64
import json
import os
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
from zipfile import ZipFile
from arm_smoke import q
from smoke import ROOT, echo, nodes
from source import NAME, digest


def packaged_module():
    path = ROOT / f"dist/{NAME}-arm64.zip"
    build = json.loads((ROOT / "dist/build.json").read_text(encoding="utf-8"))
    assert build["package"] == path.name and build["sha256"] == digest(path)
    return path


def prepare(d, archive, network=False):
    data = d / "data"
    mod = data / "adb/modules/concord_root"
    home = data / "adb/concord_root"
    home.mkdir(parents=True)
    busy = data / "adb/ksu/bin/busybox"
    busy.parent.mkdir(parents=True)
    shutil.copy(q / "usr/bin/busybox", busy)
    with ZipFile(archive) as z:
        z.extractall(mod)
        for info in z.infolist():
            (mod / info.filename).chmod(info.external_attr >> 16 & 0o777)
    # Use a minimal system tree, without a C++ shared library.
    system = d / "system"
    (system / "lib64").mkdir(parents=True)
    shutil.copytree(q / "system/bin", system / "bin")
    for name in ["libc.so", "libm.so", "libdl.so"]:
        shutil.copy(q / "system/lib64/bionic" / name, system / "lib64" / name)
    shutil.copy(q / "system/lib64/liblog.so", system / "lib64/liblog.so")
    # Only called inside a fresh, unprivileged user + mount + PID namespace.
    assert os.getpid() == 1 and os.getuid() == 0
    maps = [
        list(map(int, r.split()))
        for r in Path("/proc/self/uid_map").read_text().splitlines()
    ]
    assert maps[0][0] == 0 and maps[0][1] != 0 and maps[0][2] == 1
    assert maps[1:] == (
        [[10000, 100000, 1], [10100, 100100, 4], [19999, 109999, 1]] if network else []
    )
    (d / "bin").mkdir()
    for name in ["mkdir", "mv", "rm", "sh"]:
        (d / "bin" / name).symlink_to("/data/adb/ksu/bin/busybox")
    shutil.copy(q / "usr/bin/qemu-aarch64-static", d / "bin/qemu")
    (d / "proc").mkdir()
    (d / "dev").mkdir()
    subprocess.run(["mount", "--bind", "/proc", d / "proc"], check=True)
    for name in ["null", "urandom", "random"]:
        dest = d / "dev" / name
        dest.touch()
        subprocess.run(["mount", "--bind", "/dev/" + name, dest], check=True)
    fmt = d / "formats"
    fmt.mkdir()
    subprocess.run(["mount", "-t", "binfmt_misc", "binfmt_misc", fmt], check=True)
    assert fmt.stat().st_dev != Path("/proc/sys/fs/binfmt_misc").stat().st_dev
    assert set(x.name for x in fmt.iterdir()) == {"register", "status"}
    (fmt / "register").write_text(r":aarch64:M:18:\xb7\x00::/bin/qemu:")
    env = {**os.environ, "PATH": "/bin:/usr/bin"}
    prefix = [shutil.which("chroot"), d, "/bin/sh"]
    mod = Path("/data/adb/modules/concord_root")

    def run(*args, fail=False):
        p = subprocess.run(
            [*prefix, mod / "bridge.sh", *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=24,
        )
        assert (p.returncode != 0) == fail, (args[0], p.stdout, p.stderr)
        return json.loads(p.stdout) if p.stdout else {}

    def send(action, value, fail=False):
        blob = value.encode()
        for i in range(0, len(blob), 4096):
            run("append", "abcdef", base64.b64encode(blob[i : i + 4096]).decode())
        return run(action, "abcdef", fail=fail)

    def launch(*args):
        p = subprocess.run([*prefix, *args], env=env, capture_output=True, timeout=24)
        assert p.returncode == 0, (p.stdout, p.stderr)
        assert run("status")["running"]

    return run, send, launch, mod, home, prefix, env


def check(d, archive):
    run, send, launch, mod, home, prefix, env = prepare(d, archive, network=True)
    assert not run("status")["configured"]
    send(
        "access",
        json.dumps(
            {
                "network": "loopback",
                "enabled": False,
                "mode": "exclude",
                "allow": [],
                "deny": [],
                "dns": "",
            }
        ),
    )
    assert run("sample")["configured"]
    print("PASS Android module first run and configuration validation")
    launch(mod / "bridge.sh", "start")
    try:
        assert run("probe")["running"]
        echo()
        assert send("import", nodes)["group"]["all"] == ["A", "B"]
        assert (
            send("choose", json.dumps({"group": "PROXY", "name": "B"}))["group"]["now"]
            == "B"
        )
        send("import", "proxies: []", fail=True)
        assert run("status")["group"]["now"] == "B"
        assert run("rollback")["group"]["now"] == "DIRECT"
        echo()
        print(
            "PASS Android SOCKS5 duplex, hot reload, selection, invalid input and rollback"
        )
    finally:
        assert not run("stop")["running"]
    assert not (home / "enabled").exists()
    subprocess.run(
        [*prefix, mod / "service.sh"],
        check=True,
        env=env,
        capture_output=True,
        timeout=10,
    )
    assert not run("status")["running"]
    # Restore the persisted enabled flag to model a reboot with the switch on.
    (home / "enabled").write_text("1\n")
    launch(mod / "service.sh")
    try:
        echo()
    finally:
        run("stop")
    subprocess.run(
        [*prefix, mod / "uninstall.sh"],
        env=env,
        check=True,
        capture_output=True,
        timeout=15,
    )
    assert not home.exists()
    print("PASS Android service switch on/off, restart and uninstall")


if __name__ == "__main__":
    from network_test import enter, require_private_network

    if len(sys.argv) == 1:
        with tempfile.TemporaryDirectory() as tmp:
            enter(tmp, __file__)
    elif len(sys.argv) == 3 and sys.argv[1] == "inside":
        require_private_network()
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        check(Path(sys.argv[2]), packaged_module())
    else:
        raise SystemExit("usage: python3 -B -u tools/module_test.py")
