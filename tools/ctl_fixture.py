"""Private CLI fixture for the Linux contract tests. No external downloads."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from smoke import HOST, ROOT

ACCESS = {
    "network": "apps",
    "enabled": False,
    "mode": "exclude",
    "allow": [],
    "deny": [],
    "dns": "system",
}
LOOPBACK = {**ACCESS, "network": "loopback"}
LIMIT = 2 << 20


def offline(suite):
    """Use only loopback, including when a test starts a real Concord process."""
    if not __debug__:
        raise RuntimeError("Python assertions must be enabled")
    if len(sys.argv) == 1:
        subprocess.run(
            [
                "unshare",
                "-Urmpnf",
                "--mount-proc",
                "--kill-child",
                sys.executable,
                "-B",
                "-u",
                sys.argv[0],
                os.readlink("/proc/self/ns/net"),
            ],
            check=True,
        )
        return
    assert len(sys.argv) == 2 and os.getpid() == 1
    assert sys.argv[1] != os.readlink("/proc/self/ns/net")
    assert socket.if_nameindex() == [(1, "lo")]
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    os.umask(0o077)
    suite()


def encode(value):
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return value.encode()


def unique_object(pairs):
    result = dict(pairs)
    assert len(result) == len(pairs), "duplicate JSON response key"
    return result


def exact_json(actual, expected):
    # Python's ordinary equality accepts 1 for true and 0 for false. In the
    # bridge those are distinct JSON types. Ignore only object key order.
    assert json.dumps(actual, sort_keys=True, allow_nan=False) == json.dumps(
        expected, sort_keys=True, allow_nan=False
    )


class Controller:
    def __init__(self, directory):
        self.root = directory
        self.home = directory / "test-state"
        self.bin = directory / "ctl"
        shutil.copy(ROOT / "work/ctl", self.bin)
        (directory / "concord").symlink_to(HOST.resolve(strict=True))
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.lower().endswith("_proxy")
        }

    def raw(self, *args, data=b"", code=0, timeout=18):
        result = subprocess.run(
            [self.bin, *args],
            input=encode(data),
            cwd=self.root,
            env=self.env,
            capture_output=True,
            timeout=timeout,
        )
        # Keep the request, credentials and unfiltered output out of failure logs.
        assert result.returncode == code, (
            args[0] if args else "",
            code,
            result.returncode,
        )
        assert result.stderr == b"", args[:1]
        return result.stdout

    def __call__(self, action, data=b"", *, error=None, timeout=18):
        raw = self.raw(action, data=data, code=int(error is not None), timeout=timeout)
        assert raw.endswith(b"\n") and raw.count(b"\n") == 1, action
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        assert isinstance(result, dict)
        if error is not None:
            assert result == {"error": error}, (action, error)
        else:
            assert "error" not in result, action
        return result

    def read(self, name):
        return json.loads((self.home / name).read_bytes())

    def write(self, name, value):
        (self.home / name).write_bytes(encode(value))


@contextmanager
def controller():
    with tempfile.TemporaryDirectory() as tmp:
        ctl = Controller(Path(tmp))
        try:
            yield ctl
        finally:
            if (ctl.home / "control.sock").exists():
                ctl("stop")


def file_snapshot(path):
    return path.stat().st_mtime_ns, path.read_bytes()


def core_pid(home):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(1)
        sock.connect(str(home / "control.sock"))
        sock.sendall(b"?")
        raw = sock.recv(32)
        assert raw.isdigit() and int(raw) > 1 and Path(f"/proc/{int(raw)}").exists()
        return int(raw)


def recent(timestamp):
    return type(timestamp) is int and abs(time.time() - timestamp) < 60
