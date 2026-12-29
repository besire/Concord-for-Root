"""Real checks CLI, disposable trust directory and three loopback TLS peers."""

import ctypes
import json
import os
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import struct
import subprocess
import time

from core_contract_test import serve, simulated
from ctl_fixture import controller, offline
from subscription_cli_test import certificates


SITES = {
    "www.gstatic.com": "google",
    "cp.cloudflare.com": "cloudflare",
    "connectivitycheck.platform.hicloud.com": "huawei",
}


def local_tls(root):
    certificates(root)
    (root / "extensions").write_text(
        "subjectAltName="
        + ",".join(f"DNS:{site}" for site in SITES)
        + "\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-days",
            "1",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "2",
            "-extfile",
            "extensions",
            "-out",
            "sites.pem",
        ],
        check=True,
        cwd=root,
        capture_output=True,
        timeout=10,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "sites.pem", root / "leaf.key")
    return ctx


class Socks(BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(3)

        def read(n):
            data = sock.recv(n, socket.MSG_WAITALL)
            assert len(data) == n
            return data

        assert read(3) == b"\x05\x01\x00"
        sock.sendall(b"\x05\x00")
        assert read(4) == b"\x05\x01\x00\x03"
        host = read(read(1)[0]).decode()
        assert host in SITES and read(2) == b"\x01\xbb"
        self.server.requests.append(host)
        sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")
        with self.server.tls.wrap_socket(sock, server_side=True) as stream:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = stream.recv(1024)
                assert chunk and len(buf) < 4096
                buf += chunk
            assert buf.startswith(b"GET /generate_204 HTTP/1.1\r\n")
            assert b"\r\nHost: " + host.encode() + b"\r\n" in buf
            stream.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def check_load(ctl, proxy, roots):
    # The bundle blocks longer than the full site budget. Only the certs in
    # the directory are usable. Count actual kernel open events, not reads
    # of a mock object. Alternate open/close events prevent coalescing.
    gate = ctl.root / "bundle"
    os.mkfifo(gate)
    libc = ctypes.CDLL(None, use_errno=True)
    events = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    assert events >= 0
    writer = os.open(gate, os.O_RDWR | os.O_NONBLOCK)
    try:
        assert libc.inotify_add_watch(events, os.fsencode(gate), 0x20) > 0
        watch = libc.inotify_add_watch(events, os.fsencode(roots), 0x20 | 0x10)
        assert watch > 0
        with subprocess.Popen(
            [ctl.bin, "checks"],
            cwd=ctl.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(ctl.env, SSL_CERT_FILE=str(gate), SSL_CERT_DIR=str(roots)),
        ) as child:
            try:
                assert select.select([events], [], [], 5)[0]
                assert not proxy.requests
                time.sleep(0.65)
                assert not proxy.requests and child.poll() is None
                os.close(writer)
                writer = None
                out, err = child.communicate(timeout=4)
                assert child.returncode == 0 and not err
            finally:
                if child.poll() is None:
                    child.kill()
        buf = os.read(events, 65536)
        opened = []
        while buf:
            wd, mask, _, length = struct.unpack_from("iIII", buf)
            if wd == watch and mask & 0x20:
                opened.append(buf[16 : 16 + length].rstrip(b"\x00"))
            buf = buf[16 + length :]
        assert opened == [b"", b"test-ca.0"], opened
        assert sorted(proxy.requests) == sorted(SITES)
        values = json.loads(out)["checks"]
        assert set(values) == set(SITES.values())
        assert all(type(ms) is int and 1 <= ms <= 500 for ms in values.values()), values
    finally:
        os.close(events)
        if writer is not None:
            os.close(writer)


def run():
    with controller() as ctl:
        ctl("preferences", {"timeout": 500})
        with (
            simulated(ctl) as api,
            ThreadingTCPServer(("127.0.0.1", 17891), Socks) as proxy,
        ):
            api.routes["GET", "/proxies/PROXY"] = (
                200,
                {"name": "PROXY", "all": ["A"], "now": "A"},
            )
            proxy.tls = local_tls(ctl.root)
            proxy.requests = []
            roots = ctl.root / "roots"
            roots.mkdir()
            (roots / "test-ca.0").write_bytes((ctl.root / "ca.pem").read_bytes())
            with serve(proxy):
                check_load(ctl, proxy, roots)
                proxy.requests.clear()
                ctl.env.update(
                    SSL_CERT_FILE="/dev/null", SSL_CERT_DIR=str(ctl.root / "missing")
                )
                assert ctl("checks") == {"checks": dict.fromkeys(SITES.values(), 0)}
                assert not proxy.requests
    print(
        "PASS one CA directory scan, 650 ms load excluded from 500 ms TLS probes, missing roots return zeros"
    )


if __name__ == "__main__":
    offline(run)
