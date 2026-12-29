"""Exercise fetch/add/edit/sync through the ordinary Linux CLI and loopback TLS."""

import gzip
import ssl
import subprocess
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from ctl_fixture import (
    LIMIT,
    LOOPBACK,
    controller,
    core_pid,
    encode,
    file_snapshot,
    offline,
)
from smoke import ROOT, nodes

TOKEN = "test-only-query-value"
DOWNLOAD = "下载失败，请检查网络或导入本地文件"
CONNECT_FAILED = "订阅连接失败或超时，请切换网络或更换代理节点后重试"
CERT_FAILED = "订阅证书验证失败，请检查系统时间，时间正确时请联系订阅提供方"
QUOTA = "upload=12; Download=34; total=567; expire=1999888777; upload=-5; total=9007199254740992"


def certificates(directory, names="IP:127.0.0.1"):
    # Generated in the fixture, never installed in the OS or shared with the
    # browser. The child process must reject this leaf until given its CA.
    def openssl(*args):
        subprocess.run(
            ["openssl", *args],
            cwd=directory,
            check=True,
            capture_output=True,
            timeout=10,
        )

    # WSL can move the clock back between issuing a certificate and using it.
    start = time.strftime("%y%m%d%H%M%SZ", time.gmtime(time.time() - 60))
    (directory / "index.txt").touch()
    (directory / "ca.cnf").write_text(
        f"""[ca]
default_ca = test
[test]
database = index.txt
serial = serial
private_key = ca.key
certificate = ca.pem
new_certs_dir = .
default_md = sha256
default_startdate = {start}
default_days = 1
policy = subject
[subject]
commonName = supplied
[root]
basicConstraints = critical,CA:TRUE
[server]
subjectAltName = {names}
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
"""
    )
    request = ["req", "-new", "-newkey", "rsa:2048", "-nodes"]
    sign = ["ca", "-config", "ca.cnf", "-batch", "-rand_serial", "-notext"]
    openssl(*request, "-subj", "/CN=Test root", "-keyout", "ca.key", "-out", "ca.csr")
    openssl(*sign, "-selfsign", "-extensions", "root", "-in", "ca.csr", "-out", "ca.pem")
    openssl(*request, "-subj", "/CN=localhost", "-keyout", "leaf.key", "-out", "leaf.csr")
    openssl(*sign, "-extensions", "server", "-in", "leaf.csr", "-out", "leaf.pem")


class Subscription(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        self.server.requests.append((path, self.headers.get("User-Agent")))
        if path.startswith("/hop/"):
            left = int(path.rsplit("/", 1)[1])
            if left:
                self.send_response(302)
                self.send_header("Location", f"/hop/{left - 1}")
                self.end_headers()
                return
        if path in ("/downgrade", "/userinfo"):
            self.send_response(302)
            scheme = "http://" if path == "/downgrade" else "https://user@"
            self.send_header(
                "Location", f"{scheme}127.0.0.1:{self.server.server_port}/unexpected"
            )
            self.end_headers()
            return
        if path == "/denied":
            self.send_response(403)
            self.end_headers()
            self.wfile.write(TOKEN.encode())
            return
        body = self.server.profile
        self.send_response(200)
        self.send_header("Subscription-Userinfo", self.server.quota)
        if path in ("/limit", "/overflow"):
            size = LIMIT + int(path == "/overflow")
            body = gzip.compress((body + b"\n#").ljust(size, b"x"))
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def endpoint(ctl):
    certificates(ctl.root)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ctl.root / "leaf.pem", ctl.root / "leaf.key")
    with HTTPServer(("127.0.0.1", 0), Subscription) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.profile, server.quota, server.requests = nodes.encode(), QUOTA, []
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield server, f"https://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join(timeout=2)
            assert not worker.is_alive()


def trust(ctl):
    ctl.env["SSL_CERT_FILE"] = str(ctl.root / "ca.pem")


def transport(ctl, server, base):
    def fetch(path, error=None):
        return ctl("fetch", base + path + "?key=" + TOKEN, error=error)

    ctl("fetch", "https://private-sub.invalid/" + TOKEN,
        error="订阅域名解析失败，请检查地址拼写或更换 DNS")
    ctl("fetch", "https://127.0.0.1:1/" + TOKEN, error=CONNECT_FAILED)
    fetch("/untrusted", CERT_FAILED)
    assert not server.requests
    trust(ctl)
    for path in ("/downgrade", "/userinfo", "/hop/5"):
        fetch(path, DOWNLOAD)
    fetch("/denied", "订阅服务器返回 403")
    fetch("/overflow", "下载不完整或超过 2 MiB")
    assert [path for path, _ in server.requests] == [
        "/downgrade",
        "/userinfo",
        "/hop/5",
        "/hop/4",
        "/hop/3",
        "/hop/2",
        "/hop/1",
        "/denied",
        "/overflow",
    ]
    assert (
        not (ctl.home / "profiles.json").exists() and not (ctl.home / "secret").exists()
    )
    assert fetch("/hop/4")["configured"]
    assert [p for p, _ in server.requests[-5:]] == [
        f"/hop/{n}" for n in range(4, -1, -1)
    ]
    assert len(fetch("/limit")["profiles"]) == 2
    assert all(ua == "Clash.Meta" for _, ua in server.requests)
    print(
        "PASS DNS and connection failures, untrusted TLS, redirects 4/5, downgrade, user info, HTTP errors and inflated size"
    )


def lifecycle(ctl, server, base):
    trust(ctl)
    link = base + "/profile?key=" + TOKEN
    ctl("access", LOOPBACK)
    state = ctl("fetch", " " + link + "\n")
    key = state["active"]
    profile = state["profiles"][0]
    assert (
        profile["name"] == "远程订阅" and profile["remote"] and profile["agent"] == ""
    )
    assert profile["quota"] == {
        "upload": 12,
        "download": 34,
        "total": 567,
        "expire": 1999888777,
    }
    assert ctl.read("profiles.json")["Items"][0]["Link"] == link
    assert (ctl.home / "profiles.json").stat().st_mode & 0o777 == 0o600
    assert ctl("add", {"name": "订阅", "link": link})["active"] == key
    assert server.requests == [("/profile", "Clash.Meta")] * 2
    ctl("start")
    active = ctl.home / "active.yaml"
    original = core_pid(ctl.home)
    ctl("choose", {"group": "PROXY", "name": "B"})
    first = file_snapshot(active)
    req = {"id": key, "name": "新名称", "agent": "TestClient/1"}
    ctl("edit", req)
    assert len(server.requests) == 2 and file_snapshot(active) == first
    ctl("edit", {**req, "agent": "bad\nagent"}, error="请求标识需为一行可见的英文字符")
    server.profile = nodes.replace("name: A", "name: New").encode()
    server.quota = "upload=22; expire=253402300800; total=-3"
    sync = {"id": key, "link": base + "/unexpected", "agent": "ignored"}
    next_state = ctl("sync", sync)
    assert next_state["active"] == key and next_state["rollback"]
    assert (
        len(next_state["profiles"]) == 1 and next_state["profiles"][0]["quota"] is None
    )
    assert next_state["group"]["all"] == ["New", "B"] and next_state["outbound"] == "B"
    assert server.requests[-1] == ("/profile", "TestClient/1")
    saved = file_snapshot(active), file_snapshot(ctl.home / "profiles.json")
    server.profile = b"proxies: []"
    ctl("sync", sync, error="需要 1 至 1000 个 proxies 节点")
    assert saved == (file_snapshot(active), file_snapshot(ctl.home / "profiles.json"))
    assert ctl("status")["outbound"] == "B"
    reverted = ctl("rollback")
    assert (
        reverted["profiles"][0]["quota"] == profile["quota"]
        and active.read_bytes() == first[1]
    )
    assert core_pid(ctl.home) == original

    local = ctl("sample")["active"]
    stopped_at = file_snapshot(active)
    server.profile = nodes.replace("name: B", "name: Third").encode()
    result = ctl("sync", sync)
    assert result["active"] == local and result["outbound"] == "DIRECT"
    assert file_snapshot(active) == stopped_at and core_pid(ctl.home) == original
    assert ctl("activate", {"id": key})["group"]["all"] == ["A", "Third"]
    assert len(server.requests) == 5 and not (ctl.home / "preview.yaml").exists()
    for public in [
        state,
        next_state,
        result,
        ctl("history"),
        ctl("status"),
        active.read_bytes(),
    ]:
        assert TOKEN.encode() not in encode(public) and base.encode() not in encode(
            public
        )
    assert (ctl.home / "secret").read_bytes() not in encode(ctl("status"))
    ctl("stop")
    print(
        "PASS deduplication, UA and quota, live sync, atomic refusal, rollback and inactive sync"
    )


def provider_groups(ctl, server, base):
    trust(ctl)
    ctl("access", LOOPBACK)
    server.profile = b"""proxies:
  - {name: US, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: USTrial, type: socks5, server: 192.0.2.2, port: 1080}
  - {name: Excluded, type: http, server: 192.0.2.3, port: 8080}
  - {name: Unbundled, type: easytier}
"""
    profile = (ROOT / "controller/src/config/fixtures/providers.yaml").read_text()
    ctl("import", profile.replace("https://example.test", base))
    assert ctl("groups")["groups"]["Main"]["all"] == []
    ctl("start")
    assert ctl("reload")["running"]
    groups = ctl("groups")["groups"]
    assert groups["Main"]["all"] == ["US", "USTrial"]
    assert groups["All"]["all"] == ["US"]
    ctl("stop")
    print("PASS provider-only import, HTTPS download, type and group filters, live reload")


def scheduled(ctl, server, base):
    trust(ctl)
    ctl("access", LOOPBACK)
    key = ctl("add", {"link": base + "/scheduled", "updateHours": 12})["active"]
    ctl("edit", {"id": key, "name": "Scheduled", "viaCurrent": True})
    index = ctl.read("profiles.json")
    index["Items"][0]["Updated"] -= 12 * 3600
    ctl.write("profiles.json", index)
    server.profile = nodes.replace("name: B", "name: Fresh").encode()
    assert len(server.requests) == 1
    ctl("start")
    for _ in range(100):
        events = ctl("history")["events"]
        if events[-1]["action"] == "sync":
            break
        time.sleep(0.05)
    assert events[-1]["action"] == "sync" and events[-1]["ok"], events
    status = ctl("status")
    assert status["group"]["all"] == ["A", "Fresh"]
    assert status["profiles"][0]["updateHours"] == 12
    assert len(server.requests) == 2
    ctl("stop")
    print("PASS supervisor syncs an overdue subscription through the running proxy")


def main():
    for case in (transport, lifecycle, provider_groups, scheduled):
        with controller() as ctl, endpoint(ctl) as (server, base):
            case(ctl, server, base)


if __name__ == "__main__":
    offline(main)
