"""Disposable HTTPS origin for the controller's Rust tests. No external routes."""

import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from subscription_cli_test import LIMIT, certificates


class TestOrigin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body="", **headers):
        payload = body.encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        ua = self.headers.get("User-Agent")
        if ua == "Example/1.0":
            if path.startswith("/broken"):
                return self.reply(200, "proxies: []")
            group = "Unknown" if path.startswith("/regroup") else "Work"
            info = "upload=21; download=43; total=100; expire=2000000000; ignored=secret-path-never-shown"
            return self.reply(
                200,
                "proxies: [{name: Entry, type: socks5, server: '127.0.0.1', port: 31001}]\n"
                f"proxy-groups: [{{name: {group}, type: select, proxies: [Entry]}}]\n",
                **{"Subscription-Userinfo": info},
            )
        if ua != "Clash.Meta":
            return self.reply(400)
        if path == "/profile":
            if url.query != "key=dummy-token" or not self.server.payloads:
                return self.reply(401)
            return self.reply(200, self.server.payloads.pop(0))
        if path == "/ok":
            return self.reply(200, "valid data")
        if path == "/redirect":
            return self.reply(302, Location="/ok")
        if path == "/loop":
            return self.reply(302, Location="/loop")
        if path == "/downgrade":
            return self.reply(302, Location="http://127.0.0.1:1/")
        if path == "/large":
            return self.reply(200, "x" * (LIMIT + 1))
        return self.reply(403, "dummy-token")


def serve(directory):
    certificates(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "leaf.pem", directory / "leaf.key")
    with HTTPServer(("127.0.0.1", 0), TestOrigin) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.payloads = [
            f"proxies: [{{name: {name}, type: socks5, server: '127.0.0.1', port: 31001}}]"
            if name
            else "proxies: []"
            for name in ("First", "Second", "", "Third")
        ]
        worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        print(f"https://127.0.0.1:{server.server_port}", flush=True)
        for line in sys.stdin:
            if line.strip() == "count":
                print(len(server.payloads), flush=True)
        server.shutdown()
        worker.join(timeout=2)
        assert not worker.is_alive()


if __name__ == "__main__":
    serve(Path(sys.argv[1]))
