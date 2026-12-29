"""Use the same offline controller and real core for files, paste and HTTPS."""

from base64 import b64encode, urlsafe_b64encode
import json
from textwrap import fill

from ctl_fixture import LOOPBACK, controller, core_pid, encode, file_snapshot, offline
from smoke import nodes
from subscription_cli_test import endpoint, trust

UUID = "12345678-1234-4567-8234-123456789abc"
PASSWORD = "private-fixture-only"
BAD = "第 {} 行节点链接无效或不支持，请检查订阅"


def encoded(text):
    return urlsafe_b64encode(text.encode()).decode().rstrip("=")


def samples():
    vmess = {
        "v": "2",
        "ps": "东京",
        "add": "127.0.0.1",
        "port": "443",
        "id": UUID,
        "aid": "0",
        "net": "ws",
        "host": "fixture.test",
        "path": "/ws",
        "tls": "tls",
        "sni": "fixture.test",
    }
    return [
        "ss://" + encoded("aes-128-gcm:" + PASSWORD) + "@127.0.0.1:31001#香港",
        "ss://"
        + b64encode(("aes-256-gcm:" + PASSWORD + "@127.0.0.1:31002").encode()).decode()
        + "#香港",
        f"trojan://{PASSWORD}@127.0.0.1:31003?sni=fixture.test#Taipei%2001",
        f"vless://{UUID}@127.0.0.1:31004?encryption=none&security=tls&sni=fixture.test&type=ws&host=fixture.test&path=%2Fws#VLESS",
        "vmess://" + encoded(json.dumps(vmess, ensure_ascii=False)),
        f"hy2://{PASSWORD}@127.0.0.1:31005?sni=fixture.test#HY2",
        f"tuic://{UUID}:{PASSWORD}@127.0.0.1:31006?sni=fixture.test#TUIC",
        f"anytls://{PASSWORD}@127.0.0.1:31007?sni=fixture.test#TLS",
        "socks5://[::1]:31008#SOCKS",
        "http://127.0.0.1:31009#HTTP",
        "https://127.0.0.1:31010#HTTPS",
    ]


def main():
    links = samples()
    expected = [
        "香港",
        "香港-01",
        "Taipei 01",
        "VLESS",
        "东京",
        "HY2",
        "TUIC",
        "TLS",
        "SOCKS",
        "HTTP",
        "HTTPS",
    ]
    raw = "\ufeff# nodes\r\n\r\n  " + "  \r\n   ".join(links) + "  \n"
    with controller() as ctl, endpoint(ctl) as (server, base):
        ctl("access", LOOPBACK)
        first = ctl("import", raw)
        assert first["profiles"][0]["nodes"] == len(links)
        assert (
            ctl("add", {"content": encoded(raw), "name": "节点"})["active"]
            == first["active"]
        )
        assert ctl("start")["group"]["all"] == expected
        original = core_pid(ctl.home)
        contents = (ctl.home / "active.yaml").read_text()
        assert PASSWORD in contents and UUID in contents and "path: /ws" in contents
        assert "skip-cert-verify: true" not in contents
        print(
            "PASS real core accepts all 11 node links, escaped names, duplicate names and IPv6"
        )
        trust(ctl)
        server.profile = fill(b64encode(raw.encode()).decode(), 76).encode()
        result = ctl("fetch", base + "/subscription")
        ident = result["active"]
        assert ident != first["active"] and result["group"]["all"] == expected
        req = {"id": ident}
        ctl("choose", {"group": "PROXY", "name": "SOCKS"})
        server.profile = ("\n".join(links[:-1]) + "\n").encode()
        live = ctl("sync", req)
        assert live["outbound"] == "SOCKS" and live["group"]["all"] == expected[:-1]
        assert core_pid(ctl.home) == original
        print(
            "PASS wrapped HTTPS import, plain update and selected node retained without restart"
        )
        saved = [file_snapshot(ctl.home / n) for n in ("profiles.json", "active.yaml")]
        for extra in [
            "ssr://not-supported",
            "not-a-node",
            "ss://broken",
            "socks5://host:65536#port",
            "https://fixture.test/path?subscription=" + PASSWORD,
            "vless://127.0.0.1:443#missing-id",
        ]:
            server.profile = encoded(links[0] + "\n" + extra).encode()
            ctl("sync", req, error=BAD.format(2))
            assert saved == [
                file_snapshot(ctl.home / n) for n in ("profiles.json", "active.yaml")
            ]
        assert ctl("status")["outbound"] == "SOCKS" and core_pid(ctl.home) == original
        for value in [
            first,
            result,
            live,
            ctl("history"),
            ctl("groups"),
            ctl("status"),
        ]:
            for secret in [PASSWORD, UUID, base, "ss://"]:
                assert secret.encode() not in encode(value)
        print(
            "PASS malformed and mixed lists fail atomically, public data excludes secrets"
        )
        ctl("stop")
        local = ctl("import", nodes)
        assert ctl("import", encoded(nodes))["active"] == local["active"]
        ctl(
            "import",
            encoded("proxy-providers: {a: {}}\n" + nodes),
            error="此配置需要外部 provider，请导入包含节点和规则的内联配置",
        )
        print("PASS wrapped YAML preserves identity and provider rejection")


if __name__ == "__main__":
    offline(main)
