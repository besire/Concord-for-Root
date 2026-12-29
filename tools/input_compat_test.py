"""Check the exact alpha.4 results of independent, synthetic input cases.

Use the pinned Linux ctl and core only inside a fresh loopback namespace.
No external host or real subscription is needed. Never print payloads.
"""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from ctl_fixture import LOOPBACK, offline
from equivalence_test import OLD_CTL, Trace, compare, freeze, typed
from smoke import ROOT, SHA, nodes
from source import digest


def cases():
    for name in (
        r"\ud800",
        r"\uDFFF",
        r"\uD800\udC37",
        r"\ud800\ud800\udc00",
        r"\\ud800",
        r"\\\ud800",
        r"raw#-0, -0\udf04",
        "中a/-0",
    ):
        yield "add", '{"name":"' + name + '","content":' + json.dumps(nodes) + "}"
    for raw in (
        b"\xed\xa0\x80",
        b"\xc0",
        b"\xef\xba",
        b"\x80\x81",
        b"\xf4\x90\x80\x80",
    ):
        yield (
            "add",
            b'{"name":"' + raw + b'","content":' + json.dumps(nodes).encode() + b"}",
        )
    for number in (
        "0",
        "-0",
        "-0.0",
        "0.0",
        "-0E0",
        "1e-0",
        "-0x",
        "--0",
        "-00",
        "-0,",
    ):
        yield "preferences", '{"engine":{"idle":' + number + "}}"
    for body in [
        '{"x":"\\\\ud800"}',
        '{"x":1e309}',
        '{"extra":-1e999}',
        '{"x":"\\uD8Z3"}',
        '{"x":1.0.0}',
        '{"x":"\\uD80"}',
    ]:
        yield "add", body
    for x in [
        "127.0.0.1:1#x%",
        "127.0.0.1:1/%ab?x=%",
        "user@127.0.0.1:65536",
        "127.0.0.1:65536/%ZZ",
        "@127.0.0.1:1",
        "127.0.0.1:1%25",
        "127.0.0.1:1/\\path",
        "127.0.0.1:1\\@127.0.0.1:1",
        "127.0.0.1%25:1",
    ]:
        yield "fetch", "https://" + x

    for op, xs in [
        (
            "preferences",
            [
                '{"ſite":"google"}',
                '{"ſITE":"huawei"}',
                '{"diſconnect":true}',
                '{"engine":{"ſniff":true}}',
                '{"ports":{"dnſ":11111}}',
                '{"timeout":-0}',
                '{"timeout":1.0}',
                '{"engine":{"idle":-0}}',
                '{"timeout":1e309}',
            ],
        ),
        (
            "rules",
            [
                '{"offset":-0}',
                '{"offset":2.0}',
                '{"offſet":3}',
                '{"query":"\\ud800"}',
                '{"query":"\\udc11"}',
            ],
        ),
        (
            "choose",
            [
                '{"GROUP":"\\ud800"}',
                '{"name":"\\ud800\\ud800\\udc00"}',
                b'{"name":"\xef\xaf"}',
            ],
        ),
        ("access", ['{"networK":"loopback"}', '{"networK":"loopback","hoſts":[]}']),
        (
            "add",
            [
                '{"linK":"http://127.0.0.1:1"}',
                '{"linK":123}',
                '{"x":1e309}',
                '{"x":-0}',
                '{"x":019}',
                '{"content":"bad\\ud800"}',
                '{"name":"\\ud800","content":"bad"}',
            ],
        ),
    ]:
        for s in xs:
            yield op, s
    for x in [
        "",
        "/%",
        "/%%",
        "/a%20",
        "/a%%2f",
        "?abc=%xx",
        "#abc%XX",
        "?xx=%xx#abcdef",
        "?xx=%xx#abc%2f",
        "?xx=%xx#abc%2",
        "/%2f",
        "/a b",
        "/a\rb",
        "/a\0b",
        "/a\tb",
        "/a#b c",
        "/a\\xx",
        "/a\\@abc",
        "?a=\\b",
        "/?q=1 2",
        "//:1/",
    ]:
        yield "fetch", "https://127.0.0.1:1" + x
    for x in [
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:01",
        "127.0.0.1:65536",
        "127.0.0.1:184467440737095516167",
        "127.0.0.1:-3",
        "127.0.0.1:1e3",
        "[::1]:65536",
        "127.0.0.1%2f:1",
        "127.0.0.%31:1",
        "%20:1",
        "%ff:1",
        "[::1%25lo]:1",
        "127.0.0.1\\:1",
        "@:1",
    ]:
        yield "fetch", "https://" + x + "/"

    for op in "preferences access disconnect choose edit add remove sync activate override rules".split():
        for x in [
            "null",
            "false",
            "0",
            "1.0",
            "{}",
            "[]",
            "{",
            "{} {}",
            '{"x":{"unexpected":true}}',
            '{"x":null}',
            '{"x":"\\ud800"}',
            b'{"x":"\x80"}',
            '{"id":"", "id": 3}',
            '{"id":3,"id":"x"}',
            '{"name":"中文"}',
            '{"name":"\\udc00\\ud800"}',
            '{"name":null}',
            '{"NAME":"bad","name":false,"name":"safe"}',
        ]:
            yield op, x
    for key in [
        "autoRestart",
        "resume",
        "timeout",
        "ports",
        "engine",
        "engine.idle",
        "engine.level",
        "ports.api",
        "ports.dns",
        "site",
        "privateProxy",
    ]:
        for value in [
            None,
            True,
            False,
            129,
            0,
            65535,
            9223372036854775808,
            0.0,
            [],
            {},
            "",
            "google",
            "cloudflare",
            "warning",
            "bad",
        ]:
            x = value
            for k in reversed(key.split(".")):
                x = {k: x}
            yield "preferences", x
    for key in [
        "allow",
        "deny",
        "mode",
        "network",
        "enabled",
        "ipv6",
        "dns",
        "protect",
        "filter",
        "hosts",
        "udp",
        "ports",
        "direct",
        "custom",
    ]:
        for value in [
            None,
            True,
            False,
            7,
            {},
            [None],
            ["demo.game"],
            ["app.a", "app.a"],
            ["com.test"],
            [True],
            [],
            "",
            "loopback",
            "allow",
        ]:
            x = {**LOOPBACK, key: value}
            yield "access", x
    for x in [
        "-1",
        "-0",
        "1",
        "0",
        "null",
        "099",
        "ON",
        "TRUE",
        '"false"',
        "2e6",
        "0xDEADBEEF",
        "2026-01-01",
        "01:02",
        "0.001",
        "é",
        "臺灣",
        "日本",
        "a-b",
        "'a'",
        "'Null'",
        "'🇭🇰 香港 01'",
        "'中 文'",
        "'a & b'",
        "'a:b'",
        "'a#b'",
        "'a # b'",
        "'a,b'",
        "'a: b'",
        "'a`b'",
        r'"a\"b"',
        r'"😀"',
        r'" \u0000"',
        "tag!",
        "a/b",
        "[direct]",
        "!!str true",
        "!!str 013",
        "",
    ]:
        yield (
            "import",
            f"proxies:\n  - name: {x}\n    type: socks5\n    port: 31001\n    server: 127.0.0.1\n",
        )
    for x in [
        "{ name: A, type: socks5, server: 127.0.0.1, port: 31001, " + kv + "}"
        for kv in [
            "username: u, password: 012345",
            "udp: true",
            "udp: yes",
            "tls: true, skip-cert-verify: true",
            "port: 31001",
            "dialer-proxy: DIRECT",
            "smux: {enabled: true}",
            "udp-over-tcp: true",
            "name: B",
            'udp: "true"',
            "udp: !!bool true",
            "udp: null",
        ]
    ]:
        yield "import", "proxies:\n  - " + x + "\n"
    for kv in [
        "",
        "\ufeff",
        "---\n",
        "%YAML 1.1\n---\n",
        "...",
        "xxx: ##\n",
        "rule-providers: {}\n",
        "proxy-providers: {}\n",
        "listeners: []\n",
        "rules: [MATCH]\n",
        "mixed-port: 777\n",
    ]:
        yield "import", kv + nodes
    for command in ("fetch",):
        for url in [
            "",
            "a",
            "http://invalid",
            "https://",
            "https:///test",
            "HTTPS://127.0.0.1:1",
            "https://user:pw@127.0.0.1:1",
            "https://127.0.0.1:1#hello",
            " https://127.0.0.1:1/",
            "https://127.0.0.1:65536",
            "https://127.0.0.1:-1/",
            "https://127.0.0.1:1/%xx",
            "https://[::1]:1/test",
        ]:
            yield command, url


def capture(ctl, core, reference=None):
    with TemporaryDirectory() as tmp:
        t = Trace(Path(tmp), ctl, core, reference)
        for n, (op, data) in enumerate(cases(), 1):
            t.ids.clear()
            t.home.mkdir(mode=0o700)
            for key, x in [("secret", b"a"), ("mixed.secret", b"e")]:
                p = t.home / key
                p.write_bytes(x * 64)
                p.chmod(0o600)
            t(op, data)
            assert not t.generation
            t.home.rename(t.root / str(n))
        return t.transcript


def main():
    work = ROOT / "work"
    old = Path(os.environ["CFR_ALPHA4_CTL"]).resolve()
    assert digest(old) == OLD_CTL and digest(work / "concord") == SHA
    ref = capture(old, work / "concord")
    assert len(ref) == 733
    expected = "e4cbf810a6ba42b14d167cc9984ba4d70387d58413788d46efe96a05a40ec1ae"
    assert freeze(typed(ref).encode()) == expected
    print("PASS alpha.4", len(ref), "independent inputs", expected)
    for core in [work / "concord", work / "concord-linux"]:
        trace = capture(work / "ctl", core, ref)
        compare(trace, ref, (core.name,))
        assert freeze(typed(trace).encode()) == expected
        print("PASS Rust", core.name, len(trace), "independent inputs", expected)


if __name__ == "__main__":
    offline(main)
