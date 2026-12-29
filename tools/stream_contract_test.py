"""Additional alpha.4 fixtures for streaming JSON object decoding and privacy."""

import socket

from core_contract_test import simulated
from ctl_fixture import controller, offline


def run():
    with controller() as ctl, simulated(ctl) as api, socket.socket() as mixed:
        mixed.bind(("127.0.0.1", 17891))
        mixed.listen()
        key = "abc01234" * 4
        for raw, down, up in [
            (b"null", 0, 0),
            (b'{"upTotal":5,"UpTotal":9,"downtotal":8}', 8, 9),
            (b'{"UPTOTAL":1,"upTOTAL":null,"downTotal":null}', 0, 1),
            (b'{"upTotal":-0}', 0, 0),
            (b'{"upTotal":9,"upTotal":10}', 0, 10),
            (b'{"upTotal":9,"x":{"downTotal":true}}', 0, 9),
            (
                b'{"upTotal":-9223372036854775808,"DownTotal":9223372036854775807}',
                2**63 - 1,
                -(2**63),
            ),
        ]:
            api.routes["GET", "/traffic"] = 200, raw * 24
            assert ctl.raw("watch", key) == (
                f'{{"down":{down},"up":{up}}}\n'.encode() * 24
            )
        for raw in [
            b"[4,5]",
            b'{"downTotal":7.0}',
            b'{"upTotal":-0.0}',
            b'{"upTotal":9223372036854775808}',
            b'{"upTotal":"9","upTotal":10}',
        ]:
            api.routes["GET", "/traffic"] = 200, raw * 24
            assert ctl.raw("watch", key, code=1) == b""
            assert not (ctl.home / ("watch-" + key)).exists()

        row = b'{"Time":"23:28:54","LEVEL":"warn","message":"private","Message":"dns","time":null}'
        api.routes["GET", "/logs"] = 200, b"null\n" + row
        assert ctl("log-tail") == {
            "logs": [{"time": "23:28:54", "level": "warn", "category": "DNS 解析"}]
        }
        for bad in [
            b'["23:28:54","info","private"]',
            b'{"message":true,"message":"x"}',
        ]:
            api.routes["GET", "/logs"] = 200, bad
            ctl("log-tail", error="日志读取中断，请重试")
    print(
        "PASS stream shape, case folding, nulls, duplicates, signed counters and redaction"
    )


if __name__ == "__main__":
    offline(run)
