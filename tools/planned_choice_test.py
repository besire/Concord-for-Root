"""Plan choices offline, then verify Concord's actual readback on loopback."""

import json
import stat
import time

from ctl_fixture import LOOPBACK, controller, file_snapshot, offline
from smoke import nodes


PROFILE = (
    nodes
    + """proxy-groups:
  - {name: 入口, type: select, proxies: [DIRECT, 地区, 自动], default-selected: 地区}
  - {name: 地区, type: select, proxies: [A, B]}
  - {name: 自动, type: url-test, proxies: [A, B], url: http://127.0.0.1:31003/test, lazy: true}
  - {name: 切换, type: fallback, proxies: [A, B], url: http://127.0.0.1:31003/test, lazy: true}
  - {name: 均衡, type: load-balance, proxies: [A, B], url: http://127.0.0.1:31003/test, lazy: true}
rules:
  - MATCH,入口
"""
)
STALE = "配置、选择或服务状态已变化，请刷新后重试"


def choose(ctl, group, name, **kwargs):
    revision = ctl("groups")["revision"]
    return ctl("choose", dict(group=group, name=name, revision=revision), **kwargs)


def stopped(ctl, status):
    for key in ("enabled", "running", "supervised"):
        assert not status[key], key
    for key in ("outbound", "capture", "group", "recovery"):
        assert key not in status, key
    assert not (ctl.home / "control.sock").exists()


def suite():
    with controller() as ctl:
        ctl("access", LOOPBACK)
        first = ctl("import", PROFILE)
        stopped(ctl, first)
        assert first["planned"] == {"name": "A"}
        selected = ctl.home / "runtime/selected.bin"
        active = ctl.home / "active.yaml"
        before = file_snapshot(active)
        view = ctl("groups")
        assert not selected.exists()
        assert view["groups"]["入口"]["now"] == "地区"
        assert view["groups"]["自动"]["now"] == ""
        assert view["order"] == ["入口", "地区", "自动", "切换", "均衡", "GLOBAL"]
        assert "127.0.0.1" not in json.dumps(view)
        revision = view["revision"]
        stale = dict(group="地区", name="A", revision=revision)
        pick = choose(ctl, "地区", "B")
        stopped(ctl, pick)
        assert pick["planned"] == {"name": "B"} and file_snapshot(active) == before
        assert stat.S_IMODE(selected.stat().st_mode) == 0o600
        chosen = file_snapshot(selected)
        ctl("choose", stale, error=STALE)
        ctl("choose", {"group": "地区", "name": "A"}, error="核心未运行")
        choose(ctl, "地区", "C", error="节点不在此组中")
        choose(ctl, "均衡", "A", error="此策略组由核心自动选择")
        assert file_snapshot(selected) == chosen
        assert not ctl("boot")["enabled"]
        print(
            "PASS first read is private, save is atomic, old or invalid choices leave records and service intact"
        )

        assert ctl("start")["outbound"] == "B"
        assert "revision" not in ctl("groups")
        ctl("choose", stale, error=STALE)
        assert ctl("restart")["outbound"] == "B"
        assert ctl("choose", {"group": "地区", "name": "A"})["outbound"] == "A"
        assert ctl("stop")["planned"] == {"name": "A"}
        assert ctl("groups")["groups"]["地区"]["now"] == "A"
        print(
            "PASS imported default and nested selection on first launch, restart and return from live editing"
        )

        assert choose(ctl, "入口", "自动")["planned"] == {
            "name": "自动",
            "automatic": True,
        }
        choose(ctl, "切换", "A")
        assert choose(ctl, "自动", "B")["planned"] == {"name": "B", "preferred": True}
        assert ctl("start")["running"]
        # The health checks use closed loopback ports. Concord routes around
        # an unhealthy URLTest pin and revokes an unhealthy Fallback pin.
        deadline = time.monotonic() + 4
        while True:
            groups = ctl("groups")["groups"]
            if groups["切换"]["fixed"] == "" and groups["自动"]["now"] == "A":
                break
            assert time.monotonic() < deadline
            time.sleep(0.05)
        assert groups["自动"]["fixed"] == "B" and ctl("status")["outbound"] == "A"
        ctl("stop")
        choose(ctl, "切换", "")
        assert choose(ctl, "自动", "")["planned"] == {"name": "自动", "automatic": True}
        assert ctl("start")["running"]
        groups = ctl("groups")["groups"]
        assert groups["自动"]["fixed"] == groups["切换"]["fixed"] == ""
        ctl("stop")
        print(
            "PASS URLTest reports real routing separately from its pin, failed Fallback can switch, explicit unpin"
        )

        rev = ctl("groups")["revision"]
        assert ctl("mode", "direct")["planned"] == {"name": "DIRECT"}
        ctl("choose", dict(stale, revision=rev), error=STALE)
        ctl("mode", "global")
        assert choose(ctl, "GLOBAL", "B")["planned"] == {"name": "B"}
        assert ctl("start")["outbound"] == "B"
        ctl("stop")
        rev = ctl("groups")["revision"]
        other = ctl("import", PROFILE.replace("31002", "31004"))
        assert other["active"] != first["active"]
        ctl("choose", dict(stale, revision=rev), error=STALE)
        stopped(ctl, ctl("status"))
        print(
            "PASS global and direct, stale taps after profile or mode change are rejected"
        )


if __name__ == "__main__":
    offline(suite)
