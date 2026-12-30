"""Offline CLI, intent, failure and JSON contracts. Run with python3 -B tools/cli_contract_test.py."""

import fcntl
import os
import re
import select
import subprocess
import time
from pathlib import Path

from ctl_fixture import (
    ACCESS,
    LIMIT,
    LOOPBACK,
    controller,
    encode,
    exact_json,
    file_snapshot,
    offline,
    recent,
)
from smoke import nodes

DEFAULTS = {
    "autoRestart": False,
    "privateProxy": False,
    "resume": True,
    "disconnect": True,
    "timeout": 2200,
    "site": "google",
    "dohDomestic": ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
    "dohForeign": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    "ports": {"mixed": 17891, "api": 19091, "tproxy": 17892, "dns": 11053},
    "engine": {
        "concurrent": False,
        "unified": False,
        "sniff": True,
        "override": True,
        "idle": 0,
        "interval": 0,
        "level": "warning",
    },
}
FRESH = {
    "enabled": False,
    "configured": False,
    "rollback": False,
    "running": False,
    "supervised": False,
    "address": "127.0.0.1:17891",
    "paused": False,
    "settings": DEFAULTS,
    "access": {**ACCESS, "rejectIpv6": True},
}
OFFLINE = "核心未运行"


def cold(ctl):
    for args in [(), ("status", "extra"), ("watch", "a" * 32, "extra")]:
        assert ctl.raw(*args, code=2) == b""
    assert not ctl.home.exists()
    exact_json(ctl("status"), FRESH)
    assert ctl.home.stat().st_mode & 0o777 == 0o700
    assert (ctl.home / "control.lock").stat().st_mode & 0o777 == 0o600
    for command in ("unknown", "watch", "unwatch"):
        ctl(command, error="未知操作")
    for command in ("watch", "unwatch"):
        for key in ("", "a" * 31, "b" * 33, "A" * 32, "../" + "a" * 29):
            assert ctl.raw(command, key, code=1) == b""
    key = "0123456789abcdef" * 2
    assert ctl.raw("watch", key, code=1) == b""
    assert not list(ctl.home.glob("watch-*"))
    ctl.write("watch-" + key, b"sentinel")
    assert ctl.raw("watch", key, code=1) == b""
    assert (ctl.home / ("watch-" + key)).read_bytes() == b"sentinel"
    for _ in range(2):
        assert ctl.raw("unwatch", key) == b""
    assert not list(ctl.home.glob("watch-*"))

    # Failure results are single JSON objects. These read-only requests never
    # enter the event journal, even when the core or the Android service is absent.
    for op, body, error in [
        ("apps", "", "无法读取已安装应用，请检查模块权限后刷新"),
        ("groups", "", "请先导入配置"),
        ("rules", {}, "请先添加配置"),
        ("connections", "", OFFLINE),
        ("delay", "DIRECT", "请选择可测速的节点或组"),
        ("group-delay", "G", OFFLINE),
        ("checks", "", OFFLINE),
        ("log-tail", "", OFFLINE),
    ]:
        ctl(op, body, error=error)
    assert ctl("history") == {"events": []}

    failures = [
        ("start", "", "请先添加配置"),
        ("pause", "", "当前没有应用接管"),
        ("restart", "", OFFLINE),
        ("resume", "", OFFLINE),
        ("restore", "", OFFLINE),
        ("reload", "", OFFLINE),
        ("probe", "", OFFLINE),
        ("inspect", "", "没有正在接管的应用"),
        ("flush-dns", "", "请先启用并运行设备 DNS"),
        ("rollback", "", "无上一版配置"),
        ("access", {}, "应用访问控制设置不完整"),
        ("preferences", None, "设置格式不正确"),
        ("fetch", "http://127.0.0.1/private", "请输入有效的 HTTPS 订阅地址"),
        ("import", b"", "请导入单份 Clash YAML 配置"),
        ("add", b"[", "配置参数有误"),
        ("activate", {}, "该配置已不存在"),
        ("edit", {}, "该配置已不存在"),
        ("remove", {}, "该配置已不存在"),
        ("sync", {"id": "missing"}, "该配置没有可更新的订阅"),
        ("override", {}, "请确认本地规则"),
        ("unfix", "", "无效代理组"),
        ("choose", b"[", "请选择节点"),
        ("mode", "rule\n", "无效出站模式"),
        ("disconnect", {}, "请选择要关闭的连接"),
    ]
    for op, body, error in failures:
        ctl(op, body, error=error)
    exact_json(ctl("boot"), {"enabled": False})
    exact_json(ctl("stop"), FRESH)
    events = ctl("history")["events"]
    assert [(e["action"], e["ok"]) for e in events] == [
        *((op, False) for op, _, _ in failures),
        ("boot", True),
        ("stop", True),
    ]
    assert all(
        set(e) == {"action", "ok", "at"}
        and isinstance(e["ok"], bool)
        and recent(e["at"])
        for e in events
    )
    ctl.write("events.json", [dict(e, at=i) for i, e in enumerate([events[0]] * 120)])
    ctl("stop")
    kept = ctl("history")["events"]
    assert len(kept) == 120 and [x["at"] for x in kept[:-1]] == list(range(1, 120))
    assert kept[-1]["action"] == "stop" and kept[-1]["ok"]
    assert ctl("clear-history") == ctl("history") == {"events": []}
    assert not (ctl.home / "secret").exists()
    print(
        "PASS cold status, exact errors, argument counts, watch IDs and event retention"
    )


def decoding(ctl):
    # Unknown fields differ by action. null leaves already initialized scalars
    # alone, duplicate scalar keys take the last value, and names fold case.
    for op, error in [
        ("access", "应用访问控制设置不完整"),
        ("preferences", "设置格式不正确"),
        ("rules", "搜索参数无效"),
        ("override", "请确认本地规则"),
        ("disconnect", "请选择要关闭的连接"),
    ]:
        for bad in ('{"unknown":1}', "{} {}"):
            ctl(op, bad, error=error)
    ctl("choose", {"GROUP": "G", "name": "B", "unknown": 1}, error=OFFLINE)
    ctl("choose", None, error="无效代理组")
    ctl("choose", "{} {}", error="请选择节点")
    ctl("add", "{} {}", error="配置参数有误")
    ctl("add", None, error="请导入单份 Clash YAML 配置")
    for value in ({"id": "1", "all": True}, {"id": 0}, {"all": False}, None):
        ctl("disconnect", value, error="请选择要关闭的连接")
    for value in ("+1", "-1", "01", " 1", "1 ", "18446744073709551616"):
        ctl("disconnect", {"id": value}, error="连接编号无效")
    for value in ("0", "18446744073709551615"):
        ctl("disconnect", {"ID": value}, error=OFFLINE)
    pref = ctl(
        "preferences", '{"timeout":501,"TIMEOUT":500,"timeout":null,"site":null}'
    )
    exact_json(pref, {**FRESH, "settings": {**DEFAULTS, "timeout": 500}})
    assert (
        ctl("preferences", '{"engine":{"level":"silent"}}')["settings"]["timeout"]
        == 500
    )
    # Slow reads are allowed while a serialized command owns control.lock.
    with (ctl.home / "control.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for op in ("checks", "delay", "group-delay"):
            ctl(op, "A", error=OFFLINE, timeout=3)
        assert ctl("log-tail", timeout=3) == {"logs": []}
        assert ctl.raw("watch", "a" * 32, code=1, timeout=3) == b""
    print("PASS per-command decoders, uint64 IDs and reads outside the control lock")


def limits(ctl):
    invalid = "输入过大，最大 2 MiB"
    valid = nodes.encode()
    padded = valid + b"#" + b"x" * (LIMIT - 1 - len(valid))
    first = ctl("import", padded)
    key = first["active"]
    assert re.fullmatch("[0-9a-f]{16}", key) and recent(first["profiles"][0]["updated"])
    profile = dict(
        id=key,
        name="本地配置",
        nodes=2,
        remote=False,
        sample=False,
        updated=first["profiles"][0]["updated"],
        agent="",
        quota=None,
        overrides=0,
    )
    exact_json(
        first,
        {
            **FRESH,
            "configured": True,
            "active": key,
            "hasVisibleGroups": True,
            "planned": {"name": "A"},
            "mode": "rule",
            "profiles": [profile],
        },
    )
    active = ctl.home / "active.yaml"
    original = file_snapshot(active)
    ctl("import", padded + b"x", error=invalid)
    ctl("add", {"content": (padded + b"x").decode()}, error="文件超过 2 MiB")
    envelope = encode({"content": padded.decode(), "ID": "ignored", "extra": True})
    envelope = envelope.ljust(2 * LIMIT + 4096, b" ")
    assert ctl("add", envelope)["active"] == key
    ctl("add", envelope + b" ", error=invalid)
    for op in ("delay", "group-delay", "access", "preferences", "edit"):
        ctl(op, b" " * (LIMIT + 1), error=invalid)
    ctl("fetch", "x" * 8192, error="请输入有效的 HTTPS 订阅地址")
    ctl("fetch", "x" * 8193, error="请提供一份本地文件或单个订阅地址")
    assert file_snapshot(active) == original and not list(ctl.home.glob(".pending-*"))
    print("PASS exact 2 MiB body and add envelope bounds, de-duplication and mtime")


def access(ctl):
    good = {
        **LOOPBACK,
        "enabled": True,
        "mode": "include",
        "allow": ["z.test", "a.test", "z.test"],
        "deny": ["a.test", "b.test", "b.test"],
    }
    names = [' 家里, "客厅" 5G ', "公司"]
    saved = ctl("access", {**good, "wifiPause": names})
    assert saved["wifiConfigured"] and ctl("wifi-list")["names"] == names
    for view in [saved, ctl("status"), ctl("history")]:
        assert "家里" not in str(view)
    ctl("access", {**good, "network": "apps", "protect": True, "wifiPause": names},
        error="异常阻断与 Wi-Fi 自动暂停不能同时启用")
    expected = {**good, "allow": ["a.test", "z.test"], "deny": ["a.test", "b.test"]}
    for mode in ("include", "exclude"):
        expected["mode"] = mode
        assert ctl("access", {**good, "mode": mode})["access"] == expected
        assert ctl.read("access.json") == ctl("status")["access"] == expected
    assert ctl("access", {**good, "allow": ["a.test"] * 10000})["access"]["allow"] == [
        "a.test"
    ]
    for patch, error in [
        ({"uid": 10100}, "应用访问控制设置不完整"),
        ({"allow": None}, "应用访问控制设置不完整"),
        ({"deny": ["invalid"]}, "名单中有无效应用，请重新选择"),
        ({"deny": ["test.app"] * 10001}, "应用名单过长"),
        ({"dns": "127.0.0.1"}, "请选择系统 DNS、设备 DNS 或 fake-ip"),
        (
            {"dns": "1.1.1.1", "filter": {"secondary": "1.1.1.1"}},
            "请选择系统 DNS、设备 DNS 或 fake-ip",
        ),
        (
            {"network": "apps", "dns": "fake-ip"},
            "fake-ip 仅适用于代理全部应用，请先关闭应用名单",
        ),
        (
            {"filter": {"hosts": "192.0.2.1 CFR-PROBE.invalid"}},
            "Hosts 第 1 行地址无效或域名重复",
        ),
        ({"protect": True}, "异常阻断仅适用于非空的应用白名单"),
    ]:
        original = file_snapshot(ctl.home / "access.json")
        ctl("access", {**good, **patch}, error=error)
        assert file_snapshot(ctl.home / "access.json") == original
    ctl(
        "preferences",
        {"privateProxy": True},
        error="请先切到应用代理，再启用本机代理认证",
    )
    print(
        "PASS saved allow/deny lists, case-insensitive host conflict and rejected changes"
    )


def intent(ctl):
    ctl("access", LOOPBACK)
    ctl("sample")
    ctl("preferences", {"autoRestart": True, "resume": False})
    ctl.write("enabled", "1\n")
    lease = dict(ID="b" * 32, Until=int(time.time()) + 120)
    ctl.write("recovering.json", lease)
    ctl.write("recoveries.json", [int(time.time())])
    status = ctl("status")
    assert status["enabled"] and status["recovering"] and not status["supervised"]
    assert not status["running"] and ctl.read("recovering.json") == lease
    ctl("access", LOOPBACK, error="请先重新启动服务或停止并解除阻断，再修改代理范围")
    ctl(
        "preferences",
        {"ports": {"mixed": 18000}},
        error="请先停止服务，再修改端口或本机代理认证",
    )
    assert ctl("boot") == {"enabled": False}
    assert ctl("status")["enabled"] and "recovering" not in ctl("status")
    assert (
        not (ctl.home / "recovering.json").exists()
        and not (ctl.home / "recoveries.json").exists()
    )
    ctl.write("recovering.json", {**lease, "Until": int(time.time()) - 1})
    assert "recovering" not in ctl("status")
    ctl.write("settings.json", b"{")
    error = "模块设置损坏，请检查 settings.json"
    ctl("status", error=error)
    ctl("boot", error=error)
    assert (ctl.home / "fault").read_text() == "开机启动失败，" + error
    stopped = ctl("stop")
    assert not stopped["enabled"] and "fault" not in stopped
    assert (ctl.home / "settings.json").read_bytes() == b"{"
    for _ in range(2):
        assert ctl("uninstall") == {"removed": True} and not ctl.home.exists()
    print(
        "PASS distinct intent, leases, boot opt-out, corrupt settings and repeated removal"
    )


def guardian(ctl):
    ctl("status")
    lock = ctl.home / "supervisor.lock"
    fault = ctl.home / "fault"
    started = ctl.home / "started"
    started.write_bytes(b"1")
    assert ctl.raw("guardian") == b""  # no inherited lock or handshake

    def launch(path, stdout):
        # Inherit the same open file description as the supervisor, and
        # duplicate the reply pipe onto fd 4 exactly as the real parent does.
        with path.open("a+b") as shared:
            fcntl.flock(shared, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fd = shared.fileno()
            return subprocess.Popen(
                ["/bin/sh", "-c", f"exec 3<&{fd} 4>&1; exec ./ctl guardian"],
                cwd=ctl.root,
                env=ctl.env,
                stdin=subprocess.PIPE,
                stdout=stdout,
                stderr=subprocess.PIPE,
                pass_fds=(fd,),
            )

    def finish(child, reason=b""):
        try:
            out, err = child.communicate(reason, timeout=4)
            assert child.returncode == 0 and not out and not err
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

    finish(launch(ctl.home / "unrelated", subprocess.PIPE))
    assert started.is_file() and not fault.exists()
    child = launch(lock, subprocess.PIPE)
    try:
        assert select.select([child.stdout], [], [], 3)[0]
        assert child.stdout.read(1) == b"!"
        assert ctl.raw("supervise", timeout=2) == b""
        assert started.is_file() and not fault.exists()
    finally:
        finish(child, b"x")
    assert started.is_file() and not fault.exists()

    # The supervisor disappeared before reading the acknowledgement. The
    # write hits EPIPE, then EOF must still remove stale state and record loss.
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as broken:
        finish(launch(lock, broken))
    assert not started.exists() and not (ctl.home / "recovering.json").exists()
    assert fault.read_text() == "监督进程已退出，请重新启动代理。"
    with lock.open("rb") as probe:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    print(
        "PASS shared guardian lock, false owner, disarm and broken acknowledgement cleanup"
    )


def journals(ctl):
    ctl("status")
    home = ctl.home
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    old = "00000000-0000-0000-0000-000000000000"
    assert old != boot
    apps = [{"package": "app.one", "uid": 10100}]
    bad = "转发记录损坏，请重启并检查模块"
    # Exact last-operation numbers for the two on-disk formats. Missing Batch
    # means the old per-rule journal. A stale boot is safe to retire without
    # any system commands, but only after validating the complete record.
    for dns, ipv6, legacy, batch in [
        (False, False, 26, 6),
        (True, False, 64, 15),
        (False, True, 49, 12),
        (True, True, 69, 16),
    ]:
        target = {"apps": apps}
        if dns:
            target["dns"] = "device"
        if ipv6:
            target["ipv6"] = True
        for count in (legacy, batch):
            record = dict(
                Target=target, ID="ab123456", Boot=old, Ready=True, Count=count
            )
            if count == batch:
                record["Batch"] = True
            for wrong in (-1, count - 1, count + 1):
                ctl.write("capture.json", {**record, "Count": wrong})
                before = file_snapshot(home / "capture.json")
                assert ctl("status")["networkFault"] == bad
                assert file_snapshot(home / "capture.json") == before
            ctl.write("capture.json", record)
            assert ctl("status") == {
                **FRESH,
                "fault": "监督进程已退出，请重新启动代理。",
            }
            assert not (home / "capture.json").exists()
            ctl("stop")
    # Genuine abandoned intent has no live owner or applied rules. Unlike
    # the race in recovery_window_test, it must still be cleaned and flagged.
    ctl.write(
        "capture.json",
        dict(Target={"apps": apps}, Boot=boot, ID="abcd1234", Count=0, Ready=False),
    )
    assert ctl("status") == FRESH and not (home / "capture.json").exists()
    assert (
        home / "interrupted"
    ).read_text() == "上次接管未完成，请重新应用已保存的范围。"
    ctl("stop")
    guard = dict(Apps=apps, Boot=boot, ID="1234abcd", Count=1, Ready=False)
    ctl.write("protection.next", guard)
    observed = ctl("status")
    assert observed["protection"] == {"count": 1, "blocked": True}
    assert observed["networkFault"] == "异常阻断状态未确认，请点停止并解除阻断"
    assert ctl.read("protection.next") == guard
    assert not (home / "protection.json").exists()
    ctl.write("protection.next", {**guard, "Boot": old})
    assert ctl("status") == FRESH and not (home / "protection.next").exists()
    ctl.write("capture.json", "{")
    ctl.write("enabled", "1\n")
    ctl("uninstall", error=bad)
    assert (home / "capture.json").read_bytes() == b"{" and not (
        home / "enabled"
    ).exists()
    (home / "capture.json").unlink()
    assert ctl("uninstall") == {"removed": True}
    print(
        "PASS journal lengths with system and device DNS, stale boot, true orphan and retained damage"
    )


def main():
    for scenario in (cold, decoding, limits, access, intent, guardian, journals):
        with controller() as ctl:
            scenario(ctl)


if __name__ == "__main__":
    offline(main)
