"""Chromium -> private pipe -> packaged bridge.sh -> arm64 ctl -> arm64 Concord.
Only KernelSU callback transport and Android package metadata are fixtures.
The backend has exactly one interface (lo) and its own disposable /data.
"""

from contextlib import ExitStack
from hashlib import sha256
from io import BytesIO
import json
import select
import os
import re
import socket
import subprocess as sp
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
if not __debug__:
    raise RuntimeError("UI module tests require Python assertions")


def packaged_module():
    # The Windows browser and Linux worker must exercise the same bytes
    # even when another build replaces the ZIP during this test.
    build = json.loads((ROOT / "dist/build.json").read_text(encoding="utf-8"))
    assert re.fullmatch(r"Concord-for-Root-[a-zA-Z0-9.-]+-arm64\.zip", build["package"])
    blob = (ROOT / "dist" / build["package"]).read_bytes()
    digest = sha256(blob).hexdigest()
    assert digest == build["sha256"]
    return BytesIO(blob), digest


PREFIX = "sh /data/adb/modules/concord_root/bridge.sh "
BOOTSTRAP = r"""
window.ksu={
  pm(){return {getPackagesInfo(input){return JSON.stringify(JSON.parse(input).map((packageName,i)=>({packageName,appLabel:packageName.endsWith(".browser")?"测试浏览器":"测试相册",uid:10100+i,userId:0,isSystem:false})))}}},
  exec(cmd,_,key){
   window.bridgeRequest(cmd).then(([code,result])=>{
    if(cmd.endsWith(" status"))window.readCount=(window.readCount||0)+1;
    window[key]?.(code,result)
   }).catch(()=>window[key]?.(1,""))
  }
};
"""


def check_rejected(listener):
    # The same listening server is still available. A fresh SOCKS request
    # must be refused or closed without ever opening a second upstream stream.
    with socket.create_connection(("127.0.0.1", 17891), 3) as client:
        client.sendall(bytes([5, 1, 0]))
        assert client.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
        port = listener.getsockname()[1]
        client.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + port.to_bytes(2, "big"))
        try:
            response = client.recv(10, socket.MSG_WAITALL)
            if response[:2] == bytes([5, 0]):
                client.sendall(b"probe")
                assert not client.recv(1)
            else:
                assert not response or response[0] == 5 and response[1] != 0
        except (BrokenPipeError, ConnectionResetError):
            pass
        assert not select.select([listener], [], [], 0.15)[0]


def worker(tmp):
    from module_test import prepare
    from recovery_test import kill_child, wait_until
    from smoke import echo, open_echo

    assert os.getpid() == 1 and list(socket.if_nameindex()) == [(1, "lo")]
    sp.run(["ip", "link", "set", "lo", "up"], check=True)
    d = Path(tmp)
    archive, digest = packaged_module()
    run, _, _, mod, home, prefix, env = prepare(d, archive, network=True)
    pkg = d / "system/bin/cmd"
    pkg.write_text("""#!/bin/sh
case "$*" in
  "package list packages -U --user 0")
    echo package:com.test.browser uid:10100
    echo package:com.test.gallery uid:10101 ;;
  "package list packages -3 --user 0")
    echo package:com.test.browser
    echo package:com.test.gallery ;;
  *) exit 1 ;;
esac
""")
    pkg.chmod(0o755)
    held = ExitStack()
    print("READY", digest, flush=True)
    try:
        for line in sys.stdin:
            cmd = json.loads(line)
            if cmd == "HOLD":
                listener = held.enter_context(open_echo())
                print(listener.getsockname()[1], flush=True)
                continue
            if cmd == "BLOCKED":
                check_rejected(listener)
                held.close()
                print("true", flush=True)
                continue
            if cmd == "ECHO":
                echo()
                print("true", flush=True)
                continue
            if cmd == "CRASH":
                # This worker is PID 1 of a private namespace and the only
                # control socket belongs to its temporary copy of the module.
                kill_child(home, "core")
                wait_until(lambda: (home / "recovering.json").is_file())
                print("true", flush=True)
                continue
            if cmd == "AUTH":
                assert (home / "mixed.secret").stat().st_size == 64
                assert (home / "secret").read_bytes() != (
                    home / "mixed.secret"
                ).read_bytes()
                with socket.create_connection(("127.0.0.1", 17891), 3) as client:
                    client.sendall(bytes([5, 1, 0]))
                    assert client.recv(2, socket.MSG_WAITALL) == bytes([5, 255])
                with socket.create_connection(("127.0.0.1", 17891), 3) as client:
                    # Offer both supported methods and check that the core
                    # chooses authentication. The UI never handles a password.
                    client.sendall(bytes([5, 2, 0, 2]))
                    assert client.recv(2, socket.MSG_WAITALL) == bytes([5, 2])
                # The private port serves HTTP and SOCKS. A 407 challenge
                # must precede any connection to the requested destination.
                with socket.socket() as target:
                    target.bind(("127.0.0.1", 0))
                    target.listen()
                    address = "127.0.0.1:%d" % target.getsockname()[1]
                    with socket.create_connection(("127.0.0.1", 17891), 3) as client:
                        client.sendall(
                            f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode()
                        )
                        with client.makefile("rb") as response:
                            assert response.readline(1024).split()[1] == b"407"
                    assert not select.select([target], [], [], 0.15)[0]
                print("true", flush=True)
                continue
            assert cmd.startswith(PREFIX)
            args = cmd.removeprefix(PREFIX).split(" ")
            assert re.fullmatch("[a-z-]+", args[0])
            assert len(args) in (1, 2, 3)
            if len(args) > 1:
                assert re.fullmatch("[0-9a-f]{32}", args[1])
            if len(args) > 2:
                assert args[0] == "append" and re.fullmatch("[a-zA-Z0-9+/=]+", args[2])
            r = sp.run(
                [*prefix, mod / "bridge.sh", *args],
                text=True,
                capture_output=True,
                env=env,
                timeout=36,
            )
            assert not any(
                secret in r.stdout
                for secret in (
                    "fixture-password",
                    "fixture-user",
                    "https://example.invalid/test",
                )
            )
            for local in (home / "mixed.secret", home / "secret"):
                if local.is_file():
                    assert local.read_text().strip() not in r.stdout
            print(json.dumps([r.returncode, r.stdout]), flush=True)
    finally:
        held.close()
        run("stop")
        assert not (home / "enabled").exists()
        assert not list((home / "inbox").glob("*"))


def runner():
    # The Android core drops its primary GID to 3005.
    from network_test import enter

    with tempfile.TemporaryDirectory() as d:
        enter(d, __file__)


def drive(pipe, ui):
    from playwright.sync_api import sync_playwright

    def execute(cmd):
        pipe.stdin.write(json.dumps(cmd) + "\n")
        pipe.stdin.flush()
        raw = pipe.stdout.readline()
        assert raw, "controller worker exited"
        return json.loads(raw)

    def bridge(cmd):
        assert cmd.startswith(PREFIX)
        return execute(cmd)

    with sync_playwright() as pw, pw.chromium.launch() as browser:
        p = browser.new_page(
            viewport={"width": 390, "height": 844},
            is_mobile=True,
            has_touch=True,
            offline=True,
        )
        errors = []
        p.on("pageerror", lambda err: errors.append(str(err)))
        p.expose_function("bridgeRequest", bridge)
        p.add_init_script(script=BOOTSTRAP)
        p.set_default_timeout(24000)
        p.goto(ui.as_uri())

        def see(selector):
            p.locator(selector).first.wait_for()
            assert not errors, errors

        def tap(selector):
            p.locator(selector).first.tap()
            assert not errors, errors

        see("#welcome")
        tap("#firstPaste")
        see("#pasteBox")
        bad = "socks5://127.0.0.1:31001#测试\nss://broken"
        p.fill("#pasteContent", bad)
        tap("#importText")
        see('#notice:has-text("第 2 行")')
        assert p.input_value("#pasteContent") == bad
        tap("#backBtn")
        see("#welcome")
        assert not p.input_value("#pasteContent")
        print(
            "PASS first paste shows the exact invalid line, no profile and no leftover input"
        )
        tap("#overview [data-page=apps]")
        tap("[data-scope=include]")
        tap('.appItem:has-text("测试浏览器")')
        tap("#save")
        see('#currentApp:has-text("仅代理 1")')
        tap("#firstNetwork")
        tap("[data-network=loopback]")
        tap("#save")
        see('#currentApp:has-text("仅本机代理")')
        tap("#firstFile")
        see("#fileBox")

        def upload(text):
            p.set_input_files(
                "#local",
                {
                    "name": "真实桥接.yaml",
                    "mimeType": "application/yaml",
                    "buffer": text.encode(),
                },
            )

        upload(
            (
                "proxies:\n"
                "  - {name: '上海 / 一', type: socks5, server: 127.0.0.1, port: 31001, username: fixture-user, password: fixture-password}\n"
                "  - {name: '东京 / 二', type: socks5, server: 127.0.0.1, port: 31002}\n"
                "proxy-groups:\n"
                "  - {name: '总入口', type: select, proxies: ['地区 / 组', DIRECT]}\n"
                "  - {name: '地区 / 组', type: select, proxies: ['上海 / 一','东京 / 二']}\n"
                "  - {name: '自动 / 组', type: url-test, proxies: ['上海 / 一','东京 / 二'], url: 'http://127.0.0.1:32003/check', interval: 600, lazy: true}\n"
                "rules:\n"
                "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
                "  - MATCH,总入口\n"
            )
            + "# 分块传输\n" * 2100
        )
        see('#profileTitle:has-text("真实桥接")')
        see('#chosen:has-text("上海 / 一")')
        tap(".current")
        see("#planLabel")
        assert p.locator("#testGroup").is_hidden()
        tap('.nodeChoice:has-text("地区 / 组")')
        tap('.nodeChoice:has-text("东京 / 二")')
        see('.selected:has-text("东京 / 二")')
        assert p.locator(".latency").count() == 0
        tap('#groupTabs button:has-text("自动 / 组")')
        see('#groupNote:has-text("启动后自动选择")')
        assert p.locator(".selected").count() == 0
        tap('.nodeChoice:has-text("东京 / 二")')
        see('#groupNote:has-text("已固定 东京 / 二")')
        tap("#unfix")
        see('#groupNote:has-text("启动后自动选择")')
        tap("nav [data-page=overview]")
        see('#state:has-text("已停止")')
        see('#chosen:has-text("东京 / 二")')
        p.reload()
        see('#chosen:has-text("东京 / 二")')
        assert p.locator("#toggle").get_attribute("aria-label") == "启动"
        tap("#toggle")
        see('#state:has-text("运行中")')
        see('#chosen:has-text("东京 / 二")')
        assert execute("ECHO")
        print(
            "PASS stopped nested selection and URLTest pin/unpin persist through WebUI reload and first launch"
        )
        tap("#proxyNav")
        tap('#groupTabs button:has-text("地区 / 组")')
        # Both nodes point at closed loopback ports. The worker has no route off
        # its private loopback. Exercise the real API on encoded group names.
        tap('.latency[aria-label*="上海"]')
        see('.latency.bad[aria-label*="上海"]')
        tap("#testGroup")
        see('.latency.bad[aria-label*="东京"]')
        assert p.locator(".latency.bad").count() == 2
        assert "均未收到响应" in p.locator("#notice").inner_text()
        print(
            "PASS offline node and group delay, unreachable members remain selectable"
        )
        tap('.nodeChoice:has-text("上海 / 一")')
        see('.selected:has-text("上海 / 一")')
        tap('.nodeChoice:has-text("东京 / 二")')
        see('.selected:has-text("东京 / 二")')
        tap('#groupTabs button:has-text("自动 / 组")')
        see('#groupNote:has-text("自动选择")')
        # A clock correction must not look like a restarted service and
        # reset the group, scroll target or timeout filter mid-selection.
        run_id = p.evaluate("state.runId")
        assert run_id
        p.evaluate("state.uptime += 60")
        tap('.nodeChoice:has-text("东京 / 二")')
        see('#groupNote:has-text("已固定 东京 / 二")')
        assert p.evaluate("state.runId") == run_id
        assert p.locator("#testGroup").is_disabled()
        see('#groupNote:has-text("实际使用 上海 / 一")')
        tap("#sort")
        tap('#sheetItems button:has-text("隐藏超时节点")')
        assert p.locator(".node").count() == 2
        see('.nodeChoice:has-text("上海 / 一") .inUse')
        tap("#locate")
        see('.selected:has-text("东京 / 二")')
        tap("#sort")
        tap('#sheetItems button:has-text("隐藏超时节点")')
        tap("#unfix")
        see('#groupNote:has-text("自动选择")')
        assert not p.locator("#testGroup").is_disabled()
        assert p.locator("#unfix").is_hidden()
        print(
            "PASS manual pin and explicit return to automatic selection on real URLTest group"
        )
        tap("nav [data-page=overview]")
        see('#chosen:has-text("东京 / 二")')
        tap("#direct")
        see('#chosen:has-text("直连")')
        assert p.locator("#proxyNav").is_hidden()
        tap("#rule")
        see('#chosen:has-text("东京 / 二")')
        tap("nav [data-page=config]")
        tap("#create")
        tap("[data-source=local]")
        upload("proxies: []")
        see('#notice:has-text("节点")')
        tap("#backBtn")
        see("#profiles .active")
        assert p.locator(".profile").count() == 1
        assert execute("ECHO")
        tap("nav [data-page=overview]")
        tap("#toggle")
        see('#state:has-text("已停止")')
        p.reload()
        see('#profileTitle:has-text("真实桥接")')
        tap("nav [data-page=tools]")
        tap("#tools [data-page=apps]")
        see('.appItem[aria-pressed=true]:has-text("测试浏览器")')
        assert p.locator(".appItem[aria-pressed=true]").count() == 1
        tap("#backBtn")
        tap("nav [data-page=overview]")
        tap("#toggle")
        see('#chosen:has-text("东京 / 二")')
        assert execute("ECHO")
        tap("nav [data-page=tools]")
        tap("#tools [data-page=engine]")
        tap("#concurrent")
        assert p.get_attribute("#sniff", "aria-checked") == "true"
        tap("#unified")
        p.fill("#keepIdle", "107")
        p.fill("#keepInterval", "20")
        tap("#save")
        see('#engineBrief:has-text("嗅探")')
        tap("#tools [data-page=rules]")
        see('#baseCount:has-text("共 2")')
        tap("#addRule")
        p.fill("#ruleValue", "mobile.test")
        p.select_option("#ruleTarget", "总入口")
        tap("#confirmRule")
        tap("#save")
        see('#ruleBrief:has-text("1 条")')
        tap("#tools [data-page=testing]")
        p.fill("#delayTimeout", "1000")
        p.select_option("#delaySite", "cloudflare")
        tap("#save")
        see('#testBrief:has-text("1000")')
        tap("#tools [data-page=service]")
        tap("#resumeBoot")
        see("#resumeBoot[aria-checked=false]")
        tap("#serviceControls [data-action=reload]")
        see('#notice:has-text("重载")')
        tap("#serviceControls [data-action=restart]")
        tap("#sheetItems button:first-of-type")
        see('#notice:has-text("服务已重启")')
        assert execute("ECHO")
        tap("#backBtn")
        tap("#tools [data-page=journal]")
        see('#logList:has-text("重启服务")')
        tap("#backBtn")
        tap("nav [data-page=overview]")
        tap("#checkNow")
        see('#ms-google:has-text("未通过")')
        p.reload()
        see('#chosen:has-text("东京 / 二")')
        assert p.locator("#boot").inner_text() == "自启关闭"
        tap("nav [data-page=tools]")
        tap("#tools [data-page=rules]")
        see('.priorityRule:has-text("mobile.test")')
        tap("#backBtn")
        port = execute("HOLD")
        tap("#tools [data-page=flows]")
        tap(f'.flow [aria-label="为 127.0.0.1:{port} 设置分流"]')
        see("#ruleEditor")
        assert p.input_value("#ruleType") == "IP-CIDR"
        assert p.input_value("#ruleValue") == "127.0.0.1/32"
        p.select_option("#ruleTarget", "REJECT")
        tap("#save")
        see("#flows")
        assert execute("BLOCKED")
        tap("#backBtn")
        tap("#tools [data-page=diagnose]")
        tap("#probe")
        see('#result:has-text("跳过自检")')
        tap("#backBtn")
        tap("#tools [data-page=rules]")
        see('.priorityRule:first-child:has-text("127.0.0.1/32")')
        tap('.priorityRule [aria-label="删除 127.0.0.1/32"]')
        tap("#sheetItems button:first-of-type")
        tap("#save")
        see('#ruleBrief:has-text("1 条")')
        assert execute("ECHO")
        print(
            "PASS live SOCKS connection to priority rule in ZIP WebUI, new stream rejected, restored after rule removal"
        )
        tap("#tools [data-page=engine]")
        assert p.input_value("#keepIdle") == "107"
        tap("#backBtn")
        tap("nav [data-page=overview]")
        assert execute("ECHO")
        tap("#toggle")
        see('#state:has-text("已停止")')
        print(
            "PASS packaged settings, custom rule, engine reload, restart, failed offline checks, operation history and persistence"
        )
        # Persist the opt-in settings through the real bridge while stopped.
        # This fixture has only lo. Never infer firewall activity from a draft.
        tap("nav [data-page=tools]")
        tap("#tools [data-page=service]")
        tap("#autoRestart")
        see("#autoRestart[aria-checked=true]")
        assert p.locator("#resumeBoot").get_attribute("aria-checked") == "false"
        tap("#backBtn")
        tap("#tools [data-page=network]")
        tap("[data-network=apps]")
        tap("#protect")
        see("#protectDetails")
        tap("#save")
        see('#networkBrief:has-text("异常阻断")')
        p.reload()
        see('#state:has-text("已停止")')
        assert p.locator("#guardLive").is_hidden()
        tap("nav [data-page=tools]")
        tap("#tools [data-page=service]")
        see("#autoRestart[aria-checked=true]")
        tap("#backBtn")
        tap("#tools [data-page=network]")
        see("#protect[aria-checked=true]")
        tap("#protect")
        tap("#save")
        tap('#sheetItems button:has-text("关闭并保存")')
        see("#tools")
        # An empty whitelist leaves the network untouched, and permits the
        # private mixed port and controller probe to run in this namespace.
        tap("#tools [data-page=apps]")
        tap('.appItem[aria-pressed=true]:has-text("测试浏览器")')
        tap("#save")
        tap('#sheetItems button:has-text("继续保存")')
        see('#accessBrief:has-text("白名单为空")')
        tap("#tools [data-page=ports]")
        tap("#privateProxy")
        tap("#save")
        see('#portsBrief:has-text("需认证")')
        tap("nav [data-page=overview]")
        tap("#direct")
        see("#direct[aria-pressed=true]")
        tap("#toggle")
        see('#state:has-text("运行中")')
        assert execute("AUTH")
        # Starting from a real loss, let the UI follow the watchdog through
        # recovery. A slow browser may first observe the completed restart.
        assert execute("CRASH")
        p.evaluate("window.readCount=0")
        tap("#refreshBtn")
        p.wait_for_function("window.readCount>0")
        see('#state:has-text("运行中")')
        assert execute("AUTH")
        tap("nav [data-page=tools]")
        tap("#tools [data-page=journal]")
        see('#logList .logEntry:has-text("异常自动重启") .good:has-text("成功")')
        tap("#backBtn")
        tap("#tools [data-page=ports]")
        see("#privateProxy[aria-checked=true][disabled]")
        tap("#backBtn")
        tap("#tools [data-page=diagnose]")
        tap("#probe")
        see('#result:has-text("双向收发通过")')
        tap("#backBtn")
        tap("nav [data-page=overview]")
        tap("#toggle")
        see('#state:has-text("已停止")')
        print(
            "PASS ZIP guard settings, crash recovery and history, private HTTP 407 and SOCKS authentication before and after restart, authenticated probe and credential redaction"
        )
        tap("#rule")
        see("#rule[aria-pressed=true]:enabled")
        tap("nav [data-page=config]")
        tap("#create")
        tap("[data-source=paste]")
        p.fill("#newName", "粘贴节点")
        p.fill(
            "#pasteContent",
            "socks5://127.0.0.1:31001#本地一\nsocks5://127.0.0.1:31002#本地二",
        )
        tap("#importText")
        see('#profileTitle:has-text("粘贴节点")')
        see('#state:has-text("已停止")')
        assert not p.input_value("#pasteContent")
        tap("#toggle")
        see('#state:has-text("运行中")')
        tap("#proxyNav")
        see('.nodeChoice:has-text("本地一")')
        tap('.nodeChoice:has-text("本地二")')
        see('.selected:has-text("本地二")')
        tap("nav [data-page=overview]")
        see('#chosen:has-text("本地二")')
        tap("#toggle")
        see('#state:has-text("已停止")')
        print(
            "PASS packaged paste, manual start, selection and stop via the ARM64 bridge"
        )
        assert not errors, errors
        p.close()
        print(
            "PASS ZIP WebUI to BusyBox to Android arm64 controller and core, real selection/status, bad import, persistence and local echo"
        )


def host():
    script = "tools/ui_module_test.py"
    cmd = (
        ["wsl", "-d", "Ubuntu-24.04", "-e", "python3"]
        if os.name == "nt"
        else [sys.executable]
    )
    archive, digest = packaged_module()
    print("Test UI package", digest, flush=True)
    with tempfile.TemporaryDirectory() as tmp, ZipFile(archive) as z:
        for item in (
            "webroot/index.html",
            "webroot/ui.css",
            "webroot/manager.js",
            "webroot/app.js",
        ):
            assert z.read(item) == (ROOT / "module" / item).read_bytes()
            z.extract(item, tmp)
        pipe = sp.Popen(
            [*cmd, "-B", "-u", script, "runner"],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            stdin=sp.PIPE,
            stdout=sp.PIPE,
        )
        try:
            assert pipe.stdout.readline().strip() == "READY " + digest
            drive(pipe, Path(tmp) / "webroot/index.html")
        finally:
            pipe.stdin.close()
            assert pipe.wait(timeout=30) == 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        host()
    elif sys.argv[1] == "inside":
        worker(sys.argv[2])
    else:
        runner()
