"""Run like ui_module_test.py. Reopen the ZIP panel against the same ARM worker."""

import json
from base64 import b64encode
from contextlib import contextmanager
from unittest.mock import patch

import ui_module_test as packaged
from playwright.sync_api import sync_playwright
from smoke import nodes
from ui_module_test import BOOTSTRAP, PREFIX

# Delay only the manager's callbacks. The panel, storage, module and bridge
# are unchanged. The "spawn" callback is a transport fixture. The real watch
# output, frame limits and errors are exercised by core_contract_test.py.
CALLBACKS = """
const original = window.ksu.exec;
window.ksu.exec = (cmd, opts, key) => {
  if (cmd.endsWith(" apps") && window.deferApps) {
    window.deferApps = false;
    window.deliverError = () => window[key]?.(1, "");
  } else original(cmd, opts, key);
};
window.watches = [];
window.ksu.spawn = (sh, args, options, key) =>
  watches.push([sh, JSON.parse(args), options, key]);
window.visible = value => {
  if (value) delete document.hidden;
  else Object.defineProperty(document, "hidden", {configurable:true, value:true});
  document.dispatchEvent(new Event("visibilitychange"));
};
"""


def drive(pipe, ui):
    failures = []
    lost = False
    actions = []

    def bridge(cmd):
        nonlocal lost
        assert cmd.startswith(PREFIX)
        args = cmd.removeprefix(PREFIX).split()
        actions.append(args[:2])
        pipe.stdin.write(json.dumps(cmd) + "\n")
        pipe.stdin.flush()
        code, result = json.loads(pipe.stdout.readline())
        if lost and args[0] == "append":
            # Failure after the inbox write, before the action can commit.
            assert code == 0
            lost = False
            return [1, ""]
        return [code, result]

    def status():
        code, out = bridge(PREFIX + "status")
        assert code == 0
        return json.loads(out)["access"]

    @contextmanager
    def reopen(browser):
        p = browser.new_page(
            viewport={"width": 390, "height": 844},
            is_mobile=True,
            has_touch=True,
            offline=True,
        )
        p.on("pageerror", lambda err: failures.append(str(err)))
        p.on(
            "request",
            lambda req: (
                failures.append("external request")
                if req.url.startswith(("http:", "https:"))
                else None
            ),
        )
        p.expose_function("bridgeRequest", bridge)
        p.add_init_script(script=BOOTSTRAP + CALLBACKS)
        p.set_default_timeout(24000)
        try:
            p.goto(ui.as_uri())
            p.locator("#welcome").wait_for()
            yield p
            assert not failures, failures
        finally:
            p.close()

    def selected(p, mode, label):
        p.locator(f'[data-scope={mode}][aria-pressed="true"]').wait_for()
        p.locator(f'.appItem[aria-pressed="true"]:has-text("{label}")').wait_for()
        assert p.locator('.appItem[aria-pressed="true"]').count() == 1
        assert p.locator("#selectedFilter").inner_text() == "已选 1"

    apps = "#overview [data-page=apps]"
    with sync_playwright() as pw, pw.chromium.launch() as browser:
        with reopen(browser) as p:
            before = status()
            p.evaluate("window.deferApps = true")
            p.locator(apps).tap()
            p.wait_for_function("!!window.deliverError")
            p.evaluate("visible(false); visible(true)")
            p.locator("[data-scope=include]").tap()
            p.locator('.appItem:has-text("测试浏览器")').tap()
            p.evaluate("deliverError()")
            selected(p, "include", "测试浏览器")
            assert p.locator("#appEmpty").is_hidden()
            lost = True
            actions.clear()
            p.locator("#save").tap()
            p.locator('#notice:has-text("失败")').wait_for()
            assert not lost and actions == [
                ["append", actions[0][1]],
                ["discard", actions[0][1]],
                ["status"],
            ]
            assert status() == before
            selected(p, "include", "测试浏览器")
            p.locator("#save").tap()
            p.locator('#currentApp:has-text("仅代理 1")').wait_for()
            allow = {
                **before,
                "enabled": True,
                "mode": "include",
                "allow": ["com.test.browser"],
            }
            assert status() == allow
        print(
            "PASS stale app response, lost append reply, real discard and saved retry"
        )
        with reopen(browser) as p:
            p.locator(apps).tap()
            selected(p, "include", "测试浏览器")
            p.locator("[data-scope=exclude]").tap()
            p.locator('.appItem:has-text("测试相册")').tap()
            selected(p, "exclude", "测试相册")
            p.locator("#save").tap()
            p.locator('#currentApp:has-text("排除 1")').wait_for()
            both = {**allow, "mode": "exclude", "deny": ["com.test.gallery"]}
            assert status() == both
        with reopen(browser) as p:
            p.locator(apps).tap()
            selected(p, "exclude", "测试相册")
            p.locator("[data-scope=include]").tap()
            selected(p, "include", "测试浏览器")
            p.locator("#selectedFilter").tap()
            assert p.locator(".appItem").count() == 1
            p.locator("#save").tap()
            p.locator('#currentApp:has-text("仅代理 1")').wait_for()
            assert status() == {**both, "mode": "include"}
            print("PASS both lists survive two fresh browser contexts and mode changes")

            p.locator("#firstNetwork").tap()
            p.locator("[data-network=loopback]").tap()
            p.locator("#save").tap()
            p.locator('#currentApp:has-text("仅本机代理")').wait_for()
            ident = "a" * 32
            for cmd in (
                "append " + ident + " " + b64encode(nodes.encode()).decode(),
                "import " + ident,
            ):
                assert bridge(PREFIX + cmd)[0] == 0
            p.locator("#refreshBtn").tap()
            p.wait_for_function("document.querySelector('#welcome').hidden")
            p.locator("#toggle").tap()
            p.locator('#state:has-text("运行中")').wait_for()
            p.wait_for_function("watches.length === 1")
            sh, (script, watch, first), opts, key = p.evaluate("watches[0]")
            assert f"{sh} {script} " == PREFIX and watch == "watch" and opts == "{}"
            assert key == "cfr_watch_" + first and len(first) == 32
            actions.clear()
            p.evaluate("visible(false)")
            # One late frame retries the cancellation, even if the watch
            # process had not yet started when unwatch first arrived.
            p.evaluate("""() => {
              const stream=window[watches[0][3]];
              for(let i=0;i<2;i++)stream.stdout.emit("data",'{"up":42,"down":1}');
              stream.emit("exit");
            }""")
            p.evaluate("visible(true)")
            p.wait_for_function("watches.length === 2")
            assert actions == [["unwatch", first], ["unwatch", first], ["status"]]
            second = p.evaluate("watches[1][1][2]")
            assert first != second and not p.evaluate("key=>!!window[key]", key)
            p.locator(apps).tap()
            selected(p, "include", "测试浏览器")
            assert actions[-2:] == [["unwatch", second], ["apps"]]
            print(
                "PASS hide, late watch frames, foreground status, new ID and leave-page cancellation"
            )


if __name__ == "__main__":
    # Reuse the original harness for its ZIP digest checks, worker and cleanup.
    # This replaces only its test scenario for the duration of this invocation.
    with patch.object(packaged, "drive", drive):
        packaged.host()
