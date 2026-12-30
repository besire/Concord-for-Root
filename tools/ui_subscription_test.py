"""Keep the bridge callback pending across user actions, offline in Chromium."""

from playwright.sync_api import sync_playwright
from ui_test import DEMO, FIXTURE, button, click, content, nav, open_page, visible

HOLD = (
    FIXTURE
    + r"""
const originalBridge = window.ksu.exec;
window.ksu.exec = (cmd, opts, key) => {
  const op = cmd.split("bridge.sh ")[1].split(" ")[0];
  if (op === "discard") document.documentElement.dataset.discarded = "true";
  if (op === window.holdNext) {
    delete window.holdNext;
    const done = window[key];
    window[key] = (code, raw) => {
      document.documentElement.dataset.ready = "true";
      window.releaseReply = () => {
        delete document.documentElement.dataset.ready;
        delete window.releaseReply;
        done(code, raw);
      };
    };
  }
  originalBridge(cmd,opts,key);
};
"""
)


def test_sync(browser):
    p = open_page(browser, 320, "dark", HOLD)
    nav(p, "config")
    # Give the mock two remote profiles to catch a stale batch continuing
    # after the user stops or switches profiles.
    click(p, "#create")
    p.fill("#link", "https://example.invalid/?key=private-sub")
    p.fill("#newName", "第二份")
    assert p.input_value("#newHours") == "0"
    p.select_option("#newHours", "12")
    click(p, "#newVia")
    click(p, "#fetchBtn")
    visible(p, "overview")
    nav(p, "config")
    click(p, ".profile.active .round:last-child")
    button(p, "编辑配置")
    assert p.locator("#editVia").get_attribute("aria-checked") == "true"
    assert p.input_value("#editLink") == ""
    assert p.input_value("#editHours") == "12"
    p.select_option("#editHours", "24")
    click(p, "#editVia")
    click(p, "#save")
    visible(p, "config")
    click(p, ".profile.active .round:last-child")
    button(p, "编辑配置")
    assert p.locator("#editVia").get_attribute("aria-checked") == "false"
    assert p.input_value("#editHours") == "24"
    click(p, "#backBtn")
    p.evaluate("window.holdNext='sync'")
    click(p, "#syncAll")
    p.locator('#syncAll[aria-busy="true"]').wait_for()
    assert p.locator('.profile [aria-busy="true"]').count() == 1
    assert p.locator("#syncAll").is_disabled()
    p.locator("html[data-ready]").wait_for()
    nav(p, "overview")
    assert p.locator("#toggle").is_enabled()
    click(p, "#toggle")
    p.locator('#state:has-text("已停止")').wait_for()
    p.evaluate("window.releaseReply()")
    assert p.evaluate('calls.filter(c=>c==="sync").length') == 1
    assert "已停止" in content(p, "state") and "已停止" in content(p, "notice")
    nav(p, "config")
    assert not p.locator("#syncAll").is_disabled()
    assert "正在更新" not in content(p, "profiles")
    click(p, ".profile.active [aria-label^='更新 ']")
    p.locator('#notice:has-text("已更新")').wait_for()
    assert "8 个节点" in content(p, "notice")
    assert "private-sub" not in p.locator("body").inner_text()
    p.close()
    print(
        "PASS routing switch persists, stop ignores old success and terminates a batch"
    )


def test_transfer(browser):
    p = open_page(browser, adapter=HOLD)
    nav(p, "config")
    # Stopping before append finishes must also suppress the final CLI action.
    p.evaluate("window.holdNext='append'")
    click(p, "#syncAll")
    p.locator("html[data-ready]").wait_for()
    click(p, ".profile:not(.active) .profilePick")
    p.locator('.profile.active:has-text("家庭网络")').wait_for()
    p.evaluate("window.releaseReply()")
    p.locator("html[data-discarded]").wait_for()
    assert not p.evaluate('calls.includes("sync")')
    click(p, "#create")
    p.fill("#link", "https://example.invalid/sub")
    p.evaluate("window.holdNext='add'")
    click(p, "#fetchBtn")
    p.locator("html[data-ready]").wait_for()
    assert p.locator("#fetchBtn").is_disabled()
    click(p, "#backBtn")
    nav(p, "tools")
    p.evaluate("window.releaseReply()")
    visible(p, "tools")
    assert p.input_value("#link") == ""
    assert p.locator("#newVia").get_attribute("aria-checked") == "false"
    p.close()
    print(
        "PASS canceled upload is discarded, late add stays on the user's current page"
    )


def test_paste(browser):
    p = open_page(browser, 320)
    nav(p, "config")
    click(p, "#create")
    click(p, "[data-source=paste]")
    visible(p, "pasteBox")
    click(p, "#importText")
    assert "粘贴" in content(p, "notice")
    click(p, "[data-source=remote]")
    p.evaluate("""() => {
      const clipboardData = new DataTransfer();
      clipboardData.setData('text/plain', 'trojan://test-only@host:443#样例\\nsocks5://host:1080#二');
      document.querySelector('#link').dispatchEvent(new ClipboardEvent('paste',{clipboardData, cancelable:true}));
    }""")
    visible(p, "pasteBox")
    assert "样例\nsocks5" in p.input_value("#pasteContent")
    p.fill("#newName", "粘贴节点")
    p.evaluate("window.failOnce='add'")
    click(p, "#importText")
    assert "失败" in content(p, "notice") and "样例" in p.input_value("#pasteContent")
    click(p, "#importText")
    visible(p, "overview")
    assert content(p, "profileTitle") == "粘贴节点" and not p.input_value(
        "#pasteContent"
    )
    assert not p.evaluate("JSON.stringify(localStorage).includes('test-only')")
    p.close()
    print("PASS paste detection, recoverable input on failure and no persisted secrets")


def test_input_limits(browser):
    p = open_page(browser, 320)
    nav(p, "config")
    click(p, ".profile.active .round:last-child")
    button(p, "编辑配置")
    long_token = "https://example.invalid/" + "a" * 8192
    p.fill("#editLink", long_token)
    click(p, "#save")
    assert "8192" in content(p, "notice") and p.input_value("#editLink") == long_token
    p.fill("#editLink", "")
    click(p, "#backBtn")
    click(p, "#create")
    for link in (long_token, "https://example.invalid/" + "字" * 2800):
        p.fill("#link", link)
        click(p, "#fetchBtn")
        assert "8192" in content(p, "notice") and p.input_value("#link") == link
    assert not p.evaluate('calls.includes("append")')

    # A document provider may finish reading a local file after leaving Add.
    click(p, "[data-source=local]")
    p.evaluate(
        "() => { File.prototype.text = () => new Promise(done => window.finishRead=done) }"
    )
    p.set_input_files(
        "#local", {"name": "a.txt", "mimeType": "text/plain", "buffer": b"test"}
    )
    p.wait_for_function("typeof window.finishRead === 'function'")
    click(p, "#backBtn")
    p.evaluate("window.finishRead('socks5://host:1080#late')")
    visible(p, "config")
    assert not p.evaluate('calls.includes("append") || calls.includes("add")')
    p.close()
    print("PASS byte-bound URLs are never truncated or sent, stale file reads ignored")


def test_stopped_groups(browser):
    p = open_page(browser, 320, "dark", HOLD)
    click(p, "#toggle")
    p.locator('#state:has-text("已停止")').wait_for()
    p.evaluate("window.holdNext='groups'")
    click(p, ".current")
    p.locator("html[data-ready]").wait_for()
    nav(p, "overview")
    p.evaluate("window.failOnce='groups'")
    nav(p, "proxy")
    visible(p, "proxySetup")
    assert content(p, "proxySetup") == "重新读取"
    click(p, "#proxySetup")
    visible(p, "planLabel")
    click(p, ".selected .nodeChoice")
    assert p.evaluate("calls.filter(c => c === 'choose').length") == 1
    click(p, '.nodeChoice:has-text("东京")')
    p.locator('.selected:has-text("东京")').wait_for()
    p.evaluate("window.releaseReply()")
    assert "东京" in p.locator(".selected").inner_text()
    assert not p.evaluate(
        "calls.some(c => ['start','restart','delay','group-delay'].includes(c))"
    )
    nav(p, "overview")
    assert "东京" in content(p, "chosen") and "已停止" in content(p, "state")
    p.evaluate("window.manyGroups=true")
    nav(p, "proxy")
    click(p, "#groupPicker")
    click(p, "#sheetItems button:last-child")
    visible(p, "planLabel")
    assert p.locator(".node").count() == 1
    assert p.locator(".nodeName").evaluate("n => n.clientWidth >= n.scrollWidth")
    assert p.locator(".nodeName").evaluate("n => n.clientHeight < n.scrollHeight")
    p.close()
    print(
        "PASS stopped group retry and late response cannot start, probe or overwrite a newer choice"
    )


def test_first_preview(browser):
    p = open_page(browser, 320, "light", "", DEMO + "#first-run")
    visible(p, "welcome")
    click(p, "#first")
    assert p.locator("#newVia").is_hidden()
    click(p, "#backBtn")
    click(p, "#firstPaste")
    visible(p, "pasteBox")
    assert p.locator("#pasteContent").is_disabled()
    click(p, "#importText")
    visible(p, "overview")
    assert "已停止" in content(p, "state")
    assert p.locator("#overview .traffic").is_hidden()
    assert p.locator("#connectivity").is_hidden()
    assert p.get_by_role("button", name="启动", exact=True).count() == 1
    click(p, ".current")
    visible(p, "planLabel")
    assert p.locator("#testGroup").is_hidden() and not p.locator(".latency").count()
    p.fill("#nodeSearch", "东京")
    assert p.locator(".nodeChoice").count() == 1
    click(p, ".nodeChoice")
    p.locator('.selected:has-text("东京")').wait_for()
    click(p, "#locate")
    assert p.input_value("#nodeSearch") == ""
    nav(p, "overview")
    assert "已停止" in content(p, "state") and "东京" in content(p, "chosen")
    click(p, "#global")
    click(p, ".current")
    visible(p, "planLabel")
    assert p.locator("#groupTabs [aria-pressed=true]").inner_text() == "全局选择"
    click(p, '.nodeChoice:has-text("台北")')
    nav(p, "overview")
    assert "台北" in content(p, "chosen")
    click(p, "#direct")
    click(p, ".current")
    visible(p, "config")
    nav(p, "overview")
    assert "已停止" in content(p, "state") and "直连" in content(p, "chosen")
    click(p, "#rule")
    assert "东京" in content(p, "chosen")
    click(p, "#toggle")
    visible(p, "options")
    assert "部分流量可能不经过代理" in content(p, "sheetItems")
    button(p, "推荐")
    p.locator('#state:has-text("运行中")').wait_for()
    assert p.evaluate('state.access.dns === "device" && state.access.rejectIpv6 && !state.access.ipv6')
    assert "运行中" in content(p, "state") and "东京" in content(p, "chosen")
    visible(p, "connectivity")
    nav(p, "proxy")
    visible(p, "testGroup")
    nav(p, "overview")
    click(p, "#toggle")
    assert "已停止" in content(p, "state")
    click(p, "#toggle")
    assert "运行中" in content(p, "state") and p.locator("#options").is_hidden()
    p.close()
    p = open_page(browser, 390, "dark", "", DEMO + "#first-run")
    click(p, "#firstPaste")
    click(p, "#importText")
    click(p, "#toggle")
    visible(p, "options")
    button(p, "保持系统设置")
    p.locator('#state:has-text("运行中")').wait_for()
    assert p.evaluate('state.access.dns === "system" && !state.access.rejectIpv6 && !state.access.ipv6')
    p.close()
    p = open_page(browser, 390, "dark", "", DEMO + "#first-run")
    click(p, "#firstPaste")
    click(p, "#importText")
    p.evaluate('update("access", JSON.stringify({...state.access, dns: "fake-ip"}))')
    click(p, "#toggle")
    p.locator('#state:has-text("运行中")').wait_for()
    assert p.evaluate('state.access.dns === "fake-ip"')
    p.close()
    print(
        "PASS first-run preview, offline picks in rule/global, direct mode and explicit start"
    )


if __name__ == "__main__":
    with sync_playwright() as api:
        with api.chromium.launch() as browser:
            test_sync(browser)
            test_transfer(browser)
            test_paste(browser)
            test_input_limits(browser)
            test_stopped_groups(browser)
            test_first_preview(browser)
