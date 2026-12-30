"""Exercise the actual module UI with an isolated KernelSU adapter in Chromium."""

import json
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
WEB = (ROOT / "module/webroot/index.html").as_uri()
DEMO = (ROOT / "dist/Concord-Preview.html").as_uri()
SNAPS = ROOT / "work/review"
FIXTURE = (
    (ROOT / "tools/demo.js").read_text(encoding="utf-8")
    + r"""
window.calls=[];window.pending={};
window.ksu={...mockKSU,exec(cmd,opts,key){
 const prefix="sh /data/adb/modules/concord_root/bridge.sh ";
 if(!cmd.startsWith(prefix))throw Error("unexpected shell");
 const [op,id,b64,extra]=cmd.slice(prefix.length).split(" ");
 if(extra || id && !/^[0-9a-f]{32}$/.test(id)||b64&&!/^[a-zA-Z0-9+/=]+$/.test(b64))throw Error("invalid shell arguments");
 calls.push(op);
 if(op==="unwatch"){
   if(pending[id]){clearInterval(pending[id].timer);pending[id].obj.emit("exit",0);delete pending[id]}
   return window[key](0,"")
 }
 if(window.failOnce===op){delete window.failOnce;return window[key](1,JSON.stringify({error:"模拟操作失败"}))}
 if(window.invalidStatus && op==="status"){delete window.invalidStatus;return window[key](0,"{}")}
 const cb=window[key];
 window[key]=(code,out)=>{
  if(!out)return cb(code,out);
  const data=JSON.parse(out);
  if(data.access&&window.routeFailed)data.routeEvent={ok:false};
  if(data.access&&window.interrupted){
    if(op==="start")window.interrupted=false;
    else{delete data.capture;data.networkFault="转发检查失败";data.canReapply=true}
  }
  if(data.access&&window.crash){
    if(["start","restore","stop"].includes(op))delete window.crash;
    else {
      const count=data.capture?.count;
      delete data.capture;
      data.supervised=data.running=window.crash==="live";
      data.recovering=window.crash==="recovering";
      data.fault="监督进程异常退出";
      if(data.access.protect)data.protection={count,blocked:true};
      if(data.running){data.networkFault="转发检查失败";data.canReapply=true}
    }
  }
  if(data.events&&window.recoveryEvents)data.events.push(...window.recoveryEvents)
  if(data.access&&window.startEmpty){data.configured=false;data.profiles=[];data.access.enabled=false;data.running=data.enabled=data.supervised=false;delete data.capture}
  if(op==="apps"&&window.extraApps){
    for(let i=0;i<window.extraApps;i++)data.apps.push({package:"test.app.p"+i,uid:12000+i,system:false})
  }
  if(op==="apps"&&window.delayApps)return setTimeout(()=>cb(code,JSON.stringify(data)),200);
  if(op==="groups"&&window.manyGroups){
    for(let i=0;i<14;i++){
     const name="长名称分组"+i+" · 很长的中文分组名称";
     data.order.push(name);data.groups[name]={name,all:["节点😀".repeat(20)],type:"Selector",now:"节点😀".repeat(20),hidden:i===13}
    }
  }
  return cb(code,JSON.stringify(data))
 };
 return mockKSU.exec(cmd,opts,key)
}};
"""
)
STREAM = r"""
window.ksu.spawn=(cmd,args,opt,key)=>{
 const [path,action,id]=JSON.parse(args);
 if(cmd!=="sh"||path!=="/data/adb/modules/concord_root/bridge.sh"||action!=="watch"||!/^[a-f0-9]{32}$/.test(id))throw Error("bad stream");
 const obj=window[key];let n=0;
 calls.push("watch");
 const timer=setInterval(()=>obj.stdout.emit("data",JSON.stringify({up:25000000+5000*n,down:790000000+3000*n++})),80);
 pending[id]={timer,obj};
};
"""


def open_page(browser, width=390, theme="light", adapter=FIXTURE, url=WEB):
    p = browser.new_page(
        viewport={"width": width, "height": 844},
        color_scheme=theme,
        is_mobile=True,
        has_touch=True,
        locale="zh-CN",
        offline=True,
    )
    p.set_default_timeout(3500)
    p.errors = []
    p.on("pageerror", lambda e: p.errors.append(str(e)))
    p.on(
        "request",
        lambda r: (
            p.errors.append("external request")
            if r.url.startswith(("http:", "https:"))
            else None
        ),
    )
    if adapter:
        p.add_init_script(script=adapter)
    p.goto(url)
    p.locator('#state:has-text("正在读取")').wait_for(state="hidden")
    return p


def visible(p, id):
    p.locator("#" + id).wait_for(state="visible")
    assert p.evaluate("document.documentElement.scrollWidth<=window.innerWidth"), (
        id,
        p.viewport_size,
    )
    assert not p.errors, p.errors


def snap(p, name):
    SNAPS.mkdir(exist_ok=True, parents=True)
    p.screenshot(path=SNAPS / ("v6-" + name + ".png"), animations="disabled")


def click(p, sel):
    p.locator(sel).first.tap()
    assert not p.errors, p.errors


def button(p, label):
    host = p.locator("#sheetItems") if p.locator("#options").is_visible() else p
    host.get_by_role("button", name=label, exact=True).tap()


def nav(p, page):
    click(p, "nav [data-page=" + page + "]")
    visible(p, page)


def content(p, id):
    return p.locator("#" + id).inner_text()


def back(p):
    p.evaluate("history.back()")


def main_path(browser):
    p = open_page(browser)
    visible(p, "overview")
    assert p.locator("nav button:visible").count() == 4
    assert not p.locator("#preview").is_visible()
    assert content(p, "chosen") == "香港 · 01"
    click(p, "#direct")
    assert not p.locator("#proxyNav").is_visible() and content(p, "chosen") == "直连"
    click(p, "#global")
    nav(p, "proxy")
    assert content(p, "groupTabs").splitlines()[0] == "全局选择"
    nav(p, "overview")
    click(p, "#rule")
    nav(p, "proxy")
    assert content(p, "groupTabs") == "PROXY"
    assert p.locator(".node").count() == 8
    assert p.locator(".latency").first.inner_text() == "42 ms"
    click(p, "#testGroup")
    p.locator('.latency:has-text("45 ms")').first.wait_for()
    click(p, "#sort")
    button(p, "按延迟排序")
    p.fill("#nodeSearch", "东京")
    assert p.locator(".node").count() == 1
    click(p, ".latency")
    p.locator('.latency:has-text("ms")').first.wait_for()
    click(p, ".nodeChoice")
    click(p, "#locate")
    assert p.locator(".selected .nodeName").inner_text() == "东京 · 01"
    nav(p, "overview")
    assert content(p, "chosen") == "东京 · 01"
    click(p, "#overview [data-page=apps]")
    visible(p, "appList")
    assert p.locator(".appItem").count() == 8
    assert content(p, "selectedFilter") == "已选 2"
    click(p, "[data-scope=include]")
    p.fill("#appSearch", "浏览器")
    assert p.locator(".appItem").count() == 1
    click(p, ".appItem")
    p.fill("#appSearch", "10105")
    click(p, "#allApps")
    assert content(p, "selectedFilter") == "已选 2"
    click(p, "[data-filter=system]")
    assert p.locator(".appItem:disabled").count() == 0
    shared = p.locator('.appItem:has-text("共享 UID")')
    shared.tap()
    assert shared.get_attribute("aria-pressed") == "true"
    shared.tap()
    click(p, "#allApps")
    assert content(p, "selectedFilter") == "已选 7"
    click(p, "#allApps")
    click(p, "#selectedFilter")
    assert p.locator(".appItem").count() == 2
    click(p, "[data-scope=exclude]")
    p.locator("#appList").get_by_text("音乐", exact=True).wait_for()
    click(p, "[data-scope=include]")
    p.locator("#appList").get_by_text("浏览器", exact=True).wait_for()
    back(p)
    visible(p, "options")
    assert "保存" in content(p, "sheetTitle")
    button(p, "继续编辑")
    click(p, "#save")
    visible(p, "overview")
    assert "仅代理 2" in content(p, "currentApp")
    click(p, "#toggle")
    assert content(p, "state") == "已停止"
    click(p, "#toggle")
    assert "仅代理 2" in content(p, "currentApp")
    nav(p, "tools")
    click(p, "#tools [data-page=apps]")
    click(p, "#selectedFilter")
    click(p, "#allApps")
    click(p, "#save")
    assert content(p, "sheetTitle") == "白名单为空"
    button(p, "返回选择")
    click(p, "#backBtn")
    button(p, "放弃更改")
    visible(p, "tools")
    assert "仅代理 2" in content(p, "accessBrief")
    click(p, "#tools [data-page=network]")
    assert p.locator("[data-dns=fake-ip]").is_disabled()
    assert p.locator("[data-ipv6=direct]").get_attribute("aria-pressed") == "true"
    assert p.locator("#tether").get_attribute("aria-checked") == "false"
    assert "IPv6 数据直连" in content(p, "tetherNote")
    click(p, "#tether")
    click(p, "[data-ipv6=reject]")
    assert "改用 IPv4" in content(p, "ipv6Note")
    click(p, "[data-ipv6=proxy]")
    assert "IPv6 数据直连" not in content(p, "tetherNote")
    assert "IPv4 + IPv6" in content(p, "networkNote")
    click(p, "[data-network=loopback]")
    assert not p.locator("#ipv6Form").is_visible()
    click(p, "[data-network=apps]")
    assert p.locator("[data-ipv6=proxy]").get_attribute("aria-pressed") == "true"
    click(p, '[data-dns="device"]')
    snap(p, "network-390")
    p.evaluate('window.failOnce="access"')
    click(p, "#save")
    visible(p, "network")
    assert p.input_value("#dns") == "device" and "失败" in content(p, "notice")
    click(p, "#save")
    assert "设备 DNS" in content(p, "networkBrief")
    assert "IPv4 + IPv6" in content(p, "networkBrief")
    click(p, "#tools [data-page=network]")
    assert p.locator("[data-ipv6=proxy]").get_attribute("aria-pressed") == "true"
    assert p.locator("#tether").get_attribute("aria-checked") == "true"
    click(p, "[data-ipv6=direct]")
    click(p, "[data-ipv6=proxy]")
    assert p.locator("#save").is_hidden()
    click(p, "#backBtn")
    click(p, "#tools [data-page=diagnose]")
    p.evaluate("window.routeFailed = true")
    click(p, "#refreshBtn")
    p.locator('#error:has-text("自愈失败")').wait_for()
    p.evaluate("window.routeFailed = false")
    click(p, "#inspect")
    assert p.locator("#error").is_hidden()
    assert int(content(p, "tcpHits")) > 0
    assert "IPv6 命中 TCP 23" in content(p, "hitNote")
    click(p, "#probe")
    assert "通过" in content(p, "result")
    click(p, "#backBtn")
    click(p, "#tools [data-page=flows]")
    assert p.locator(".flow").count() == 3
    p.fill("#flowSearch", "直连")
    assert p.locator(".flow").count() == 1
    click(p, "#backBtn")
    assert p.locator(".flow").count() == 0
    nav(p, "config")
    assert "已跳过本地规则集「自定义规则」" in content(p, "profiles")
    click(p, ".profile:not(.active) .profilePick")
    nav(p, "overview")
    assert "已跳过本地规则集" in content(p, "hint")
    nav(p, "config")
    click(p, ".profile.active .round")
    button(p, "本地规则集")
    with p.expect_file_chooser() as chooser:
        button(p, "补充「自定义规则」")
    chooser.value.set_files({"name":"rules.list","mimeType":"text/plain","buffer":b"example.net"})
    p.locator('#profiles .selectionChange:has-text("已跳过本地规则集")').wait_for(state="hidden")
    nav(p, "overview")
    assert "已跳过本地规则集" not in content(p, "hint")
    nav(p, "proxy")
    assert "节点选择" in content(p, "groupTabs") and "影音" in content(p, "groupTabs")
    click(p, "#groupPicker")
    button(p, "影音")
    assert "节点选择" in content(p, "list")
    nav(p, "config")
    click(p, "#rollback")
    assert "日常订阅" in p.locator(".profile.active").inner_text()
    click(p, ".profile:not(.active) .round")
    button(p, "移除配置")
    button(p, "移除")
    assert p.locator(".profile").count() == 1
    p.close()
    print(
        "PASS modes, proxy selection, latency, app scope, save/discard, restart, profiles, flows, recovery and diagnostics"
    )


def first_run(browser):
    p = open_page(browser, 320, "light", FIXTURE + "window.interrupted=true;")
    visible(p, "repair")
    assert "检查" in content(p, "state")
    click(p, "#repair")
    assert content(p, "state") == "运行中" and p.locator("#repair").is_hidden()
    p.close()
    p = open_page(browser, 320, "dark", FIXTURE + "window.startEmpty=true;")
    visible(p, "first")
    assert "IPv4 · " in content(p, "firstNetworkLabel")
    assert p.locator("#proxyNav").is_hidden()
    snap(p, "first-run")
    click(p, "#firstNetwork")
    click(p, "[data-dns=fake-ip]")
    assert "临时地址" in content(p, "dnsNote")
    click(p, "#save")
    assert "fake-ip" in content(p, "firstNetworkLabel")
    click(p, "#overview [data-page=apps]")
    visible(p, "appList")
    assert p.locator("#useAccess").get_attribute("aria-checked") == "false"
    click(p, ".appItem")
    assert p.locator("#useAccess").get_attribute("aria-checked") == "true"
    click(p, "#save")
    assert "设备 DNS" in content(p, "firstNetworkLabel")
    click(p, "#firstFile")
    visible(p, "fileBox")
    back(p)
    visible(p, "first")
    click(p, "#first")
    visible(p, "add")
    click(p, "#fetchBtn")
    assert "HTTPS" in content(p, "notice")
    click(p, "[data-source=local]")
    p.set_input_files(
        "#local",
        {
            "name": "over.yaml",
            "mimeType": "application/yaml",
            "buffer": b"a" * (2097152 + 1),
        },
    )
    assert "2 MiB" in content(p, "notice")
    p.evaluate("window.startEmpty=false")
    p.fill("#newName", "中文标题")
    p.set_input_files(
        "#local",
        {
            "name": "nodes.yaml",
            "mimeType": "application/yaml",
            "buffer": ("# 样例\n" * 12000).encode(),
        },
    )
    visible(p, "overview")
    assert content(p, "profileTitle") == "中文标题"
    assert p.evaluate('calls.filter(a=>a==="append").length') >= 4
    nav(p, "config")
    click(p, "#create")
    p.fill("#link", "https://example.invalid/profile?test=private")
    p.fill("#newName", "<b>示例</b>")
    click(p, "#fetchBtn")
    visible(p, "overview")
    assert p.input_value("#link") == "" and content(p, "profileTitle") == "<b>示例</b>"
    assert "private" not in p.locator("body").inner_text()
    p.close()
    print(
        "PASS fresh state, disabled-list entry, HTTPS guard, upload bounds, chunked UTF-8 and safe labels"
    )


def compatibility(browser):
    for variant, expected in [
        (
            "window.ksu.getPackagesInfo=mockKSU.pm().getPackagesInfo;delete window.ksu.pm;",
            "浏览器",
        ),
        ("delete window.ksu.pm;", "com.example.browser"),
        (
            "window.ksu.pm=()=>({getPackagesInfo:()=>[{appLabel:'wrong',packageName:'com.example.browser',userId:1,uid:10102},{appLabel:'wrong',packageName:'com.example.browser',uid:12345}]});",
            "com.example.browser",
        ),
    ]:
        p = open_page(browser, 320, "light", FIXTURE + variant)
        click(p, "#overview [data-page=apps]")
        p.fill("#appSearch", "com.example.browser")
        assert p.locator(".appItem b").text_content() == expected
        click(p, ".appItem")
        assert content(p, "selectedFilter") == "已选 3"
        p.close()
    p = open_page(
        browser, 320, "dark", FIXTURE + "window.extraApps=520;window.manyGroups=true;"
    )
    click(p, "#overview [data-page=apps]")
    visible(p, "appList")
    assert p.locator(".appItem").count() == 528
    p.evaluate("window.marker=document.querySelector('.appItem')")
    click(p, ".appItem")
    assert p.evaluate("marker===document.querySelector('.appItem')")
    p.fill("#appSearch", "test.app.p519")
    click(p, ".appItem")
    p.fill("#appSearch", "无匹配")
    visible(p, "appEmpty")
    click(p, "#retryApps")
    assert p.locator(".appItem").count() == 528
    p.evaluate("window.failOnce='apps'")
    # Unsaved changes must survive a permission failure on returning to the app.
    p.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    visible(p, "appEmpty")
    assert "读取" in content(p, "emptyTitle") + content(p, "retryApps")
    click(p, "#retryApps")
    visible(p, "appList")
    click(p, "#save")
    nav(p, "proxy")
    assert p.locator("#groupTabs button").count() == 14
    click(p, "#groupPicker")
    visible(p, "options")
    click(p, "#sheetItems button:last-child")
    visible(p, "proxy")
    assert p.locator(".node").count() == 1
    snap(p, "narrow-groups")
    nav(p, "overview")
    p.evaluate("window.delayApps=true")
    click(p, "#overview [data-page=apps]")
    click(p, "#backBtn")
    p.wait_for_timeout(275)
    visible(p, "overview")
    assert not p.locator(".appItem").count()
    p.close()
    print(
        "PASS current, legacy, absent and mismatched metadata, large lists, retries, long group names and stale replies"
    )


def background(browser):
    p = open_page(browser, 390, "dark", FIXTURE + STREAM)
    assert p.evaluate("calls.includes('watch')") and p.evaluate(
        "Object.keys(pending).length===1"
    )
    p.locator('#upTotal:has-text("23.")').wait_for()
    p.evaluate(
        "window.setHidden=(flag)=>{Object.defineProperty(document,'hidden',{configurable:true,value:flag});document.dispatchEvent(new Event('visibilitychange'))};setHidden(true)"
    )
    assert p.evaluate("Object.keys(pending).length===0 && calls.at(-1)==='unwatch'")
    p.evaluate("setHidden(false)")
    assert p.evaluate("Object.keys(pending).length===1")
    nav(p, "tools")
    assert p.evaluate("Object.keys(pending).length===0")
    click(p, "#tools [data-page=flows]")
    assert p.locator(".flow").count() == 3
    p.evaluate("setHidden(true)")
    assert p.locator(".flow").count() == 0
    p.wait_for_timeout(3250)
    assert p.evaluate("calls.filter(x=>x==='connections').length===1")
    p.evaluate("setHidden(false)")
    assert p.locator(".flow").count() == 3
    click(p, "#backBtn")
    nav(p, "overview")
    assert p.evaluate("Object.keys(pending).length===1")
    click(p, "#toggle")
    assert p.evaluate("Object.keys(pending).length===0")
    p.close()
    print(
        "PASS continuous traffic, stream cancellation and private connection list cleared while hidden"
    )


def manager_path(browser):
    p = open_page(browser)

    def tools(page):
        click(p, "#tools [data-page=" + page + "]")
        visible(p, page)

    def save(parent="tools"):
        click(p, "#save")
        visible(p, parent)

    click(p, "#checkNow")
    p.locator('#ms-google:has-text("178 ms")').wait_for()
    click(p, "#homeControls [data-action=suspend]")
    assert "暂停" in content(p, "state") and "恢复" in content(p, "homeControls")
    click(p, "#homeControls [data-action=suspend]")
    click(p, "#homeControls [data-action=reload]")
    assert "重载" in content(p, "notice")
    click(p, "#homeControls [data-action=restart]")
    button(p, "重启")
    assert p.evaluate(
        "['pause','resume','restart','reload','checks'].every(k=>calls.includes(k))"
    )
    nav(p, "tools")
    assert p.locator("#tools [data-page]").count() == 15
    tools("backup")
    assert "不含订阅地址、节点、密码和控制密钥" in content(p, "backup")
    click(p, "#exportBackup")
    assert "/sdcard/Download/" in content(p, "backupResult")
    backup = p.evaluate("({settings:state.settings,access:state.access})")
    backup["profiles"] = [{"name":"未导入", "rules":[]}]
    p.set_input_files("#backupFile", {
        "name":"backup.json", "mimeType":"application/json",
        "buffer":json.dumps(backup,ensure_ascii=False).encode(),
    })
    button(p, "确认恢复")
    p.locator('#backupResult:has-text("已跳过 未导入")').wait_for()
    click(p, "#backBtn")
    for k, goal in [
        ("保活", "engine"),
        ("QUIC", "filters"),
        ("WiFi", "filters"),
        ("IPsec", "filters"),
        ("keepalive", "engine"),
        ("UDP 443", "filters"),
        ("开机", "service"),
        ("自动重启", "service"),
        ("防泄漏", "network"),
        ("异常阻断", "network"),
        ("端口认证", "ports"),
        ("Hosts", "network"),
        ("User-Agent", "config"),
        ("主题", "appearance"),
    ]:
        p.fill("#settingSearch", k)
        visible(p, "tools")
        assert p.locator("#tools [data-page=" + goal + "]").is_visible(), k
    tools("appearance")
    click(p, "#backBtn")
    assert p.input_value("#settingSearch") == "主题"
    assert not p.locator("#tools [data-page=apps]").is_visible()
    nav(p, "config")
    nav(p, "tools")
    assert p.input_value("#settingSearch") == ""
    p.evaluate("window.scrollTo(0,document.body.scrollHeight)")
    offset = p.evaluate("window.scrollY")
    tools("dashboard")
    click(p, "#backBtn")
    assert offset > 0 and abs(p.evaluate("window.scrollY") - offset) <= 1
    p.fill("#settingSearch", "missing")
    visible(p, "noSetting")
    p.fill("#settingSearch", "")
    tools("service")
    click(p, "#resumeBoot")
    assert p.locator("#resumeBoot").get_attribute("aria-checked") == "false"
    click(p, "#rebuild")
    button(p, "重建")
    click(p, "#backBtn")
    tools("network")
    click(p, '[data-dns="device"]')
    assert "绕过代理 ≠ 绕过 DNS" in content(p, "dnsNote")
    assert "1.12.12.12" in p.input_value("#dohDomestic")
    assert "8.8.8.8" in p.input_value("#dohForeign")
    p.fill("#dohForeign", "https://192.0.2.8/dns-query")
    p.fill("#localHosts", "192.0.2.63 lab.test")
    save()
    tools("filters")
    for name in ("noWifi", "noMobile", "skipQuic", "skipIke", "tcpOnly"):
        click(p, "#" + name)
    assert p.locator("#skipQuic").is_disabled()
    p.fill("#cidrs", "192.0.2.0/24")
    save()
    tools("network")
    assert p.input_value("#dohForeign") == "https://192.0.2.8/dns-query"
    assert p.input_value("#dns") == "device" and p.input_value(
        "#localHosts"
    ).endswith("lab.test")
    assert "直连的网络接口" in content(p, "dnsNote")
    click(p, "#backBtn")
    tools("filters")
    assert p.input_value("#cidrs") == "192.0.2.0/24"
    click(p, "#resetFilters")
    save()
    tools("service")
    click(p, "#clearDNS")
    assert p.evaluate("calls.includes('flush-dns')")
    click(p, "#backBtn")
    tools("ports")
    assert p.locator("#portMixed").is_disabled()
    click(p, "#stopForPorts")
    button(p, "停止服务")
    p.fill("#portMixed", "19091")
    click(p, "#save")
    assert "重复" in content(p, "notice")
    p.fill("#portMixed", "30000")
    save()
    assert "30000" in content(p, "portsBrief")
    tools("service")
    click(p, "#serviceStart")
    click(p, "#backBtn")
    tools("engine")
    assert p.locator("#overrideDest").is_enabled()
    click(p, "#sniff")
    assert p.locator("#overrideDest").is_disabled()
    for k in ("concurrent", "unified", "sniff", "overrideDest", "disconnectSwitch"):
        click(p, "#" + k)
    p.fill("#keepIdle", "90")
    p.select_option("#engineLevel", "info")
    p.evaluate("window.failOnce='preferences'")
    click(p, "#save")
    assert "失败" in content(p, "notice") and p.input_value("#keepIdle") == "90"
    save()
    tools("engine")
    assert (
        p.input_value("#keepIdle") == "90" and p.input_value("#engineLevel") == "info"
    )
    click(p, "#backBtn")
    tools("testing")
    p.fill("#delayGreen", "500")
    click(p, "#save")
    assert "低于" in content(p, "notice")
    p.fill("#delayGreen", "30")
    p.fill("#delayYellow", "80")
    p.select_option("#delaySite", "cloudflare")
    p.fill("#delayTimeout", "4200")
    save()
    assert "4200" in content(p, "testBrief")
    print(
        "PASS setting search, dashboard actions, core drafts, boot, filters, device DNS, hosts, backup import/export, restore, port checks and thresholds"
    )
    tools("journal")
    visible(p, "logList")
    click(p, "[data-journal=core]")
    click(p, "#logCapture")
    p.locator('#logList:has-text("超时")').wait_for()
    p.fill("#logSearch", "重置")
    assert p.locator(".logEntry").count() == 1
    click(p, "[data-journal=history]")
    click(p, "#clearEvents")
    button(p, "清空")
    assert "暂无" in content(p, "logEmpty")
    click(p, "#backBtn")
    tools("flows")
    click(p, "[data-flow=udp]")
    assert p.locator(".flow").count() == 1
    click(p, ".flow .danger")
    button(p, "断开")
    assert p.locator(".flow").count() == 0
    click(p, "[data-flow=all]")
    click(p, "#flowSort")
    button(p, "上传最多")
    assert p.locator(".flow b").first.inner_text().startswith("intranet")
    click(p, "#dropAll")
    button(p, "断开")
    assert not p.locator(".flow").count()
    click(p, "#backBtn")
    tools("rules")
    click(p, "#addRule")
    p.fill("#ruleValue", "demo.test")
    p.select_option("#ruleTarget", "PROXY")
    click(p, "#confirmRule")
    click(p, "#addRule")
    p.select_option("#ruleType", "DST-PORT")
    p.fill("#ruleValue", "443")
    click(p, "#confirmRule")
    click(p, ".priorityRule:last-child button[aria-label^=上移]")
    assert "443" in p.locator(".priorityRule").first.inner_text()
    click(p, ".priorityRule:first-child .desc")
    click(p, "#ruleEnabled")
    click(p, "#confirmRule")
    p.fill("#ruleSearch", "LOCAL")
    p.locator('#baseCount:has-text("匹配 1")').wait_for()
    back(p)
    button(p, "保存并返回")
    assert "2 条" in content(p, "ruleBrief")
    tools("rules")
    assert "已停用" in p.locator(".priorityRule").first.inner_text()
    click(p, ".priorityRule:last-child .danger")
    button(p, "删除")
    click(p, "#backBtn")
    button(p, "放弃更改")
    assert "2 条" in content(p, "ruleBrief")
    print(
        "PASS local rules, reorder/disable/remove/undo, search, journal, log capture, single and bulk connection closure"
    )
    tools("appearance")
    click(p, "[data-theme-value=dark]")
    p.select_option("#accent", "sea")
    p.select_option("#scale", "108")
    p.select_option("#layout", "list")
    click(p, "#showType")
    save()
    tools("dashboard")
    click(p, "[data-pick=engine]")
    click(p, "[data-pick=filters]")
    p.select_option("#unit", "bits")
    p.select_option("#refreshMode", "0")
    p.select_option("#flowRate", "0")
    click(p, "#showPlots")
    save()
    nav(p, "overview")
    assert not p.locator(".plot").first.is_visible()
    assert "过滤" in content(p, "homeShortcuts")
    p.reload()
    visible(p, "homeShortcuts")
    assert p.evaluate(
        "document.documentElement.dataset.theme==='dark' && document.documentElement.dataset.layout==='list'"
    )
    assert "过滤" in content(p, "homeShortcuts")
    click(p, "#homeShortcuts [data-page=filters]")
    visible(p, "filters")
    click(p, "#backBtn")
    visible(p, "overview")
    nav(p, "config")
    click(p, ".profile.active .round:last-child")
    button(p, "编辑配置")
    p.fill("#editName", "我的订阅")
    p.fill("#editAgent", "TestApp/1.0")
    save("config")
    assert "我的订阅" in p.locator(".active").inner_text()
    click(p, "#syncAll")
    assert p.evaluate("calls.includes('sync')")
    p.close()
    print(
        "PASS edit subscription, sync, visual preferences, computed display and WebView persistence"
    )
    p = open_page(browser)
    nav(p, "tools")
    click(p, "#tools [data-page=flows]")
    click(p, ".flow [aria-label^=为]")
    visible(p, "ruleEditor")
    assert (
        p.input_value("#ruleType") == "DOMAIN"
        and p.input_value("#ruleValue") == "media.example.org"
    )
    p.select_option("#ruleTarget", "PROXY")
    click(p, "#save")
    visible(p, "flows")
    click(p, "#backBtn")
    visible(p, "tools")
    click(p, "#tools [data-page=rules]")
    assert "media.example.org" in content(p, "overrides")
    click(p, ".ruleLine:first-child")
    assert p.input_value("#ruleType") == "IP-CIDR"
    assert p.input_value("#ruleValue") == "127.0.0.0/8"
    p.select_option("#ruleTarget", "REJECT")
    click(p, "#confirmRule")
    assert "127.0.0.0/8" in p.locator(".priorityRule").first.inner_text()
    click(p, "#save")
    assert "2 条" in content(p, "ruleBrief")
    p.close()
    print(
        "PASS connection target to priority rule, nested back navigation and override from a profile rule"
    )


def protection_path(browser):
    p = open_page(browser, 320, "dark")

    def tools(page):
        click(p, "#tools [data-page=" + page + "]")
        visible(p, page)

    def checked(id):
        return p.locator("#" + id).get_attribute("aria-checked") == "true"

    def save(target="tools"):
        click(p, "#save")
        visible(p, target)

    nav(p, "tools")
    tools("appearance")
    p.select_option("#scale", "116")
    save()
    tools("service")
    assert not checked("autoRestart") and checked("resumeBoot")
    p.evaluate("window.failOnce='preferences'")
    click(p, "#autoRestart")
    assert not checked("autoRestart") and "失败" in content(p, "notice")
    click(p, "#autoRestart")
    assert checked("autoRestart") and checked("resumeBoot")
    click(p, "#backBtn")
    tools("network")
    assert not checked("protect")
    click(p, "#protect")
    button(p, "设置白名单")
    visible(p, "apps")
    assert p.locator("[data-scope=include]").get_attribute("aria-pressed") == "true"
    p.fill("#appSearch", "浏览器")
    click(p, ".appItem")
    save("network")
    click(p, "#backBtn")
    tools("filters")
    click(p, "#skipIke")
    save()
    tools("network")
    click(p, "#protect")
    assert "直连例外" in content(p, "sheetTitle")
    button(p, "查看网络过滤")
    click(p, "#resetFilters")
    save("network")
    click(p, "#protect")
    visible(p, "protectDetails")
    assert checked("protect") and "阻断" in content(p, "dnsNote")
    assert "阻断" in content(p, "ipv6Note")
    click(p, "[data-network=loopback]")
    assert "关闭异常阻断" in content(p, "notice")
    click(p, "#protect")
    assert p.locator("#save").is_hidden()
    click(p, "#protect")
    p.evaluate("window.failOnce='access'")
    click(p, "#save")
    assert checked("protect") and "失败" in content(p, "notice")
    snap(p, "protect-320")
    save()
    assert "异常阻断" in content(p, "networkBrief")
    tools("apps")
    assert p.locator("#useAccess").is_disabled()
    assert p.locator("[data-scope=exclude]").is_disabled()
    click(p, "#selectedFilter")
    click(p, "#allApps")
    click(p, "#save")
    assert "至少一个" in content(p, "notice")
    p.fill("#appSearch", "")
    click(p, "[data-filter=user]")
    p.fill("#appSearch", "云笔记")
    click(p, ".appItem")
    click(p, "#save")
    assert "移出白名单" in content(p, "sheetTitle")
    button(p, "移出并保存")
    tools("filters")
    for key in ("noWifi", "noMobile", "skipQuic", "skipIke", "tcpOnly", "cidrs"):
        assert p.locator("#" + key).is_disabled()
    click(p, "#filterProtection")
    visible(p, "protectDetails")
    click(p, "#protect")
    click(p, "#save")
    assert "关闭异常阻断" in content(p, "sheetTitle")
    button(p, "继续编辑")
    click(p, "#backBtn")
    button(p, "放弃更改")
    click(p, "#backBtn")
    nav(p, "overview")
    visible(p, "guardLive")
    assert "1 个 UID" in content(p, "guardLive")
    click(p, "#direct")
    button(p, "取消")
    assert p.locator("#rule").get_attribute("aria-pressed") == "true"
    click(p, "#homeControls [data-action=suspend]")
    button(p, "取消")
    visible(p, "guardLive")
    click(p, "#homeControls [data-action=suspend]")
    button(p, "暂停并解除阻断")
    assert p.locator("#guardLive").is_hidden()
    assert "暂停" in content(p, "state")
    click(p, "#homeControls [data-action=suspend]")
    visible(p, "guardLive")
    click(p, "#toggle")
    button(p, "取消")
    p.evaluate("window.failOnce='status'")
    click(p, "#refreshBtn")
    visible(p, "recovery")
    assert content(p, "state") == "状态未知"
    assert p.locator("#guardLive").is_hidden() and p.locator("#notice").is_hidden()
    assert content(p, "uptime") == content(p, "downTotal") == "—"
    assert content(p, "retryService") == "刷新状态"
    click(p, "#stopRecovery")
    assert "状态未知" in content(p, "sheetItems")
    button(p, "取消")
    click(p, "#retryService")
    visible(p, "guardLive")
    assert p.evaluate("calls.at(-1)==='status'")
    p.evaluate("window.invalidStatus=true")
    click(p, "#refreshBtn")
    assert content(p, "state") == "状态未知"
    visible(p, "guardLive")
    # Recovery may not be marked until after the supervisor was lost.
    p.evaluate("window.crash='blocked'")
    click(p, "#refreshBtn")
    assert content(p, "state") == "阻断中"
    p.evaluate("window.crash='recovering'")
    p.locator('#state:has-text("恢复中")').wait_for()
    p.evaluate("delete window.crash")
    visible(p, "guardLive")
    p.evaluate("window.crash='blocked'")
    click(p, "#refreshBtn")
    visible(p, "recovery")
    visible(p, "stopRecovery")
    visible(p, "retryService")
    assert "阻断中" == content(p, "state")
    assert "1 个白名单" in content(p, "recoveryDetails")
    assert p.locator("#clearBoot").is_hidden()
    assert p.locator("#guardLive").is_hidden()
    snap(p, "blocked-320")
    p.evaluate("window.failOnce='start'")
    click(p, "#retryService")
    visible(p, "stopRecovery")
    assert "失败" in content(p, "notice")
    click(p, "#retryService")
    visible(p, "guardLive")
    assert p.evaluate("calls.at(-1)==='start'")
    p.evaluate("window.crash='live'")
    click(p, "#refreshBtn")
    assert "重建" in content(p, "retryService")
    assert p.locator("#repair").is_hidden()
    nav(p, "tools")
    tools("service")
    assert "阻断" in content(p, "serviceStatus")
    click(p, "#retryFromService")
    assert p.evaluate("calls.at(-1)==='restore'")
    assert checked("autoRestart")
    click(p, "#backBtn")
    nav(p, "overview")
    p.evaluate("window.crash='recovering'")
    click(p, "#refreshBtn")
    visible(p, "stopRecovery")
    assert p.locator("#retryService").is_hidden()
    assert "恢复中" == content(p, "state")
    p.evaluate("delete window.crash")
    p.locator('#state:has-text("运行中")').wait_for()
    p.evaluate("window.crash='blocked'")
    click(p, "#refreshBtn")
    click(p, "#stopRecovery")
    assert p.evaluate("calls.at(-1)==='stop'")
    assert "已停止" == content(p, "state") and p.locator("#recovery").is_hidden()
    nav(p, "tools")
    tools("network")
    click(p, "#protect")
    click(p, "#save")
    button(p, "关闭并保存")
    tools("ports")
    click(p, "#privateProxy")
    save()
    assert "需认证" in content(p, "portsBrief")
    tools("network")
    click(p, "[data-network=loopback]")
    button(p, "前往端口设置")
    assert checked("privateProxy")
    click(p, "#resetPorts")
    assert checked("privateProxy")
    click(p, "#privateProxy")
    click(p, "#save")
    assert "关闭混合端口认证" in content(p, "sheetTitle")
    button(p, "关闭并保存")
    visible(p, "network")
    click(p, "[data-network=loopback]")
    assert p.locator("#protect").is_disabled()
    save()
    tools("ports")
    assert p.locator("#privateProxy").is_disabled()
    click(p, "#backBtn")
    p.evaluate(
        "window.recoveryEvents=[{action:'recover',at:1,ok:false},{action:'recover',at:2,ok:true}]"
    )
    tools("journal")
    p.fill("#logSearch", "异常自动重启")
    assert p.locator(".logEntry").count() == 2
    assert "失败" in content(p, "logList") and "成功" in content(p, "logList")
    click(p, "#backBtn")
    tools("dashboard")
    p.select_option("#refreshMode", "0")
    save()
    nav(p, "overview")
    click(p, "#toggle")
    p.evaluate("window.crash='recovering'")
    click(p, "#refreshBtn")
    assert content(p, "stopRecovery") == "停止服务"
    assert "刷新" in content(p, "recoveryDetails")
    calls = p.evaluate("calls.length")
    p.wait_for_timeout(2150)
    assert calls == p.evaluate("calls.length")
    click(p, "#stopRecovery")
    assert content(p, "state") == "已停止"
    p.close()
    print(
        "PASS opt-in guard and port authentication, conflict handling, recovery, lost bridge, user-confirmed releases and retry cancellation"
    )


def wifi_pause(browser):
    p = open_page(browser, 320, "dark")
    nav(p, "tools")
    click(p, "#tools [data-page=network]")
    click(p, "#addWifi")
    name = '家里, "客厅" 5G'
    assert p.input_value("#wifiPause") == name
    click(p, "#protect")
    assert "清空 Wi-Fi 名单" in content(p, "options")
    button(p, "取消")
    click(p, "#save")
    click(p, "#tools [data-page=apps]")
    click(p, ".appItem")
    click(p, "#save")
    click(p, "#tools [data-page=network]")
    assert p.input_value("#wifiPause") == name
    click(p, "#backBtn")
    nav(p, "overview")
    click(p, "#homeControls [data-action=restart]")
    button(p, "重启")
    assert content(p, "state") == "因 Wi-Fi 名称已暂停"
    assert name not in p.evaluate("JSON.stringify(state)")
    click(p, "#homeControls [data-action=suspend]")
    assert content(p, "state") == "运行中"
    nav(p, "tools")
    click(p, "#tools [data-page=network]")
    click(p, "[data-wifi=only]")
    assert "蜂窝网络直连" in content(p, "wifiHint")
    click(p, "#save")
    nav(p, "overview")
    click(p, "#homeControls [data-action=restart]")
    button(p, "重启")
    assert content(p, "state") == "运行中"
    nav(p, "tools")
    click(p, "#tools [data-page=network]")
    assert p.locator("[data-wifi=only]").get_attribute("aria-pressed") == "true"
    p.fill("#wifiPause", "其他网络")
    click(p, "#save")
    nav(p, "overview")
    click(p, "#homeControls [data-action=restart]")
    button(p, "重启")
    assert content(p, "state") == "因 Wi-Fi 名称已暂停"
    p.close()
    print("PASS both Wi-Fi conditions, conflict, private snapshot and manual resume")


def responsive(browser):
    for width, theme, scale in [
        (320, "dark", 100),
        (390, "light", 100),
        (800, "dark", 100),
        (320, "light", 116),
    ]:
        p = open_page(browser, width, theme, "", DEMO)
        assert content(p, "preview") == "示例数据"
        if scale != 100:
            nav(p, "tools")
            click(p, "#tools [data-page=appearance]")
            p.select_option("#scale", str(scale))
            click(p, "#save")
            nav(p, "overview")
            assert p.evaluate("document.documentElement.dataset.scale") == str(scale)

        def screen(name):
            visible(p, name)
            if name == "apps":
                p.locator(".appIcon.withIcon").first.wait_for()
            if width == 390 or name in ("overview", "apps", "proxy"):
                suffix = "" if scale == 100 else f"-{scale}"
                snap(p, f"{name}-{width}{suffix}")

        screen("overview")
        nav(p, "proxy")
        screen("proxy")
        nav(p, "config")
        screen("config")
        click(p, "#create")
        screen("add")
        assert p.locator("#link").is_disabled()
        click(p, "#fetchBtn")
        visible(p, "overview")
        nav(p, "tools")
        screen("tools")
        for sub in (
            "apps",
            "network",
            "flows",
            "diagnose",
            "journal",
            "backup",
            "filters",
            "testing",
            "rules",
            "engine",
            "service",
            "appearance",
            "dashboard",
            "ports",
        ):
            click(p, "#tools [data-page=" + sub + "]")
            screen(sub)
            if sub == "apps":
                assert p.locator(".appIcon.withIcon").count() >= 1
            click(p, "#backBtn")
        p.close()
    print(
        "PASS self-contained preview at 320, 390 and 800 px, dark/light, 116% zoom at 320, all pages local"
    )


if __name__ == "__main__":
    with sync_playwright() as api:
        with api.chromium.launch() as browser:
            main_path(browser)
            first_run(browser)
            compatibility(browser)
            background(browser)
            manager_path(browser)
            protection_path(browser)
            wifi_pause(browser)
            responsive(browser)
