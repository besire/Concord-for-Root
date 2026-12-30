"use strict";
// Fixed controls are in index.html. This module owns settings drafts, the
// profile-specific rule editor and transient diagnostic views. Only visual
// choices are saved in WebView storage, never profile, package or network data.
const manager = (() => {
  const pages = {
    service: "服务管理",
    backup: "备份与恢复",
    filters: "网络过滤",
    ports: "端口设置",
    engine: "核心参数",
    testing: "节点与测速",
    appearance: "界面与显示",
    dashboard: "仪表盘与网速",
    journal: "运行日志",
    rules: "分流规则",
    metadata: "编辑配置",
  };
  const editors = [
    "engine",
    "ports",
    "testing",
    "appearance",
    "dashboard",
    "metadata",
    "rules",
  ];
  const controlDefaults = {
    dohDomestic: ["https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"],
    dohForeign: ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    ports: { mixed: 17891, api: 19091, tproxy: 17892, dns: 11053 },
    engine: {
      sniff: true,
      override: true,
      concurrent: false,
      unified: false,
      idle: 0,
      interval: 0,
      level: "warning",
    },
    resume: true,
    autoRestart: false,
    privateProxy: false,
    disconnect: true,
    timeout: 2200,
    site: "google",
  };
  const sites = { google: "Google", huawei: "华为", cloudflare: "Cloudflare" };
  const shortcuts = {
    rules: ["ruleIcon", "规则"],
    flows: ["branch", "连接"],
    journal: ["logs", "日志"],
    engine: ["chip", "覆写"],
    testing: ["signal", "测速"],
    filters: ["funnel", "过滤"],
    network: ["world", "网络"],
    service: ["power", "服务"],
    diagnose: ["shield", "自检"],
    ports: ["plug", "端口"],
    appearance: ["palette", "外观"],
    apps: ["appsIcon", "应用"],
  };
  const uiDefaults = {
    theme: "auto",
    accent: "default",
    scale: "100",
    layout: "auto",
    showType: true,
    unit: "bytes",
    refresh: "live",
    flowRate: "3",
    showPlots: true,
    showChecks: true,
    shortcuts: ["rules", "flows", "journal", "engine"],
    order: "default",
    hideTimeout: false,
    good: 150,
    warn: 400,
  };
  const storageKey = "concord.root.ui.v1";
  const ui = { ...uiDefaults };
  const options = () => state.settings || controlDefaults;
  let entryID,
    baseline = "",
    currentTheme = "",
    quick = [],
    isTesting = false,
    testResults = {},
    testKey = "";
  let flowFilter = "all",
    flowSort = "new",
    flowBusy = false;
  let suggestedRule = null,
    priorityFirst = false,
    editRules = null,
    rulesIndex = null,
    rulesTimer,
    ruleRequest = 0,
    ruleLimit = 0,
    ruleMemo = "",
    ruleQuery = "";
  let historyMode = "history",
    historyRows = [],
    logTicket = 0;
  const checked = (id) => $(id).getAttribute("aria-checked") === "true";
  const check = (id, value) =>
    $(id).setAttribute("aria-checked", String(!!value));
  const value = (id) => $(id).value;
  const assign = (id, v) => {
    $(id).value = v ?? "";
  };
  const label = (id, v) => ($(id).querySelector("span").textContent = v);
  const number = (id) => $(id).valueAsNumber;
  const shown = () => Object.hasOwn(pages, page);
  const editing = () => editors.includes(page);
  const specialFlags = ["tcpOnly", "skipIke", "skipQuic", "noMobile", "noWifi"];
  const totalFilter = (p) => {
    const f = p.filter || {};
    return (
      specialFlags.filter(
        (k) => f[k] && !(f.tcpOnly && ["skipIke", "skipQuic"].includes(k)),
      ).length + (f.cidrs?.split(/\s+/).filter(Boolean).length || 0)
    );
  };
  function restoreUI() {
    let data;
    try {
      data = JSON.parse(localStorage.getItem(storageKey));
    } catch {}
    if (!data || typeof data !== "object") return;
    for (const id of Object.keys(uiDefaults)) {
      if (typeof uiDefaults[id] === "boolean" && typeof data[id] === "boolean")
        ui[id] = data[id];
    }
    for (const [id, valid] of Object.entries({
      theme: ["light", "dark", "auto"],
      accent: ["default", "sea", "iris", "orange"],
      scale: ["94", "100", "108", "116"],
      layout: ["auto", "list", "compact"],
      unit: ["bits", "bytes"],
      refresh: ["live", "0", "5", "10"],
      flowRate: ["0", "3", "5", "10"],
      order: ["default", "name", "delay"],
    })) {
      if (valid.includes(data[id])) ui[id] = data[id];
    }
    if (
      Number.isInteger(data.good) &&
      Number.isInteger(data.warn) &&
      data.good > 0 &&
      data.good < data.warn &&
      data.warn <= 10000
    ) {
      ui.good = data.good;
      ui.warn = data.warn;
    }
    if (
      Array.isArray(data.shortcuts) &&
      data.shortcuts.length <= 4 &&
      data.shortcuts.every(
        (k) => typeof k === "string" && Object.hasOwn(shortcuts, k),
      )
    )
      ui.shortcuts = [...new Set(data.shortcuts)];
  }
  function setLook(opts) {
    const root = document.documentElement;
    root.dataset.theme = opts.theme;
    root.dataset.accent = opts.accent;
    root.dataset.scale = opts.scale;
    root.dataset.layout = opts.layout;
    root.classList.toggle("noPlot", !opts.showPlots);
  }
  function saveUI(patch) {
    Object.assign(ui, patch);
    nodeOrder = ui.order;
    hideTimeout = ui.hideTimeout;
    setLook(ui);
    try {
      localStorage.setItem(storageKey, JSON.stringify(ui));
      return true;
    } catch {
      return false;
    }
  }
  function setTheme(theme) {
    currentTheme = theme;
    for (const b of $all("[data-theme-value]"))
      press(b, b.dataset.themeValue === theme);
  }
  function drawShortcuts() {
    const target = $("homeShortcuts");
    target.replaceChildren();
    for (const key of ui.shortcuts) {
      let [img, title] = shortcuts[key];
      const btn = make("button");
      btn.dataset.page = key;
      btn.setAttribute("aria-label", pages[key] || title);
      btn.append(icon(img), make("span", "", title));
      btn.onclick = () => navigate(key);
      target.append(btn);
    }
  }
  function shortcutChoices() {
    const box = $("shortcutPicker");
    box.replaceChildren();
    for (const [key, [img, title]] of Object.entries(shortcuts)) {
      const btn = make("button");
      btn.dataset.pick = key;
      const n = quick.indexOf(key);
      press(btn, n >= 0);
      btn.append(
        icon(img),
        make("span", "", title),
        make("small", "", n < 0 ? "" : n + 1),
      );
      btn.onclick = () => {
        if (n >= 0) quick = quick.filter((k) => k !== key);
        else if (quick.length === 4) return notice("先取消一项，最多选 4 项");
        else quick.push(key);
        shortcutChoices();
        editHeader();
      };
      box.append(btn);
    }
  }
  const searchText = (s) => s.toLocaleLowerCase().replace(/[-_‑–]/g, "");
  function filterSettings() {
    const terms = searchText(value("settingSearch").trim()).split(/\s+/);
    let found = 0;
    for (const group of $all("#tools .menuGroup")) {
      let any = false;
      for (const row of group.querySelectorAll("button[data-page]")) {
        const words = searchText(
          [
            group.querySelector("h2").textContent,
            row.textContent,
            row.dataset.match,
          ].join(" "),
        );
        row.hidden = !terms.every((k) => words.includes(k));
        if (!row.hidden) {
          any = true;
          found++;
        }
      }
      group.hidden = !any;
    }
    $("noSetting").hidden = found > 0;
  }
  function paintSummary(info) {
    const s = options(),
      p = currentPlan(),
      { live, pending, stopped, status } = info,
      paused = live && state.paused;
    const ready = !busy && live && !pending;
    const n = totalFilter(p);
    txt(
      "serviceBrief",
      status +
        " · " +
        (s.resume ? "开机恢复" : "不随开机启动") +
        (s.autoRestart ? " · 异常自动重启" : ""),
    );
    txt(
      "filterBrief",
      p.protect
        ? "异常阻断开启后不可添加例外"
        : n
          ? n + " 项直连例外"
          : "Wi-Fi、蜂窝网络、协议与网段",
    );
    txt(
      "ruleBrief",
      state.configured
        ? (activeProfile()?.overrides || 0) + " 条优先规则 · 浏览配置规则"
        : "添加配置后可定制分流",
    );
    txt(
      "portsBrief",
      "混合 " +
        s.ports.mixed +
        " · 控制 " +
        s.ports.api +
        " · 转发 " +
        s.ports.tproxy +
        (s.privateProxy ? " · 需认证" : ""),
    );
    txt(
      "engineBrief",
      ["TCP 并发", "域名嗅探", "统一延迟"]
        .filter(
          (_, i) => [s.engine.concurrent, s.engine.sniff, s.engine.unified][i],
        )
        .join(" · ") || "并发、嗅探、连接保活与日志等级",
    );
    txt("testBrief", sites[s.site] + " · " + s.timeout + " ms · 排序与阈值");
    txt(
      "flowBrief",
      live
        ? (state.connectionCount ?? 0) + " 条活动连接 · 查看或断开"
        : "目标、命中规则与出口",
    );
    txt(
      "subscriptionsBrief",
      (state.profiles || []).filter((x) => x.remote).length +
        " 份订阅 · 管理、更新与回退",
    );
    txt(
      "lookBrief",
      { auto: "跟随系统", dark: "深色", light: "浅色" }[ui.theme] +
        " · " +
        ui.scale +
        "% · 节点布局",
    );
    txt(
      "mixedAddress",
      "混合端口 " +
        (state.address || "127.0.0.1:" + s.ports.mixed) +
        (s.privateProxy ? " · 仅模块可用" : " · 无认证"),
    );
    $("homeShortcuts").hidden = !state.configured || !ui.shortcuts.length;
    $("connectivity").hidden = !state.running || !ui.showChecks;
    $("serviceControls").hidden = !live || pending;
    $("serviceStart").disabled = busy;
    $("serviceStart").className = pending ? "tonal" : "primary";
    txt(
      "serviceStart",
      !stopped ? info.release : state.configured ? "启动服务" : "添加配置",
    );
    txt("serviceStatus", status);
    txt(
      "serviceDetails",
      pending
        ? info.details
        : live
          ? "已运行 " +
            clock(state.uptime) +
            " · " +
            (state.capture ? captureLabel(state.capture) : "本机端口") +
            (info.guarded ? " · 异常阻断开启" : "") +
            " · " +
            bytes(state.memory)
          : "当前没有可用的核心连接",
    );
    check("resumeBoot", s.resume);
    $("resumeBoot").disabled = busy || !!state.unavailable;
    check("autoRestart", s.autoRestart);
    $("autoRestart").disabled = busy || info.recovering || !!state.unavailable;
    txt(
      "failureBehavior",
      p.network === "loopback"
        ? "当前仅本机代理。服务退出时手动使用代理的应用可能无法联网。"
        : p.protect
          ? "接管后如服务异常，白名单应用仍受阻断保护。手动暂停或停止会解除阻断。"
          : "服务异常退出后尝试恢复直连。如需防止应用绕过核心，可在「网络与 DNS」开启异常阻断。",
    );
    for (const b of $all("[data-action]")) {
      b.disabled = !ready;
      if (b.dataset.action === "suspend") {
        b.hidden = !state.capture && !paused;
        b.querySelector("span").textContent = paused ? "恢复接管" : "暂停接管";
        b.querySelector("use").setAttribute(
          "href",
          paused ? "#play" : "#pauseBars",
        );
      }
    }
    $("importBackup").disabled = busy;
    $("clearDNS").disabled = !ready || !state.capture?.dns;
    $("rebuild").disabled = !ready || p.network !== "apps" || paused;
    $("profileActions").hidden = !state.configured;
    const count = (state.profiles || []).filter((p) => p.remote).length;
    $("syncAll").hidden = !count;
    $("syncAll").disabled = busy || !!transfer;
    const syncing = transfer?.action === "sync";
    $("syncAll").setAttribute("aria-busy", String(syncing));
    $("syncAll").lastChild.textContent = syncing
      ? "更新中…"
      : count > 1
        ? "全部更新"
        : "更新订阅";
    if (page === "tools") filterSettings();
    if (page === "ports") {
      const locked = !stopped || !!state.capture || info.guarded;
      for (const el of $all("#ports input,#resetPorts"))
        el.disabled = locked || busy;
      const local = p.network === "loopback";
      $("privateProxy").disabled = locked || busy || (local && !s.privateProxy);
      txt(
        "privateNote",
        local
          ? "当前仅本机代理。切换到透明代理后才可开启认证。"
          : "开启后只有模块持有凭据。其他应用无法手动使用此端口，自检和出口测速仍可用。",
      );
      $("stopForPorts").hidden = !locked || !!state.unavailable;
      $("stopForPorts").disabled = busy;
      txt(
        "portNote",
        state.unavailable
          ? "请返回仪表盘刷新状态，再修改端口和认证。"
          : locked
            ? "停止服务后可修改端口和认证。"
            : "保存后下次启动生效。",
      );
    }
    if (page === "journal") {
      $("logCapture").disabled = !live || s.engine.level === "silent";
    }
    if (page === "network") paintDNS();
    $("serviceStatus").classList.toggle(
      "online",
      live && !paused && !pending && !state.networkFault && !info.routeFault,
    );
    $("serviceStatus").classList.toggle("bad", info.blocked);
    if (page === "overview") {
      const key = JSON.stringify([
        live,
        state.active,
        state.entry,
        state.outbound,
        state.mode,
        s.timeout,
        state.capture?.count ?? state.capture?.excluded,
      ]);
      if (key !== testKey) {
        testKey = key;
        testResults = {};
      }
      renderChecks();
    }
  }
  function tone(n, g = ui.good, w = ui.warn) {
    return !n ? "bad" : n <= g ? "good" : n <= w ? "slow" : "bad";
  }
  function renderChecks() {
    $("checkNow").disabled = busy || !state.running || isTesting;
    txt("checkNow", isTesting ? "测试中…" : "测试");
    for (const key of Object.keys(sites)) {
      const n = testResults[key],
        out = $("ms-" + key);
      out.textContent = isTesting
        ? "…"
        : n === undefined
          ? "待测"
          : n
            ? n + " ms"
            : "未通过";
      out.className = isTesting || n === undefined ? "" : tone(n);
    }
    txt(
      "connectionHint",
      !state.running
        ? "启动服务后可检测当前出口。"
        : isTesting
          ? "正在通过核心请求三个站点…"
          : Object.keys(testResults).length
            ? "已按当前模式检测，数字为收到 HTTP 204 的耗时。"
            : "点测试后按当前模式访问三个站点。",
    );
  }
  async function measureRoute() {
    if (isTesting || !state.running || busy) return;
    isTesting = true;
    renderChecks();
    const id = generation,
      key = testKey;
    try {
      const data = await command("checks");
      if (id === generation && key === testKey && !document.hidden)
        testResults = data.checks;
    } catch (e) {
      if (id === generation) notice(e.message);
    } finally {
      isTesting = false;
      if (page === "overview") renderChecks();
    }
  }
  function quota(p) {
    const q = p.quota;
    if (!q) return "";
    return [
      q.total
        ? "已用 " + bytes(q.upload + q.download) + " / " + bytes(q.total)
        : "",
      q.expire
        ? new Date(q.expire * 1000).toLocaleDateString("zh-CN") + " 到期"
        : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }

  function paintDNS() {
    const p = draft || currentPlan();
    const device = p.dns !== "system";
    $("extraDNS").hidden = !device;
    const mode = { off: "已关闭", opportunistic: "自动", hostname: "指定主机" };
    txt("resolverStatus", "Android 私人 DNS · " + (mode[state.privateDns] || "未知") +
      (state.tunActive ? " · 检测到活动 tun，VPN 分流可能受影响" : ""));
    txt("dnsNote", p.dns === "fake-ip"
      ? "接管的明文 53 返回临时地址，系统和应用访问时由核心按原域名分流。开启应用名单会切回设备 DNS。暂停或停止接管后，若应用仍使用旧地址而超时，请重新打开应用。"
      : device
      ? "绕过代理 ≠ 绕过 DNS。双栈明文 TCP/UDP 53 经核心加密解析，含系统代查、路由器与绕过名单。私人 DNS 和应用加密 DNS 仍可绕过。企业内网请优先使用系统 DNS。"
      : p.protect ? "保留系统解析。异常阻断会拦截白名单应用直发公网的 53 请求。"
      : "保留系统解析。域名嗅探仅能补救部分连接。");
    for (const b of $all("[data-dns]")) {
      press(b, b.dataset.dns === (p.dns || "system"));
      b.disabled = busy || (b.dataset.dns === "fake-ip" && p.enabled);
    }
    if (p.enabled) $("dnsNote").textContent += " 仅代理全部应用时可选 fake-ip。";
    if (device && (p.filter?.noWifi || p.filter?.noMobile))
      $("dnsNote").textContent += " 已设为直连的网络接口保留系统解析。";
  }
  function paintFilters() {
    const locked = !!draft.protect || busy;
    for (const id of [...specialFlags, "cidrs", "resetFilters"])
      $(id).disabled = locked;
    $("skipQuic").disabled = $("skipIke").disabled =
      checked("tcpOnly") || locked;
    $("filterProtection").hidden = !draft.protect;
    txt(
      "filterNote",
      draft.protect
        ? "异常阻断与直连例外不能同时启用。可在「网络与 DNS」修改。"
        : draft.network === "apps"
          ? "按系统出口接口匹配，不识别 Wi-Fi 名称。"
          : "已选择仅本机代理。切换到透明代理后，这里的例外才会生效。",
    );
  }
  function setFilter(k, v) {
    draft.filter ||= {};
    if (v) draft.filter[k] = v;
    else delete draft.filter[k];
    if (!Object.keys(draft.filter).length) delete draft.filter;
    editHeader();
  }
  function populate(reset = false) {
    const s = reset ? controlDefaults : options(),
      prefs = reset ? uiDefaults : ui;
    switch (page) {
      case "filters": {
        const f = draft.filter || {};
        for (const id of specialFlags) check(id, f[id]);
        assign("cidrs", f.cidrs);
        paintFilters();
        break;
      }
      case "network":
        assign("dohDomestic", s.dohDomestic.join("\n"));
        assign("dohForeign", s.dohForeign.join("\n"));
        assign("localHosts", draft.filter?.hosts);
        paintDNS();
        break;
      case "ports":
        // Resetting port numbers must not silently turn off authentication.
        if (!reset) check("privateProxy", s.privateProxy);
        for (const [k, n] of Object.entries(s.ports))
          assign("port" + k[0].toUpperCase() + k.slice(1), n);
        break;
      case "engine": {
        const t = s.engine;
        for (const id of ["concurrent", "unified", "sniff"]) check(id, t[id]);
        check("overrideDest", t.override);
        check("disconnectSwitch", s.disconnect);
        assign("engineLevel", t.level);
        assign("keepIdle", t.idle);
        assign("keepInterval", t.interval);
        break;
      }
      case "testing":
        assign("delayTimeout", s.timeout);
        assign("delaySite", s.site);
        assign("delayGreen", prefs.good);
        assign("delayYellow", prefs.warn);
        assign("defaultOrder", prefs.order);
        check("skipTimeout", prefs.hideTimeout);
        break;
      case "appearance":
        setTheme(prefs.theme);
        for (const id of ["accent", "layout", "scale"]) assign(id, prefs[id]);
        check("showType", prefs.showType);
        break;
      case "dashboard":
        assign("unit", prefs.unit);
        assign("refreshMode", prefs.refresh);
        assign("flowRate", prefs.flowRate);
        check("showPlots", prefs.showPlots);
        check("showChecks", prefs.showChecks);
        quick = [...prefs.shortcuts];
        shortcutChoices();
        break;
      case "metadata": {
        const p = state.profiles.find((row) => row.id === entryID);
        if (!p) break;
        assign("editName", p.name);
        assign("editLink", "");
        assign("editAgent", p.agent);
        check("editVia", !!p.viaCurrent);
        assign("editHours", p.updateHours || 0);
        $("editRemote").hidden = !p.remote;
        txt(
          "metaSummary",
          quota(p) ||
            [p.remote ? "远程订阅" : "本地配置", p.nodes + " 个节点"].join(
              " · ",
            ),
        );
        break;
      }
    }
  }
  function readForm() {
    switch (page) {
      case "engine":
        return {
          options: {
            engine: {
              concurrent: checked("concurrent"),
              unified: checked("unified"),
              sniff: checked("sniff"),
              override: checked("overrideDest"),
              idle: number("keepIdle"),
              interval: number("keepInterval"),
              level: value("engineLevel"),
            },
            disconnect: checked("disconnectSwitch"),
          },
        };
      case "ports":
        return {
          options: {
            privateProxy: checked("privateProxy"),
            ports: {
              mixed: number("portMixed"),
              api: number("portApi"),
              tproxy: number("portTproxy"),
              dns: number("portDns"),
            },
          },
        };
      case "testing":
        return {
          options: {
            timeout: number("delayTimeout"),
            site: value("delaySite"),
          },
          ui: {
            good: number("delayGreen"),
            warn: number("delayYellow"),
            order: value("defaultOrder"),
            hideTimeout: checked("skipTimeout"),
          },
        };
      case "appearance":
        return {
          ui: {
            theme: currentTheme,
            accent: value("accent"),
            layout: value("layout"),
            scale: value("scale"),
            showType: checked("showType"),
          },
        };
      case "dashboard":
        return {
          ui: {
            unit: value("unit"),
            refresh: value("refreshMode"),
            flowRate: value("flowRate"),
            showPlots: checked("showPlots"),
            showChecks: checked("showChecks"),
            shortcuts: quick,
          },
        };
      case "metadata":
        return {
          edit: {
            id: entryID,
            name: value("editName").trim(),
            link: value("editLink").trim(),
            agent: value("editAgent").trim(),
            viaCurrent: checked("editVia"),
            updateHours: Number(value("editHours")),
          },
        };
      case "rules":
        return editRules
          ? {
              override: {
                custom: editRules.custom,
                revision: editRules.revision,
                id: editRules.id,
              },
            }
          : {};
      default:
        return {};
    }
  }
  function ruleForm() {
    return {
      type: value("ruleType"),
      value: value("ruleValue").trim(),
      target: value("ruleTarget"),
      disabled: !checked("ruleEnabled"),
    };
  }
  function changed() {
    if (page === "engine") {
      $("overrideDest").disabled = !checked("sniff");
      if (!checked("sniff")) check("overrideDest", false);
    }
    if (page === "appearance") setLook({ ...ui, ...readForm().ui });
    if (page === "testing") {
      const a = number("delayGreen"),
        b = number("delayYellow"),
        box = $("thresholdSample");
      box.replaceChildren();
      if (a < b && a >= 1 && b <= 10000) {
        for (const [t, label] of [
          ["good", "≤ " + a + " ms"],
          ["slow", "≤ " + b + " ms"],
          ["bad", "> " + b + " ms"],
        ])
          box.append(make("span", t, label));
      } else box.append(make("small", "bad", "绿色上限应低于黄色上限"));
    }
    editHeader();
  }
  function changedRule() {
    return (
      page === "rules" &&
      rulesIndex !== null &&
      JSON.stringify(ruleForm()) !== ruleMemo
    );
  }
  function dirty() {
    return (
      editing() &&
      !!baseline &&
      (JSON.stringify(readForm()) !== baseline || changedRule())
    );
  }
  function failField(id, msg) {
    notice(msg);
    $(id).focus();
    return false;
  }
  async function save(next, allowPublicPort = false) {
    if (busy) return;
    if (page === "rules" && rulesIndex !== null) {
      if (changedRule() && !putRule()) return;
      if (rulesIndex !== null) hideRule();
    }
    for (const input of $all("#" + page + " input[type=number]")) {
      if (!input.validity.valid)
        return failField(
          input.id,
          "请填写 " + input.min + " 至 " + input.max + " 的整数",
        );
    }
    const fields = readForm();
    if (page === "ports") {
      const distinct = new Set(Object.values(fields.options.ports));
      if (distinct.size < 4) return notice("端口不能重复");
      if (
        options().privateProxy &&
        !fields.options.privateProxy &&
        !allowPublicPort
      )
        return sheet("关闭混合端口认证？", [
          "下次启动后，能访问本机回环地址的应用都可以使用该代理端口。",
          ["关闭并保存", () => save(next, true), false, true],
          ["继续编辑"],
        ]);
    }
    if (page === "testing" && fields.ui.good >= fields.ui.warn)
      return failField("delayGreen", "绿色上限应低于黄色上限");
    if (fields.edit) {
      if (!fields.edit.name) return failField("editName", "请填写名称");
      const error = fields.edit.link && subscriptionError(fields.edit.link);
      if (error) return failField("editLink", error);
    }
    const action = fields.options
      ? "preferences"
      : fields.edit
        ? "edit"
        : fields.override
          ? "override"
          : "";
    if (action) {
      const payload = fields.options || fields.edit || fields.override;
      const view = generation;
      if (!(await update(action, JSON.stringify(payload)))) return;
      if (view !== generation) return;
      if (page === "testing") latencies.clear();
      testResults = {};
    }
    const stored = !fields.ui || saveUI(fields.ui);
    drawShortcuts();
    baseline = "";
    if (next) show(next);
    notice(stored ? "设置已保存" : "当前窗口已应用，管理器未允许保存外观偏好");
  }
  function serviceCommand(action) {
    if (busy) return;
    if (state.unavailable && action === "stop")
      return sheet("尝试停止服务？", [
        "当前状态未知。停止服务会中断连接，并解除仍在生效的异常阻断，白名单应用可以直连。",
        ["停止并解除阻断", () => update("stop"), false, true],
        ["取消"],
      ]);
    if (action === "suspend") action = state.paused ? "resume" : "pause";
    if ((action === "pause" || action === "stop") && state.protection) {
      const pause = action === "pause";
      return sheet(pause ? "暂停接管并解除阻断？" : "停止服务并解除阻断？", [
        "白名单应用将可以直接联网。" +
          (pause
            ? "恢复接管后会重新启用阻断。"
            : "下次启动并接管后会重新启用阻断。"),
        [
          pause ? "暂停并解除阻断" : "停止并解除阻断",
          () => update(action),
          false,
          true,
        ],
        ["取消"],
      ]);
    }
    if (action === "restart" || action === "restore") {
      const restart = action === "restart";
      return sheet(restart ? "重启服务？" : "重建转发规则？", [
        restart
          ? "当前连接会断开。重启后按已保存的范围接管，若连上名单中的 Wi-Fi 则自动暂停。"
          : state.protection
            ? "重新核对已安装应用和网络规则。期间维持异常阻断，部分连接可能中断。"
            : "重新核对已安装应用和网络规则，期间流量可能临时直连。",
        [restart ? "重启" : "重建", () => update(action)],
        ["取消"],
      ]);
    }
    return update(action);
  }
  async function syncProfiles() {
    if (transfer || busy) return;
    const view = generation;
    const ids = (state.profiles || []).filter((p) => p.remote).map((p) => p.id);
    let ok = 0,
      errors = [];
    for (const id of ids) {
      if (page !== "config" || document.hidden || generation !== view) return;
      const done = await update("sync", JSON.stringify({ id }));
      if (done === null || generation !== view) return;
      if (done) ok++;
      else
        errors.push(
          state.profiles?.find((x) => x.id === id)?.name || "未知配置",
        );
    }
    if (ids.length > 1 && page === "config")
      notice(
        "已更新 " +
          ok +
          " 份订阅" +
          (errors.length ? "，失败项 " + errors.join("、") : ""),
      );
  }
  function editProfile(p) {
    entryID = p.id;
    navigate("metadata");
  }

  const ruleNames = {
    DOMAIN: "完整域名",
    "DOMAIN-SUFFIX": "域名后缀",
    "DOMAIN-KEYWORD": "域名关键词",
    "IP-CIDR": "IPv4 网段",
    "IP-CIDR6": "IPv6 网段",
    "DST-PORT": "目标端口",
    NETWORK: "传输协议",
  };
  function hideRule() {
    rulesIndex = null;
    $("ruleEditor").hidden = true;
    ruleMemo = "";
    $("overrides").inert = false;
    $("addRule").disabled = (editRules?.custom.length || 0) >= 128;
    priorityFirst = false;
    $("ruleSource").hidden = true;
    editHeader();
  }
  function editRule(i, seed = null) {
    if (rulesIndex !== null || busy) return notice("请先完成或取消当前编辑");
    if (!editRules) return;
    if (seed)
      i = editRules.custom.findIndex(
        (r) =>
          r.type === seed.type &&
          r.value.toLowerCase() === seed.value.toLowerCase(),
      );
    if (i < 0 && editRules.custom.length >= 128)
      return notice("最多 128 条优先规则");
    rulesIndex = i;
    priorityFirst = !!seed;
    $("ruleSource").hidden = !seed;
    txt(
      "ruleSource",
      !seed
        ? ""
        : i >= 0
          ? "已有匹配项，保存后将它移到最前。"
          : (seed.fromFlow
              ? "来自当前连接，按目标匹配所有接入的应用。"
              : "来自配置自带规则，原规则将保留。") + "保存后排在最前。",
    );
    const item = editRules.custom[i] ||
      seed || {
        type: "DOMAIN-SUFFIX",
        value: "",
        target: "DIRECT",
      };
    const targets = $("ruleTarget");
    targets.replaceChildren();
    for (const k of editRules.targets) {
      const option = make("option", "", displayName(k));
      option.value = k;
      targets.append(option);
    }
    assign("ruleType", item.type);
    assign("ruleValue", item.value);
    assign(
      "ruleTarget",
      editRules.targets.includes(item.target) ? item.target : "DIRECT",
    );
    check("ruleEnabled", !item.disabled);
    ruleMemo = seed && i < 0 ? "" : JSON.stringify(ruleForm());
    editHeader();
    $("overrides").inert = true;
    $("addRule").disabled = true;
    $("ruleEditor").hidden = false;
    rulePlaceholder();
    $("ruleEditor").scrollIntoView({ block: "center" });
    $("ruleValue").focus({ preventScroll: true });
  }
  function rulePlaceholder() {
    $("ruleValue").placeholder =
      {
        "DOMAIN-KEYWORD": "example",
        "IP-CIDR": "198.51.100.0/24",
        "IP-CIDR6": "2001:db8::/32",
        "DST-PORT": "443",
        NETWORK: "TCP 或 UDP",
      }[value("ruleType")] || "example.org";
  }
  function putRule() {
    if (rulesIndex === null || !editRules) return false;
    const r = ruleForm();
    if (!r.value || /[\s,]/.test(r.value))
      return failField("ruleValue", "请输入匹配值，不包含空格或逗号");
    if (r.type.startsWith("DOMAIN") && /[/:*]/.test(r.value))
      return failField("ruleValue", "请省略协议、通配符和路径");
    if (r.type === "NETWORK" && !/^(tcp|udp)$/i.test(r.value))
      return failField("ruleValue", "请填写 TCP 或 UDP");
    if (
      r.type === "DST-PORT" &&
      (!/^\d+$/.test(r.value) || +r.value < 1 || +r.value > 65535)
    )
      return failField("ruleValue", "请输入有效端口号");
    if (!r.disabled) delete r.disabled;
    const duplicate = editRules.custom.findIndex(
      (entry, n) =>
        n !== rulesIndex &&
        entry.type === r.type &&
        entry.value.toLowerCase() === r.value.toLowerCase() &&
        !entry.disabled &&
        !r.disabled,
    );
    if (duplicate !== -1)
      return failField(
        "ruleValue",
        "已有相同的第 " + (duplicate + 1) + " 条规则，请直接编辑那一条",
      );
    if (priorityFirst) {
      if (rulesIndex >= 0) editRules.custom.splice(rulesIndex, 1);
      editRules.custom.unshift(r);
    } else if (rulesIndex < 0) editRules.custom.push(r);
    else editRules.custom[rulesIndex] = r;
    hideRule();
    drawPriority();
    return true;
  }
  function drawPriority() {
    const box = $("overrides"),
      list = editRules.custom;
    box.replaceChildren();
    if (!list.length)
      box.append(
        make(
          "p",
          "listEmpty",
          "未添加本地规则，将使用当前配置原有的分流顺序。",
        ),
      );
    list.forEach((r, i) => {
      const row = make("div", "row priorityRule");
      const edit = make("button", "desc");
      edit.append(
        make("b", "", r.value + " → " + displayName(r.target)),
        make(
          "small",
          "",
          (r.disabled ? "已停用 · " : "") + (i + 1) + " · " + ruleNames[r.type],
        ),
      );
      edit.onclick = () => editRule(i);
      const up = make("button", "round");
      up.append(icon("upArrow"));
      up.setAttribute("aria-label", "上移 " + r.value);
      up.disabled = i === 0;
      up.onclick = () => {
        [list[i - 1], list[i]] = [r, list[i - 1]];
        drawPriority();
        editHeader();
      };
      const remove = make("button", "round danger");
      remove.append(icon("trash"));
      remove.setAttribute("aria-label", "删除 " + r.value);
      remove.onclick = () =>
        sheet("删除这条规则？", [
          r.value + " → " + displayName(r.target),
          [
            "删除",
            () => {
              list.splice(i, 1);
              drawPriority();
              editHeader();
            },
            false,
            true,
          ],
          ["取消"],
        ]);
      row.append(edit, up, remove);
      box.append(row);
    });
    $("addRule").disabled = list.length >= 128;
  }
  function appendOriginal(r) {
    const parts = r.line.split(",").map((x) => x.trim());
    const kind = parts.shift();
    while (parts.length > 2 && /^(no-resolve|src|extended-matching)$/i.test(parts.at(-1)))
      parts.pop();
    const target = parts.length > 1 ? parts.pop() : "";
    const match = parts.join(",");
    const type = kind.toUpperCase(),
      last = type === "MATCH",
      dest = last ? match : target;
    const supported =
      Object.hasOwn(ruleNames, type) &&
      editRules.targets.includes(target) &&
      match.length <= 250 &&
      (type !== "DST-PORT" || /^[0-9]+$/.test(match));
    const row = make("button", "ruleLine");
    const details = make("span", "desc");
    details.append(
      make("b", "", last ? "其余流量" : match || r.line),
      make("small", "", (ruleNames[type] || type) + " → " + displayName(dest)),
    );
    row.append(
      make("small", "", r.index),
      details,
      icon(supported ? "addIcon" : "next"),
    );
    row.onclick = () => {
      if (supported) return editRule(-1, { type, value: match, target });
      sheet("配置自带规则", [r.line, ["关闭"]]);
    };
    $("baseRules").append(row);
  }
  function startFromFlow(f) {
    const info = f.metadata,
      host = (info.host || info.sniffHost || info.destinationIP || "").replace(
        /\.$/,
        "",
      );
    const v4 = /^\d+(\.\d+){3}$/.test(host),
      v6 = host.includes(":");
    if (!host) return notice("没有可用的目标地址");
    suggestedRule = {
      type: v4 ? "IP-CIDR" : v6 ? "IP-CIDR6" : "DOMAIN",
      value: v4
        ? host + "/32"
        : v6
          ? host.replace(/^\[|\]$/g, "") + "/128"
          : host,
      target: "DIRECT",
      fromFlow: true,
    };
    navigate("rules");
  }
  async function loadRules(append = false) {
    const seq = ++ruleRequest,
      ticket = generation;
    const live = () =>
      ticket === generation && seq === ruleRequest && page === "rules";
    const q = value("ruleSearch").trim();
    if (!state.configured) {
      $("getRules").hidden = false;
      txt("getRules", "添加配置");
      txt("rulesNote", "添加配置后即可浏览规则、按策略组设置本地分流。");
      return;
    }
    if (!append) {
      ruleLimit = 0;
      $("baseRules").replaceChildren();
      ruleQuery = q;
    }
    $("moreRules").disabled = true;
    txt("baseCount", "读取中…");
    try {
      const data = await command(
        "rules",
        JSON.stringify({ query: q, offset: ruleLimit }),
      );
      if (!live() || q !== value("ruleSearch").trim()) return;
      if (editRules && data.revision !== editRules.revision)
        throw Error("配置已经变更，请重新进入分流规则");
      if (!editRules) {
        editRules = {
          id: data.id,
          revision: data.revision,
          targets: data.targets,
          custom: data.custom || [],
        };
        txt(
          "rulesNote",
          data.name +
            " · " +
            (state.mode === "rule" ? "规则模式" : "切回规则模式后生效"),
        );
        drawPriority();
        baseline = JSON.stringify(readForm());
        editHeader();
      }
      $("rulesBody").hidden = false;
      $("getRules").hidden = true;
      for (const r of data.rules) appendOriginal(r);
      if (suggestedRule) {
        const seed = suggestedRule;
        suggestedRule = null;
        editRule(-1, seed);
      }
      if (!data.hits)
        $("baseRules").append(make("p", "listEmpty", "未找到匹配规则"));
      ruleLimit += data.rules.length;
      txt(
        "baseCount",
        (q ? "匹配 " + data.hits + " / " : "共 ") + data.count + " 条",
      );
      $("moreRules").hidden = ruleLimit >= data.hits;
    } catch (e) {
      if (!live()) return;
      txt("baseCount", "读取失败");
      txt("rulesNote", e.message);
      $("getRules").hidden = false;
      txt("getRules", "重试");
    } finally {
      if (live()) $("moreRules").disabled = false;
    }
  }
  const actionLabels = {
    start: "启动服务",
    recover: "异常自动重启",
    restart: "重启服务",
    reload: "重载配置",
    stop: "停止服务",
    pause: "暂停接管",
    resume: "恢复接管",
    restore: "重建规则",
    boot: "开机检查",
    "flush-dns": "清除 DNS 缓存",
    add: "添加配置",
    import: "导入配置",
    fetch: "下载配置",
    activate: "切换配置",
    remove: "移除配置",
    edit: "编辑配置",
    sync: "更新订阅",
    sample: "直连测试配置",
    rollback: "回退配置",
    preferences: "保存模块设置",
    mode: "切换出站模式",
    access: "保存代理范围",
    override: "保存分流覆写",
    "rule-file": "导入本地规则集",
    inspect: "核对转发规则",
    probe: "回环自检",
    choose: "切换节点",
    unfix: "恢复自动选择",
    disconnect: "断开连接",
  };
  function paintHistory() {
    const box = $("logList"),
      terms = value("logSearch").trim().toLocaleLowerCase();
    box.replaceChildren();
    for (const row of [...historyRows].reverse()) {
      const title = row.category || actionLabels[row.action] || "模块操作";
      const titleLevel = row.level
        ? { error: "错误", warn: "警告", info: "信息", debug: "调试" }[
            row.level
          ]
        : row.ok
          ? "成功"
          : "失败";
      const when =
        row.time ||
        new Date(row.at * 1000).toLocaleString("zh-CN", { hour12: false });
      if (
        !(title + " " + titleLevel + " " + when)
          .toLocaleLowerCase()
          .includes(terms)
      )
        continue;
      const el = make("div", "logEntry"),
        summary = make("span", "desc");
      summary.append(make("b", "", title), make("small", "", when));
      el.append(
        summary,
        make(
          "small",
          row.level
            ? row.level === "error"
              ? "bad"
              : row.level === "warn"
                ? "slow"
                : ""
            : row.ok
              ? "good"
              : "bad",
          titleLevel,
        ),
      );
      box.append(el);
    }
    box.hidden = !box.children.length;
    txt(
      "logEmpty",
      box.hidden
        ? terms
          ? "没有匹配的记录"
          : historyMode === "history"
            ? "暂无操作历史"
            : "本次没有收到匹配的核心事件。"
        : "",
    );
    $("clearEvents").disabled = !historyRows.length;
  }
  async function loadJournal(mode, action) {
    historyMode = mode;
    const core = mode === "core",
      ticket = ++logTicket;
    for (const b of $all("[data-journal]"))
      press(b, b.dataset.journal === mode);
    $("logCapture").hidden = !core;
    $("clearEvents").hidden = core;
    const enabled = state.running && options().engine.level !== "silent";
    txt(
      "logHint",
      !core
        ? "保留最近 120 次操作，不记录地址、节点名或订阅内容。"
        : !state.running
          ? "启动后可采集。"
          : !enabled
            ? "已关闭核心日志，可在核心参数中调整等级。"
            : "按当前等级采集约 2 秒，只显示事件类别和时间，离开即清空。",
    );
    historyRows = [];
    paintHistory();
    txt("logEmpty", core && !action ? "" : "正在读取…");
    if (core && (!action || !enabled)) return;
    $("logCapture").disabled = true;
    try {
      const data = await command(action || "history");
      if (ticket !== logTicket || page !== "journal" || document.hidden) return;
      historyRows = (core ? data.logs : data.events) || [];
      paintHistory();
    } catch (e) {
      if (ticket === logTicket) txt("logEmpty", e.message);
    } finally {
      if (ticket === logTicket) $("logCapture").disabled = !enabled;
    }
  }
  function visibleFlows(rows) {
    const items = rows.filter(
      (f) =>
        flowFilter === "all" ||
        f.metadata.network?.toLowerCase() === flowFilter,
    );
    if (flowSort !== "new") items.sort((a, b) => b[flowSort] - a[flowSort]);
    $("dropAll").disabled = !rows.length || flowBusy;
    for (const b of $all("[data-flow]"))
      press(b, b.dataset.flow === flowFilter);
    return items;
  }
  function disconnect(id, handle) {
    if (flowBusy) return;
    const close = async () => {
      const ticket = generation;
      flowBusy = true;
      clearTimeout(timer);
      try {
        const result = await command(
          "disconnect",
          JSON.stringify(id ? { id } : { all: true }),
        );
        if (ticket !== generation || document.hidden) return;
        flows = result.connections || [];
        flowCount = result.count;
        paintFlows();
        notice(id ? "已请求断开这条连接" : "已请求断开全部连接");
      } catch (e) {
        if (ticket === generation) notice(e.message);
      } finally {
        flowBusy = false;
        if (ticket === generation && !document.hidden) loadFlows();
      }
    };
    sheet(id ? "断开连接？" : "断开全部连接？", [
      id ? handle : "包括搜索结果以外的活动连接。应用可能自动重连。",
      ["断开", close, false, true],
      ["取消"],
    ]);
  }
  function flowAction(item, f, title) {
    if (!f.id) return;
    const btn = make("button", "textLink danger", "断开");
    btn.setAttribute("aria-label", "断开 " + title);
    btn.onclick = () => disconnect(f.id, title);
    const footer = make("div", "inline");
    footer.append(item.lastChild);
    const actions = make("div", "inline flowButtons");
    if (f.metadata.host || f.metadata.sniffHost || f.metadata.destinationIP) {
      const toRule = make("button", "textLink", "分流");
      toRule.setAttribute("aria-label", "为 " + title + " 设置分流");
      toRule.onclick = () => startFromFlow(f);
      actions.append(toRule);
    }
    actions.append(btn);
    footer.append(actions);
    item.append(footer);
  }

  function enter() {
    baseline = "";
    if (editing() || ["filters", "network"].includes(page)) {
      populate();
      if (page !== "rules") baseline = JSON.stringify(readForm());
      changed();
    }
    if (page === "rules") {
      editRules = null;
      hideRule();
      $("rulesBody").hidden = $("getRules").hidden = true;
      assign("ruleSearch", "");
      txt("rulesNote", "读取规则…");
      loadRules();
    }
    if (page === "flows") {
      flowFilter = "all";
      flowSort = "new";
      paintFlows();
    }
    if (page === "journal") loadJournal("history");
    if (page === "dashboard" || page === "appearance") changed();
  }
  function leave() {
    if (page === "appearance") setLook(ui);
    if (page === "rules") {
      ruleRequest++;
      clearTimeout(rulesTimer);
      editRules = null;
      suggestedRule = null;
      ruleMemo = "";
      rulesIndex = null;
      for (const id of ["baseRules", "ruleTarget", "overrides"])
        $(id).replaceChildren();
      assign("ruleValue", "");
      assign("ruleSearch", "");
    }
    if (page === "journal") {
      logTicket++;
      historyRows = [];
      $("logList").replaceChildren();
      assign("logSearch", "");
    }
    if (page === "metadata") {
      assign("editLink", "");
      assign("editAgent", "");
      assign("editName", "");
    }
    if (page === "add") assign("newAgent", "");
  }
  function init() {
    restoreUI();
    setLook(ui);
    nodeOrder = ui.order;
    hideTimeout = ui.hideTimeout;
    drawShortcuts();
    $("settingSearch").oninput = filterSettings;
    $("checkNow").onclick = measureRoute;
    $("serviceStart").onclick = () =>
      serviceInfo().pending
        ? $("stopRecovery").onclick()
        : $("toggle").onclick();
    $("resumeBoot").onclick = () =>
      update("preferences", JSON.stringify({ resume: !options().resume }));
    $("autoRestart").onclick = () =>
      update(
        "preferences",
        JSON.stringify({ autoRestart: !options().autoRestart }),
      );
    $("exportBackup").onclick = async () => {
      $("backupResult").hidden = true;
      $("exportBackup").disabled = true;
      try {
        const result = await command("backup");
        txt("backupResult", result.path);
        $("backupResult").hidden = false;
      } catch (error) {
        notice(error.message);
      } finally {
        $("exportBackup").disabled = false;
      }
    };
    $("importBackup").onclick = () => $("backupFile").click();
    $("backupFile").onchange = async (event) => {
      const file = event.target.files[0];
      event.target.value = "";
      if (!file || busy) return;
      if (file.size > 2097152) return notice("文件超过 2 MiB");
      const view = generation;
      try {
        const data = await file.text();
        if (view !== generation) return;
        sheet("恢复备份？", [
          "将覆盖模块设置、应用名单和同名配置的本地规则，可能改变当前网络接管及异常阻断。",
          [
            "确认恢复",
            async () => {
              $("backupResult").hidden = true;
              if (!(await update("restore-settings", data))) return;
              const names = state.skippedProfiles;
              txt(
                "backupResult",
                names.length
                  ? "已恢复，未找到同名配置，已跳过 " + names.join("、")
                  : "已恢复设置、应用名单和本地规则",
              );
              $("backupResult").hidden = false;
              if (state.capture?.dns) await update("reload");
            },
            false,
            true,
          ],
          ["取消"],
        ]);
      } catch {
        if (view === generation) notice("无法读取备份文件");
      }
    };
    $("clearDNS").onclick = () => serviceCommand("flush-dns");
    $("rebuild").onclick = () => serviceCommand("restore");
    $("stopForPorts").onclick = () =>
      sheet("停止服务后修改端口？", [
        state.protection
          ? "当前连接会断开，异常阻断将解除，白名单应用可以直连。保存后需重新启动服务。"
          : "当前连接会断开，保存后需重新启动服务。",
        [
          state.protection ? "停止并解除阻断" : "停止服务",
          () => update("stop"),
          false,
          true,
        ],
        ["取消"],
      ]);
    for (const b of $all("[data-action]"))
      b.onclick = () => serviceCommand(b.dataset.action);
    for (const b of $all("[data-dns]"))
      b.onclick = () => {
        assign("dns", b.dataset.dns);
        $("dns").oninput();
      };
    for (const [id, key] of [
      ["localHosts", "hosts"],
      ["cidrs", "cidrs"],
    ]) {
      $(id).oninput = () => setFilter(key, value(id).trim());
    }
    for (const id of specialFlags)
      $(id).onclick = () => {
        if (busy) return;
        check(id, !checked(id));
        setFilter(id, checked(id));
        paintFilters();
      };
    $("resetFilters").onclick = () => {
      for (const k of [...specialFlags, "cidrs"]) setFilter(k, "");
      populate();
    };
    for (const id of editors) {
      const box = $(id);
      for (const b of box.querySelectorAll("[role=switch]"))
        b.onclick = () => {
          if (busy) return;
          check(b.id, !checked(b.id));
          changed();
        };
      for (const el of box.querySelectorAll("select,input,textarea")) {
        if (el.id !== "ruleSearch") el.addEventListener("input", changed);
        if (el.tagName === "SELECT") el.addEventListener("change", changed);
      }
      const reset = box.querySelector(".reset");
      if (reset)
        reset.onclick = () => {
          populate(true);
          changed();
        };
    }
    for (const b of $all("[data-theme-value]"))
      b.onclick = () => {
        setTheme(b.dataset.themeValue);
        changed();
      };
    $("syncAll").onclick = syncProfiles;
    $("newVia").onclick = () => check("newVia", !checked("newVia"));
    $("addRule").onclick = () => editRule(-1);
    $("confirmRule").onclick = putRule;
    $("cancelRule").onclick = hideRule;
    $("getRules").onclick = () =>
      state.configured ? loadRules() : navigate("add");
    $("ruleType").onchange = rulePlaceholder;
    $("ruleSearch").oninput = () => {
      clearTimeout(rulesTimer);
      ruleRequest++;
      $("moreRules").disabled = true;
      rulesTimer = setTimeout(() => loadRules(), 180);
    };
    $("moreRules").onclick = () => {
      if (ruleQuery === value("ruleSearch").trim()) loadRules(true);
    };
    for (const b of $all("[data-journal]"))
      b.onclick = () => {
        assign("logSearch", "");
        loadJournal(b.dataset.journal);
      };
    $("logSearch").oninput = paintHistory;
    $("logCapture").onclick = () => loadJournal("core", "log-tail");
    $("clearEvents").onclick = () =>
      sheet("清空操作历史？", [
        "删除后无法恢复。",
        ["清空", () => loadJournal("history", "clear-history"), false, true],
        ["取消"],
      ]);
    for (const b of $all("[data-flow]"))
      b.onclick = () => {
        flowFilter = b.dataset.flow;
        paintFlows();
      };
    $("flowSort").onclick = () =>
      sheet(
        "连接排序",
        [
          ["最近建立", "new"],
          ["下载最多", "download"],
          ["上传最多", "upload"],
        ].map(([name, key]) => [
          name,
          () => {
            flowSort = key;
            paintFlows();
          },
          flowSort === key,
        ]),
      );
    $("dropAll").onclick = () => disconnect();
    document.addEventListener("visibilitychange", () => {
      if (document.hidden && page === "journal") {
        leave();
        txt("logEmpty", "");
      }
      if (!document.hidden && page === "journal") loadJournal(historyMode);
    });
  }
  return {
    pages,
    init,
    editing,
    dirty,
    enter,
    leave,
    save,
    paintSummary,
    paintDNS,
    totalFilter,
    serviceCommand,
    ui,
    saveUI,
    tone,
    options,
    sites,
    editProfile,
    quota,
    visibleFlows,
    flowAction,
    filtering: () => flowFilter !== "all",
    isClosing: () => flowBusy,

    clearTest: () => {
      testResults = {};
    },
    controllerEditor: () => shown() && page !== "service" && page !== "journal",
  };
})();
