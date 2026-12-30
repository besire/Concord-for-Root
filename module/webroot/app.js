"use strict";
const $ = (id) => document.getElementById(id);
const bridge = "sh /data/adb/modules/concord_root/bridge.sh ";
const native = typeof window.ksu?.exec === "function";

const pages = {
  overview: "仪表盘",
  proxy: "代理",
  config: "配置",
  tools: "设置",
  ...manager.pages,
  apps: "应用访问控制",
  network: "网络与 DNS",
  add: "添加配置",
  flows: "活动连接",
  diagnose: "诊断与自检",
};
const parents = {
  ...Object.fromEntries(Object.keys(manager.pages).map((k) => [k, "tools"])),
  metadata: "config",
  apps: "tools",
  network: "tools",
  add: "config",
  flows: "tools",
  diagnose: "tools",
};
const $all = (sel) => Array.from(document.querySelectorAll(sel));
let page = "overview",
  origin = "overview",
  state = {},
  busy = false,
  transfer = null,
  seq = 0,
  checksRemaining = 0,
  timer,
  toast,
  previous,
  samples = { up: [], down: [] },
  lastProbe = "",
  generation = 0,
  checkedHits = null,
  catalog,
  groupKey = "",
  nodeOrder = "default",
  hideTimeout = false,
  latencies = new Map(),
  measuring = "",
  groupError = "",
  appRows = [],
  filter = "user",
  loading = false,
  appError = "",
  draft,
  baseline,
  returnFocus,
  flows = [],
  flowCount = 0;
const defaultAccess = () => ({
  network: "apps",
  mode: "exclude",
  enabled: false,
  allow: [],
  deny: [],
  dns: "system",
});
const currentPlan = () => state.access || defaultAccess();
const clone = (data) => JSON.parse(JSON.stringify(data));
const copyOfPlan = () => clone(currentPlan());
const press = (btn, yes) =>
  btn.setAttribute("aria-pressed", String(Boolean(yes)));
const txt = (id, text) => {
  $(id).textContent = text;
};
const isEdit = () =>
  page === "apps" || page === "network" || page === "filters";
function planKey(plan) {
  // The controller omits disabled switches. A toggled switch and reselected apps
  // should return a draft to its baseline regardless of insertion order.
  return JSON.stringify([
    plan.network,
    !!plan.ipv6,
    !!plan.rejectIpv6,
    !!plan.tether,
    !!plan.protect,
    plan.wifiPause || [],
    !!plan.wifiOnly,
    plan.enabled,
    plan.mode,
    [...plan.allow].sort(),
    [...plan.deny].sort(),
    plan.dns,
    Object.entries(plan.filter || {})
      .filter(([, v]) => !!v)
      .sort(([a], [b]) => a.localeCompare(b)),
  ]);
}
function dohChanges() {
  if (page !== "network" || draft.dns === "system" || draft.network !== "apps") return;
  const changes = {};
  for (const key of ["dohDomestic", "dohForeign"]) {
    const urls = $(key).value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (JSON.stringify(urls) !== JSON.stringify(manager.options()[key]))
      changes[key] = urls;
  }
  if (Object.keys(changes).length) return changes;
}
function dirty() {
  if (page === "metadata" && transfer?.view === generation) return false;
  return manager.dirty() || !!dohChanges() || (isEdit() && draft && planKey(draft) !== baseline);
}
const make = (tag, cls, text) => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
};
function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", "#" + name);
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}
// A scalloped start button echoes the mobile dashboard. Its outline stays
// independent of the speed plots, which use only observed traffic samples.
const edge = [];
for (let i = 0; i < 180; i++) {
  const angle = (i * Math.PI) / 90,
    r = 46.4 + 1.8 * Math.cos(12 * angle);
  edge.push(
    (i ? "L" : "M") +
      (50 + r * Math.cos(angle)).toFixed(2) +
      " " +
      (50 + r * Math.sin(angle)).toFixed(2),
  );
}
$("petals").setAttribute("d", edge.join(" ") + "Z");
function notice(text) {
  clearTimeout(toast);
  $("notice").textContent = text;
  $("notice").hidden = false;
  toast = setTimeout(() => {
    $("notice").hidden = true;
  }, 4200);
}
function exec(args) {
  return new Promise((resolve, reject) => {
    const key = "cfr_" + Date.now() + "_" + seq++;
    const timeout = setTimeout(() => {
      delete window[key];
      reject(Error("操作超时，请刷新状态"));
    }, 45000);
    window[key] = (code, out) => {
      clearTimeout(timeout);
      delete window[key];
      if (code && (!out || args.startsWith("append ")))
        reject(Error("模块命令失败，请检查 KernelSU 版本"));
      else resolve(out);
    };
    try {
      window.ksu.exec(bridge + args, "{}", key);
    } catch (e) {
      clearTimeout(timeout);
      delete window[key];
      reject(Error("无法访问 KernelSU"));
    }
  });
}
const randomID = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
async function command(action, data, task = null) {
  if (!native) throw Error("请在 KernelSU 模块页面打开");
  let out;
  if (data === undefined) out = await exec(action);
  else {
    const bytes = new TextEncoder().encode(data);
    if (!bytes.length || bytes.length > (["add", "rule-file"].includes(action) ? 4198400 : 2097152))
      throw Error("内容不能为空或超过 2 MiB");
    const id = randomID();
    try {
      for (let i = 0; i < bytes.length; i += 24576) {
        const chunk = btoa(
          String.fromCharCode(...bytes.subarray(i, i + 24576)),
        );
        await exec("append " + id + " " + chunk);
        // An intervening stop can precede dispatch to the native controller.
        if (task && task !== transfer) throw Error("本次更新已取消");
      }
      out = await exec(action + " " + id);
    } catch (e) {
      await exec("discard " + id).catch(() => {});
      throw e;
    }
  }
  let result;
  try {
    result = JSON.parse(out);
  } catch {
    throw Error("没有收到有效状态，请重试");
  }
  if (result.error) throw Error(result.error);
  if (action === "status" && typeof result.running !== "boolean")
    throw Error("没有收到有效状态，请重试");
  return result;
}

function appIcon(item) {
  const name = item.label || item.package;
  const wrapper = make(
    "span",
    "appIcon",
    Array.from(name)[0]?.toUpperCase() || "",
  );
  wrapper.setAttribute("aria-hidden", "true");
  if (
    item.icon &&
    /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(item.package)
  ) {
    const img = make("img");
    img.alt = "";
    img.loading = "lazy";
    img.decoding = "async";
    img.onload = () => wrapper.classList.add("withIcon");
    img.onerror = () => {
      img.remove();
      wrapper.classList.remove("withIcon");
    };
    img.src = "ksu://icon/" + item.package;
    wrapper.append(img);
  }
  return wrapper;
}
function packageProviders() {
  const providers = [];
  try {
    if (typeof window.ksu?.pm === "function") providers.push(window.ksu.pm());
  } catch {}
  if (typeof window.ksu?.getPackagesInfo === "function")
    providers.push(window.ksu);
  return providers;
}
function enrich(rows) {
  // The manager supplies display information only. Match both UID and Android
  // profile. Never join an icon, label or app selection to another user's UID.
  const providers = packageProviders();
  for (let i = 0; i < rows.length; i += 120) {
    const batch = rows.slice(i, i + 120);
    const index = new Map(batch.map((item) => [item.package, item]));
    for (const pm of providers) {
      const unresolved = batch
        .filter((item) => !item.label)
        .map((item) => item.package.split(":").pop());
      if (!unresolved.length) break;
      try {
        const raw = pm.getPackagesInfo(JSON.stringify(unresolved));
        const list = typeof raw === "string" ? JSON.parse(raw) : raw;
        if (!Array.isArray(list)) continue;
        for (const value of list) {
          const row = index.get(value?.userId > 0
            ? value.userId + ":" + value.packageName : value?.packageName);
          if (
            !row ||
            value.error ||
            Math.floor(row.uid / 100000) !== (value.userId ?? 0) ||
            (value.uid != null && row.uid !== value.uid)
          )
            continue;
          if (typeof value.appLabel === "string") {
            row.label = value.appLabel
              .replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, " ")
              .trim()
              .slice(0, 120);
          }
          if (typeof value.isSystem === "boolean") row.system = value.isSystem;
          row.icon = true;
        }
      } catch {}
    }
  }
  for (const row of rows) {
    const user = Math.floor(row.uid / 100000);
    row.label ||= user
      ? (user === 999 ? "双开" : "用户 " + user) + " · " + row.package.split(":").pop()
      : row.package;
    if (user && row.icon) row.label += user === 999 ? " · 双开" : " · 用户 " + user;
    row.key = (
      row.label +
      " " +
      row.package +
      " " +
      row.uid
    ).toLocaleLowerCase();
  }
  return rows.sort((a, b) => a.label.localeCompare(b.label, "zh-CN"));
}
function bytes(n) {
  if (!Number.isFinite(n) || n < 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  while (n >= 1024 && index < units.length - 1) {
    n /= 1024;
    index++;
  }
  return n.toFixed(index && n < 100 ? 1 : 0) + " " + units[index];
}
function clock(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  return [
    Math.floor(seconds / 3600),
    Math.floor(seconds / 60) % 60,
    seconds % 60,
  ]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
}
function rates() {
  const time = performance.now();
  if (!state.running || !previous || state.uptime < previous.uptime)
    samples = { up: [], down: [] };
  for (const field of ["up", "down"]) {
    const history = samples[field];
    const value = previous
      ? (1000 * (state[field] - previous[field])) / (time - previous.time)
      : NaN;
    const valid =
      state.running &&
      Number.isFinite(value) &&
      value >= 0 &&
      state.uptime >= previous?.uptime;
    if (valid) {
      history.push(value);
      if (history.length > 35) history.shift();
    } else history.length = 0;
    const bits = manager.ui.unit === "bits",
      speed = bits ? value * 8 : value,
      base = bits ? 1000 : 1024;
    const unit = speed >= base * base ? base * base : base;
    $("" + field).textContent = valid
      ? (speed / unit).toFixed(speed / unit < 100 ? 1 : 0)
      : "—";
    $(field + "Unit").textContent = bits
      ? unit === base
        ? "Kbps"
        : "Mbps"
      : unit === base
        ? "KB/s"
        : "MB/s";
    $(field + "Total").textContent = state.running ? bytes(state[field]) : "—";
    const max = Math.max(1024, ...history);
    const line =
      history.length > 1
        ? history
            .map(
              (v, i) =>
                (i ? "L" : "M") +
                ((160 * i) / (history.length - 1)).toFixed(1) +
                " " +
                (39 - (34 * v) / max).toFixed(1),
            )
            .join(" ")
        : "M0 39L160 39";
    $(field + "Line").setAttribute("d", line);
    $(field + "Area").setAttribute("d", line + "L160 42L0 42Z");
  }
  previous = state.running
    ? { up: state.up, down: state.down, time, uptime: state.uptime }
    : null;
}

// KernelSU uses WebView.canGoBack() for the system Back gesture. One state
// is enough to catch it, including when the current page owns an open sheet.
// The state never includes a package list, search, configuration or URL.
let droppingBack = false;
function syncBack() {
  try {
    if (droppingBack) return;
    if (page !== "overview" || !$("options").hidden) {
      if (!history.state?.concordPanel)
        history.pushState({ concordPanel: true }, "");
    } else if (history.state?.concordPanel) {
      droppingBack = true;
      history.back();
    }
  } catch {
    droppingBack = false;
  }
}
window.addEventListener("popstate", (e) => {
  if (droppingBack) {
    droppingBack = false;
    syncBack();
    return;
  }
  if (e.state?.concordPanel) return syncBack();
  if (!$("options").hidden) closeSheet();
  else if (page !== "overview") navigate(parents[page] ? origin : "overview");
  syncBack();
});

function sheet(title, items) {
  returnFocus = document.activeElement;
  txt("sheetTitle", title);
  $("sheetItems").replaceChildren();
  for (const item of items) {
    if (typeof item === "string") {
      $("sheetItems").append(make("p", "", item));
      continue;
    }
    const [title, fn, selected, danger] = item;
    const b = make(
      "button",
      danger ? "sheetOption danger" : "sheetOption",
      title,
    );
    if (selected) b.append(icon("check"));
    b.onclick = () => {
      closeSheet();
      fn?.();
    };
    $("sheetItems").append(b);
  }
  $("options").hidden = false;
  for (const bg of $all("main, nav")) bg.inert = true;
  syncBack();
  $("closeSettings").focus();
}
function closeSheet() {
  $("options").hidden = true;
  for (const bg of $all("main, nav")) bg.inert = false;
  syncBack();
  if (returnFocus?.isConnected) returnFocus.focus({ preventScroll: true });
}
$("dismissOptions").onclick = $("closeSettings").onclick = closeSheet;
document.addEventListener("keydown", (e) => {
  if (!$("options").hidden) {
    if (e.key === "Escape") {
      e.preventDefault();
      closeSheet();
    }
    if (e.key === "Tab") {
      const last =
        $("sheetItems").querySelector("button:last-child") ||
        $("closeSettings");
      if (e.shiftKey && document.activeElement === $("closeSettings")) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        $("closeSettings").focus();
      }
    }
  } else if (e.key === "Escape" && parents[page]) {
    e.preventDefault();
    navigate(origin);
  }
});
function captureLabel(c) {
  if (c.users)
    return c.excluded ? "接管应用段，排除 " + c.excluded + " 个 UID" : "接管全部应用";
  return "接管 " + c.count + " 个 UID";
}
function brief(p) {
  if (!p.enabled) return "全部应用";
  if (p.mode === "include")
    return p.allow.length
      ? "仅代理 " + p.allow.length + " 个所选应用的 UID"
      : "白名单为空 · 不代理应用";
  return p.deny.length
    ? "排除 " + p.deny.length + " 个所选应用的 UID"
    : "黑名单为空 · 全部代理";
}
function editHeader() {
  $("save").hidden = !dirty();
  $("save").disabled = busy || loading;
  $("refreshBtn").hidden =
    !!dirty() ||
    page === "add" ||
    page === "config" ||
    page === "proxy" ||
    page === "network" ||
    page === "filters" ||
    manager.controllerEditor() ||
    page === "tools" ||
    page === "journal";
}
function familiesOf(p) {
  return p.ipv6 ? "IPv4 + IPv6" : "IPv4";
}
function protectionSetup(plan) {
  if (plan.wifiPause?.length) return "wifi";
  if (!plan.enabled || plan.mode !== "include" || !plan.allow.length)
    return "apps";
  if (manager.totalFilter(plan)) return "filters";
  return "";
}
function explainProtection(target) {
  if (target === "wifi")
    return sheet("请先清空 Wi-Fi 名单", [
      "自动暂停会允许应用直连，不能与异常阻断同时启用。",
      ["编辑名单", () => $("wifiPause").focus()],
      ["取消"],
    ]);
  if (target === "apps") {
    return sheet("请先设置白名单", [
      "异常阻断只保护白名单中的应用。请至少选择一个应用并保存，再回来开启。",
      [
        "设置白名单",
        () => {
          navigate("apps");
          if (page === "apps")
            document.querySelector("[data-scope=include]").click();
        },
      ],
      ["取消"],
    ]);
  }
  sheet("请先清除直连例外", [
    "异常阻断与网络过滤中的直连例外不能同时启用。请先关闭这些开关，清空额外直连网段并保存。",
    ["查看网络过滤", () => navigate("filters")],
    ["取消"],
  ]);
}
function paintNetwork() {
  editHeader();
  const local = draft.network === "loopback";
  for (const b of $all("[data-network]"))
    press(b, draft.network === b.dataset.network);
  $("wifiForm").hidden = local;
  $("wifiPause").disabled = $("addWifi").disabled = !!draft.protect || busy || loading;
  $("wifiConflict").hidden = !draft.protect;
  for (const b of $all("[data-wifi]")) {
    press(b, !!draft.wifiOnly === (b.dataset.wifi === "only"));
    b.disabled = $("wifiPause").disabled;
  }
  txt("wifiHint", draft.wifiOnly
    ? "仅在名单内的 Wi-Fi 接管，连上其他 Wi-Fi 时允许直连。移动数据仍按网络过滤中的“蜂窝网络直连”设置处理。"
    : "连上名单内的 Wi-Fi 时允许直连，离开后自动恢复，核心保持运行。");
  $("dnsForm").hidden = $("ipv6Form").hidden = $("tetherForm").hidden = local;
  const ipv6 = draft.ipv6 ? "proxy" : draft.rejectIpv6 ? "reject" : "direct";
  for (const b of $all("[data-ipv6]")) press(b, b.dataset.ipv6 === ipv6);
  $("tether").setAttribute("aria-checked", String(!!draft.tether));
  txt(
    "tetherNote",
    "代理热点、USB 和蓝牙共享设备。访问本机和私网直连，明文 53 随设备 DNS 或 fake-ip 接管。异常阻断不覆盖共享设备。" +
      (draft.ipv6 ? "" : "客户端 IPv6 数据直连。") +
      "启用时关闭共享加速，停止后恢复。更改后请重开热点。",
  );
  $("protect").setAttribute("aria-checked", String(!!draft.protect));
  $("protect").disabled = local || busy;
  $("protectDetails").hidden = !draft.protect;
  txt(
    "protectHint",
    local
      ? "切换到透明代理后可用。"
      : draft.protect
        ? "按白名单应用的 UID 阻断，故障时防止绕过核心。"
        : {
            apps: "防止应用在代理中断后直接联网。点此设置白名单。",
            filters: "请先关闭网络过滤中的直连例外。",
            wifi: "请先清空 Wi-Fi 自动暂停名单。",
          }[protectionSetup(draft)] ||
          "核心退出后默认恢复直连。开启后阻止白名单应用绕过核心。",
  );
  txt(
    "ipv6Note",
    (draft.ipv6 ? "应用 IPv6 与 IPv4 共用名单。" :
      draft.rejectIpv6 ? "立即拒绝所选应用的公网 IPv6，让支持回退的应用改用 IPv4。仅支持 IPv6 的服务将不可用。" :
      draft.protect ? "异常阻断将拦截白名单的公网 IPv6 TCP 和 UDP。" : "未接管的 IPv6 数据将直连。") +
      (draft.dns === "system" ? "DNS 使用系统设置。" : "DNS 独立接管双栈 53。"),
  );
  txt(
    "networkNote",
    local
      ? "仅使用本机代理端口的应用会经过核心，访问控制名单暂不生效。"
      : "代理所选应用的 " +
          familiesOf(draft) +
          (draft.filter?.tcpOnly
            ? " TCP。回环、常见局域网和系统服务保留原路径。"
            : " TCP 和 UDP。回环、常见局域网和系统服务保留原路径。"),
  );
}
async function loadWifi() {
  $("wifiPause").value = "";
  if (!state.wifiConfigured) return;
  const id = generation;
  loading = true;
  try {
    const { names } = await command("wifi-list");
    if (id !== generation) return;
    draft.wifiPause = names;
    baseline = planKey({ ...currentPlan(), wifiPause: names });
    $("wifiPause").value = names.join("\n");
    loading = false;
    paintNetwork();
  } catch (err) {
    if (id === generation) notice(err.message);
  }
}
for (const b of $all("[data-wifi]"))
  b.onclick = () => {
    draft.wifiOnly = b.dataset.wifi === "only";
    paintNetwork();
  };
$("wifiPause").oninput = () => {
  draft.wifiPause = $("wifiPause").value.split("\n").filter(Boolean);
  paintNetwork();
};
$("addWifi").onclick = async () => {
  const id = generation;
  try {
    const { name } = await command("wifi-current");
    if (id !== generation || $("wifiPause").disabled) return;
    if (!name) return notice("未读到当前 Wi-Fi 名称，请手动填写");
    const names = draft.wifiPause || [];
    if (names.includes(name)) return notice("当前 Wi-Fi 已在名单中");
    $("wifiPause").value = [...names, name].join("\n");
    $("wifiPause").oninput();
  } catch (err) {
    notice(err.message);
  }
};
for (const b of $all("[data-ipv6]"))
  b.onclick = () => {
    draft.ipv6 = b.dataset.ipv6 === "proxy";
    draft.rejectIpv6 = b.dataset.ipv6 === "reject";
    paintNetwork();
  };
$("tether").onclick = () => {
  if (busy) return;
  if (draft.tether) delete draft.tether;
  else draft.tether = true;
  paintNetwork();
};
$("protect").onclick = () => {
  if (busy || draft.network !== "apps") return;
  const target = protectionSetup(draft);
  if (!draft.protect && target) return explainProtection(target);
  if (draft.protect) delete draft.protect;
  else draft.protect = true;
  paintNetwork();
  manager.paintDNS();
};
for (const b of $all("[data-network]"))
  b.onclick = () => {
    if (busy) return;
    if (b.dataset.network === "loopback") {
      if (draft.protect) return notice("请先关闭异常阻断，再选择仅本机代理");
      if (manager.options().privateProxy)
        return sheet("混合端口仅模块可用", [
          "仅本机代理需要其他应用手动连接。请先在端口设置中关闭混合端口认证并保存。",
          ["前往端口设置", () => navigate("ports")],
          ["取消"],
        ]);
    }
    draft.network = b.dataset.network;
    if (draft.network === "loopback" && draft.dns === "fake-ip") {
      $("dns").value = draft.dns = "system";
      manager.paintDNS();
      notice("仅本机代理已切换为系统 DNS");
    }
    paintNetwork();
  };
for (const key of ["dohDomestic", "dohForeign"]) $(key).oninput = editHeader;
$("dns").oninput = () => {
  draft.dns = $("dns").value;
  paintNetwork();
  manager.paintDNS();
};

const listKey = () => (draft.mode === "include" ? "allow" : "deny");
function paintApps() {
  const on = draft.enabled;
  if (on && draft.dns === "fake-ip") {
    draft.dns = "device";
    notice("启用应用名单后，fake-ip 已切换为设备 DNS");
  }
  $("useAccess").setAttribute("aria-checked", String(on));
  $("appsProtection").hidden = !draft.protect;
  txt(
    "scopeHint",
    draft.protect
      ? "异常阻断已开启，请保留至少一个白名单应用。"
      : on
        ? draft.mode === "include"
          ? "仅代理勾选的应用"
          : "勾选的应用不经过代理"
        : "当前代理全部，勾选启用" +
          (draft.mode === "include" ? "白名单" : "黑名单"),
  );
  $("picker").classList.toggle("dormant", !on);
  for (const b of $all("[data-scope]"))
    press(b, on && b.dataset.scope === draft.mode);
  txt(
    "appFoot",
    draft.network === "loopback"
      ? "当前仅本机代理。可先保存名单，再到网络中切换为透明代理。"
      : on
        ? "含双开和工作资料。勾选共享 UID 的应用，会同时影响使用该 UID 的所有应用。"
        : "启用后可以用黑名单排除应用，或用白名单指定代理范围。",
  );
  editHeader();
  const list = $("appList");
  const selected = new Set(draft[listKey()]);
  const query = $("appSearch").value.trim().toLocaleLowerCase();
  const present = new Set(appRows.map((a) => a.package));
  const missing = [...selected]
    .filter((x) => !present.has(x))
    .map((pkg) => ({
      package: pkg,
      label: pkg,
      key: pkg.toLowerCase(),
      missing: true,
    }));
  const rows = [...missing, ...appRows].filter((a) =>
    filter === "selected"
      ? selected.has(a.package) && a.key.includes(query)
      : query
        ? a.key.includes(query)
        : !a.missing && !!a.system === (filter === "system"),
  );
  for (const b of $all("[data-filter]")) press(b, b.dataset.filter === filter);
  txt("selectedFilter", "已选 " + selected.size);
  txt(
    "appCount",
    loading
      ? "正在读取…"
      : appError
        ? "读取失败"
        : (query && filter !== "selected" ? "全部应用 · " : "") +
          "共 " +
          rows.length +
          " 个",
  );
  const candidates = rows.filter((a) => !a.missing);
  const all = () =>
    candidates.length > 0 && candidates.every((a) => selected.has(a.package));
  txt("allApps", all() ? "取消全选" : "全选");
  $("allApps").disabled = !candidates.length || loading || !!appError;
  $("allApps").onclick = () => {
    if (busy) return;
    const clear = all();
    draft.enabled = true;
    for (const a of candidates) {
      if (clear) selected.delete(a.package);
      else selected.add(a.package);
    }
    draft[listKey()] = [...selected].sort();
    paintApps();
  };
  list.replaceChildren();
  $("appEmpty").hidden = loading || (!appError && rows.length > 0);
  if (loading) return;
  if (appError || !rows.length) {
    txt(
      "emptyTitle",
      appError
        ? "应用列表不可用"
        : query
          ? "没有匹配的应用"
          : filter === "selected"
            ? "还没选择应用"
            : "这里没有应用",
    );
    txt(
      "emptyNote",
      appError || (query ? "换个名称试试。" : "可以切换分类或刷新应用列表。"),
    );
    txt(
      "retryApps",
      appError
        ? "重新读取"
        : query
          ? "清除搜索"
          : filter === "user"
            ? "刷新列表"
            : "查看用户应用",
    );
    return;
  }
  const frag = document.createDocumentFragment();
  for (const a of rows) {
    const b = make("button", "appItem");
    const checked = selected.has(a.package);
    const desc = make("span", "desc");
    const title = make("b", "", a.label);
    desc.append(
      title,
      make(
        "small",
        "",
        a.missing
          ? "已卸载 · 点此移除"
          : a.shared
            ? "共享 UID " + a.uid + " · 同 UID 应用一并生效"
            : a.label === a.package
              ? "UID " + a.uid
              : a.package,
      ),
    );
    b.append(appIcon(a), desc);
    press(b, checked);
    const check = make("span", "mark");
    check.append(icon("check"));
    b.append(check);
    b.onclick = () => {
      if (busy || loading) return;
      if (selected.has(a.package)) selected.delete(a.package);
      else selected.add(a.package);
      draft.enabled = true;
      draft[listKey()] = [...selected].sort();
      if (!on || filter === "selected" || a.missing) return paintApps();
      press(b, selected.has(a.package));
      txt("selectedFilter", "已选 " + selected.size);
      txt("allApps", all() ? "取消全选" : "全选");
      editHeader();
    };
    frag.append(b);
  }
  list.append(frag);
}
let appRequest = 0;
async function loadApps() {
  const request = ++appRequest;
  loading = true;
  appError = "";
  paintApps();
  try {
    const data = await command("apps");
    if (request !== appRequest || page !== "apps") return;
    if (!Array.isArray(data.apps)) throw Error("无法读取本机应用");
    appRows = enrich(data.apps);
    pinSelected();
  } catch (err) {
    if (request === appRequest) {
      appError = err.message;
      appRows = [];
    }
  } finally {
    if (request === appRequest && page === "apps") {
      loading = false;
      paintApps();
    }
  }
}
function pinSelected() {
  const pinned = new Set(draft[listKey()]);
  appRows.sort(
    (a, b) =>
      Number(pinned.has(b.package)) - Number(pinned.has(a.package)) ||
      a.label.localeCompare(b.label, "zh-CN"),
  );
}
function setFilter(next) {
  filter = next;
  $("appSearch").value = "";
  paintApps();
  window.scrollTo(0, 0);
}
for (const b of $all("[data-filter]"))
  b.onclick = () => setFilter(b.dataset.filter);
for (const b of $all("[data-scope]"))
  b.onclick = () => {
    if (busy) return;
    draft.enabled = true;
    draft.mode = b.dataset.scope;
    pinSelected();
    paintApps();
  };
$("appSearch").oninput = () => {
  paintApps();
  window.scrollTo(0, 0);
};
$("retryApps").onclick = () =>
  appError || (!$("appSearch").value && filter === "user")
    ? loadApps()
    : setFilter("user");
$("useAccess").onclick = () => {
  if (busy) return;
  draft.enabled = !draft.enabled;
  if (draft.enabled && !appRows.length && !loading) loadApps();
  else paintApps();
};
function saveEdit(next) {
  if (busy || loading) return;
  if (manager.editing()) return manager.save(next);
  if (state.recovering || state.protection?.blocked)
    return sheet("请先处理服务异常", [
      "请先恢复接管或停止服务，再修改应用范围和网络设置。",
      ["继续编辑"],
      ["放弃更改并查看仪表盘", () => show("overview"), false, true],
    ]);
  const apply = async () => {
    const doh = dohChanges();
    if (doh) {
      if (!(await update("preferences", JSON.stringify(doh)))) return;
      if (state.capture?.dns && !(await update("reload"))) return;
    }
    if (planKey(draft) === baseline || await update("access", JSON.stringify(draft))) {
      draft = copyOfPlan();
      baseline = planKey(draft);
      editHeader();
      if (next) show(next);
      notice("设置已保存");
    }
  };
  if (draft.protect && !draft.allow.length)
    return notice("异常阻断需要至少一个白名单应用");
  const before = currentPlan();
  if (before.protect && !draft.protect)
    return sheet("关闭异常阻断？", [
      "保存后白名单应用可能在代理中断时直连。未接管的 IPv6 和 53 端口请求也将恢复原路径。",
      ["关闭并保存", apply, false, true],
      ["继续编辑"],
    ]);
  if (before.protect && draft.protect) {
    const kept = new Set(draft.allow);
    const removed = before.allow.filter((pkg) => !kept.has(pkg)).length;
    if (removed)
      return sheet("将 " + removed + " 个应用移出白名单？", [
        "这些应用将不再受异常阻断保护，可以直接联网。",
        ["移出并保存", apply, false, true],
        ["继续编辑"],
      ]);
  }
  if (
    draft.network === "apps" &&
    draft.enabled &&
    draft.mode === "include" &&
    !draft.allow.length
  ) {
    return sheet("白名单为空", [
      draft.dns === "device" ? "应用数据将直连，设备 DNS 仍会接管全机明文 53。" : "保存后没有应用会进入透明代理。",
      ["继续保存", apply],
      ["返回选择"],
    ]);
  }
  return apply();
}
$("save").onclick = () => saveEdit(origin);

const displayName = (name) =>
  name === "DIRECT"
    ? "直连"
    : name === "REJECT"
      ? "拒绝"
      : name === "GLOBAL"
        ? "全局选择"
        : name || "—";
const shownGroups = () =>
  !catalog || state.mode === "direct"
    ? []
    : state.mode === "global"
      ? [...catalog.order].sort(
          (a, b) => Number(b === "GLOBAL") - Number(a === "GLOBAL"),
        )
      : catalog.order.filter((k) => !catalog.groups[k]?.hidden);
function changeGroup(k) {
  if (!shownGroups().includes(k)) return;
  groupKey = k;
  $("nodeSearch").value = "";
  paintGroups();
  $("groupTabs")
    .querySelector('[aria-pressed="true"]')
    ?.scrollIntoView({ inline: "nearest", block: "nearest" });
  window.scrollTo(0, 0);
}
function chooseNode(name) {
  if (busy || !catalog) return;
  const { revision } = catalog;
  if (state.running === !!revision) return refresh();
  if (!name && !revision) return update("unfix", groupKey);
  return update("choose", JSON.stringify({ group: groupKey, name, revision }));
}
function groupStatus(g, diverted) {
  if (g.fixed) {
    const actual = diverted ? " · 实际使用 " + displayName(g.now) : "";
    return "已固定 " + displayName(g.fixed) + actual;
  }
  if (g.type === "Selector") return "已选 " + displayName(g.now);
  if (g.type === "LoadBalance") return "负载均衡";
  return g.now ? "自动选择 · " + displayName(g.now) : "启动后自动选择";
}
function paintGroups() {
  const list = $("list"),
    tabs = $("groupTabs");
  const keys = shownGroups();
  const g = catalog?.groups?.[groupKey];
  list.replaceChildren();
  tabs.replaceChildren();
  $("testNote").hidden = true;
  $("unfix").hidden = true;
  const offline = !state.running;
  const ready = !!g && keys.length > 0 && offline === !!catalog.revision;
  $("proxy").classList.toggle("offline", offline);
  $("proxyToolbar").hidden = !ready;
  $("planLabel").hidden = !offline;
  $("testGroup").hidden = offline;
  $("sort").hidden = $("locate").hidden =
    page !== "proxy" || $("proxyToolbar").hidden;
  $("proxySetup").hidden = state.configured && !groupError;
  txt("proxySetup", groupError ? "重新读取" : "前往配置");
  if (!ready) {
    txt(
      "groupNote",
      groupError ||
        (!state.configured
          ? "先添加一份配置。"
          : catalog && !keys.length
            ? "当前模式下没有可见策略组"
            : "正在读取策略组…"),
    );
    return;
  }
  $("groupPicker").hidden = keys.length < 2;
  for (const k of keys) {
    const b = make("button", "", displayName(k));
    b.title = k;
    press(b, k === groupKey);
    b.onclick = () => changeGroup(k);
    tabs.append(b);
  }
  const q = $("nodeSearch").value.trim().toLocaleLowerCase();
  const names = g.all.filter(
    (n) =>
      [n, displayName(n)].join(" ").toLocaleLowerCase().includes(q) &&
      (offline ||
        !hideTimeout ||
        latencies.get(n) !== 0 ||
        n === g.now ||
        n === g.fixed ||
        q),
  );
  if (nodeOrder === "name") names.sort((a, b) => a.localeCompare(b, "zh-CN"));
  if (!offline && nodeOrder === "delay")
    names.sort(
      (a, b) => (latencies.get(a) || Infinity) - (latencies.get(b) || Infinity),
    );
  const manual = g.type === "Selector" || g.fixed != null;
  const fixed = Boolean(g.fixed);
  const diverted = fixed && !offline && g.now && g.now !== g.fixed;
  $("locate").disabled = !g.now && !fixed;
  $("unfix").hidden = !fixed;
  $("unfix").disabled = busy || !!measuring;
  txt(
    "groupNote",
    !names.length
      ? offline && !g.all.length
        ? "启动服务后由核心加载节点"
        : "没有匹配的节点"
      : groupStatus(g, diverted) + " · " + names.length + " 项",
  );
  const timed = (n) =>
    !["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].includes(n);
  $("testGroup").disabled = fixed || busy || !!measuring || !g.all.some(timed);
  txt(
    "testNote",
    fixed
      ? "已固定节点，可单独测速。恢复自动后可测整组。"
      : "点闪电测单个节点。测试站点 " +
          manager.sites[manager.options().site] +
          " · 超时 " +
          manager.options().timeout +
          " ms。",
  );
  $("testGroup").querySelector("span").textContent =
    measuring === "group:" + groupKey ? "测速中" : "组测速";
  for (const name of names) {
    const selected = name === (g.fixed || g.now),
      card = make("div", selected ? "node selected" : "node");
    const btn = make("button", "nodeChoice");
    press(btn, selected);
    const title = make("b", "nodeName", displayName(name));
    title.title = name;
    const type = make("small");
    if (selected) type.append(icon("check"));
    const nested = Object.prototype.hasOwnProperty.call(catalog.groups, name)
      ? catalog.groups[name]
      : null;
    type.append(
      nested
        ? displayName(
            nested.now ||
              nested.fixed ||
              (nested.type === "LoadBalance" ? "负载均衡" : "自动选择"),
          )
        : String(catalog.types?.[name] || "节点").toUpperCase(),
    );
    btn.append(title);
    if (diverted && name === g.now)
      btn.append(make("small", "inUse", "使用中"));
    else if (nested || manager.ui.showType) btn.append(type);
    else if (selected) btn.append(icon("check"));
    btn.disabled =
      busy ||
      (!manual && !keys.includes(name)) ||
      (g.fixed != null && measuring === "group:" + groupKey);
    btn.onclick = () => {
      if (!manual || (selected && nested)) return changeGroup(name);
      // Tapping the selector's default before launch makes it an explicit
      // choice, so later changes to subscription order won't move it.
      if (
        !selected ||
        (offline && g.type === "Selector") ||
        (g.fixed === "" && !nested)
      )
        chooseNode(name);
    };
    card.append(btn);
    if (!offline && timed(name)) {
      const test = make("button", "latency");
      test.setAttribute("aria-label", "测试 " + name + " 的延迟");
      test.disabled = !!measuring || busy;
      if (measuring === "node:" + name) test.textContent = "测速中";
      else if (latencies.has(name)) {
        const n = latencies.get(name);
        test.textContent = n ? n + " ms" : "超时";
        test.classList.add(manager.tone(n));
      } else test.append(icon("bolt"));
      test.onclick = () => measure(name, false);
      card.append(test);
      $("testNote").hidden = false;
    }
    list.append(card);
  }
  if (offline && g.fixed != null) {
    txt("testNote", "可固定首选节点。节点不可用时，核心可能改用其他节点。");
    $("testNote").hidden = false;
  }
}
async function loadGroups() {
  const id = generation,
    ticket = statusId;
  const current = () =>
    id === generation && page === "proxy" && ticket === statusId;
  if (!state.configured || (!state.running && !serviceInfo().stopped)) {
    catalog = null;
    groupError = state.configured ? "请先在仪表盘检查服务状态" : "";
    paintGroups();
    return;
  }
  groupError = "";
  try {
    const data = await command("groups");
    if (!current()) return;
    if (state.running === !!data.revision)
      throw new Error("服务状态已变化，请重新读取");
    catalog = data;
    for (const [name, delay] of Object.entries(data.delays || {}))
      if (!latencies.has(name)) latencies.set(name, delay);
    const keys = shownGroups();
    if (!keys.includes(groupKey)) {
      const entry =
        state.mode === "global" ? "GLOBAL" : data.entry || state.entry;
      groupKey = keys.includes(entry) ? entry : keys[0] || "";
    }
  } catch (err) {
    if (!current()) return;
    catalog = null;
    groupError = err.message;
  }
  if (current()) {
    paintGroups();
    $("groupTabs")
      .querySelector('[aria-pressed="true"]')
      ?.scrollIntoView({ inline: "nearest", block: "nearest" });
  }
}
async function measure(name, whole) {
  if (!state.running || busy || measuring || document.hidden) return;
  const id = generation,
    items = whole ? catalog.groups[name].all : [name];
  measuring = (whole ? "group:" : "node:") + name;
  paintGroups();
  try {
    const result = await command(whole ? "group-delay" : "delay", name);
    if (id !== generation) return;
    for (const n of items)
      latencies.set(n, Number(whole ? result.delays?.[n] : result.delay) || 0);
    if (whole) {
      const passed = Object.keys(result.delays).length;
      notice(
        passed ? "已收到 " + passed + " 个测速结果" : "本组测速均未收到响应",
      );
    }
  } catch (err) {
    if (id === generation) {
      notice(err.message);
    }
  } finally {
    measuring = "";
    if (page === "proxy") paintGroups();
  }
}
$("testGroup").onclick = () => measure(groupKey, true);
$("unfix").onclick = () => chooseNode("");
$("locate").onclick = () => {
  $("nodeSearch").value = "";
  paintGroups();
  $("list").querySelector(".selected")?.scrollIntoView({ block: "center" });
};
$("groupPicker").onclick = () =>
  sheet(
    "策略组",
    shownGroups().map((k) => [
      displayName(k),
      () => changeGroup(k),
      k === groupKey,
    ]),
  );
$("sort").onclick = () =>
  sheet("排序和筛选", [
    ...[
      ["配置顺序", "default"],
      ...(state.running ? [["按延迟排序", "delay"]] : []),
      ["按名称排序", "name"],
    ].map(([label, key]) => [
      label,
      () => {
        manager.saveUI({ order: key });
        paintGroups();
      },
      (state.running || nodeOrder !== "delay" ? nodeOrder : "default") === key,
    ]),
    ...(state.running
      ? [
          [
            "隐藏超时节点",
            () => {
              manager.saveUI({ hideTimeout: !hideTimeout });
              paintGroups();
            },
            hideTimeout,
          ],
        ]
      : []),
    ["节点与测速设置", () => navigate("testing")],
  ]);
$("proxySetup").onclick = () => (groupError ? refresh() : navigate("config"));
$("nodeSearch").oninput = paintGroups;

function selectionNote({ group, previous, now }) {
  if (now == null) return group + " 组已移除，原选 " + previous;
  return group + " 中的 " + previous + " 已不在，" +
    (now ? "现用 " + displayName(now) : "由核心自动选择");
}
const activeProfile = () => state.profiles?.find((p) => p.id === state.active);
function pickRuleFile(id, name) {
  const input = $("ruleFile");
  input.onchange = async () => {
    const file = input.files[0];
    input.value = "";
    if (!file || busy) return;
    if (/\.mrs$/i.test(file.name)) return notice("不支持二进制 MRS，请选择文本或 YAML");
    if (file.size > 2097152) return notice("文件超过 2 MiB");
    try {
      const content = await file.text();
      await update("rule-file", JSON.stringify({ id, name, content }));
    } catch {
      notice("无法读取文件");
    }
  };
  input.click();
}
function paintConfig() {
  const list = $("profiles");
  list.replaceChildren();
  $("noProfile").hidden = !!state.configured;
  $("profileNote").hidden = !state.configured;
  $("rollback").hidden = !state.rollback;
  $("rollback").disabled = busy;
  for (const p of state.profiles || []) {
    const active = p.id === state.active;
    const updating = transfer?.id === p.id;
    const item = make("div", "surface profile" + (active ? " active" : ""));
    const b = make("button", "profilePick");
    const mark = make("span", "mark");
    mark.append(icon("check"));
    const detail = make("span", "desc");
    const title = make("b", "", p.name);
    title.title = p.name;
    const when = new Date(p.updated * 1000);
    const stamp =
      [when.getMonth() + 1, when.getDate()].join("/") +
      " " +
      String(when.getHours()).padStart(2, "0") +
      ":" +
      String(when.getMinutes()).padStart(2, "0");
    detail.append(
      title,
      make(
        "small",
        "",
        (p.remote ? "订阅" : p.sample ? "诊断" : "本地") +
          " · " +
          p.nodes +
          " 个节点",
      ),
      make(
        "small",
        updating ? "updating" : "",
        updating ? "正在更新…" : "更新于 " + stamp,
      ),
    );
    if (p.updateHours) detail.append(make("small", "", "每 " + p.updateHours + " 小时更新"));
    if (p.skipped?.length)
      detail.append(make("small", "", "已跳过 " + p.skipped.join("、")));
    const missing = p.ruleFiles?.filter((f) => !f.loaded).map((f) => f.name);
    if (missing?.length)
      detail.append(make("small", "selectionChange",
        "已跳过本地规则集「" + missing.join("」、「") + "」，相关流量会继续匹配后面的规则。点更多可补充文件。"));
    if (active)
      for (const change of state.selectionChanges || [])
        detail.append(make("small", "selectionChange", selectionNote(change)));
    if (p.quota) detail.append(make("small", "quota", manager.quota(p)));
    b.append(mark, detail);
    press(b, active);
    b.disabled = busy;
    b.onclick = () => {
      if (!active) update("activate", JSON.stringify({ id: p.id }));
    };
    item.append(b);
    if (p.remote) {
      const sync = make("button", "round");
      sync.append(icon("syncIcon"));
      sync.setAttribute(
        "aria-label",
        (updating ? "正在更新 " : "更新 ") + p.name,
      );
      sync.setAttribute("aria-busy", String(updating));
      sync.disabled = busy || !!transfer;
      sync.onclick = () => update("sync", JSON.stringify({ id: p.id }));
      item.append(sync);
    }
    const more = make("button", "round");
    more.append(icon("more"));
    more.setAttribute("aria-label", p.name + " 的操作");
    more.disabled = busy;
    more.onclick = () => {
      const actions = [["编辑配置", () => manager.editProfile(p)]];
      if (p.skipped?.length)
        actions.push(["已跳过的节点", () => sheet("已跳过的节点", [p.skipped.join("、"), ["关闭"]])]);
      if (p.ruleFiles?.length)
        actions.push(["本地规则集", () => sheet("本地规则集", [
          "选择文本或 YAML 文件后，相关规则会恢复到原来的位置。更新订阅时保留同名规则集。不支持二进制 MRS。",
          ...p.ruleFiles.map((f) => [
            (f.loaded ? "替换" : "补充") + "「" + f.name + "」",
            () => pickRuleFile(p.id, f.name),
          ]),
        ])]);
      if (active) actions.push(["分流规则", () => navigate("rules")]);
      if (!active) actions.push(["使用这份配置", b.onclick]);
      if (p.remote && !transfer)
        actions.push([
          "更新订阅",
          () => update("sync", JSON.stringify({ id: p.id })),
        ]);
      if (active && state.rollback)
        actions.push(["恢复上次配置", () => update("rollback")]);
      if (!active)
        actions.push([
          "移除配置",
          () =>
            sheet("移除配置", [
              "移除「" + p.name + "」和本地保存的订阅信息？",
              [
                "移除",
                () => update("remove", JSON.stringify({ id: p.id })),
                false,
                true,
              ],
              ["取消"],
            ]),
          false,
          true,
        ]);
      else actions.push("当前正在使用。切换到其他配置后可移除。");
      sheet(p.name, actions);
    };
    item.append(more);
    list.append(item);
  }
  if (state.configured && !state.profiles?.length)
    list.append(make("div", "surface form", "原有配置 · 正在使用"));
}
function source(type) {
  for (const btn of $all("[data-source]"))
    press(btn, btn.dataset.source === type);
  $("linkBox").hidden = type !== "remote";
  $("fileBox").hidden = type !== "local";
  $("pasteBox").hidden = type !== "paste";
}
for (const btn of $all("[data-source]"))
  btn.onclick = () => source(btn.dataset.source);
$("firstAdd").onclick = $("create").onclick = () => navigate("add");
// Count UTF-8 bytes like the controller. maxlength silently drops the end
// of a pasted URL, which is often where the subscription token lives.
function subscriptionError(link) {
  if (!/^https:\/\//i.test(link)) return "请输入 HTTPS 订阅地址";
  if (new TextEncoder().encode(link).length > 8192)
    return "订阅地址超过 8192 字节，请检查粘贴内容";
}
$("fetchBtn").onclick = () => {
  if (busy) return;
  const link = $("link").value.trim();
  const error = subscriptionError(link);
  if (error) return notice(error);
  update(
    "add",
    JSON.stringify({
      name: $("newName").value.trim(),
      link,
      agent: $("newAgent").value.trim(),
      updateHours: Number($("newHours").value),
      viaCurrent:
        $("newVia").getAttribute("aria-checked") === "true" || undefined,
    }),
  );
};
// Only handle a paste the user initiated. Never read the system clipboard.
$("link").onpaste = (event) => {
  const text = event.clipboardData?.getData("text/plain")?.trim();
  if (!text || /^https?:\/\/[^\r\n]+$/i.test(text)) return;
  if (
    /^[a-z][a-z\d+.-]*:\/\//i.test(text) ||
    /(?:^|\n)\s*proxies\s*:/.test(text) ||
    /^[a-z\d+/_\s=-]{40,}$/i.test(text)
  ) {
    event.preventDefault();
    source("paste");
    $("pasteContent").value = text;
    $("pasteContent").focus();
  }
};
$("importText").onclick = () => {
  const content = $("pasteContent").value;
  if (!content.trim()) return notice("请先粘贴配置或节点链接");
  if (new TextEncoder().encode(content).length > 2097152)
    return notice("内容超过 2 MiB");
  update("add", JSON.stringify({ name: $("newName").value.trim(), content }));
};
$("pick").onclick = () => $("local").click();
$("local").onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (!f || busy) return;
  if (f.size > 2097152) return notice("文件超过 2 MiB");
  const view = generation;
  try {
    const content = await f.text();
    if (view !== generation || $("fileBox").hidden) return;
    await update(
      "add",
      JSON.stringify({
        name:
          $("newName").value.trim() ||
          f.name.replace(/\.(ya?ml|txt|conf)$/i, "").slice(0, 60),
        content,
      }),
    );
  } catch {
    if (view === generation && !$("fileBox").hidden) notice("无法读取文件");
  }
};
$("rollback").onclick = () => update("rollback");
function paintFlows() {
  const list = $("flowList");
  list.replaceChildren();
  const q = $("flowSearch").value.trim().toLocaleLowerCase();
  let count = 0;
  for (const f of manager.visibleFlows(flows)) {
    const m = f.metadata;
    const host = m.host || m.sniffHost || m.destinationIP || "未知目标";
    const endpoint =
      host.includes(":") && !host.startsWith("[") ? "[" + host + "]" : host;
    const title = endpoint + (m.destinationPort ? ":" + m.destinationPort : "");
    const route =
      [...(f.chains || [])].reverse().map(displayName).join(" → ") ||
      "尚未确定";
    const rule = [m.network?.toUpperCase(), m.type, f.rule, f.rulePayload]
      .filter(Boolean)
      .join(" · ");
    if (
      ![title, route, rule, m.destinationIP]
        .join(" ")
        .toLocaleLowerCase()
        .includes(q)
    )
      continue;
    const item = make("div", "surface flow");
    item.append(
      make("b", "", title),
      make("small", "", rule),
      make("div", "flowRoute", route),
      make("small", "", "↑ " + bytes(f.upload) + "   ↓ " + bytes(f.download)),
    );
    manager.flowAction(item, f, title);
    list.append(item);
    count++;
  }
  txt(
    "flowCount",
    !state.running
      ? "启动代理后可以查看当前连接。"
      : !flowCount
        ? "暂无活动连接。打开应用发起请求后会在这里显示。"
        : q || manager.filtering()
          ? "匹配 " + count + " 条连接"
          : "活动连接 " + flowCount + (flowCount > 200 ? " · 最近 200 条" : ""),
  );
}
async function loadFlows() {
  const id = generation;
  clearTimeout(timer);
  if (!state.running || document.hidden) {
    flows = [];
    flowCount = 0;
    return paintFlows();
  }
  try {
    const data = await command("connections");
    if (
      id !== generation ||
      page !== "flows" ||
      document.hidden ||
      manager.isClosing()
    )
      return;
    flows = data.connections || [];
    flowCount = data.count;
    paintFlows();
    if (+manager.ui.flowRate)
      timer = setTimeout(loadFlows, +manager.ui.flowRate * 1000);
  } catch (err) {
    if (id === generation) {
      flows = [];
      flowCount = 0;
      paintFlows();
      txt("flowCount", err.message + "，请刷新");
    }
  }
}
$("flowSearch").oninput = paintFlows;

// A saved preference alone does not establish that any firewall rules exist.
// The active guard and its release action always follow the controller snapshot.
function serviceInfo() {
  const s = state,
    live = !!s.running,
    routeFault = live && !s.paused && s.routeEvent?.ok === false
      ? "网络变更后转发规则自愈失败，请在服务管理中重建转发规则。"
      : "",
    blocked = !!s.protection?.blocked,
    recovering = !!s.recovering,
    pending = recovering || blocked || !!s.unavailable,
    needsCleanup = !!s.networkFault || (!!s.supervised && !live),
    stopped = !live && !needsCleanup && !pending,
    retry = s.unavailable || (blocked && !recovering && s.configured),
    guarded = !!s.protection,
    release = s.unavailable
      ? "尝试停止服务"
      : guarded
        ? "停止并解除阻断"
        : "停止服务";
  let status = "已停止";
  if (s.unavailable) status = "状态未知";
  else if (recovering) status = "恢复中";
  else if (blocked) status = "阻断中";
  else if (s.networkFault || routeFault) status = "需要检查";
  else if (live && s.wifiPaused) status = "因 Wi-Fi 名称已暂停";
  else if (live) status = s.paused ? "已暂停接管" : "运行中";
  else if (s.supervised) status = "未就绪";
  else if (s.fault) status = "异常";
  const retryLabel = s.unavailable
    ? "刷新状态"
    : live
      ? "重建转发规则"
      : "重新启动";
  const details = [
    blocked
      ? s.protection.count +
        " 个白名单 UID 无法绕过核心连接公网。停止服务可恢复直连。"
      : "",
    recovering
      ? "正在尝试恢复服务。手动停止会取消本次重试。"
      : s.networkFault || routeFault || s.fault || "",
    recovering && manager.ui.refresh === "0" ? "点右上角刷新查看进度。" : "",
    s.unavailable ? "。无法确认服务与阻断状态，请刷新后检查。" : "",
  ].join("");
  return {
    live,
    blocked,
    recovering,
    guarded,
    needsCleanup,
    pending,
    stopped,
    status,
    release,
    retry,
    retryLabel,
    routeFault,
    details,
  };
}
function startHint(s, canPick) {
  if (!canPick) return "查看当前配置";
  if (s.planned?.balanced) return "负载均衡 · 按连接分配";
  if (s.planned?.preferred) return "首选节点 · 故障时可切换";
  if (s.planned?.automatic) return "启动后自动选择";
  if (!s.planned?.name) return "启动前可选节点";
  return (s.mode === "global" ? "全局出口" : "默认出口") + " · 点按更换";
}
function paint() {
  const info = serviceInfo();
  const s = state,
    { live, blocked, guarded, pending, needsCleanup, stopped } = info,
    p = currentPlan(),
    active = activeProfile();
  $("hero").classList.toggle("live", live && !s.networkFault && !info.routeFault && !pending);
  $("hero").classList.toggle("blocked", blocked);
  txt("state", info.status);
  txt("boot", s.enabled && manager.options().resume ? "开机自启" : "自启关闭");
  $("boot").hidden = !!s.unavailable;
  $("guardLive").hidden = !guarded || pending;
  if (guarded)
    txt("guardLabel", "异常阻断已开启 · " + s.protection.count + " 个 UID");
  $("clearBoot").hidden = !s.enabled || !stopped || !manager.options().resume;
  $("homeControls").hidden = !live && !pending;
  document.querySelector("#homeControls .serviceActions").hidden = pending;
  $("recovery").hidden = !pending;
  txt(
    "recoveryTitle",
    s.unavailable
      ? "无法读取模块状态"
      : blocked
        ? "异常阻断仍在生效"
        : "服务正在恢复",
  );
  txt("recoveryDetails", info.details);
  txt("stopRecovery", info.release);
  for (const id of ["retryService", "retryFromService"]) {
    $(id).hidden = !info.retry;
    $(id).disabled = busy;
    txt(id, info.retryLabel);
  }
  $("stopRecovery").disabled = busy;
  $("toggle").disabled = busy;
  for (const id of ["dns", "dohDomestic", "dohForeign", "useAccess", "tether"]) $(id).disabled = busy;
  const adding = transfer?.action === "add" && transfer.view === generation;
  for (const id of [
    "fetchBtn",
    "pick",
    "importText",
    "pasteContent",
    "link",
    "newName",
    "newVia",
    "newHours",
    "newAgent",
  ])
    $(id).disabled = busy || adding || $(id).dataset.readonly === "true";
  $("newVia").hidden = !s.configured;
  $("fetchBtn").setAttribute("aria-busy", String(adding));
  if (!$("fetchBtn").dataset.demo)
    txt("fetchBtn", adding ? "正在下载并校验…" : "添加并使用");
  for (const b of $all("[data-scope],[data-network],[data-ipv6],[data-source]"))
    b.disabled = busy || (adding && b.hasAttribute("data-source"));
  if (page === "apps" && draft.protect) {
    $("useAccess").disabled = true;
    document.querySelector("[data-scope=exclude]").disabled = true;
  }
  if (page === "network") paintNetwork();
  const action = s.unavailable
    ? "刷新状态"
    : !stopped
      ? guarded
        ? info.release
        : "停止"
      : s.configured
        ? "启动"
        : "添加配置";
  $("toggle").setAttribute("aria-label", action);
  $("powerIcon").setAttribute(
    "href",
    s.unavailable ? "#refresh" : stopped ? "#play" : "#pause",
  );
  const ready = stopped && s.configured;
  const canPick = s.mode !== "direct" && s.hasVisibleGroups !== false;
  const chosen = s.unavailable
    ? "请刷新后重试"
    : pending
      ? info.recovering
        ? "正在重新连接"
        : live
          ? "应用接管中断"
          : "服务异常中断"
      : live
        ? displayName(s.outbound || s.group?.now)
        : needsCleanup
          ? "需要清理"
          : s.configured
            ? s.planned?.name
              ? displayName(s.planned.name)
              : canPick
                ? "选择节点"
                : active?.name || "当前配置"
            : "添加配置";
  txt("chosen", chosen);
  $("chosen").title = chosen;
  const current = document.querySelector(".current");
  current.disabled = busy || pending || (!live && needsCleanup);
  current.dataset.page = canPick ? "proxy" : "config";
  current.setAttribute(
    "aria-label",
    pending || (!live && needsCleanup)
      ? chosen
      : (canPick ? (live ? "查看代理节点" : "选择启动节点") : "查看当前配置") +
          "，" +
          chosen,
  );
  $("overview").classList.toggle("ready", !!ready);
  $("startHint").hidden = !ready;
  if (ready) txt("startHint", startHint(s, canPick));
  txt("uptime", live ? clock(s.uptime) : "—");
  txt("memory", live ? bytes(s.memory) : "—");
  const first = !s.configured && stopped;
  $("welcome").hidden = $("firstNetwork").hidden = !first;
  $("hero").hidden = $("currentConfig").hidden = first;
  document.querySelector("#overview .routing").hidden = first;
  document.querySelector("#overview .traffic").hidden = first || ready;
  $("repair").hidden = !s.canReapply || pending;
  $("repair").disabled = busy;
  txt("profileTitle", s.configured ? active?.name || "原有配置" : "尚未添加");
  const local = p.network === "loopback";
  const summary = local ? "仅本机代理" : brief(p) + " · " + familiesOf(p);
  txt("currentApp", s.paused ? "已暂停 · " + summary : summary);
  txt(
    "networkBrief",
    local
      ? "仅本机代理"
      : "透明代理 · " +
          familiesOf(p) +
          (p.rejectIpv6 ? " · 拒绝 IPv6" : "") +
          (p.dns === "fake-ip" ? " · fake-ip" : p.dns === "device" ? " · 设备 DNS" : " · 系统 DNS") +
          (p.protect ? " · 异常阻断" : ""),
  );
  txt("firstNetworkLabel", $("networkBrief").textContent);
  txt(
    "accessBrief",
    p.enabled
      ? (p.mode === "include" ? "白名单 · " : "黑名单 · ") + brief(p)
      : "已关闭 · " + brief(p),
  );
  txt(
    "hint",
    pending
      ? ""
      : local
        ? "仅使用本机混合端口的应用会经过核心。"
        : live
          ? s.capture?.users || s.capture?.count
            ? "已" + captureLabel(s.capture) + " · " +
              (guarded
                ? "系统代查 DNS 和核心的直连规则仍可用。"
                : s.capture.rejectIpv6
                  ? "已拒绝公网 IPv6。"
                : s.capture.ipv6
                  ? "系统解析保持原路径。"
                  : "IPv6 和系统解析保持原路径。")
            : "当前没有应用进入透明代理。"
          : "启动后按所选范围代理应用的 " + familiesOf(p) + " 流量。",
  );
  if (s.capture?.missing?.length)
    $("hint").textContent += "白名单已跳过未安装的应用 " + s.capture.missing.join("、") + "。";
  if (active?.ruleFiles?.some((f) => !f.loaded))
    $("hint").textContent += "已跳过本地规则集，相关流量可能改走直连或代理。请在当前配置中补充文件。";
  $("hint").hidden = !$("hint").textContent;
  txt(
    "error",
    pending && (page === "overview" || page === "service")
      ? ""
      : s.networkFault || info.routeFault || s.fault || "",
  );
  $("error").hidden = !$("error").textContent;
  $("proxyNav").hidden = !s.configured || !canPick;
  for (const b of $all("[data-mode]")) {
    b.disabled = busy || !s.configured || !!s.unavailable;
    press(b, b.dataset.mode === (s.mode || "rule"));
  }
  $("probe").disabled = busy || !live || s.mode === "global";
  txt(
    "result",
    !live
      ? "启动后可用"
      : s.mode === "global"
        ? "请切到规则或直连模式"
        : lastProbe || s.address || "127.0.0.1:17891",
  );
  $("inspect").disabled = busy || !s.capture || !live;
  txt(
    "hitNote",
    !s.capture
      ? "启用透明代理并有应用进入核心后即可检查。"
      : checkedHits
        ? s.capture.ipv6
          ? "已核对双栈规则。总计中 IPv6 命中 TCP " +
            (checkedHits.tcp6 || 0) +
            "、UDP " +
            (checkedHits.udp6 || 0) +
            "。"
          : "已核对监听、策略路由和应用规则。"
        : "请先在应用内发起新连接，再核对规则。",
  );
  for (const k of ["tcp", "udp", "dns"])
    txt(
      k + "Hits",
      k === "dns" && !s.capture?.dns
        ? "关闭"
        : (checkedHits?.[k] ?? (s.capture ? "待检查" : "—")),
    );
  $("sample").disabled = busy;
  $("create").hidden = page !== "config" || !s.configured;
  $("sort").hidden = $("locate").hidden =
    page !== "proxy" || !catalog || $("proxyToolbar").hidden;
  $("backBtn").hidden = !parents[page];
  editHeader();
  if (page === "config") paintConfig();
  manager.paintSummary(info);
  for (const id of [
    "engine",
    "filters",
    "ports",
    "testing",
    "appearance",
    "dashboard",
    "network",
    "rules",
    "metadata",
  ])
    $(id).inert = busy || (id === "metadata" && transfer?.view === generation);
}
// A real KernelSU manager can stream compact counters over one short-lived
// shell. A compatibility bridge falls back to foreground status checks.
let liveWatch,
  noStream = false;
function stopSampling() {
  clearTimeout(timer);
  if (liveWatch) liveWatch.cancel();
}
function streamCounters() {
  if (noStream || typeof window.ksu?.spawn !== "function") return false;
  if (liveWatch) return true;
  const id = randomID(),
    key = "cfr_watch_" + id;
  const baseTime = performance.now(),
    baseUptime = state.uptime || 0;
  let frames = 0,
    timeout,
    cancelled = false;
  const cancel = () => {
    if (cancelled) return;
    cancelled = true;
    if (liveWatch?.cancel === cancel) liveWatch = null;
    clearTimeout(timeout);
    exec("unwatch " + id).catch(() => {});
    timeout = setTimeout(() => delete window[key], 30000);
  };
  const fallback = () => {
    noStream = true;
    cancel();
    schedule();
  };
  const reset = () => {
    clearTimeout(timeout);
    timeout = setTimeout(fallback, 6000);
  };
  window[key] = {
    stdout: {
      emit(event, line) {
        if (event !== "data") return;
        if (cancelled) {
          // The bridge can dispatch a cancellation before its worker has started.
          if (!frames++) exec("unwatch " + id).catch(() => {});
          return;
        }
        if (document.hidden || page !== "overview" || !state.running)
          return cancel();
        let frame;
        try {
          frame = JSON.parse(line);
        } catch {
          return fallback();
        }
        if (!Number.isFinite(frame?.up) || !Number.isFinite(frame?.down))
          return fallback();
        reset();
        frames++;
        if (busy) return;
        state.up = frame.up;
        state.down = frame.down;
        state.uptime =
          baseUptime + Math.floor((performance.now() - baseTime) / 1000);
        txt("uptime", clock(state.uptime));
        rates();
      },
    },
    stderr: { emit() {} },
    emit(event) {
      if (event !== "exit") return;
      clearTimeout(timeout);
      delete window[key];
      if (cancelled) return;
      liveWatch = null;
      if (!frames) noStream = true;
      if (!busy && page === "overview" && !document.hidden) update("status");
    },
  };
  liveWatch = { cancel };
  reset();
  try {
    window.ksu.spawn(
      "sh",
      JSON.stringify([bridge.slice(3).trim(), "watch", id]),
      "{}",
      key,
    );
    return true;
  } catch {
    clearTimeout(timeout);
    delete window[key];
    liveWatch = null;
    noStream = true;
    return false;
  }
}
function schedule() {
  clearTimeout(timer);
  if (!native || document.hidden || busy) return;
  const refresh = manager.ui.refresh;
  if (refresh === "0") return;
  // A recovery can finish while the core is offline. A traffic stream cannot
  // detect that transition, so poll only on the two visible service screens.
  if (
    (state.recovering || checksRemaining) &&
    (page === "overview" || page === "service")
  ) {
    timer = setTimeout(
      () => update("status"),
      refresh === "live" ? 2000 : +refresh * 1000,
    );
    return;
  }
  if (page !== "overview" || !state.running) return;
  if (refresh !== "live" || !streamCounters())
    timer = setTimeout(
      () => update("status"),
      refresh === "live" ? 5000 : +refresh * 1000,
    );
}
function navigate(id) {
  if (!Object.prototype.hasOwnProperty.call(pages, id)) return;
  if (page === id) return;
  if (busy) {
    notice("正在应用更改，请稍候");
    return;
  }
  if (dirty()) {
    return sheet("保存更改？", [
      "当前设置还没有保存。",
      ["保存并返回", () => saveEdit(id)],
      ["放弃更改", () => show(id), false, true],
      ["继续编辑"],
    ]);
  }
  show(id);
}
const trail = [];
let settingsScroll = 0;
function show(id) {
  const from = page;
  const returningToSettings =
    id === "tools" && trail[trail.length - 1] === "tools";
  if (from === "tools") settingsScroll = window.scrollY;
  if (id === "tools" && !returningToSettings) $("settingSearch").value = "";
  manager.leave();
  generation++;
  appRequest++;
  loading = false;
  stopSampling();
  clearTimeout(toast);
  $("notice").hidden = true;
  if (from === "network") $("wifiPause").value = "";
  if (from === "flows") {
    flows = [];
    flowCount = 0;
    $("flowList").replaceChildren();
    $("flowSearch").value = "";
  }
  if (from === "add") {
    $("newName").value = $("link").value = $("pasteContent").value = "";
    $("local").value = "";
    $("newHours").value = "0";
    $("newVia").setAttribute("aria-checked", "false");
  }
  if (from === "apps") {
    appRows = [];
    $("appList").replaceChildren();
    $("appSearch").value = "";
  }
  if (!parents[id]) trail.length = 0;
  else if (trail[trail.length - 1] === id) trail.pop();
  else trail.push(from);
  origin = parents[id] ? trail[trail.length - 1] || parents[id] : id;
  page = id;
  syncBack();
  txt("title", pages[id]);
  for (const section of $all("main > section"))
    section.hidden = section.id !== id;
  for (const b of $all("nav button")) {
    if (b.dataset.page === id) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  document.querySelector("nav").hidden = !!parents[id];
  document.body.classList.toggle("child", !!parents[id]);
  previous = null;
  if (isEdit()) {
    draft = copyOfPlan();
    baseline = planKey(draft);
    if (id === "apps") {
      filter = "user";
      appError = "";
      loadApps();
    } else if (id === "network") {
      loadWifi();
      $("dns").value = draft.dns;
      paintNetwork();
    }
  } else draft = null;
  manager.enter();
  if (id === "add") source("remote");
  if (id === "proxy") {
    catalog = null;
    groupError = "";
    $("nodeSearch").value = "";
    paintGroups();
  }
  if (id === "flows") txt("flowCount", "正在读取连接…");
  paint();
  window.scrollTo(0, returningToSettings ? settingsScroll : 0);
  if (native && !isEdit() && !manager.editing() && id !== "add")
    update("status");
  else schedule();
}
let statusId = 0;
function clearPreviousRun() {
  clearTimeout(toast);
  $("notice").hidden = true;
  lastProbe = "";
  checkedHits = null;
  manager.clearTest();
}
function runChanged(next) {
  if (next.running !== state.running) return true;
  if (!next.running) return false;
  if (next.runId && state.runId) return next.runId !== state.runId;
  return state.uptime > next.uptime + 1;
}
function setSnapshot(next) {
  if (
    runChanged(next) ||
    next.active !== state.active ||
    next.mode !== state.mode
  ) {
    catalog = null;
    latencies.clear();
    groupKey = "";
  }
  // The supervisor can exit just before the watchdog records that recovery
  // started. Read back briefly through that gap, never issue another start.
  if (
    next.running ||
    next.recovering ||
    !next.enabled ||
    !next.settings?.autoRestart
  )
    checksRemaining = 0;
  else if (state.running || state.recovering || state.running === undefined)
    checksRemaining = 3;
  else checksRemaining = Math.max(0, checksRemaining - 1);
  state = next;
}
function unavailable(message) {
  // Keep saved preferences, but never present stale traffic or a previous
  // guard as a live observation after losing the bridge.
  checksRemaining = state.unavailable ? Math.max(0, checksRemaining - 1) : 3;
  state = {
    ...state,
    running: false,
    supervised: false,
    paused: false,
    recovering: false,
    capture: null,
    protection: null,
    canReapply: false,
    networkFault: "",
    fault: message,
    unavailable: true,
  };
  clearPreviousRun();
  if (page === "overview") rates();
}
// A transfer can outlive the screen that started it. Its callback never
// owns navigation, sampling or the state of a more recent user command.
async function downloadProfile(action, data, id) {
  const task = { action, id, view: generation };
  const prior = state.profiles?.find((p) => p.id === id);
  transfer = task;
  paint();
  if (action === "edit") notice("正在下载并校验…");
  let next, message;
  try {
    next = await command(action, data, task);
  } catch (e) {
    message = e.message;
  }
  if (task !== transfer) return null;
  transfer = null;
  if (!next) {
    paint();
    update("status");
    notice(message);
    return message === "状态已变化，本次更新已取消" ? null : false;
  }
  const changed = next.profiles?.find((p) => p.id === (id || next.active));
  if (action === "sync") {
    const count =
      prior && prior.nodes !== changed?.nodes
        ? prior.nodes + " → " + changed?.nodes
        : changed?.nodes;
    message = changed ? "已更新 · " + count + " 个节点" : "订阅已更新";
  } else message = action === "add" ? "已添加并使用配置" : "配置已更新";
  if (changed?.id === next.active && next.selectionChanges)
    message += "，" + next.selectionChanges.map(selectionNote).join("；");
  if (changed?.skipped?.length) message += "，已跳过 " + changed.skipped.join("、");
  if (action === "add" || id === next.active) {
    latencies.clear();
    catalog = null;
    groupKey = "";
    manager.clearTest();
    lastProbe = "";
    checkedHits = null;
  }
  if (!busy) {
    // A status request started during the download might return after it.
    ++statusId;
    setSnapshot(next);
    if (task.view === generation && action === "add") show("overview");
    else {
      paint();
      update("status");
    }
    notice(message);
  }
  return true;
}
async function update(action, data) {
  if (busy) return false;
  const read = action === "status";
  if (["sync", "edit", "add"].includes(action)) {
    const request = JSON.parse(data);
    if (action === "sync" || request.link)
      return downloadProfile(action, data, request.id);
  }
  if (!read && !["probe", "inspect", "flush-dns"].includes(action))
    transfer = null;
  const ticket = ++statusId,
    id = generation;
  stopSampling();
  if (!read) {
    busy = true;
    manager.clearTest();
    if (action === "probe") lastProbe = "测试中…";
    paint();
    if (page === "proxy") paintGroups();
    if (["add", "start", "access", "inspect"].includes(action))
      notice(
        {
          add: "正在校验配置…",
          start: "正在启动代理…",
          access: "正在保存…",
          inspect: "正在核对规则…",
        }[action],
      );
  }
  let message = "",
    success = false;
  try {
    if (action === "access" && state.wifiConfigured && page !== "network")
      data = JSON.stringify({ ...JSON.parse(data), wifiPause: (await command("wifi-list")).names });
    const next = await command(action, data);
    if (read && (ticket !== statusId || id !== generation)) return false;
    // An external service transition invalidates a previous success toast
    // and diagnostic values from the old process, even without a UI action.
    if (
      read &&
      (runChanged(next) ||
        !!state.recovering !== !!next.recovering ||
        !!state.protection?.blocked !== !!next.protection?.blocked)
    )
      clearPreviousRun();
    setSnapshot(next);
    success = true;
    if (!read && action !== "probe") lastProbe = "";
    if (!read || !state.capture) checkedHits = next.hits || null;
    if (action === "probe") lastProbe = "双向收发通过";
    if (
      [
        "add",
        "edit",
        "activate",
        "rollback",
        "sample",
        "remove",
        "restore-settings",
        "restart",
      ].includes(action)
    ) {
      latencies.clear();
      catalog = null;
      groupKey = "";
    }
    if (action === "mode") groupKey = "";
    message = {
      start: "代理已启动",
      restart: "服务已重启",
      reload: "配置已重载",
      pause: manager.options().privateProxy
        ? "已暂停接管，混合端口仅模块可用"
        : "已暂停接管，本机代理仍可用",
      resume: "接管已恢复",
      restore: "已重建规则",
      preferences: "设置已保存",
      "flush-dns": "核心已收到清除缓存请求",
      stop: "服务已停止",
      add: "已添加并使用配置",
      "rule-file": "已保存文件并恢复对应的分流规则",
      activate: "已切换配置",
      rollback: "已恢复上次配置",
      remove: "配置已移除",
      probe: "SOCKS5 回环正常",
      inspect: "应用、规则和端口正常",
      sample: "已使用直连测试配置",
      choose: state.running ? "已切换选择" : "已保存，启动时生效",
      unfix: "已恢复自动选择",
    }[action];
    if (action === "add" && activeProfile()?.skipped?.length)
      message += "，已跳过 " + activeProfile().skipped.join("、");
    if (page === "overview") rates();
  } catch (err) {
    if (read && (ticket !== statusId || id !== generation)) return false;
    if (action === "probe") lastProbe = err.message || "测试失败";
    if (action === "inspect") checkedHits = null;
    if (!read) {
      try {
        setSnapshot(await command("status"));
      } catch {
        unavailable("读取运行状态失败");
      }
      message = err.message;
    } else {
      unavailable(err.message);
    }
  } finally {
    if (!read) busy = false;
    if (ticket === statusId && id === generation) {
      if (success && action === "add") show("overview");
      else if (success && action === "sample") show("overview");
      else if (
        page === "proxy" &&
        (state.mode === "direct" || state.hasVisibleGroups === false)
      )
        show("overview");
      else {
        paint();
        schedule();
        if (page === "proxy") await loadGroups();
        if (page === "flows") await loadFlows();
      }
      if (message) notice(message);
    }
  }
  return success;
}
function refresh() {
  if (page === "apps") return loadApps();
  if (page === "network") return;
  if (page === "diagnose") checkedHits = null;
  return update("status");
}
manager.init();
for (const b of $all("[data-page]")) b.onclick = () => navigate(b.dataset.page);
for (const b of $all("[data-mode]"))
  b.onclick = () => {
    if (b.dataset.mode === (state.mode || "rule")) return;
    if (b.dataset.mode === "direct" && currentPlan().protect)
      return sheet("切换到直连模式？", [
        "异常阻断只防止应用绕过核心。选择直连后，进入核心的流量会直接访问目标。",
        ["切换到直连", () => update("mode", "direct")],
        ["取消"],
      ]);
    update("mode", b.dataset.mode);
  };
function startProxy() {
  const current = currentPlan();
  if (!state.firstStart || current.network === "loopback" || activeProfile()?.sample ||
      current.dns !== "system" || !current.rejectIpv6)
    return update("start");
  const launch = async (recommended) => {
    const plan = {
      ...current,
      dns: recommended ? "device" : "system",
      ipv6: false,
      rejectIpv6: recommended,
    };
    if (await update("access", JSON.stringify(plan))) await update("start");
  };
  sheet("首次启动", [
    "推荐使用设备 DNS 并拒绝所选应用的公网 IPv6，若保留系统 DNS 和 IPv6 直连，部分流量可能不经过代理。",
    ["推荐", () => launch(true)],
    ["保持系统设置", () => launch(false)],
  ]);
}
$("toggle").onclick = () =>
  state.unavailable
    ? update("status")
    : !serviceInfo().stopped
      ? manager.serviceCommand("stop")
      : state.configured
        ? startProxy()
        : navigate("add");
$("retryService").onclick = $("retryFromService").onclick = () => {
  if (state.unavailable) return update("status");
  if (serviceInfo().retry) update(state.running ? "restore" : "start");
};
$("stopRecovery").onclick = () => {
  if (state.unavailable) return manager.serviceCommand("stop");
  if (serviceInfo().pending) update("stop");
};
$("backBtn").onclick = () => navigate(origin);
$("refreshBtn").onclick = refresh;
$("clearBoot").onclick = () => update("stop");
$("repair").onclick = () => update("start");
for (const [id, type] of [
  ["firstFile", "local"],
  ["firstPaste", "paste"],
])
  $(id).onclick = () => {
    navigate("add");
    if (page === "add") source(type);
  };
$("probe").onclick = () => update("probe");
$("inspect").onclick = () => update("inspect");
$("sample").onclick = () =>
  sheet("直连测试配置", [
    "这会切换当前配置，所有规则改用直连。可在配置页切回。",
    ["使用测试配置", () => update("sample")],
    ["取消"],
  ]);
document.addEventListener("visibilitychange", () => {
  stopSampling();
  previous = null;
  if (document.hidden) {
    appRequest++;
    loading = false;
    if (page === "flows") {
      flows = [];
      flowCount = 0;
      $("flowList").replaceChildren();
    }
    return;
  }
  if (!native || busy) return;
  if (page === "apps") {
    loadApps();
    return;
  }
  if (!isEdit() && !manager.editing() && page !== "add") update("status");
});
window.addEventListener("pagehide", stopSampling);
if (native) update("status");
else {
  $("preview").hidden = false;
  paint();
  rates();
}
