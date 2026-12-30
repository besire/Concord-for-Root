// Browser-only fixture. Not shipped in the KernelSU ZIP. All results are local samples.
const mockKSU = (() => {
  const apps = [
    ["相册", "gallery", "#8560c4"],
    ["云笔记", "notes", "#458563"],
    ["浏览器", "browser", "#2875ca"],
    ["阅读", "read", "#ce6644"],
    ["音乐", "music", "#c44260"],
    ["视频", "video", "#337f90"],
    ["天气", "weather", "#6474c8", true],
    ["文件管理", "files", "#c18528", true],
    ["应用商店", "store", "#408854", true],
    ["地图", "maps", "#388181"],
    ["邮箱", "mail", "#4169c6"],
    ["共享服务", "shared", "#626978", true, true],
    ["日历", "calendar", "#4856a5", true],
  ].map(([appLabel, key, color, isSystem = false, shared = false], i) => ({
    appLabel,
    packageName: "com.example." + key,
    color,
    uid: 10100 + i,
    isSystem,
    shared,
    userId: 0,
  }));
  const nodes = [
    "香港 · 01",
    "香港 · 02",
    "东京 · 01",
    "新加坡 · 01",
    "台北 · 01",
    "首尔 · 01",
    "洛杉矶 · 01",
    "法兰克福 · 01",
  ];

  const sel = (name, all, now = all[0], hidden = false) => ({
    name,
    type: "Selector",
    now,
    all,
    hidden,
  });
  const makeGroups = (key) => {
    if (key === "local")
      return {
        节点选择: sel("节点选择", ["香港 · 02", "东京 · 01", "台北 · 01"]),
        影音: sel("影音", ["节点选择", "台北 · 01", "DIRECT"]),
      };
    if (key === "sample") return { PROXY: sel("PROXY", ["DIRECT"]) };
    return { PROXY: sel("PROXY", nodes) };
  };
  const types = {
    DIRECT: "Direct",
    ...Object.fromEntries(
      nodes.map((n, i) => [
        n,
        ["Trojan", "VLESS", "Hysteria2", "SOCKS5"][i % 4],
      ]),
    ),
  };
  const when = Math.floor(Date.now() / 1000);
  let revision = 0;
  let profiles = [
    {
      id: "main",
      name: "日常订阅",
      remote: true,
      nodes: 8,
      quota: {
        upload: 1433250121,
        download: 12466780084,
        total: 107374182400,
        expire: when + 1400057,
      },
      updated: when - 2436,
    },
    {
      id: "local",
      name: "家庭网络",
      ruleFiles: [{ name: "自定义规则", loaded: false }],
      remote: false,
      nodes: 3,
      updated: when - 92540,
    },
  ];
  let access = {
    network: "apps",
    enabled: true,
    mode: "exclude",
    allow: [],
    deny: ["com.example.music", "com.example.maps"],
    dns: "system",
  };
  const settings = {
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
  const wifi = '家里, "客厅" 5G';
  let wifiPaused = false,
    paused = false,
    closed = new Set(),
    rulesBack = null;
  const customRules = new Map();
  let events = [
    { at: when - 5026, action: "start", ok: true },
    { at: when - 2436, action: "sync", ok: true },
    { at: when - 123, action: "choose", ok: true },
  ];
  let active = "main",
    back,
    live = true,
    mode = "rule",
    last = performance.now(),
    start = last - 5026000,
    up = 23592910,
    down = 756285301;
  let firstStart = location.hash === "#first-run";
  if (firstStart) {
    live = access.enabled = false;
    access.rejectIpv6 = true;
    active = "";
    access.deny = [];
    profiles = [];
    events = [];
    up = down = 0;
  }
  const configs = new Map();
  let pickRevision = 0;
  const groupRevision = () =>
    live ? undefined : [active, mode, pickRevision].join("/");
  const groupsOf = () => {
    if (!configs.has(active)) {
      const groups = makeGroups(active),
        keys = Object.keys(groups);
      groups.GLOBAL = sel(
        "GLOBAL",
        [...new Set([...keys, ...groups[keys[0]].all, "DIRECT"])],
        keys[0],
        true,
      );
      configs.set(active, groups);
    }
    return configs.get(active);
  };
  const chunks = new Map();
  function snapshot() {
    let now = performance.now(),
      elapsed = (now - last) / 1000;
    if (live) {
      up += Math.round(elapsed * (89050 + 57420 * Math.cos(now / 2260)));
      down += Math.round(elapsed * (1993431 + 1349320 * Math.sin(now / 4200)));
    }
    last = now;
    const groups = groupsOf();
    const main = Object.keys(groups)[0];
    const entry = mode === "global" ? "GLOBAL" : main;
    let outbound = mode === "direct" ? "DIRECT" : entry;
    for (let i = 0; groups[outbound] && i < 5; i++)
      outbound = groups[outbound].now;
    const include = access.enabled && access.mode === "include";
    const count = apps.filter((a) => access.enabled &&
      (include ? access.allow : access.deny).includes(a.packageName)).length;
    const capture =
      !paused && live && access.network === "apps" && (!include || count || access.dns === "device")
        ? {
            ...(include ? { count } : { users: [0], excluded: count }),
            dns: access.dns === "system" ? "" : access.dns,
            ipv6: access.ipv6,
            rejectIpv6: access.rejectIpv6,
          }
        : undefined;
    return {
      configured: !!active,
      firstStart,
      settings,
      paused,
      wifiPaused,
      address: "127.0.0.1:" + settings.ports.mixed,
      connectionCount: live ? 3 - closed.size : 0,
      enabled: live,
      supervised: live,
      running: live,
      mode,
      group: live ? groups[main] : undefined,
      entry,
      outbound: live ? outbound : undefined,
      planned: !live && active ? { name: outbound } : undefined,
      access: { ...access, wifiPause: undefined },
      wifiConfigured: !!access.wifiPause?.length,
      profiles: profiles.map((p) => ({
        ...p,
        overrides: (customRules.get(p.id) || []).length,
      })),
      active,
      capture,
      protection:
        capture && access.protect ? { count, blocked: false } : undefined,
      memory: 54211310,
      up,
      down,
      uptime: Math.floor((now - start) / 1000),
      rollback: !!back || !!rulesBack,
    };
  }
  const pm = {
    getPackagesInfo(packages) {
      return JSON.stringify(
        apps.filter((a) => JSON.parse(packages).includes(a.packageName)),
      );
    },
  };
  function exec(command, _options, callback) {
    const [action, id, chunk] = command
      .substring(command.lastIndexOf("bridge.sh ") + 10)
      .split(" ");
    const reply = (value) =>
      window[callback]?.(
        value?.error ? 1 : 0,
        value === undefined ? "" : JSON.stringify(value),
      );
    if (action === "append") {
      chunks.set(id, (chunks.get(id) || "") + atob(chunk));
      return reply();
    }
    const raw = chunks.get(id) || "";
    chunks.delete(id);
    const data = new TextDecoder().decode(
      Uint8Array.from(raw, (c) => c.charCodeAt(0)),
    );
    if (action === "apps")
      return reply({
        apps: apps.map((a) => ({
          package: a.packageName,
          uid: a.uid,
          system: a.isSystem,
          shared: a.shared,
        })),
      });

    const groups = groupsOf();
    if (action === "groups")
      return reply({
        groups,
        order: Object.keys(groups),
        types,
        delays: live ? { [nodes[0]]: 42 } : {},
        revision: groupRevision(),
      });
    const ms = (name) => 32 + (nodes.indexOf(name) + 1) * 13;
    if (action === "delay")
      return setTimeout(() => reply({ delay: ms(data) }), 220);
    if (action === "group-delay")
      return setTimeout(
        () =>
          reply({
            delays: Object.fromEntries(groups[data].all.map((n) => [n, ms(n)])),
          }),
        470,
      );
    if (action === "wifi-list") return reply({ names: access.wifiPause || [] });
    if (action === "wifi-current") return reply({ name: wifi });
    if (action === "history") return reply({ events });
    if (action === "clear-history") {
      events = [];
      return reply({ events });
    }
    if (action === "log-tail")
      return setTimeout(
        () =>
          reply({
            logs: [
              { time: "13:08:26", level: "warn", category: "请求超时" },
              { time: "13:08:29", level: "warn", category: "远端重置连接" },
            ],
          }),
        320,
      );
    if (action === "checks")
      return setTimeout(
        () => reply({ checks: { cloudflare: 98, google: 178, huawei: 38 } }),
        530,
      );
    if (action === "rules") {
      if (!active) return reply({ error: "请先添加配置" });
      const q = JSON.parse(data);
      const names = Object.keys(groups).filter((n) => n !== "GLOBAL");
      const base = [
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "DOMAIN-SUFFIX,local,DIRECT",
        "DOMAIN-SUFFIX,cn,DIRECT",
        ...(active === "local" ? ["DOMAIN-SUFFIX,media.example.org,影音"] : []),
        "MATCH," + names[0],
      ];
      const matches = base
        .map((line, i) => ({ line, index: i + 1 }))
        .filter((r) => r.line.toLowerCase().includes(q.query.toLowerCase()));
      return reply({
        id: active,
        name: profiles.find((p) => p.id === active).name,
        revision: active,
        targets: ["DIRECT", "REJECT", ...names],
        rules: matches,
        hits: matches.length,
        count: base.length,
        custom: customRules.get(active) || [],
      });
    }
    if (
      [
        "add",
        "sync",
        "edit",
        "sample",
        "rollback",
        "activate",
        "remove",
        "override",
        "rule-file",
        "choose",
        "unfix",
        "access",
        "preferences",
        "restore-settings",
        "mode",
        "start",
        "resume",
        "pause",
        "restore",
        "restart",
        "reload",
        "stop",
      ].includes(action)
    )
      revision++;
    if (action === "sync") {
      const p = profiles.find((p) => p.id === JSON.parse(data).id);
      const ticket = revision;
      if (!p) return reply({ error: "该配置已不存在" });
      if (p.viaCurrent && !live)
        return reply({ error: "请先启动服务再经当前配置更新" });
      return setTimeout(() => {
        if (ticket !== revision)
          return reply({ error: "状态已变化，本次更新已取消" });
        p.updated = Math.floor(Date.now() / 1000);
        events = [...events.slice(-119), { at: p.updated, action, ok: true }];
        reply(snapshot());
      }, 900);
    }
    if (!["status", "connections", "discard"].includes(action))
      events = [
        ...events.slice(-119),
        { at: Math.floor(Date.now() / 1000), action, ok: true },
      ];
    if (["add", "activate", "sample"].includes(action)) rulesBack = null;
    if (action === "rule-file") {
      const { id, name } = JSON.parse(data);
      const profile = profiles.find((p) => p.id === id);
      profile.ruleFiles.find((f) => f.name === name).loaded = true;
    }
    if (action === "override") {
      rulesBack = customRules.get(active) || [];
      customRules.set(active, JSON.parse(data).custom);
    }
    if (action === "backup")
      return reply({ path: "演示模式 · /sdcard/Download/Concord-demo.json（未写入文件）" });
    if (action === "restore-settings") {
      let backup;
      try {
        backup = JSON.parse(data);
        if (!backup.settings || !backup.access || !Array.isArray(backup.profiles))
          throw Error();
      } catch {
        return reply({ error: "备份文件格式不正确" });
      }
      firstStart = false;
      Object.assign(settings, backup.settings);
      access = backup.access;
      const rows = backup.profiles;
      for (const p of profiles) {
        const index = rows.findIndex((row) => row.name === p.name);
        if (index >= 0) customRules.set(p.id, rows.splice(index, 1)[0].rules);
      }
      return reply({ ...snapshot(), skippedProfiles: rows.map((p) => p.name) });
    }
    if (action === "preferences") {
      Object.assign(settings, JSON.parse(data));
    }
    if (action === "edit") {
      const q = JSON.parse(data),
        p = profiles.find((p) => p.id === q.id);
      p.name = q.name;
      p.agent = q.agent;
      p.viaCurrent = !!q.viaCurrent;
      p.updateHours = q.updateHours;
    }
    if (action === "pause") paused = true;
    if (["restore", "resume", "start", "stop", "restart"].includes(action))
      paused = wifiPaused = ["start", "restart"].includes(action) &&
        access.network === "apps" && !!access.wifiPause?.length &&
        access.wifiPause.includes(wifi) !== !!access.wifiOnly;
    if (action === "disconnect") {
      const q = JSON.parse(data);
      if (q.all) closed = new Set(["1", "2", "3"]);
      else closed.add(q.id);
    }
    if (action === "connections" || action === "disconnect") {
      const current = snapshot();
      const f = (host, network, rule, chains) => ({
        metadata: { host, network, type: "TProxy", destinationPort: "443" },
        rule,
        chains,
        upload: 82044,
        download: 3177737,
      });
      const connections = [
        f("media.example.org", "udp", "MATCH", [
          current.outbound,
          current.entry,
        ]),
        f("docs.example.org", "tcp", "MATCH", [
          current.outbound,
          current.entry,
        ]),
        f("intranet.local", "tcp", "DOMAIN-SUFFIX", ["DIRECT"]),
      ]
        .map((r, i) => ({
          ...r,
          id: String(i + 1),
          upload: r.upload * (i + 1),
          download: Math.round(r.download / (i + 1)),
        }))
        .filter((r) => !closed.has(r.id));
      return reply({ connections, count: connections.length });
    }
    if (action === "access") access = JSON.parse(data);
    if (action === "sample" || action === "add") {
      const req = data ? JSON.parse(data) : {};
      if (req.viaCurrent && !live)
        return reply({ error: "请先启动服务再经当前配置更新" });
      const sample = action === "sample",
        id = sample ? "sample" : "demo" + Date.now();
      if (!profiles.some((p) => p.id === id))
        profiles.push({
          id,
          name: sample ? "直连测试" : req.name || "演示配置",
          sample,
          remote: !!(req.remote || req.link),
          viaCurrent: !!req.viaCurrent,
          updateHours: req.updateHours,
          agent: req.agent || "",
          nodes: sample ? 0 : 8,
          updated: when,
        });
      back = active;
      active = id;
    }
    if (action === "activate") {
      back = active;
      active = JSON.parse(data).id;
    }
    if (action === "remove") {
      const id = JSON.parse(data).id;
      profiles = profiles.filter((p) => p.id !== id);
      if (back === id) back = null;
    }
    if (action === "rollback" && rulesBack) {
      const stored = customRules.get(active) || [];
      customRules.set(active, rulesBack);
      rulesBack = stored;
    } else if (action === "rollback" && back) [active, back] = [back, active];
    if (action === "choose") {
      const { group, name, revision } = JSON.parse(data);
      if (revision !== groupRevision() || !groups[group]?.all.includes(name))
        return reply({ error: "配置、选择或服务状态已变化，请刷新后重试" });
      if (live && settings.disconnect && groups[group].now !== name && snapshot().entry === group)
        closed.add("1").add("2");
      groups[group].now = name;
      pickRevision++;
    }
    if (action === "start") firstStart = false;
    if (action === "start" || action === "restart") {
      closed.clear();
      start = performance.now();
      live = true;
    }
    if (action === "stop") live = false;
    if (action === "mode") mode = data;
    return reply({
      ...snapshot(),
      hits:
        action === "inspect"
          ? {
              tcp: 312,
              udp: 68,
              dns: 12,
              tcp6: access.ipv6 ? 23 : 0,
              udp6: access.ipv6 ? 7 : 0,
            }
          : undefined,
    });
  }
  return {
    pm: () => pm,
    exec,
    icon(pkg) {
      const a = apps.find((a) => a.packageName === pkg);
      const glyphs = [
        '<circle cx="16" cy="15" r="3"/><path d="m7 31 10-10 6 6 7-7 11 11"/>',
        '<path d="M14 12h20v24H14zM19 19h10m-10 6h8"/>',
        '<circle cx="24" cy="24" r="15"/><path d="m31 17-4 10-10 4 4-10z"/>',
        '<path d="M24 34Q18 30 10 32V13Q18 11 24 15Q30 11 38 13V32Q30 30 24 34V15"/>',
        '<path d="M19 31V16l15-4v15"/><ellipse cx="15" cy="31" rx="4" ry="3"/><ellipse cx="30" cy="27" rx="4" ry="3"/>',
        '<rect x="9" y="13" width="30" height="22" rx="6"/><path d="m21 19 8 5-8 5z"/>',
        '<circle cx="24" cy="24" r="10"/><path d="M24 6v4m0 28v4M6 24h4m28 0h4"/>',
        '<path d="M9 15h12l4 4h14v15H9z"/>',
        '<path d="M12 17h24l2 20H10zM19 20v-5a5 5 0 0 1 10 0v5"/>',
        '<path d="M24 39Q12 27 12 20a12 12 0 0 1 24 0Q36 27 24 39Z"/><circle cx="24" cy="20" r="4"/>',
        '<path d="M9 14h30v21H9zm0 1 15 12 15-12"/>',
      ];
      const shape = glyphs[apps.indexOf(a)] || glyphs[1];
      return (
        "data:image/svg+xml," +
        encodeURIComponent(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="14" fill="' +
            a.color +
            '"/><g stroke="white" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" fill="none">' +
            shape +
            "</g></svg>",
        )
      );
    },
  };
})();
