//! Only nodes, HTTPS providers, policy groups and rules cross the import boundary.
//! Listener addresses, trust material, DNS and capture are local decisions.

use std::collections::{HashMap, HashSet};

use crate::uri::{self, Usage};
use anyhow::{Result, anyhow, bail, ensure};
use regex::RegexBuilder;
use serde_json::{Map, Value, json};

use super::yaml::{Document, document};
use crate::store::Store;

pub(super) const API: &str = "127.0.0.1:19091";
const INVALID: &str = "请导入单份 Clash YAML 配置";

pub struct GroupSpec {
    pub name: String,
    pub members: Vec<String>,
    pub dynamic: bool,
    pub kind: String,
    pub default_selected: Option<String>,
    pub hidden: bool,
}

pub struct Layout {
    pub groups: Vec<GroupSpec>,
    pub rules: Vec<String>,
}

fn match_target(rules: &[String]) -> &str {
    rules
        .iter()
        .find_map(|line| {
            let (rule, target) = line.split_once(',')?;
            rule.trim()
                .eq_ignore_ascii_case("MATCH")
                .then(|| target.trim())
        })
        .unwrap_or_default()
}

impl Layout {
    pub fn match_target(&self) -> &str {
        match_target(&self.rules)
    }

    pub fn entry(&self) -> &str {
        let target = self.match_target();
        self.groups
            .iter()
            .find(|g| g.name == target)
            .or_else(|| self.groups.iter().find(|g| !g.hidden))
            .or_else(|| self.groups.first())
            .map_or("", |group| &group.name)
    }
}

fn list(value: &Value) -> Result<&[Value]> {
    match value {
        Value::Null => Ok(&[]),
        Value::Array(items) => Ok(items),
        _ => bail!(INVALID),
    }
}

fn strings(value: &Value) -> Result<Vec<String>> {
    list(value)?
        .iter()
        .filter(|item| !item.is_null())
        .map(|item| match item {
            Value::String(s) => Ok(s.clone()),
            Value::Bool(_) | Value::Number(_) => Ok(item.to_string()),
            _ => bail!(INVALID),
        })
        .collect()
}

pub(crate) fn layout(doc: &Value) -> Result<Layout> {
    let specs = list(&doc["proxy-groups"])?;
    ensure!(!specs.is_empty(), INVALID);
    let mut groups = Vec::with_capacity(specs.len());
    for spec in specs.iter().filter(|v| !v.is_null()) {
        ensure!(spec.is_object(), INVALID);
        let hidden = match &spec["hidden"] {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::String(s) => match s.as_str() {
                "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => true,
                "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => false,
                _ => bail!(INVALID),
            },
            _ => bail!(INVALID),
        };
        groups.push(GroupSpec {
            name: spec["name"].as_str().unwrap_or_default().to_owned(),
            members: strings(&spec["proxies"])?,
            dynamic: uses_providers(spec),
            kind: spec["type"].as_str().unwrap_or_default().to_owned(),
            default_selected: spec["default-selected"].as_str().map(str::to_owned),
            hidden,
        });
    }
    ensure!(!groups.is_empty(), INVALID);
    Ok(Layout {
        groups,
        rules: strings(&doc["rules"])?,
    })
}

pub(super) fn document_layout(bytes: &[u8]) -> Result<(Document, Layout)> {
    document(bytes, false)
        .and_then(|source| {
            let layout = layout(&source.data)?;
            Ok((source, layout))
        })
        .map_err(|_| anyhow!("无法读取代理组"))
}

pub fn read_layout(bytes: &[u8]) -> Result<Layout> {
    document_layout(bytes).map(|(_, layout)| layout)
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 250
        && !matches!(s, "." | "..")
        && !s.contains(',')
        && s.trim() == s
        && !s.contains(char::is_control)
}

pub fn common_rules(entry: &str) -> Vec<String> {
    let mut rules: Vec<_> = [
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR6,::1/128,DIRECT,no-resolve",
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let domains = "local localhost cn qq.com taobao.com bilibili.com jd.com baidu.com alipay.com weixin.com aliyun.com 163.com";
    rules.extend(
        domains
            .split_ascii_whitespace()
            .map(|d| format!("DOMAIN-SUFFIX,{d},DIRECT")),
    );
    rules.push(format!("MATCH,{entry}"));
    rules
}

fn option_key(key: &str) -> String {
    key.to_lowercase().replace('_', "-")
}

fn safe_fields(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().all(|(key, value)| {
            !matches!(
                option_key(key).as_str(),
                "routing-mark"
                    | "interface-name"
                    | "certificate"
                    | "private-key"
                    | "ca"
                    | "ca-str"
                    | "client-cert"
                    | "client-key"
                    | "plugin-path"
                    | "config-path"
                    | "ip-version-file"
                    | "script"
                    | "file"
                    | "include"
            ) && safe_fields(value)
        }),
        Value::Array(items) => items.iter().all(safe_fields),
        _ => true,
    }
}

fn compile_group_regex(raw: &Value, key: &str) -> Result<Option<regex::Regex>> {
    match &raw[key] {
        Value::Null => Ok(None),
        Value::String(pat) if pat.is_empty() => Ok(None),
        Value::String(pat) => RegexBuilder::new(pat)
            .size_limit(1 << 20)
            .build()
            .map(Some)
            .map_err(|_| anyhow!("参数 {key} 正则无效")),
        _ => bail!("参数 {key} 无效"),
    }
}

fn parse_exclude_types(raw: &Value) -> Result<Vec<String>> {
    match &raw["exclude-type"] {
        Value::Null => Ok(Vec::new()),
        Value::String(text) => Ok(text
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()),
        _ => bail!("参数 exclude-type 无效"),
    }
}

fn uses_providers(group: &Value) -> bool {
    group["include-all-providers"] == true || group["use"].as_array().is_some_and(|v| !v.is_empty())
}

fn resolve_group_members(
    raw: &Value,
    nodes: &[(String, String)],
    renames: &HashMap<String, String>,
) -> Result<Vec<String>> {
    let members = list(&raw["proxies"]).map_err(|_| anyhow!("代理组成员格式错误"))?;
    let mut out = Vec::with_capacity(members.len());
    for member in members {
        let raw_name = member.as_str().ok_or_else(|| anyhow!("无效的成员名称"))?;
        let name = renames
            .get(raw_name)
            .map(String::as_str)
            .unwrap_or(raw_name);
        ensure!(valid_name(name), "无效的成员名称");
        out.push(name.to_owned());
    }
    let include_all = raw["include-all"] == true || raw["include-all-proxies"] == true;
    if uses_providers(raw) && !include_all {
        return Ok(out);
    }
    let filter = compile_group_regex(raw, "filter")?;
    let exclude_filter = compile_group_regex(raw, "exclude-filter")?;
    let exclude_types = parse_exclude_types(raw)?;
    let explicit = !out.is_empty();
    out.retain(|name| {
        exclude_filter.as_ref().is_none_or(|re| !re.is_match(name))
            && (exclude_types.is_empty()
                || !nodes
                    .iter()
                    .any(|(n, t)| n == name && exclude_types.contains(t)))
    });
    if include_all {
        let present: HashSet<_> = out.iter().map(String::as_str).collect();
        let extra: Vec<_> = nodes
            .iter()
            .filter(|(name, kind)| {
                !present.contains(name.as_str())
                    && filter.as_ref().is_none_or(|re| re.is_match(name))
                    && exclude_filter.as_ref().is_none_or(|re| !re.is_match(name))
                    && !exclude_types.iter().any(|t| t == kind)
            })
            .map(|(name, _)| name.clone())
            .collect();
        out.extend(extra);
    }
    if uses_providers(raw) {
        return Ok(out);
    }
    if out.is_empty() && (include_all || explicit) {
        out.push("REJECT".to_owned());
    }
    ensure!(!out.is_empty(), "缺少内联成员");
    Ok(out)
}

pub(super) fn group_members(raw: &Value, names: &[String]) -> Result<Vec<String>> {
    let nodes: Vec<_> = names.iter().map(|n| (n.clone(), String::new())).collect();
    resolve_group_members(raw, &nodes, &HashMap::new())
}

fn sanitized_group(
    raw: &Value,
    members: &[String],
    renames: &HashMap<String, String>,
    index: usize,
) -> Result<Value> {
    let mut g = json!({"name":raw["name"], "type":raw["type"], "proxies":members});
    if uses_providers(raw) {
        for key in [
            "use",
            "include-all-providers",
            "filter",
            "exclude-filter",
            "exclude-type",
        ] {
            if let Some(value) = raw.get(key) {
                g[key] = value.clone();
            }
        }
    }
    if raw["type"] == "select"
        && !raw["default-selected"].is_null()
        && raw["default-selected"] != ""
    {
        let raw_default = raw["default-selected"]
            .as_str()
            .ok_or_else(|| anyhow!("第 {index} 组的默认节点不在组内"))?;
        let default = renames
            .get(raw_default)
            .map(String::as_str)
            .unwrap_or(raw_default);
        ensure!(
            uses_providers(raw) || members.iter().any(|n| n == default),
            "第 {index} 组的默认节点不在组内"
        );
        g["default-selected"] = Value::String(default.to_owned());
    }
    for key in [
        "hidden",
        "lazy",
        "interval",
        "timeout",
        "tolerance",
        "strategy",
        "expected-status",
        "max-failed-times",
        "disable-udp",
        "persistent",
        "url",
    ] {
        if let Some(value) = raw.get(key) {
            ensure!(
                value.is_i64() || value.is_string() || value.is_boolean(),
                "第 {index} 组参数 {key} 无效"
            );
            if key == "url" {
                ensure!(
                    value
                        .as_str()
                        .is_some_and(|link| uri::valid(link, Usage::GroupTest)),
                    "第 {index} 组测速地址无效"
                );
            }
            g[key] = value.clone();
        }
    }
    Ok(g)
}

// Visit every group, including hidden and unreferenced ones. A reference to a
// name marked false enters a still-open path and therefore closes a cycle.
fn visit<'a>(
    key: &'a str,
    known: &HashSet<String>,
    edges: &'a HashMap<String, Vec<String>>,
    done: &mut HashMap<&'a str, bool>,
) -> Result<()> {
    if let Some(complete) = done.get(key) {
        ensure!(*complete, "代理组存在循环引用");
        return Ok(());
    }
    ensure!(known.contains(key), "代理组引用了不存在的成员");
    done.insert(key, false);
    if let Some(children) = edges.get(key) {
        for child in children {
            visit(child, known, edges, done)?;
        }
    }
    done.insert(key, true);
    Ok(())
}

fn sanitize_rule_header(value: &Value, name: &str) -> Result<Value> {
    let Value::Object(map) = value else {
        bail!("规则集 {name} 的 header 无效");
    };
    ensure!(map.len() <= 32, "规则集 {name} 的 header 过多");
    let mut clean = Map::new();
    for (k, v) in map {
        ensure!(
            !k.is_empty() && k.len() <= 128 && !k.contains(char::is_control),
            "规则集 {name} 的 header 键无效"
        );
        match v {
            Value::String(s) => {
                ensure!(
                    s.len() <= 1024 && !s.contains(char::is_control),
                    "规则集 {name} 的 header 值无效"
                );
                clean.insert(k.clone(), Value::String(s.clone()));
            }
            Value::Array(items) => {
                ensure!(items.len() <= 16, "规则集 {name} 的 header 值过多");
                let mut vals = Vec::with_capacity(items.len());
                for item in items {
                    let s = item
                        .as_str()
                        .filter(|s| s.len() <= 1024 && !s.contains(char::is_control))
                        .ok_or_else(|| anyhow!("规则集 {name} 的 header 值无效"))?;
                    vals.push(Value::String(s.to_owned()));
                }
                clean.insert(k.clone(), Value::Array(vals));
            }
            _ => bail!("规则集 {name} 的 header 值无效"),
        }
    }
    Ok(Value::Object(clean))
}

fn sanitize_rule_providers(
    raw: Value,
    known: &HashSet<String>,
    renames: &HashMap<String, String>,
) -> Result<Map<String, Value>> {
    if raw.is_null() {
        return Ok(Map::new());
    }
    let Value::Object(entries) = raw else {
        bail!(INVALID);
    };
    ensure!(entries.len() <= 128, "规则集超过 128 个");
    let mut out = Map::new();
    for (name, entry) in entries {
        ensure!(valid_name(&name), "规则集名称无效");
        let Value::Object(map) = entry else {
            bail!("规则集 {name} 格式无效");
        };
        let kind = map
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let behavior = map
            .get("behavior")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        ensure!(
            matches!(behavior.as_str(), "domain" | "ipcidr" | "classical"),
            "规则集 {name} 的 behavior 无效"
        );
        let mut clean = Map::new();
        clean.insert("type".into(), Value::String(kind.clone()));
        clean.insert("behavior".into(), Value::String(behavior));
        match kind.as_str() {
            "http" => {
                let url = map
                    .get("url")
                    .and_then(Value::as_str)
                    .filter(|u| u.len() <= 8192 && uri::valid(u, Usage::Subscription))
                    .ok_or_else(|| anyhow!("规则集 {name} 的下载地址无效"))?;
                clean.insert("url".into(), Value::String(url.to_owned()));
                if let Some(fmt) = map.get("format").filter(|v| !v.is_null()) {
                    let f = fmt
                        .as_str()
                        .map(str::to_ascii_lowercase)
                        .filter(|s| matches!(s.as_str(), "yaml" | "text" | "mrs"))
                        .ok_or_else(|| anyhow!("规则集 {name} 的格式无效"))?;
                    clean.insert("format".into(), Value::String(f));
                }
                for key in ["interval", "size-limit"] {
                    if let Some(val) = map.get(key).filter(|v| !v.is_null()) {
                        let n = val
                            .as_i64()
                            .filter(|&n| n >= 0)
                            .ok_or_else(|| anyhow!("规则集 {name} 的参数 {key} 无效"))?;
                        clean.insert(key.into(), json!(n));
                    }
                }
                if let Some(proxy) = map
                    .get("proxy")
                    .filter(|v| !v.is_null() && v.as_str() != Some(""))
                {
                    let raw_proxy = proxy
                        .as_str()
                        .ok_or_else(|| anyhow!("规则集 {name} 的代理出口无效"))?;
                    let resolved = renames
                        .get(raw_proxy)
                        .map(String::as_str)
                        .unwrap_or(raw_proxy);
                    ensure!(known.contains(resolved), "规则集 {name} 的代理出口不存在");
                    clean.insert("proxy".into(), Value::String(resolved.to_owned()));
                }
                if let Some(header) = map.get("header").filter(|v| !v.is_null()) {
                    clean.insert("header".into(), sanitize_rule_header(header, &name)?);
                }
            }
            // Keep only the declaration in the private copy. Never accept its path or payload.
            "file" => {}
            "inline" => {
                let items = map
                    .get("payload")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty() && a.len() <= 10000)
                    .ok_or_else(|| anyhow!("规则集 {name} 缺少有效的内联 payload"))?;
                let mut payload = Vec::with_capacity(items.len());
                for item in items {
                    let s = item
                        .as_str()
                        .filter(|s| {
                            !s.is_empty() && s.len() <= 1024 && !s.contains(char::is_control)
                        })
                        .ok_or_else(|| anyhow!("规则集 {name} 的内联条目无效"))?;
                    payload.push(Value::String(s.to_owned()));
                }
                clean.insert("payload".into(), Value::Array(payload));
            }
            _ => bail!("规则集 {name} 的类型暂不支持"),
        }
        out.insert(name, Value::Object(clean));
    }
    Ok(out)
}

fn sanitize_proxy_providers(raw: &mut Value) -> Result<()> {
    if raw.is_null() {
        return Ok(());
    }
    for (name, entry) in raw.as_object_mut().ok_or_else(|| anyhow!(INVALID))? {
        ensure!(
            valid_name(name) && entry["type"] == "http",
            "代理提供者名称无效或类型不是 http"
        );
        ensure!(
            entry["url"]
                .as_str()
                .is_some_and(|url| uri::valid(url, Usage::Subscription)),
            "代理提供者 {name} 的下载地址无效"
        );
        ensure!(
            safe_fields(entry),
            "代理提供者 {name} 包含不支持的文件或路由选项"
        );
        // Only the remote source supplies nodes. Do not forward local paths or fallback payloads.
        entry.as_object_mut().unwrap().retain(|key, _| {
            matches!(
                key.as_str(),
                "type"
                    | "url"
                    | "proxy"
                    | "header"
                    | "interval"
                    | "size-limit"
                    | "health-check"
                    | "filter"
                    | "exclude-filter"
                    | "exclude-type"
                    | "dialer-proxy"
                    | "override"
            )
        });
        // The core downloads these nodes after import. Apply the same protocol
        // and routing restrictions before it constructs each outbound.
        entry["exclude-type"] = match entry["exclude-type"].as_str() {
            Some(types) if !types.is_empty() => json!(format!("{types}|easytier|tailscale")),
            _ => json!("easytier|tailscale"),
        };
        ensure!(
            entry["override"].is_null() || entry["override"].is_object(),
            INVALID
        );
        entry["override"]["interface-name"] = json!("");
        entry["override"]["routing-mark"] = json!(0);
    }
    Ok(())
}

struct PolicyOutput {
    groups: Vec<Value>,
    rules: Vec<String>,
    rule_providers: Map<String, Value>,
}

fn policies(
    mut raw_groups: Vec<Value>,
    mut rules: Vec<String>,
    nodes: Vec<(String, String)>,
    mut known: HashSet<String>,
    raw_rule_providers: Value,
    has_providers: bool,
    renames: &HashMap<String, String>,
) -> Result<PolicyOutput> {
    ensure!(raw_groups.len() <= 128, "代理组超过 128 个");
    let names: Vec<String> = nodes.iter().map(|(n, _)| n.clone()).collect();
    if raw_groups.is_empty() {
        let mut name = "PROXY".to_string();
        while known.contains(&name) {
            name.push('_');
        }
        let mut group = json!({"name":name,"type":"select","proxies":names});
        if has_providers {
            group["include-all-providers"] = true.into();
        }
        raw_groups.push(group);
    }
    let mut groups = Vec::new();
    let mut edges = HashMap::new();
    let mut keys = Vec::new();
    let mut total = 0;
    for (i, mut raw) in (1..).zip(raw_groups) {
        if has_providers && raw["include-all"] == true {
            raw["include-all-providers"] = true.into();
        }
        let name = raw["name"].as_str().unwrap_or_default();
        ensure!(
            valid_name(name) && !known.contains(name),
            "第 {i} 组名称无效、保留或重复"
        );
        ensure!(
            matches!(
                raw["type"].as_str(),
                Some("select" | "url-test" | "fallback" | "load-balance" | "smart")
            ),
            "第 {i} 组类型暂不支持"
        );
        for key in raw.as_object().unwrap().keys() {
            let k = option_key(key);
            ensure!(
                !matches!(
                    k.as_str(),
                    "dialer-proxy" | "interface-name" | "routing-mark"
                ),
                "第 {i} 组含不支持的 {k}"
            );
            ensure!(
                !matches!(
                    k.as_str(),
                    "filter" | "exclude-filter" | "exclude-type" | "use" | "include-all-providers"
                ) || key == &k,
                "第 {i} 组参数 {key} 格式无效"
            );
        }
        let members =
            resolve_group_members(&raw, &nodes, renames).map_err(|e| anyhow!("第 {i} 组{e}"))?;
        total += members.len();
        ensure!(total <= 32000, "代理组成员总数超过限制");
        groups.push(sanitized_group(&raw, &members, renames, i)?);
        edges.insert(name.to_owned(), members);
        known.insert(name.to_owned());
        keys.push(name.to_owned());
    }
    let mut visited = HashMap::new();
    for key in &keys {
        visit(key, &known, &edges, &mut visited)?;
    }
    let rule_providers = sanitize_rule_providers(raw_rule_providers, &known, renames)?;
    // Concord parses rule operands (including nested commas) and validates targets.
    let target = match_target(&rules);
    let entry = keys
        .iter()
        .find(|n| *n == target && target != "GLOBAL")
        .or_else(|| keys.iter().find(|n| *n != "GLOBAL"))
        .unwrap_or(&keys[0])
        .clone();
    if rules.is_empty() {
        rules = common_rules(&entry);
    }
    if !known.contains("GLOBAL") {
        let mut all = vec![entry.clone()];
        all.extend(keys.into_iter().filter(|name| *name != entry));
        all.extend(names);
        if !all.iter().any(|s| s == "DIRECT") {
            all.push("DIRECT".into());
        }
        groups.push(json!({"name":"GLOBAL","type":"select","proxies":all,"hidden":true}));
    }
    Ok(PolicyOutput {
        groups,
        rules,
        rule_providers,
    })
}

fn take_rows(doc: &mut Value, key: &str) -> Result<Vec<Value>> {
    match doc.get_mut(key).map(Value::take) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items))
            if items.iter().all(|item| item.is_object() || item.is_null()) =>
        {
            Ok(items)
        }
        _ => bail!(INVALID),
    }
}

pub(super) fn remove_nodes(doc: &mut Value, skipped: &mut Vec<String>) -> Result<()> {
    let mut removed: HashSet<_> = skipped.iter().cloned().collect();
    let nodes = doc["proxies"].as_array_mut().unwrap();
    // A chain through an unbundled node cannot be handed to the core or dial directly.
    loop {
        let before = removed.len();
        nodes.retain(|node| {
            let name = node["name"].as_str().unwrap();
            if removed.contains(name) {
                return false;
            }
            if node["dialer-proxy"]
                .as_str()
                .is_some_and(|n| removed.contains(n))
            {
                removed.insert(name.to_owned());
                skipped.push(name.to_owned());
                return false;
            }
            true
        });
        if removed.len() == before {
            break;
        }
    }
    let dropped = |name: &Value| name.as_str().is_some_and(|n| removed.contains(n));
    ensure!(
        !nodes.is_empty() || doc["proxy-providers"].is_object(),
        "没有可用的代理节点"
    );
    for group in doc["proxy-groups"].as_array_mut().unwrap() {
        let dynamic = uses_providers(group);
        let members = group["proxies"].as_array_mut().unwrap();
        members.retain(|n| !dropped(n));
        if members.is_empty() && !dynamic {
            members.push(json!("REJECT"));
        }
        if dropped(&group["default-selected"]) {
            group.as_object_mut().unwrap().remove("default-selected");
        }
    }
    // Preserve the core's refusal for direct references to quarantined nodes.
    // Work backwards from the target, leaving the expression and flags untouched.
    let reject = |lines: &mut Value| {
        for line in lines.as_array_mut().into_iter().flatten() {
            let Some(text) = line.as_str() else { continue };
            if text
                .split_once(',')
                .is_some_and(|(kind, _)| kind.trim().eq_ignore_ascii_case("SUB-RULE"))
            {
                continue;
            }
            let mut body = text;
            while let Some((head, tail)) = body.rsplit_once(',') {
                if removed.contains(tail.trim()) {
                    *line = json!(format!("{head},REJECT{}", &text[body.len()..]));
                    break;
                }
                if !matches!(tail.trim(), "no-resolve" | "src" | "extended-matching") {
                    break;
                }
                body = head;
            }
        }
    };
    reject(&mut doc["rules"]);
    if let Some(sections) = doc.get_mut("sub-rules").and_then(Value::as_object_mut) {
        sections.values_mut().for_each(reject);
    }
    Ok(())
}

pub fn profile(store: &Store, data: &[u8], sample: bool) -> Result<Vec<u8>> {
    let mut source = import_profile(store, data, sample, &mut Vec::new())?;
    skip_rule_files(&mut source.data);
    source.encode()
}

pub(super) fn import_profile(
    store: &Store,
    data: &[u8],
    sample: bool,
    skipped: &mut Vec<String>,
) -> Result<Document> {
    let mut source = if sample {
        Document::default()
    } else {
        super::links::read(data)?
    };
    let mut doc = source.data.take();
    ensure!(doc.is_object() || doc.is_null(), INVALID);
    let mut nodes = take_rows(&mut doc, "proxies")?;
    let groups = take_rows(&mut doc, "proxy-groups")?;
    let rules = strings(&doc["rules"])?;
    let raw_rule_providers = doc
        .get_mut("rule-providers")
        .map(Value::take)
        .unwrap_or(Value::Null);
    let mut providers = doc
        .get_mut("proxy-providers")
        .map(Value::take)
        .unwrap_or_default();
    sanitize_proxy_providers(&mut providers)?;
    let has_providers = providers.as_object().is_some_and(|map| !map.is_empty());
    ensure!(
        sample || nodes.len() <= 1000 && (has_providers || !nodes.is_empty()),
        "需要 1 至 1000 个 proxies 节点"
    );
    let mut known: HashSet<_> = ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut node_specs = Vec::new();
    let mut renames = HashMap::new();
    for (i, node) in (1..).zip(&mut nodes) {
        let raw_name = node["name"].as_str().unwrap_or_default().to_owned();
        let name = raw_name.trim().to_owned();
        let raw_kind = node["type"].as_str().unwrap_or_default().to_owned();
        let kind = raw_kind.to_ascii_lowercase();
        if matches!(kind.as_str(), "easytier" | "tailscale") {
            skipped.push(name.clone());
        }
        if kind != raw_kind {
            node["type"] = Value::String(kind.clone());
        }
        ensure!(
            valid_name(&name) && name != "GLOBAL" && !known.contains(&name),
            "第 {i} 个节点名称无效、保留或重复"
        );
        if name != raw_name {
            node["name"] = Value::String(name.clone());
            renames.insert(raw_name, name.clone());
        }
        ensure!(
            source.safe_node(i - 1) && safe_fields(node),
            "第 {i} 个节点包含不支持的文件或路由选项"
        );
        known.insert(name.clone());
        node_specs.push((name, kind));
    }
    if sample {
        node_specs.push(("DIRECT".into(), String::new()));
    }
    let PolicyOutput {
        groups,
        rules,
        rule_providers,
    } = policies(
        groups,
        rules,
        node_specs,
        known,
        raw_rule_providers,
        has_providers,
        &renames,
    )?;
    // No permanent credential is created for malformed provider input.
    let secret = store.credential("secret")?;
    source.data = json!({
        "mixed-port":17891, "allow-lan":false, "bind-address":"127.0.0.1",
        "external-controller":API, "secret":secret, "mode":"rule", "log-level":"warning",
        "rules":rules, "profile":{"store-selected":true}
    });
    source.data["proxies"] = Value::Array(nodes);
    source.data["proxy-groups"] = Value::Array(groups);
    if has_providers {
        source.data["proxy-providers"] = providers;
    }
    if let Some(sub_rules) = doc.get_mut("sub-rules") {
        source.data["sub-rules"] = sub_rules.take();
    }
    if !rule_providers.is_empty() {
        source.data["rule-providers"] = Value::Object(rule_providers);
    }
    if !skipped.is_empty() {
        remove_nodes(&mut source.data, skipped)?;
    }
    Ok(source)
}

// A missing operand changes the meaning of AND, OR and NOT. Drop the whole rule.
pub(super) fn skip_rule_files(doc: &mut Value) {
    let Some(providers) = doc.get_mut("rule-providers").and_then(Value::as_object_mut) else {
        return;
    };
    let mut missing = Vec::new();
    providers.retain(|name, provider| {
        if provider["type"] == "file" {
            missing.push(name.clone());
            return false;
        }
        true
    });
    if missing.is_empty() {
        return;
    }
    if providers.is_empty() {
        doc.as_object_mut().unwrap().remove("rule-providers");
    }
    let mentions = |part: &str, nested: bool| {
        let Some((kind, rest)) = part.split_once(',') else {
            return false;
        };
        kind.trim().eq_ignore_ascii_case("RULE-SET")
            && missing.iter().any(|name| {
                rest.trim_start().strip_prefix(name).is_some_and(|tail| {
                    let tail = tail.trim_start();
                    tail.starts_with(',') || nested && tail.starts_with(')')
                })
            })
    };
    let drop_missing = |rules: &mut Value| {
        if let Some(lines) = rules.as_array_mut() {
            lines.retain(|line| {
                let Some(text) = line.as_str() else {
                    return true;
                };
                let kind = text.split(',').next().unwrap().trim();
                if ["AND", "OR", "NOT", "SUB-RULE"]
                    .iter()
                    .any(|k| kind.eq_ignore_ascii_case(k))
                {
                    !text
                        .match_indices('(')
                        .any(|(i, _)| mentions(&text[i + 1..], true))
                } else {
                    !mentions(text, false)
                }
            });
        }
    };
    drop_missing(&mut doc["rules"]);
    if let Some(groups) = doc.get_mut("sub-rules").and_then(Value::as_object_mut) {
        for rules in groups.values_mut() {
            drop_missing(rules);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{TestDir, sha256};

    #[test]
    fn generated_config() -> Result<()> {
        let dir = TestDir::new();
        let data = "proxies: [{name: '节点 A', type: socks5, server: '127.0.0.1', port: 1080}]\nexternal-controller: 0.0.0.0:9999\n";
        let bytes = profile(&dir.store, data.as_bytes(), false)?;
        assert_eq!(bytes, profile(&dir.store, data.as_bytes(), false)?);
        let text = String::from_utf8(bytes)?;
        let key = dir.store.read_credential("secret")?;
        assert_eq!(key.len(), 64);
        assert!(!text.contains("9999") && !text.contains("REJECT") && text.contains(API));
        assert!(!text.contains("Google") && !text.contains(",AI") && text.contains("MATCH,PROXY"));
        Ok(())
    }

    #[test]
    fn reject_unsupported_input() {
        let dir = TestDir::new();
        for text in [
            "",
            "proxies: [",
            "proxies: []",
            "proxy-providers: {p: {type: file, path: /tmp/x}}",
            "proxy-providers: {p: {type: http, url: 'http://example.test/p'}}",
            "proxy-providers: {p: {type: http, url: 'https://example.test/p', override: {routing-mark: 1}}}",
            "proxies: [{name: DIRECT, type: ss, server: x, port: 2}]",
            "proxies: [{name: x, type: http, server: y, port: 80, opts: {private-key: /tmp/key}}]",
            "proxies: [{name: x, type: http, server: y, port: 80}]\n---\n{}",
        ] {
            assert!(
                profile(&dir.store, text.as_bytes(), false).is_err(),
                "{text}"
            );
        }
        assert!(!dir.store.exists("active.yaml") && !dir.store.exists("secret"));
    }

    #[test]
    fn nested_policy_validation_precedes_credentials() {
        let dir = TestDir::new();
        let nodes = "proxies: [{name: Node, type: socks5, server: 127.0.0.1, port: 31001}]\n";
        for (policy, error) in [
            (
                "proxy-providers: {a: {type: http}}",
                "代理提供者 a 的下载地址无效",
            ),
            (
                "rule-providers: {a: {type: other, behavior: domain}}",
                "规则集 a 的类型暂不支持",
            ),
            (
                "rule-providers: {a: {type: http, behavior: domain, url: 'http://example.test/r.mrs'}}",
                "规则集 a 的下载地址无效",
            ),
            (
                "proxy-groups: [{name: A, type: select, proxies: [B]}, {name: B, type: select, proxies: [A], hidden: true}]",
                "代理组存在循环引用",
            ),
            (
                "proxy-groups: [{name: A, type: fallback, proxies: [B]}]",
                "代理组引用了不存在的成员",
            ),
            (
                "proxy-groups: [{name: A, type: smart, proxies: [Node], url: 'https://credentials@localhost'}]",
                "第 1 组测速地址无效",
            ),
        ] {
            let text = format!("{nodes}{policy}");
            let e = profile(&dir.store, text.as_bytes(), false).unwrap_err();
            assert!(e.to_string().starts_with(error), "{e}");
        }
        assert!(!dir.store.exists("secret"));
    }

    #[test]
    fn aliased_import_options() {
        let dir = TestDir::new();
        for option in [
            "routing_mark: 123",
            "Interface_Name: x",
            "opts: {client_key: /tmp/key}",
        ] {
            let text =
                format!("proxies: [{{name: n, type: http, server: x, port: 8080, {option}}}]");
            assert!(
                profile(&dir.store, text.as_bytes(), false).is_err(),
                "{option}"
            );
        }
        for option in [
            "routing_mark: 123",
            "include_all_providers: true",
            "EXCLUDE_FILTER: bad",
        ] {
            let text = format!(
                "proxies: [{{name: n, type: http, server: x, port: 8080}}]\nproxy-groups: [{{name: g, type: select, proxies: [n], {option}}}]"
            );
            assert!(
                profile(&dir.store, text.as_bytes(), false).is_err(),
                "{option}"
            );
        }
        assert!(!dir.store.exists("secret"));
    }

    #[test]
    fn frozen_merge_and_layout() -> Result<()> {
        let dir = TestDir::new();
        dir.store.save("secret", &[b'a'; 64])?;
        let text = r#"base: &local {type: socks5, port: 31001, server: 127.0.0.1}
proxies:
  - {<<: *local, name: "yes", udp: true}
  - {<<: *local, name: '02', port: 31002}
proxy-groups:
  - {name: "入口/一 & 二", proxies: [AI, Google, DIRECT], type: select}
  - {name: Google, type: select, proxies: ['02'], include-all: true, hidden: true}
  - {name: AI, type: select, proxies: ["yes", '02']}
rules:
  - DOMAIN,example.test,Google
  - MATCH,入口/一 & 二
"#;
        let data = profile(&dir.store, text.as_bytes(), false)?;
        assert_eq!(
            sha256(&data),
            "0b2aacd5151ef355a065cc52189100412930ddcc65dfa6c5cf22da3ce4f70bd2"
        );
        let layout = read_layout(&data)?;
        assert_eq!(layout.entry(), "入口/一 & 二");
        assert_eq!(layout.groups[1].members, ["02", "yes"]);
        assert!(layout.groups[1].hidden);
        assert_eq!(
            layout.groups[3].members,
            ["入口/一 & 二", "Google", "AI", "yes", "02", "DIRECT"]
        );
        Ok(())
    }

    #[test]
    fn native_protocols_and_port_ranges() -> Result<()> {
        let dir = TestDir::new();
        let yaml = r#"proxies:
  - {name: MieruRange, type: mieru, server: example.test, port-range: "10000-20000", transport: TCP, username: u, password: p}
  - {name: MieruPort, type: Mieru, server: example.test, port: 2012, transport: UDP, username: u, password: p}
  - {name: Hy2Ports, type: hysteria2, server: example.test, ports: "20000-20010,30000/30001-30002", password: p}
  - {name: Hy1Ports, type: hysteria, server: example.test, ports: "10000-10010", up: "10 Mbps", down: "10 Mbps"}
  - {name: SsrNode, type: ssr, server: example.test, port: 8388, cipher: aes-256-cfb, password: p, obfs: plain, protocol: origin}
  - {name: SnellNode, type: snell, server: example.test, port: 8389, psk: p, version: 4}
  - {name: NaiveNode, type: naive, server: example.test, port: 443, username: u, password: p}
"#;
        let bytes = profile(&dir.store, yaml.as_bytes(), false)?;
        let text = String::from_utf8(bytes)?;
        assert!(text.contains("type: mieru"));
        assert!(!text.contains("type: Mieru"));
        assert!(text.contains("port-range: 10000-20000"));
        assert!(text.contains("type: ssr") && text.contains("type: snell"));

        Ok(())
    }

    #[test]
    fn explicit_exclusions_do_not_reappear() -> Result<()> {
        let raw = json!({"proxies":["drop","test"],"exclude-filter":"^drop$","exclude-type":"ss"});
        let nodes = vec![("test".into(), "ss".into())];
        assert_eq!(
            resolve_group_members(&raw, &nodes, &HashMap::new())?,
            ["REJECT"]
        );
        Ok(())
    }
    #[test]
    fn trimmed_names_group_filters_and_rule_providers() -> Result<()> {
        let dir = TestDir::new();
        let yaml = r#"proxies:
  - {name: "HK 01", type: mieru, server: example.test, port: "18166", transport: TCP, username: u, password: p}
  - {name: "US MEGABOX ", type: vless, server: example.test, port: 443, uuid: 00000000-0000-0000-0000-000000000000}
proxy-groups:
  - {name: Select, type: select, proxies: [HK, US, TW, "US MEGABOX ", DIRECT]}
  - {name: HK, type: url-test, include-all: true, filter: "(?i)HK"}
  - {name: US, type: url-test, include-all: true, filter: "(?i)US", exclude-type: "mieru"}
  - {name: TW, type: url-test, include-all: true, filter: "(?i)TW"}
rule-providers:
  private:
    type: http
    behavior: domain
    format: mrs
    interval: 86400
    proxy: Select
    path: ./rules/private.mrs
    url: https://example.test/private.mrs
  local-inline:
    type: inline
    behavior: classical
    payload:
      - PROCESS-NAME,qbittorrent
rules:
  - RULE-SET,private,DIRECT
  - RULE-SET,local-inline,DIRECT
  - DOMAIN,example.test,US MEGABOX
  - MATCH,Select
"#;
        let bytes = profile(&dir.store, yaml.as_bytes(), false)?;
        let text = String::from_utf8(bytes.clone())?;
        assert!(!text.contains("./rules/private.mrs"));
        assert!(text.contains("rule-providers:"));
        assert!(text.contains("RULE-SET,private,DIRECT"));
        assert!(text.contains("DOMAIN,example.test,US MEGABOX"));
        let layout = read_layout(&bytes)?;
        assert_eq!(
            layout.groups[0].members,
            ["HK", "US", "TW", "US MEGABOX", "DIRECT"]
        );
        assert_eq!(layout.groups[1].members, ["HK 01"]);
        assert_eq!(layout.groups[2].members, ["US MEGABOX"]);
        assert_eq!(layout.groups[3].members, ["REJECT"]);

        Ok(())
    }
}
