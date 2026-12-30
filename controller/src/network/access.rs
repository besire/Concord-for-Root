use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::store::Store;
use crate::wire::decode_strict;

use super::filters::{Bypass, FILTER_FIELDS};
use super::{NetRun, is_false};

pub const ACCESS_FILE: &str = "access.json";

const DEFAULT_TPROXY: u16 = 17892;
const DEFAULT_DNS: u16 = 11053;

/// Preferences store package names. Android resolves them per user.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessPlan {
    #[serde(default, skip_serializing_if = "Bypass::is_empty")]
    pub filter: Bypass,
    pub network: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ipv6: bool,
    #[serde(default, rename = "rejectIpv6", skip_serializing_if = "is_false")]
    pub reject_ipv6: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tether: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub protect: bool,
    #[serde(default, rename = "wifiPause", skip_serializing_if = "Vec::is_empty")]
    pub wifi_pause: Vec<String>,
    #[serde(default, rename = "wifiOnly", skip_serializing_if = "is_false")]
    pub wifi_only: bool,
    #[serde(default)]
    pub enabled: bool,
    pub mode: String,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    #[serde(default)]
    pub dns: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Identity {
    pub package: String,
    pub uid: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Tether {
    pub interfaces: Vec<String>,
    pub local: Vec<IpAddr>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Target {
    #[serde(skip_serializing_if = "Bypass::is_empty")]
    pub filter: Bypass,
    #[serde(skip_serializing_if = "is_zero")]
    pub proxy_port: u16,
    #[serde(skip_serializing_if = "is_zero")]
    pub resolver_port: u16,
    /// Nonempty for whole-user ranges. In that case apps are exceptions.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<u32>,
    pub apps: Vec<Identity>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tether: Option<Tether>,
    #[serde(skip_serializing_if = "is_false")]
    pub ipv6: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub reject_ipv6: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dns: String,
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

fn valid_package(name: &str) -> bool {
    name.len() <= 255
        && name.contains('.')
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes
                .next()
                .is_some_and(|first| first.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn package_key(user: u32, name: &str) -> String {
    if user == 0 {
        name.to_owned()
    } else {
        format!("{user}:{name}")
    }
}

fn user_package(key: &str) -> Option<(u32, &str)> {
    let (user, name) = match key.split_once(':') {
        Some((id, name)) => (id.parse::<u32>().ok()?, name),
        None => (0, key),
    };
    valid_package(name).then_some((user, name))
}

impl Identity {
    fn valid(&self) -> bool {
        (10000..20000).contains(&(self.uid % 100000))
            && user_package(&self.package).is_some_and(|(user, _)| user == self.uid / 100000)
    }
}

pub(super) fn valid_apps(apps: &[Identity]) -> bool {
    (1..=10000).contains(&apps.len())
        && apps.iter().all(Identity::valid)
        && apps.windows(2).all(|pair| pair[0].uid < pair[1].uid)
}

impl Target {
    pub fn proxy_port(&self) -> u16 {
        if self.proxy_port == 0 {
            DEFAULT_TPROXY
        } else {
            self.proxy_port
        }
    }

    pub fn resolver_port(&self) -> u16 {
        if self.resolver_port == 0 {
            DEFAULT_DNS
        } else {
            self.resolver_port
        }
    }

    pub fn is_empty(&self) -> bool {
        // Keep an empty _U when a saved allow list has no installed apps.
        // A later inspection can then restore reinstalled packages in place.
        self.users.is_empty()
            && self.apps.is_empty()
            && self.missing.is_empty()
            && self.tether.is_none()
            && self.dns.is_empty()
    }

    pub fn valid(&self) -> bool {
        let (proxy, dns) = (self.proxy_port(), self.resolver_port());
        proxy >= 1024
            && dns >= 1024
            && proxy != dns
            && !(self.ipv6 && self.reject_ipv6)
            && matches!(self.dns.as_str(), "" | "device" | "fake-ip")
            && (self.dns != "fake-ip" || !self.users.is_empty() && self.apps.is_empty())
            && !self.is_empty()
            && self.users.iter().all(|&u| u <= (u32::MAX - 19999) / 100000)
            && self
                .tether
                .iter()
                .flat_map(|t| &t.interfaces)
                .all(|name| valid_interface(name))
            && (self.apps.is_empty() || valid_apps(&self.apps))
            && self.filter.check().is_ok()
    }

    pub fn same_listeners(&self, other: &Self) -> bool {
        self.dns == other.dns
            && self.ipv6 == other.ipv6
            && self.reject_ipv6 == other.reject_ipv6
            && self.tether.is_some() == other.tether.is_some()
            && self.filter == other.filter
            && self.proxy_port() == other.proxy_port()
            && self.resolver_port() == other.resolver_port()
    }

    pub fn equal(&self, other: &Self) -> bool {
        self.same_listeners(other)
            && self.users == other.users
            && self.apps == other.apps
            && self.missing == other.missing
            && self.tether == other.tether
    }

    pub fn check(&self, run: &NetRun<'_>) -> Result<()> {
        if !self.users.is_empty() || self.apps.is_empty() {
            return Ok(());
        }
        let records = app_index(run, self.apps.iter().map(|app| app.uid / 100000), false)?;
        ensure!(
            self.apps
                .iter()
                .all(|app| records.get(&app.package).is_some_and(|a| a.uid == app.uid)),
            "应用身份已变化，请刷新列表再试"
        );
        Ok(())
    }
}

fn access_field(name: &str, value: &Value) -> bool {
    match name {
        "network" | "mode" | "dns" => value.is_string(),
        "enabled" | "protect" | "ipv6" | "rejectIpv6" | "tether" | "wifiOnly" => value.is_boolean(),
        "allow" | "deny" | "wifiPause" => value
            .as_array()
            .is_some_and(|items| items.iter().all(|item| item.is_string() || item.is_null())),
        "filter" => value.is_object(),
        _ => super::filters::filter_field(name, value),
    }
}

pub fn parse_access(data: &[u8]) -> Result<AccessPlan> {
    const ERROR: &str = "应用访问控制设置不完整";
    const FIELDS: &[&str] = &[
        "filter",
        "network",
        "ipv6",
        "rejectIpv6",
        "tether",
        "protect",
        "enabled",
        "mode",
        "allow",
        "deny",
        "dns",
        "wifiPause",
        "wifiOnly",
    ];
    // The access command has a strict schema, while an older capture journal
    // tolerates unrecognized fields inside its snapshot of the same filter.
    let mut value: Value = decode_strict(
        data,
        &[FIELDS, FILTER_FIELDS].concat(),
        access_field,
        |parent, name| match parent {
            "" => FIELDS.contains(&name),
            "filter" => FILTER_FIELDS.contains(&name),
            _ => false,
        },
    )
    .map_err(|_| anyhow!(ERROR))?;
    // A null member leaves the previous slice element unchanged. When there
    // is no previous value it is an empty string, rejected as a package name.
    for key in ["allow", "deny"] {
        if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
            for item in items.iter_mut().filter(|item| item.is_null()) {
                *item = Value::String(String::new());
            }
        }
    }
    let mut plan: AccessPlan = serde_json::from_value(value).map_err(|_| anyhow!(ERROR))?;
    ensure!(
        matches!(plan.network.as_str(), "apps" | "loopback")
            && matches!(plan.mode.as_str(), "include" | "exclude"),
        ERROR
    );
    plan.filter.check()?;
    ensure!(!(plan.ipv6 && plan.reject_ipv6), "IPv6 不能同时代理和拒绝");
    if plan.protect {
        ensure!(
            plan.wifi_pause.is_empty(),
            "异常阻断与 Wi-Fi 自动暂停不能同时启用"
        );
        ensure!(
            plan.network == "apps"
                && plan.enabled
                && plan.mode == "include"
                && !plan.allow.is_empty(),
            "异常阻断仅适用于非空的应用白名单"
        );
        ensure!(
            !plan.filter.has_exceptions(),
            "异常阻断与直连例外冲突，请先在网络过滤中关闭例外"
        );
    }
    if plan.dns.is_empty() {
        plan.dns = "system".into();
    }
    ensure!(
        matches!(plan.dns.as_str(), "system" | "device" | "fake-ip"),
        "请选择系统 DNS、设备 DNS 或 fake-ip"
    );
    ensure!(
        plan.dns != "fake-ip" || plan.network == "apps" && !plan.enabled,
        "fake-ip 仅适用于代理全部应用，请先关闭应用名单"
    );
    for list in [&mut plan.allow, &mut plan.deny] {
        ensure!(list.len() <= 10000, "应用名单过长");
        for name in list.iter_mut() {
            let (user, package) =
                user_package(name).ok_or_else(|| anyhow!("名单中有无效应用，请重新选择"))?;
            *name = package_key(user, package);
        }
        list.sort_unstable();
        list.dedup();
    }
    Ok(plan)
}

pub fn read_access(store: &Store) -> Result<AccessPlan> {
    if let Some(data) = store.optional(ACCESS_FILE)? {
        return parse_access(&data);
    }
    // Do not silently migrate a loopback-only installation to capture.
    let old =
        store.exists("enabled") || (store.exists("active.yaml") && !store.exists("profiles.json"));
    Ok(AccessPlan {
        network: if old { "loopback" } else { "apps" }.into(),
        reject_ipv6: !old,
        mode: "exclude".into(),
        dns: "system".into(),
        ..AccessPlan::default()
    })
}

#[derive(Serialize)]
struct AppRecord {
    package: String,
    uid: u32,
    #[serde(skip_serializing_if = "is_false")]
    shared: bool,
    #[serde(skip_serializing_if = "is_false")]
    system: bool,
}

fn android_users(run: &NetRun<'_>) -> Result<Vec<u32>> {
    let mut ids = vec![0];
    let users = run("cmd", &["user", "list"])
        .map_err(|_| anyhow!("无法读取已安装应用，请检查模块权限后刷新"))?;
    for line in users.lines() {
        if let Some(id) = line
            .split_once("UserInfo{")
            .and_then(|(_, v)| v.split(':').next()?.parse().ok())
        {
            ids.push(id);
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

fn app_index(
    run: &NetRun<'_>,
    ids: impl Iterator<Item = u32>,
    skip_locked: bool,
) -> Result<BTreeMap<String, AppRecord>> {
    let mut users = HashMap::new();
    let mut records = BTreeMap::new();
    for user in ids.collect::<BTreeSet<_>>() {
        let Ok(packages) = run(
            "cmd",
            &[
                "package",
                "list",
                "packages",
                "-U",
                "--user",
                &user.to_string(),
            ],
        ) else {
            ensure!(
                skip_locked && user != 0,
                "无法读取已安装应用，请检查模块权限后刷新"
            );
            continue;
        };
        for line in packages.lines() {
            let mut fields = line.split_whitespace();
            let Some(name) = fields.next().and_then(|s| s.strip_prefix("package:")) else {
                continue;
            };
            for uid in fields.filter_map(|s| s.strip_prefix("uid:")?.parse::<u32>().ok()) {
                if uid / 100000 != user {
                    continue;
                }
                *users.entry(uid).or_insert(0u32) += 1;
                if (10000..20000).contains(&(uid % 100000)) && valid_package(name) {
                    let package = package_key(user, name);
                    let shared = records.contains_key(&package);
                    records.insert(
                        package.clone(),
                        AppRecord {
                            package,
                            uid,
                            shared,
                            system: false,
                        },
                    );
                }
            }
        }
    }
    ensure!(
        !users.is_empty(),
        "系统未返回应用 UID，请刷新或检查系统权限"
    );
    for record in records.values_mut() {
        record.shared |= users[&record.uid] != 1;
    }
    Ok(records)
}

pub fn list_apps(run: &NetRun<'_>) -> Result<Value> {
    let ids = android_users(run)?;
    let records = app_index(run, ids.iter().copied(), true)?;
    let mut normal = HashSet::new();
    for user in ids {
        let third_party = run(
            "cmd",
            &[
                "package",
                "list",
                "packages",
                "-3",
                "--user",
                &user.to_string(),
            ],
        )
        .unwrap_or_default();
        normal.extend(
            third_party
                .split_whitespace()
                .filter_map(|s| Some(package_key(user, s.strip_prefix("package:")?))),
        );
    }
    let apps: Vec<_> = records
        .into_values()
        .map(|mut item| {
            item.system = !normal.is_empty() && !normal.contains(item.package.as_str());
            item
        })
        .collect();
    Ok(json!({"apps": apps}))
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name != "lo"
        && name.len() < libc::IFNAMSIZ
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

// netd's modifyTetheredNetwork installs this rule for both address families.
pub fn tether_state(run: &NetRun<'_>) -> Result<Tether> {
    let rules = run("ip", &["-4", "rule", "show"])?;
    let mut interfaces = Vec::new();
    for line in rules.lines() {
        if let ["21000:", "from", "all", "iif", name, "lookup", _] =
            line.split_whitespace().collect::<Vec<_>>().as_slice()
            && valid_interface(name)
        {
            interfaces.push((*name).to_owned());
        }
    }
    interfaces.sort_unstable();
    interfaces.dedup();
    // Android GKI does not include xt_addrtype. Exempt the phone's own
    // addresses, including public IPv6, before passing clients to TPROXY.
    let local = run("ip", &["-o", "addr", "show"])?
        .lines()
        .filter_map(|line| {
            line.split_whitespace()
                .nth(3)?
                .split('/')
                .next()?
                .parse()
                .ok()
        })
        .collect();
    Ok(Tether { interfaces, local })
}

impl AccessPlan {
    pub fn resolve(&self, run: &NetRun<'_>, tproxy: u16, dns: u16) -> Result<Target> {
        if self.network == "loopback" {
            return Ok(Target::default());
        }
        let mut users = android_users(run)?;
        let include = self.enabled && self.mode == "include";
        let selected = if include { &self.allow } else { &self.deny };
        let mut apps = Vec::new();
        let mut missing = Vec::new();
        if self.enabled && !selected.is_empty() {
            let ids = selected
                .iter()
                .filter_map(|key| user_package(key).map(|(id, _)| id));
            let records = app_index(run, ids, false)?;
            for name in selected {
                if let Some(a) = records.get(name) {
                    apps.push(Identity {
                        package: a.package.clone(),
                        uid: a.uid,
                    });
                } else if include {
                    missing.push(name.clone());
                }
            }
            apps.sort_by_key(|a| a.uid);
            apps.dedup_by_key(|a| a.uid);
        }
        if include {
            users.clear();
        }
        let resolver = if self.dns == "system" { "" } else { &self.dns };
        if include && selected.is_empty() && resolver.is_empty() && !self.tether {
            return Ok(Target::default());
        }
        Ok(Target {
            filter: self.filter.clone(),
            users,
            apps,
            missing,
            tether: self.tether.then(|| tether_state(run)).transpose()?,
            ipv6: self.ipv6,
            reject_ipv6: self.reject_ipv6,
            dns: resolver.into(),
            proxy_port: if tproxy == DEFAULT_TPROXY { 0 } else { tproxy },
            resolver_port: if dns == DEFAULT_DNS { 0 } else { dns },
        })
    }
}

/// Each owner range contains only adjacent, individually authorized UIDs.
pub(super) fn ranges(mut apps: &[Identity]) -> Vec<String> {
    let mut out = Vec::new();
    while let Some(first) = apps.first() {
        let mut n = 1;
        while n < apps.len() && apps[n].uid == apps[n - 1].uid + 1 {
            n += 1;
        }
        out.push(if n == 1 {
            first.uid.to_string()
        } else {
            format!("{}-{}", first.uid, apps[n - 1].uid)
        });
        apps = &apps[n..];
    }
    out
}
