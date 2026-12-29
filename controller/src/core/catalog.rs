//! Preserve the user's group order and graph. No subscription or upstream
//! credentials, health checks or URLs are part of the public projection.
use crate::{
    ACTIVE, Controller,
    config::{self, read_layout, valid_name},
    pause,
};
use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Default, Deserialize, Clone)]
#[serde(default)]
pub(super) struct Sample {
    delay: i64,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Selector {
    pub name: String,
    pub now: String,
    pub all: Option<Vec<String>>,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(skip_serializing)]
    pub(super) history: Vec<Sample>,
}

impl Selector {
    pub fn members(&self) -> &[String] {
        self.all.as_deref().unwrap_or_default()
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Catalog {
    pub proxies: BTreeMap<String, Selector>,
}

impl Catalog {
    pub fn exit<'a>(&'a self, mut key: &'a str) -> &'a str {
        for _ in 0..=self.proxies.len() {
            let Some(g) = self.proxies.get(key) else {
                return key;
            };
            if g.members().is_empty() || g.now.is_empty() {
                return key;
            }
            key = &g.now;
        }
        ""
    }

    pub(super) fn group(&self, key: &str) -> Option<&Selector> {
        self.proxies.get(key).filter(|g| !g.members().is_empty())
    }
}

fn escape(s: &str, segment: bool) -> String {
    use std::fmt::Write;
    let mut escaped = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || segment && b"$&+:=@".contains(&b) {
            escaped.push(b as char);
        } else if !segment && b == b' ' {
            escaped.push('+');
        } else {
            write!(escaped, "%{b:02X}").unwrap();
        }
    }
    escaped
}

fn path(name: &str) -> String {
    format!("/proxies/{}", escape(name, true))
}

impl Controller {
    pub fn catalog(&self) -> Result<Catalog> {
        self.get("/proxies")
    }

    pub fn groups(&self) -> Result<Value> {
        let bytes = self
            .store
            .read(ACTIVE)
            .map_err(|_| anyhow!("请先导入配置"))?;
        if self.pid().is_none() {
            return self.planned_groups(&bytes);
        }
        Self::group_view(&read_layout(&bytes)?, &self.catalog()?)
    }

    pub(super) fn group_view(layout: &config::Layout, catalog: &Catalog) -> Result<Value> {
        let mut out = BTreeMap::new();
        let mut types = BTreeMap::new();
        let mut delays = BTreeMap::new();
        let mut order = Vec::new();
        for spec in &layout.groups {
            let key = &spec.name;
            let mut group = catalog
                .proxies
                .get(key)
                .filter(|g| g.all.is_some())
                .ok_or_else(|| anyhow!("核心未返回配置中的代理组"))?
                .clone();
            group.hidden = spec.hidden;
            for member in group.members() {
                let node = catalog.proxies.get(member);
                types.insert(member.clone(), node.map_or("", |g| g.kind.as_str()));
                if let Some(last) = node.and_then(|g| g.history.last()) {
                    delays.insert(member.clone(), last.delay);
                }
            }
            out.insert(key, group);
            order.push(key);
        }
        Ok(json!({"groups":out,"order":order,"types":types,"delays":delays,"entry":layout.entry()}))
    }

    pub fn read_group(&self, key: &str) -> Result<Selector> {
        ensure!(valid_name(key), "无效代理组");
        let g: Selector = self.get(&path(key))?;
        ensure!(!g.members().is_empty() && g.name == key, "代理组不可用");
        Ok(g)
    }

    pub fn group(&self) -> Result<Selector> {
        self.read_group(&config::primary_group(&self.store))
    }

    fn sync_dns(&self, catalog: &Catalog, entry: &str) -> Result<()> {
        let Some(egress) = catalog.group(super::listeners::EGRESS) else {
            return Ok(());
        };
        let mut next = entry;
        for _ in 0..catalog.proxies.len() {
            if egress.members().iter().any(|n| n == next) {
                if egress.now != next {
                    self.call(
                        "PUT",
                        &path(super::listeners::EGRESS),
                        Some(&json!({"name":next})),
                    )?;
                }
                break;
            }
            let Some(group) = catalog.group(next) else {
                break;
            };
            next = &group.now;
        }
        Ok(())
    }

    pub(crate) fn sync_choice(&self) -> Result<()> {
        if crate::network::read_access(&self.store)?.dns == "device" {
            let entry = match self.current_mode()?.as_str() {
                "direct" => return Ok(()),
                "global" => "GLOBAL".to_string(),
                _ => config::primary_group(&self.store),
            };
            self.sync_dns(&self.catalog()?, &entry)?;
        }
        Ok(())
    }

    pub fn select(&self, key: &str, name: &str) -> Result<()> {
        let old = self.read_group(key)?;
        ensure!(old.members().iter().any(|n| n == name), "节点不在此组中");
        ensure!(
            old.kind == "Selector" || old.fixed.is_some(),
            "此策略组由核心自动选择"
        );
        let connections = if old.now != name && self.opts.disconnect {
            self.group_connections(key)?
        } else {
            Vec::new()
        };
        self.call("PUT", &path(key), Some(&json!({"name":name})))?;
        ensure!(
            self.read_group(key)
                .is_ok_and(|g| g.now == name || g.fixed.as_deref() == Some(name)),
            "切换未生效"
        );
        self.sync_choice()?;
        for id in connections {
            self.call("DELETE", &format!("/connections/{id}"), None)
                .map_err(|_| anyhow!("节点已切换，断开旧连接失败"))?;
        }
        Ok(())
    }

    pub fn unfix(&self, key: &str) -> Result<()> {
        let fixed = self
            .read_group(key)?
            .fixed
            .ok_or_else(|| anyhow!("此策略组不支持恢复自动选择"))?;
        if !fixed.is_empty() {
            self.call("DELETE", &path(key), None)?;
            ensure!(
                self.read_group(key)
                    .is_ok_and(|g| g.fixed.as_deref() == Some("")),
                "未能确认已恢复自动选择"
            );
            self.sync_choice()?;
        }
        Ok(())
    }

    pub fn test_delay(&self, name: &str, whole: bool) -> Result<Value> {
        ensure!(
            valid_name(name) && !matches!(name, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS"),
            "请选择可测速的节点或组"
        );
        let catalog = self.catalog()?;
        let item = catalog
            .proxies
            .get(name)
            .ok_or_else(|| anyhow!("该节点已不在当前配置"))?;
        let url = escape(self.opts.checkpoint().unwrap_or_default(), false);
        let suffix = format!("/delay?timeout={}&url={url}", self.opts.timeout);
        if whole {
            ensure!(!item.members().is_empty(), "代理组不存在");
            // Concord unpins a URLTest group during /group/:name/delay.
            ensure!(
                item.fixed.as_deref().unwrap_or_default().is_empty(),
                "当前已固定节点，可单独测速或先恢复自动选择"
            );
            let path = format!("/group/{}{suffix}", escape(name, true));
            let delays = match self.get::<BTreeMap<String, i64>>(&path) {
                Ok(v) => v,
                Err(e) if e.to_string() == super::NO_DELAY => BTreeMap::new(),
                Err(_) => bail!("组测速未收到有效响应，请单独重试节点"),
            };
            Ok(json!({"delays":delays}))
        } else {
            let delay = match self.get::<Sample>(&(path(name) + &suffix)) {
                Ok(v) => v.delay,
                Err(e) if e.to_string() == super::NO_DELAY => 0,
                Err(_) => bail!("测速未收到有效响应，请重试"),
            };
            Ok(json!({"delay":delay}))
        }
    }

    pub fn apply_config(&self, bytes: &[u8], force: bool) -> Result<()> {
        let path = if force {
            "/configs?force=true"
        } else {
            "/configs"
        };
        let payload = json!({"payload":String::from_utf8_lossy(bytes)});
        self.call("PUT", path, Some(&payload))?;
        let layout = read_layout(bytes)?;
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            let current = self.catalog();
            if let Ok(c) = &current
                && layout.groups.iter().all(|spec| {
                    c.proxies.get(&spec.name).is_some_and(|g| {
                        if spec.dynamic {
                            g.all.is_some()
                        } else {
                            spec.members == g.members()
                        }
                    })
                })
            {
                if layout
                    .groups
                    .iter()
                    .any(|g| g.name == super::listeners::EGRESS)
                {
                    let entry = if config::configured_mode(bytes) == "global" {
                        "GLOBAL"
                    } else {
                        layout.entry()
                    };
                    self.sync_dns(c, entry)?;
                }
                return Ok(());
            }
            if Instant::now() > until {
                current?;
                bail!("节点读回不一致");
            }
            pause();
        }
    }

    pub fn current_mode(&self) -> Result<String> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct State {
            mode: String,
        }
        Ok(self.get::<State>("/configs")?.mode.to_ascii_lowercase())
    }

    pub fn verify_mode(&self, bytes: &[u8]) -> Result<()> {
        let expected = config::configured_mode(bytes);
        ensure!(
            self.current_mode().is_ok_and(|mode| mode == expected),
            "出站模式读回不一致"
        );
        if expected == "global" {
            ensure!(
                self.read_group("GLOBAL")
                    .is_ok_and(|g| g.members().contains(&g.now)),
                "全局选择未生效"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_segments_and_query() {
        assert_eq!(
            path("节点 /?#%"),
            "/proxies/%E8%8A%82%E7%82%B9%20%2F%3F%23%25"
        );
        assert_eq!(
            escape("https://a.test/?k=1&b=2", false),
            "https%3A%2F%2Fa.test%2F%3Fk%3D1%26b%3D2"
        );
    }
    #[test]
    fn graph_and_display_fields() {
        let mut c: Catalog = serde_json::from_value(json!({"proxies":{
            "Work":{"all":["Auto"],"now":"Auto","url":"secret","hidden":true},
            "Auto":{"all":["Exit"],"now":"Exit","fixed":""}
        }}))
        .unwrap();
        assert_eq!(c.exit("Work"), "Exit");
        assert_eq!(c.exit("DIRECT"), "DIRECT");
        assert_eq!(
            json!(c.proxies["Work"]),
            json!({"all":["Auto"],"now":"Auto","name":"","type":"","hidden":true})
        );
        assert_eq!(json!(c.proxies["Auto"])["fixed"], "");
        c.proxies.get_mut("Auto").unwrap().now = "Work".into();
        assert_eq!(c.exit("Work"), "");
    }
}
