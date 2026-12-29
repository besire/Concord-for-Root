//! Before start the active profile describes the groups, but only explicit
//! choices and selector defaults are known. Never predict an automatic winner.
use super::{Catalog, Selector};
use crate::{
    ACTIVE, Controller,
    config::{self, GroupSpec},
    network,
    recovery::{LEASE, SUPERVISOR_LOCK},
    store::{Store, json_bytes, sha256},
};
use anyhow::{Result, anyhow, bail, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Choices = BTreeMap<String, String>;
const STALE: &str = "配置、选择或服务状态已变化，请刷新后重试";

fn manual(group: &GroupSpec) -> bool {
    matches!(
        group.kind.as_str(),
        "select" | "url-test" | "fallback" | "smart"
    )
}

fn saved<'a>(group: &GroupSpec, picks: &'a Choices) -> Option<&'a String> {
    picks.get(&group.name).filter(|_| manual(group))
}

fn planned<'a>(group: &'a GroupSpec, picks: &'a Choices) -> Option<&'a str> {
    // Provider members aren't listed in the profile.
    let pick = saved(group, picks).filter(|name| group.dynamic || group.members.contains(name));
    pick.map(String::as_str).or_else(|| {
        if group.kind == "select" {
            group
                .default_selected
                .as_ref()
                .filter(|n| group.members.contains(n))
                .or_else(|| group.members.first())
                .map(String::as_str)
        } else {
            None
        }
    })
}

fn restored(group: &GroupSpec, expected: &str, actual: &Selector) -> bool {
    if !actual.members().iter().any(|n| n == expected) {
        return false;
    }
    match group.kind.as_str() {
        "select" => actual.now == expected,
        // A URLTest can temporarily route around an unhealthy pin. Fallback
        // and Smart can also revoke a dead pin on the first health check.
        "url-test" => actual.fixed.as_deref() == Some(expected),
        "fallback" | "smart" => {
            actual.fixed.as_deref() == Some(expected)
                || (actual.fixed.as_deref() == Some("") && actual.members().contains(&actual.now))
        }
        _ => false,
    }
}

// Bind the tap to the displayed profile, including two profiles with identical
// YAML, and to the exact set of choices. No original profile data leaves ctl.
fn revision(store: &Store, bytes: &[u8], picks: &Choices) -> Result<String> {
    Ok(sha256(&json_bytes(&(
        config::active_id(store)?,
        sha256(bytes),
        picks,
    ))))
}

impl Controller {
    pub(crate) fn planned_outbound(&self, doc: &Value) -> Option<Value> {
        let mode = config::mode_of(doc);
        if mode == "direct" {
            return Some(json!({"name":"DIRECT"}));
        }
        let layout = config::layout(doc).ok()?;
        let picks = config::saved_choices(&self.store).ok()?;
        let mut name = if mode == "global" {
            "GLOBAL"
        } else {
            layout.match_target()
        };
        if name.is_empty() {
            return None;
        }
        let mut preferred = false;
        for _ in 0..=layout.groups.len() {
            let Some(group) = layout.groups.iter().find(|g| g.name == name) else {
                return Some(if preferred {
                    json!({"name":name,"preferred":true})
                } else {
                    json!({"name":name})
                });
            };
            if group.kind == "load-balance" {
                return Some(json!({"name":name,"balanced":true}));
            }
            let Some(next) = planned(group, &picks) else {
                if group.dynamic && group.kind == "select" {
                    return Some(json!({"name":name}));
                }
                return Some(json!({"name":name,"automatic":true}));
            };
            preferred |= group.kind != "select";
            name = next;
        }
        None
    }

    pub(super) fn planned_groups(&self, bytes: &[u8]) -> Result<Value> {
        let doc = config::decode(bytes).map_err(|_| anyhow!("无法读取代理组"))?;
        let layout = config::layout(&doc)?;
        let picks = config::saved_choices(&self.store)?;
        let mut catalog = Catalog::default();
        for name in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"] {
            catalog.proxies.insert(
                name.into(),
                Selector {
                    kind: name.into(),
                    ..Selector::default()
                },
            );
        }
        for node in doc["proxies"].as_array().into_iter().flatten() {
            if let (Some(name), Some(kind)) = (node["name"].as_str(), node["type"].as_str()) {
                catalog.proxies.insert(
                    name.into(),
                    Selector {
                        kind: kind.into(),
                        ..Selector::default()
                    },
                );
            }
        }
        for group in &layout.groups {
            let kind = match group.kind.as_str() {
                "select" => "Selector",
                "url-test" => "URLTest",
                "fallback" => "Fallback",
                "smart" => "Smart",
                "load-balance" => "LoadBalance",
                _ => bail!("无法读取代理组类型"),
            };
            let now = planned(group, &picks).unwrap_or_default();
            catalog.proxies.insert(
                group.name.clone(),
                Selector {
                    name: group.name.clone(),
                    now: now.into(),
                    all: Some(group.members.clone()),
                    kind: kind.into(),
                    hidden: group.hidden,
                    fixed: (manual(group) && group.kind != "select").then(|| now.into()),
                    history: Vec::new(),
                },
            );
        }
        let mut view = Self::group_view(&layout, &catalog)?;
        view["revision"] = revision(&self.store, bytes, &picks)?.into();
        Ok(view)
    }

    /// control.lock serializes CLI calls. Also exclude the supervisor and its
    /// guardian, since a missing control socket alone does not mean they exited.
    pub(crate) fn plan_choice(&self, key: &str, name: &str, expected: &str) -> Result<()> {
        let _generation = self
            .store
            .try_lock(SUPERVISOR_LOCK)?
            .ok_or_else(|| anyhow!(STALE))?;
        ensure!(
            self.pid().is_none()
                && !self.store.exists(LEASE)
                && !self.store.exists(network::CAPTURE_FILE)
                && !network::has_protection(&self.store),
            STALE
        );
        let bytes = self.store.read(ACTIVE)?;
        let mut picks = config::saved_choices(&self.store)?;
        ensure!(expected == revision(&self.store, &bytes, &picks)?, STALE);
        let layout = config::read_layout(&bytes)?;
        let group = layout
            .groups
            .iter()
            .find(|g| g.name == key)
            .ok_or_else(|| anyhow!("无效代理组"))?;
        ensure!(manual(group), "此策略组由核心自动选择");
        if name.is_empty() {
            ensure!(group.kind != "select", "此策略组不支持恢复自动选择");
            picks.remove(key);
        } else {
            ensure!(group.members.iter().any(|n| n == name), "节点不在此组中");
            picks.insert(key.into(), name.into());
        }
        let runtime = Store::new(self.store.path("runtime"));
        runtime.init()?;
        runtime.save_json("selected.bin", &picks)
    }

    /// Check against the pre-launch snapshot, before forwarding application
    /// traffic. The engine can already be updating the selection file here.
    pub(crate) fn verify_choices(&self, picks: &Choices) -> Result<()> {
        if picks.is_empty() {
            return Ok(());
        }
        let layout = config::read_layout(&self.store.read(ACTIVE)?)?;
        let catalog = self.catalog()?;
        for group in &layout.groups {
            if let Some(name) = saved(group, picks)
                && group.members.contains(name)
            {
                ensure!(
                    catalog
                        .group(&group.name)
                        .is_some_and(|g| restored(group, name, g)),
                    "核心未恢复已选节点，已取消接管"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{ENABLED, Lease};
    use crate::store::TestDir;

    fn setup() -> Result<(TestDir, Controller)> {
        let dir = TestDir::new();
        let s = &dir.store;
        let ctl = Controller::new(s.clone(), s.path("ctl"));
        let profile = config::profile(
            s,
            r#"
proxies:
  - {name: A, type: socks5, server: private.invalid, port: 31001, password: sensitive}
  - {name: B, type: http, server: private.invalid, port: 31002}
proxy-groups:
  - {name: Main, type: select, proxies: [DIRECT, Nested], default-selected: Nested}
  - {name: Nested, type: select, proxies: [A, B], hidden: true}
  - {name: Auto, type: url-test, proxies: [A, B]}
  - {name: Smart, type: smart, proxies: [A, B]}
  - {name: Pool, type: load-balance, proxies: [A, B]}
rules:
  - MATCH,Main
"#
            .as_bytes(),
            false,
        )?;
        s.save(ACTIVE, &profile)?;
        Ok((dir, ctl))
    }

    fn pick(ctl: &Controller, group: &str, name: &str) -> Result<()> {
        let view = ctl.groups()?;
        ctl.plan_choice(group, name, view["revision"].as_str().unwrap())
    }

    #[test]
    fn stopped_groups_use_the_config_graph_without_publishing_private_fields() -> Result<()> {
        let (dir, ctl) = setup()?;
        let s = &dir.store;
        let view = ctl.groups()?;
        assert_eq!(
            view["order"],
            json!(["Main", "Nested", "Auto", "Smart", "Pool", "GLOBAL"])
        );
        assert_eq!(view["groups"]["Main"]["now"], "Nested");
        assert_eq!(view["groups"]["Nested"]["hidden"], true);
        assert_eq!(view["types"]["B"], "http");
        assert_eq!(view["types"]["DIRECT"], "DIRECT");
        assert_eq!(view["groups"]["Auto"]["now"], "");
        assert_eq!(view["groups"]["Smart"]["fixed"], "");
        assert!(view["groups"]["Pool"].get("fixed").is_none());
        for private in [
            "sensitive",
            "private.invalid",
            "31001",
            &s.read_credential("secret")?,
        ] {
            assert!(!view.to_string().contains(private));
        }
        assert!(!s.exists("runtime"));
        let before = s.read(ACTIVE)?;
        let doc = config::decode(&before)?;
        assert_eq!(ctl.planned_outbound(&doc), Some(json!({"name":"A"})));
        pick(&ctl, "Nested", "B")?;
        assert_eq!(ctl.planned_outbound(&doc), Some(json!({"name":"B"})));
        assert_eq!(before, s.read(ACTIVE)?);
        assert!(
            !s.exists(ENABLED) && !s.exists("control.sock") && !s.exists(network::CAPTURE_FILE)
        );
        Ok(())
    }

    #[test]
    fn stopped_preview_keeps_a_saved_provider_node_ahead_of_direct() -> Result<()> {
        let (dir, ctl) = setup()?;
        let s = &dir.store;
        let profile = include_str!("../config/fixtures/providers.yaml")
            .replace("use: [remote]", "proxies: [DIRECT], use: [remote]");
        s.save(ACTIVE, &config::profile(s, profile.as_bytes(), false)?)?;
        Store::new(s.path("runtime")).init()?;
        s.save_json("runtime/selected.bin", &json!({"Main":"Remote"}))?;
        assert_eq!(ctl.groups()?["groups"]["Main"]["now"], "Remote");
        let doc = config::decode(&s.read(ACTIVE)?)?;
        assert_eq!(ctl.planned_outbound(&doc), Some(json!({"name":"Remote"})));
        Ok(())
    }

    #[test]
    fn automatic_pins_are_distinct_from_selector_defaults() -> Result<()> {
        let (_dir, ctl) = setup()?;
        pick(&ctl, "GLOBAL", "Auto")?;
        let mut doc = config::decode(&ctl.store.read(ACTIVE)?)?;
        doc["mode"] = "global".into();
        assert_eq!(
            ctl.planned_outbound(&doc),
            Some(json!({"name":"Auto","automatic":true}))
        );
        pick(&ctl, "Auto", "B")?;
        assert_eq!(ctl.groups()?["groups"]["Auto"]["fixed"], "B");
        assert_eq!(
            ctl.planned_outbound(&doc),
            Some(json!({"name":"B","preferred":true}))
        );
        pick(&ctl, "Smart", "A")?;
        pick(&ctl, "Auto", "")?;
        let picks = config::saved_choices(&ctl.store)?;
        assert!(!picks.contains_key("Auto"));
        assert_eq!(picks["GLOBAL"], "Auto");
        assert_eq!(picks["Smart"], "A");
        pick(&ctl, "GLOBAL", "Pool")?;
        assert_eq!(
            ctl.planned_outbound(&doc),
            Some(json!({"name":"Pool","balanced":true}))
        );
        doc["mode"] = "direct".into();
        assert_eq!(ctl.planned_outbound(&doc), Some(json!({"name":"DIRECT"})));
        Ok(())
    }

    #[test]
    fn stale_or_invalid_taps_never_overwrite_a_choice_or_another_generation() -> Result<()> {
        let (dir, ctl) = setup()?;
        let s = &dir.store;
        let old = ctl.groups()?;
        pick(&ctl, "Nested", "B")?;
        let before = s.read("runtime/selected.bin")?;
        assert_eq!(
            ctl.plan_choice("Nested", "A", old["revision"].as_str().unwrap())
                .unwrap_err()
                .to_string(),
            STALE
        );
        for (group, name) in [
            ("Nested", "C"),
            ("Missing", "B"),
            ("Pool", "A"),
            ("Main", ""),
        ] {
            assert!(pick(&ctl, group, name).is_err());
        }
        {
            let _owner = s.lock(SUPERVISOR_LOCK)?;
            assert_eq!(pick(&ctl, "Nested", "A").unwrap_err().to_string(), STALE);
        }
        s.save_json(LEASE, &Lease::new(crate::now())?)?;
        assert_eq!(pick(&ctl, "Nested", "A").unwrap_err().to_string(), STALE);
        assert_eq!(s.read("runtime/selected.bin")?, before);
        Ok(())
    }

    #[test]
    fn restored_picks_respect_health_without_accepting_a_different_pin() -> Result<()> {
        let (_dir, ctl) = setup()?;
        let layout = config::read_layout(&ctl.store.read(ACTIVE)?)?;
        let actual = Selector {
            now: "A".into(),
            all: Some(vec!["A".into(), "B".into()]),
            ..Selector::default()
        };
        let nested = &layout.groups[1];
        assert!(restored(nested, "A", &actual));
        assert!(!restored(nested, "B", &actual));
        let auto = &layout.groups[2];
        let smart = &layout.groups[3];
        let mut actual = actual;
        actual.fixed = Some("B".into());
        assert!(restored(auto, "B", &actual));
        assert!(!restored(smart, "A", &actual));
        actual.fixed = Some("".into());
        assert!(!restored(auto, "B", &actual));
        assert!(restored(smart, "B", &actual));
        actual.now = "unexpected".into();
        assert!(!restored(smart, "B", &actual));
        Ok(())
    }

    #[test]
    fn damaged_or_redirected_selection_records_are_never_replaced() -> Result<()> {
        let (dir, ctl) = setup()?;
        let s = &dir.store;
        let view = ctl.groups()?;
        let revision = view["revision"].as_str().unwrap();
        std::os::unix::fs::symlink(".", s.path("runtime"))?;
        assert!(ctl.plan_choice("Nested", "B", revision).is_err());
        assert!(!s.exists("selected.bin"));
        s.remove("runtime")?;
        Store::new(s.path("runtime")).init()?;
        s.save("runtime/selected.bin", b"{")?;
        assert!(ctl.plan_choice("Nested", "B", revision).is_err());
        assert_eq!(s.read("runtime/selected.bin")?, b"{");
        Ok(())
    }
}
