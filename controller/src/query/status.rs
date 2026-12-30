//! Read-only snapshot. No network repair, fault marker or retry writes here.
use crate::{ACTIVE, Controller, config, core::local, network, now, recovery::*};
use serde_json::{Value, json};

impl Controller {
    pub fn status(&self) -> Value {
        let store = &self.store;
        let pid = self.pid();
        let supervised = pid.is_some();
        let mut out = json!({
            "enabled":store.exists(ENABLED),"configured":store.exists(ACTIVE),
            "rollback":store.exists("previous.yaml"),"running":false,
            "supervised":supervised,"address":local(self.opts.ports.mixed).to_string(),
            "settings":self.opts,"paused":store.exists(PAUSED)&&supervised,
        });
        if store.exists("first-start") {
            out["firstStart"] = true.into();
        }
        if supervised && store.read(PAUSED).is_ok_and(|reason| reason == WIFI_PAUSE) {
            out["wifiPaused"] = true.into();
        }
        if Lease::current(store, now()).is_some() && self.restart_wanted() {
            out["recovering"] = true.into();
        }
        #[cfg(target_os = "android")]
        {
            let private = network::system_run("settings", &["get", "global", "private_dns_mode"])
                .unwrap_or_default();
            out["privateDns"] = match private.trim() {
                "off" | "opportunistic" | "hostname" => private.trim(),
                _ => "unknown",
            }
            .into();
            out["tunActive"] = std::fs::read_dir("/sys/class/net")
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| {
                    e.file_name().to_string_lossy().starts_with("tun")
                        && std::fs::read_to_string(e.path().join("flags"))
                            .ok()
                            .and_then(|s| {
                                u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
                            })
                            .is_some_and(|v| v & 1 != 0)
                })
                .into();
        }
        if let Ok(event) = store.load::<Value>("route-event.json") {
            out["routeEvent"] = event;
        }
        let primary = config::primary_group(store);
        let catalog = self.catalog().ok();
        if let Some(catalog) = &catalog
            && let Some(group) = catalog.proxies.get(&primary)
            && !group.members().is_empty()
        {
            out["running"] = true.into();
            out["group"] = json!(group);
            let mode = self.current_mode().unwrap_or_default();
            let key = match mode.as_str() {
                "global" => "GLOBAL".to_owned(),
                "direct" => "DIRECT".to_owned(),
                _ => config::default_target(store).unwrap_or(primary),
            };
            out["mode"] = mode.into();
            out["outbound"] = catalog.exit(&key).into();
            out["entry"] = key.into();
            if let Ok(start) = store.load::<i64>("started")
                && start > 0
            {
                // Wall time can move backwards. Pair the persisted start with
                // the supervised process even for two starts in one second.
                if let Some(pid) = pid {
                    out["runId"] = format!("{start}-{pid}").into();
                }
                out["uptime"] = (now() - start).max(0).into();
            }
            self.describe_stats(&mut out);
        } else {
            if let Ok(data) = store.read(FAULT) {
                out["fault"] = String::from_utf8_lossy(&data).into_owned().into();
            }
            if let Ok(data) = store.read(ACTIVE) {
                let doc = config::decode(&data).unwrap_or_default();
                out["mode"] = config::mode_of(&doc).into();
                if !supervised
                    && out["recovering"] != true
                    && let Some(plan) = self.planned_outbound(&doc)
                {
                    out["planned"] = plan;
                }
            }
        }
        config::describe_profiles(store, &mut out);
        if let Some(changes) = out
            .get_mut("selectionChanges")
            .and_then(Value::as_array_mut)
        {
            let planned = if supervised { None } else { self.groups().ok() };
            for change in changes {
                let key = change["group"].as_str().unwrap();
                change["now"] = if let Some(view) = &planned {
                    view["groups"][key]["now"].clone()
                } else {
                    json!(
                        catalog
                            .as_ref()
                            .and_then(|c| c.proxies.get(key))
                            .map(|g| &g.now)
                    )
                };
            }
        }
        match network::read_access(store) {
            Ok(mut plan) => {
                if !plan.wifi_pause.is_empty() {
                    out["wifiConfigured"] = true.into();
                    plan.wifi_pause.clear();
                }
                out["access"] = json!(plan);
            }
            Err(e) => out["networkFault"] = e.to_string().into(),
        }
        self.describe_network(&mut out);
        if matches!(out["capture"]["dns"].as_str(), Some("device" | "fake-ip")) {
            out["dnsNote"] = "绕过代理 ≠ 绕过 DNS。私人 DNS 与应用加密 DNS 可绕过 53 接管。".into();
        }
        if out["tunActive"] == true {
            out["vpnWarning"] = "检测到活动 tun，VPN 分流可能受影响".into();
        }
        network::describe_protection(store, &mut out);
        out
    }

    fn describe_network(&self, out: &mut Value) {
        match network::read_session(&self.store) {
            Err(e) => out["networkFault"] = e.to_string().into(),
            Ok(None) => {
                if out["running"] == true
                    && let Ok(data) = self.store.read(INTERRUPTED)
                {
                    out["networkFault"] = String::from_utf8_lossy(&data).into_owned().into();
                    out["canReapply"] = true.into();
                }
            }
            Ok(Some(session)) => {
                let t = &session.target;
                out["capture"] = if t.users.is_empty() {
                    json!({"count":t.apps.len(),"dns":t.dns})
                } else {
                    json!({"users":t.users,"excluded":t.apps.len(),"dns":t.dns})
                };
                if t.ipv6 {
                    out["capture"]["ipv6"] = true.into();
                }
                if t.reject_ipv6 {
                    out["capture"]["rejectIpv6"] = true.into();
                }
                if !t.missing.is_empty() {
                    out["capture"]["missing"] = json!(t.missing);
                }
                if !session.ready || out["running"] != true {
                    out["networkFault"] = "请结束接管以清理残留规则".into();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn capture_reports_users_and_exclusions_instead_of_app_count() -> anyhow::Result<()> {
        let dir = TestDir::new();
        let ctl = Controller::new(dir.store.clone(), dir.store.path("bin/ctl"));
        let target = network::Target {
            users: vec![0, 10],
            ..Default::default()
        };
        dir.store
            .save_json(network::CAPTURE_FILE, &network::new_session(target)?)?;
        let mut out = json!({});
        ctl.describe_network(&mut out);
        assert_eq!(
            out["capture"],
            json!({"users":[0,10],"excluded":0,"dns":""})
        );
        Ok(())
    }

    #[test]
    fn reads_do_not_change_recovery_state() -> anyhow::Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        ctl.opts.auto_restart = true;
        ctl.opts.resume = false;
        s.save_json(LEASE, &Lease::new(now())?)?;
        s.save(ENABLED, b"1\n")?;
        s.save(network::NEXT_PROTECTION, b"{")?;
        let before = s.read(LEASE)?;
        let out = ctl.status();
        assert_eq!(out["enabled"], true);
        assert_eq!(out["running"], false);
        assert_eq!(out["recovering"], true);
        assert_eq!(out["protection"]["blocked"], true);
        assert!(!s.exists(BUDGET) && !s.exists(INTERRUPTED) && !s.exists("events.json"));
        assert_eq!(s.read(LEASE)?, before);
        assert_eq!(s.read(network::NEXT_PROTECTION)?, b"{");
        Ok(())
    }
}
