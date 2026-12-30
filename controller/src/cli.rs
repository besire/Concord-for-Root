//! Public command boundary. The WebUI, boot scripts and the test harness use
//! the same input limits, event vocabulary, JSON projections and exit codes.
use crate::{
    ACTIVE, Controller, MAX_INPUT, OFFLINE, config, network, recovery::CONTROL_LOCK,
    service::Start, settings::Preferences, wire::decode_scoped,
};
use anyhow::{Result, anyhow, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::File;
use std::io::Read;

// Only a short-lived random ticket lives on disk. No subscription URL,
// downloaded document or suspended writer is needed during network I/O.
pub(crate) const DOWNLOAD: &str = "download.pending";
const STALE: &str = "状态已变化，本次更新已取消";

fn input(action: &str, source: impl Read) -> Result<Vec<u8>> {
    // The file is a JSON string with escaped newlines and quotes.
    let limit = if matches!(action, "add" | "rule-file") {
        2 * MAX_INPUT + 4096
    } else {
        MAX_INPUT
    };
    let mut bytes = Vec::new();
    ensure!(
        source
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .is_ok()
            && bytes.len() <= limit,
        "输入过大，最大 2 MiB"
    );
    Ok(bytes)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Choice {
    group: String,
    name: Option<String>,
    revision: Option<String>,
}

impl Controller {
    pub fn run(&mut self, action: &str, source: impl Read) -> Result<Value> {
        // Slow probes, logs and foreground samples must never delay a stop.
        if matches!(action, "checks" | "delay" | "group-delay" | "log-tail") {
            self.opts = Preferences::load(&self.store)?;
            return match action {
                "checks" => self.checks(),
                "log-tail" => self.log_tail(),
                _ => self.test_delay(
                    &String::from_utf8_lossy(&input(action, source)?),
                    action == "group-delay",
                ),
            };
        }
        let mut command = Some(self.store.lock(CONTROL_LOCK)?);
        if action == "status" {
            return self.refresh();
        }
        // Even A -> B -> A means the original result is stale. Retire it
        // before any mutation, not just when the active profile ID differs.
        if matches!(action, "stop" | "pause" | "uninstall") {
            // A damaged marker must never prevent network teardown.
            let _ = self.store.remove(DOWNLOAD);
        } else if matches!(
            action,
            "start"
                | "boot"
                | "restart"
                | "resume"
                | "restore"
                | "reload"
                | "sample"
                | "rollback"
                | "add"
                | "sync"
                | "activate"
                | "remove"
                | "import"
                | "fetch"
                | "edit"
                | "override"
                | "rule-file"
                | "access"
                | "preferences"
                | "restore-settings"
                | "mode"
                | "choose"
                | "unfix"
        ) {
            self.store.remove(DOWNLOAD)?;
        }
        let result = self.dispatch(action, source, &mut command);
        if command.is_some() {
            self.record_event(action, result.is_ok());
        }
        if let Err(e) = &result
            && action == "boot"
            && self.store.exists(ACTIVE)
            && let Ok(writer) = self.writer()
        {
            writer.fault(&format!("开机启动失败，{e}"));
        }
        result
    }

    pub(crate) fn download(
        &self,
        command: &mut Option<File>,
        link: &str,
        agent: &str,
        via: bool,
    ) -> Result<(Vec<u8>, Option<config::DataPlan>)> {
        let owner = self.pid();
        if via && owner.is_none() {
            bail!("请先启动服务再经当前配置更新");
        }
        let ticket = crate::store::random_hex(16)?;
        self.store.save(DOWNLOAD, ticket.as_bytes())?;
        drop(command.take());
        let result = match (via, owner) {
            (true, Some(pid)) => crate::subscription::via_current(self, pid, link, agent),
            _ => crate::subscription::fetch(link, agent),
        };
        // Re-open the lock by name. Uninstall can remove the data directory
        // entirely; a late reader may never recreate it or touch a new install.
        *command = Some(self.store.lock(CONTROL_LOCK).map_err(|_| anyhow!(STALE))?);
        if self.store.optional(DOWNLOAD)?.as_deref() != Some(ticket.as_bytes()) {
            // A newer operation (possibly a fresh installation) owns this
            // directory. Don't even append an event to its history.
            drop(command.take());
            bail!(STALE);
        }
        self.store.remove(DOWNLOAD)?;
        ensure!(self.pid() == owner, STALE);
        let (bytes, header) = result?;
        Ok((bytes, config::read_quota(&header)))
    }

    fn dispatch(
        &mut self,
        action: &str,
        source: impl Read,
        command: &mut Option<File>,
    ) -> Result<Value> {
        if let Err(e) = self.load_state()
            && !matches!(action, "stop" | "uninstall")
        {
            return Err(e);
        }
        match action {
            "apps" => return network::list_apps(&network::system_run),
            "wifi-list" => {
                return Ok(json!({"names":network::read_access(&self.store)?.wifi_pause}));
            }
            "wifi-current" => {
                return Ok(json!({"name":Self::current_wifi(&network::system_run).ok().flatten()}));
            }
            "groups" => return self.groups(),
            "connections" => return self.connections(),
            "history" => return Ok(self.history()),
            "clear-history" => return self.clear_history(),
            "inspect" => return self.inspect(),
            "boot" => {
                if !self.boot()? {
                    return Ok(json!({"enabled":false}));
                }
            }
            "start" => {
                self.start_service(Start::Manual)?;
                self.store.remove("first-start")?;
            }
            "restart" | "resume" | "restore" => {
                ensure!(self.pid().is_some(), OFFLINE);
                if action == "restart" {
                    self.restart_stop()?;
                }
                if action == "restore" {
                    self.writer()?.cleanup(true)?;
                }
                self.start_service(Start::Manual)?;
            }
            "reload" => self.reload_service()?,
            "flush-dns" => {
                ensure!(
                    matches!(network::read_session(&self.store),Ok(Some(s)) if s.ready&&!s.target.dns.is_empty()),
                    "请先启用并运行设备 DNS"
                );
                self.call("POST", "/cache/dns/flush", None)?;
            }
            "pause" => self.pause_service(b"1")?,
            "stop" | "uninstall" => {
                self.stop_service()?;
                if action == "uninstall" {
                    std::fs::remove_dir_all(&self.store.root)?;
                    return Ok(json!({"removed":true}));
                }
            }
            "sample" | "rollback" => config::command(self, action, b"")?,
            "probe" => self.probe()?,
            "add" | "sync" | "activate" | "remove" | "import" | "fetch" | "edit" | "override"
            | "rule-file" => {
                config::command_with(
                    self,
                    action,
                    &input(action, source)?,
                    &mut |link, agent, via| self.download(command, link, agent, via),
                )?;
            }
            "backup" => return self.backup(&crate::store::Store::new("/sdcard/Download")),
            "restore-settings" => {
                let skipped = self.restore_settings(&input(action, source)?)?;
                self.store.remove("first-start")?;
                let mut status = self.status();
                status["skippedProfiles"] = json!(skipped);
                return Ok(status);
            }
            "access" => self.store_access(&input(action, source)?)?,
            "preferences" => self.change_preferences(&input(action, source)?)?,
            "disconnect" => return self.close_flows(&input(action, source)?),
            "rules" => return config::rule_page(&self.store, &input(action, source)?),
            "mode" => self.change_mode(&String::from_utf8_lossy(&input(action, source)?))?,
            "unfix" => self.unfix(&String::from_utf8_lossy(&input(action, source)?))?,
            "choose" => {
                let choice: Choice = decode_scoped(
                    &input(action, source)?,
                    &["group", "name", "revision"],
                    |_, v| v.is_string(),
                    |parent, key| parent.is_empty() && matches!(key, "group" | "name" | "revision"),
                )
                .map_err(|_| anyhow!("请选择节点"))?;
                if let Some(revision) = choice.revision {
                    let name = choice.name.ok_or_else(|| anyhow!("请选择节点"))?;
                    self.plan_choice(&choice.group, &name, &revision)?;
                } else {
                    self.select(&choice.group, &choice.name.unwrap_or_default())?;
                }
            }
            _ => bail!("未知操作"),
        }
        Ok(self.status())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn bounded_stream_and_add_envelope() {
        for (action, max) in [("import", MAX_INPUT), ("add", 2 * MAX_INPUT + 4096)] {
            assert_eq!(
                input(action, std::io::repeat(0).take(max as u64))
                    .unwrap()
                    .len(),
                max
            );
            assert_eq!(
                input(action, std::io::repeat(0)).unwrap_err().to_string(),
                "输入过大，最大 2 MiB"
            );
        }
    }

    #[test]
    fn errors_are_redacted_and_broken_settings_cannot_block_uninstall() -> Result<()> {
        let tmp = TestDir::new();
        let s = &crate::store::Store::new(tmp.store.path("test-state"));
        s.init()?;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        for (command, expected) in [
            ("start", "请先添加配置"),
            ("unknown", "未知操作"),
            ("choose", "请选择节点"),
        ] {
            assert_eq!(
                ctl.run(command, b"do-not-log".as_slice())
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
        let history = ctl.run("history", std::io::empty())?;
        assert_eq!(history["events"].as_array().unwrap().len(), 2);
        assert!(!history.to_string().contains("do-not-log"));
        s.save("settings.json", b"{")?;
        assert!(ctl.run("status", std::io::empty()).is_err());
        assert_eq!(
            ctl.run("uninstall", std::io::empty())?,
            json!({"removed":true})
        );
        assert!(!s.root.exists());
        Ok(())
    }
}
