//! Business transactions run under control.lock. A validation failure cannot
//! change active.yaml. A rejected live replacement must restore the old core
//! configuration before reporting failure.
use super::*;
use crate::{
    ACTIVE,
    config::{DataPlan, Runtime},
    now, subscription,
};
use anyhow::ensure;
use serde_json::json;

const CANDIDATE: &str = "candidate.yaml";

impl Runtime for Controller {
    fn store(&self) -> &Store {
        &self.store
    }
    fn preferences(&self) -> &Preferences {
        &self.opts
    }
    fn fetch_as(&self, link: &str, agent: &str) -> Result<(Vec<u8>, Option<DataPlan>)> {
        let (bytes, quota) = subscription::fetch(link, agent)?;
        Ok((bytes, config::read_quota(&quota)))
    }

    fn validate(&self, path: &str) -> Result<Vec<String>> {
        Controller::validate(self, path)
    }

    fn replace_checked(&self, new: &[u8], old: &[u8]) -> Result<()> {
        if old == new {
            return Ok(());
        }
        self.store.save(CANDIDATE, new)?;
        let result = self
            .validate(CANDIDATE)
            .and_then(|_| self.swap_candidate(new, old));
        let _ = self.store.remove(CANDIDATE);
        result
    }
}

impl Controller {
    fn swap_candidate(&self, new: &[u8], old: &[u8]) -> Result<()> {
        if self.untouched_network() {
            return self.store.rename(CANDIDATE, ACTIVE);
        }
        let owner = self.writer()?;
        let live = self.pid().is_some();
        let change = || {
            if live {
                self.reload(new)?;
                self.verify_mode(new)?;
                self.verify_engine()?;
            }
            self.store.rename(CANDIDATE, ACTIVE)
        };
        let result = change();
        if result.is_err() && live && self.reload(old).is_err() {
            drop(owner);
            let _ = self.restart_stop();
            bail!("旧配置已保留，热重载失败，核心已停止");
        }
        result
    }

    pub fn change_mode(&self, mode: &str) -> Result<()> {
        ensure!(matches!(mode, "direct" | "rule" | "global"), "无效出站模式");
        config::migrate_before_use(self)?;
        let old = self
            .store
            .read(ACTIVE)
            .map_err(|_| anyhow!("请先加载配置"))?;
        let next = config::with_mode(&self.store, &self.opts, &old, mode)?;
        let live = self.pid().is_some();
        // PATCH changes routing only. Entering or leaving direct mode also
        // replaces the device DNS resolvers through the normal hot reload.
        if live
            && (mode == "direct") != (config::configured_mode(&old) == "direct")
            && network::read_session(&self.store)?.is_some_and(|s| s.target.dns == "device")
        {
            return self.replace_checked(&next, &old);
        }
        let apply = |key: &str| self.call("PATCH", "/configs", Some(&json!({"mode":key})));
        if live {
            apply(mode)?;
        }
        let result = if live {
            self.verify_mode(&next).and_then(|()| self.sync_choice())
        } else {
            Ok(())
        }
        .and_then(|()| self.store.save(ACTIVE, &next));
        if result.is_err() && live {
            ensure!(
                apply(config::configured_mode(&old)).is_ok()
                    && self.verify_mode(&old).is_ok()
                    && self.sync_choice().is_ok(),
                "模式切换未确认，请刷新或重启"
            );
        }
        result
    }

    pub fn change_preferences(&mut self, data: &[u8]) -> Result<()> {
        let next = self.opts.proposal(data)?;
        if next.changes_listener(&self.opts) {
            ensure!(
                self.pid().is_none()
                    && !self.store.exists(network::CAPTURE_FILE)
                    && !network::has_protection(&self.store)
                    && Lease::current(&self.store, now()).is_none(),
                "请先停止服务，再修改端口或本机代理认证"
            );
            if next.private_proxy {
                ensure!(
                    network::read_access(&self.store).is_ok_and(|a| a.network == "apps"),
                    "请先切到应用代理，再启用本机代理认证"
                );
            }
        }
        if self.opts.ports != next.ports {
            next.check_ports()?;
        }
        // Dashboard-only changes must never reset the engine or DNS.
        if !self.store.exists(ACTIVE)
            || !next.changes_listener(&self.opts) && next.engine == self.opts.engine
        {
            {
                let writer = (!self.untouched_network())
                    .then(|| self.writer())
                    .transpose()?;
                self.store.save_json(settings::SETTINGS, &next)?;
                if !next.auto_restart
                    && let Some(writer) = writer
                {
                    writer.cancel();
                }
            }
            self.opts = next;
            return Ok(());
        }
        config::migrate_before_use(self)?;
        let old = self.store.read(ACTIVE)?;
        let before = std::mem::replace(&mut self.opts, next);
        let stage = || {
            let bytes =
                config::with_mode(&self.store, &self.opts, &old, config::configured_mode(&old))?;
            self.opts.stage(&self.store, &bytes)?;
            self.replace_checked(&bytes, &old)
        };
        if let Err(e) = stage() {
            self.opts = before;
            let _ = self.store.remove(settings::STAGED);
            return Err(e);
        }
        settings::recover(&self.store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn validate_and_commit_with_real_core() -> Result<()> {
        let tmp = TestDir::new();
        let mut ctl = Controller::new(tmp.store.clone(), tmp.store.path("ctl"));
        ctl.core = std::fs::canonicalize(
            std::env::var_os("CFR_TEST_CORE").unwrap_or_else(|| "../work/concord".into()),
        )?;
        config::command(&ctl, "sample", b"")?;
        let initial = ctl.store.read(ACTIVE)?;
        ctl.change_preferences(br#"{"disconnect":false}"#)?;
        assert_eq!(ctl.store.read(ACTIVE)?, initial);
        let invalid = br#"proxies: broken [no"#;
        assert!(ctl.replace_checked(invalid, &initial).is_err());
        assert!(!ctl.store.exists(CANDIDATE));
        assert_eq!(ctl.store.read(ACTIVE)?, initial);
        ctl.change_mode("direct")?;
        ctl.change_preferences(br#"{"engine":{"level":"info"}}"#)?;
        assert!(!ctl.store.exists(settings::STAGED));
        assert_eq!(config::configured_mode(&ctl.store.read(ACTIVE)?), "direct");
        assert_eq!(Preferences::load(&ctl.store)?, ctl.opts);
        Ok(())
    }
}
