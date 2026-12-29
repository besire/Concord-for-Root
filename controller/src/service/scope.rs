//! Prepare the new protection first, then change forwarding, publish the
//! selected packages and finally retire old protection. All changes run under
//! the writer guard, including inverse operations for a partial hot edit.
use super::*;
use crate::network::{ACCESS_FILE, AccessPlan, CAPTURE_FILE, NEXT_PROTECTION, Session, Target};
use crate::{ACTIVE, now};
use anyhow::ensure;

const TRANSPARENT: &str = "transparent.yaml";

pub(super) fn joined(error: anyhow::Error, undo: Result<()>) -> anyhow::Error {
    match undo {
        Ok(()) => error,
        Err(next) => anyhow!("{error}\n{next}"),
    }
}

impl Writer<'_> {
    pub(super) fn verify(&self, s: &Session) -> Result<()> {
        ensure!(s.ready, "转发尚未就绪");
        network::verify_policy(s, self.run)?;
        self.ctl.ready(&s.target)
    }

    fn change_users(&self, s: &mut Session, next: Target) -> Result<()> {
        network::replace_users(&s.id, &next, self.run)?;
        s.target = next;
        s.target.check(self.run)?;
        network::verify_policy(s, self.run)?;
        self.ctl.ready(&s.target)?;
        s.ready = true;
        self.store.save_json(CAPTURE_FILE, s)
    }

    pub(super) fn update_users(&self, s: &mut Session, next: &Target) -> Result<()> {
        let previous = s.target.clone();
        s.ready = false;
        self.store.save_json(CAPTURE_FILE, s)?;
        if let Err(error) = self.change_users(s, next.clone()) {
            if let Err(undo) = self.change_users(s, previous) {
                return Err(joined(
                    anyhow!("{error}\n{undo}"),
                    network::detach(self.store, s, self.run),
                ));
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn attach(&self, s: &mut Session) -> Result<()> {
        self.ctl.ready(&s.target)?;
        self.store.save_json(CAPTURE_FILE, s)?;
        // attach already rolls back the known prefix on failure.
        network::attach(self.store, s, self.run)?;
        if let Err(error) = s
            .target
            .check(self.run)
            .and_then(|()| self.verify(s))
            .and_then(|()| self.store.save_json(CAPTURE_FILE, s))
        {
            return Err(joined(error, network::detach(self.store, s, self.run)));
        }
        Ok(())
    }

    fn install(&self, target: &Target) -> Result<()> {
        network::preflight(target, self.run)?;
        let mut session = network::new_session(target.clone())?;
        let base = self.store.read(ACTIVE)?;
        let next = self.ctl.overlay(&base, target)?;
        self.store.save(TRANSPARENT, &next)?;
        let mut install = || {
            self.ctl.validate(TRANSPARENT)?;
            if let Err(error) = self
                .ctl
                .apply_config(&next, true)
                .and_then(|()| self.attach(&mut session))
            {
                if !self.store.exists(CAPTURE_FILE) && self.ctl.apply_config(&base, true).is_err() {
                    bail!("{error}，回环配置恢复失败，请重启核心");
                }
                return Err(error);
            }
            Ok(())
        };
        let result = install();
        let _ = self.store.remove(TRANSPARENT);
        result
    }

    pub(super) fn set_runtime(&self, target: &Target) -> Result<()> {
        if target.is_empty() {
            return self.cleanup(true);
        }
        let mut current = network::read_session(self.store)?;
        if current
            .as_ref()
            .is_some_and(|s| !s.target.same_listeners(target))
        {
            self.cleanup(true)?;
            current = None;
        }
        ensure!(target.valid(), "接管范围无效");
        self.ctl.group()?;
        if let Some(mut s) = current {
            ensure!(s.ready, "上次接管尚未清理");
            if s.target.equal(target) {
                s.target.check(self.run)?;
                return self.verify(&s);
            }
            return self.update_users(&mut s, target);
        }
        self.install(target)
    }
}

impl Controller {
    pub(super) fn resolve(&self, plan: &AccessPlan) -> Result<Target> {
        let ports = self.opts.ports;
        plan.resolve(&system_run, ports.tproxy, ports.dns)
    }

    pub fn store_access(&self, bytes: &[u8]) -> Result<()> {
        let plan = network::parse_access(bytes)?;
        ensure!(
            plan.network != "loopback" || !self.opts.private_proxy,
            "请先停止服务并关闭本机代理认证，再使用仅本机代理"
        );
        let next = self.resolve(&plan)?;
        if self.untouched_network() {
            return self.store.save_json(ACCESS_FILE, &plan);
        }
        let writer = self.writer()?;
        let store = &self.store;
        if self.pid().is_none() || store.exists(PAUSED) {
            ensure!(
                !network::has_protection(store) && Lease::current(store, now()).is_none(),
                "请先重新启动服务或停止并解除阻断，再修改代理范围"
            );
            return store.save_json(ACCESS_FILE, &plan);
        }
        let previous = network::read_session(store)?
            .map(|s| s.target)
            .unwrap_or_default();
        let protect = plan.protect && !next.apps.is_empty();
        let staged = network::prepare_protection(store, protect, &next, writer.run)?;
        let change = writer
            .set_runtime(&next)
            .and_then(|()| store.save_json(ACCESS_FILE, &plan));
        if let Err(error) = change {
            if let Err(undo) = writer.set_runtime(&previous) {
                drop(writer);
                let combined = joined(anyhow!("{error}\n{undo}"), self.restart_stop());
                bail!("{combined}\n旧范围恢复失败，已尝试停止服务");
            }
            if staged {
                return Err(joined(
                    error,
                    network::release_guard(store, NEXT_PROTECTION, writer.run),
                ));
            }
            return Err(error);
        }
        let _ = store.remove(PAUSED);
        let _ = store.remove(INTERRUPTED);
        let _ = store.remove("route-event.json");
        network::commit_protection(store, protect, staged, writer.run)
    }

    pub fn pause_service(&self, reason: &[u8]) -> Result<()> {
        ensure!(self.store.exists(CAPTURE_FILE), "当前没有应用接管");
        let owner = self.writer()?;
        ensure!(
            self.pid().is_some() && self.store.exists(CAPTURE_FILE),
            "当前没有应用接管"
        );
        owner.cleanup(true)?;
        self.store.save(PAUSED, reason)?;
        network::release_protection(&self.store, owner.run)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn blocked_edits_do_not_replace_scope() -> Result<()> {
        let dir = TestDir::new();
        let store = &dir.store;
        let mut ctl = Controller::new(store.clone(), store.path("bin/ctl"));
        let loopback=br#"{"network":"loopback","allow":[],"deny":[],"enabled":false,"mode":"exclude","dns":""}"#;
        ctl.store_access(loopback)?;
        let previous = store.read(ACCESS_FILE)?;
        store.save_json(LEASE, &Lease::new(now())?)?;
        assert!(ctl.store_access(loopback).is_err());
        store.remove(LEASE)?;
        store.save(NEXT_PROTECTION, b"{")?;
        assert!(ctl.store_access(loopback).is_err());
        store.remove(NEXT_PROTECTION)?;
        ctl.opts.private_proxy = true;
        assert!(ctl.store_access(loopback).is_err());
        assert_eq!(store.read(ACCESS_FILE)?, previous);
        Ok(())
    }
}
