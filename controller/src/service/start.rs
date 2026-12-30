//! Start a process generation separately from installing forwarding. Only a
//! successful manual activation may publish a new enabled intent. A recovery
//! borrows the existing intent for the lifetime of one lease.
use super::scope::joined;
use super::*;
use crate::{
    ACTIVE,
    core::local,
    network::{ACCESS_FILE, AccessPlan, NEXT_PROTECTION, Target},
    now,
    process::spawn_supervisor,
};
use anyhow::ensure;
use std::net::TcpListener;
use std::process::Child;

// Only the invocation that spawned this generation can wait for it.
// Normally stop_process has already observed its exit. The generation
// lock can also close just before exit, or rollback may have failed and
// left a live process. Never block the command lock on either case.
fn reap_failed(mut child: Child) {
    if matches!(child.try_wait(), Ok(None)) {
        let _ = std::thread::Builder::new().spawn(move || child.wait());
    }
}

impl Controller {
    fn authorized(&self, mode: Start<'_>) -> Result<()> {
        ensure!(!self.module_disabled(), "模块已停用或待卸载");
        if let Start::Recovery(lease) = mode {
            ensure!(
                lease.active(&self.store, now()) && self.restart_wanted(),
                "恢复请求已失效"
            );
        }
        Ok(())
    }

    fn launch(&self, mode: Start<'_>) -> Result<Option<Child>> {
        self.authorized(mode)?;
        ensure!(
            self.store.exists(ACTIVE),
            "请先导入节点，或加载直连测试配置"
        );
        if self.pid().is_some() {
            ensure!(self.group().is_ok(), "核心尚未就绪，请先停止再启动");
            return Ok(None);
        }
        self.wait_stopped(mode)?;
        self.writer()?.cleanup(false)?;
        let picks = config::saved_choices(&self.store)?;
        self.validate("startup.yaml")?;
        for port in [self.opts.ports.mixed, self.opts.ports.api] {
            let addr = local(port);
            TcpListener::bind(addr).map_err(|_| anyhow!("端口 {addr} 已被占用"))?;
        }
        {
            let _writer = self.writer()?;
            self.authorized(mode)?;
            let _ = self.store.remove(FAULT);
        }
        let mut child = spawn_supervisor(self)?;
        for _ in 0..100 {
            ensure!(child.try_wait()?.is_none(), "监督进程启动失败");
            if self.group().is_ok() {
                if let Err(e) = self
                    .verify_engine()
                    .and_then(|()| self.verify_choices(&picks))
                {
                    let _ = self.stop_process(mode);
                    reap_failed(child);
                    return Err(e);
                }
                return Ok(Some(child));
            }
            pause();
        }
        let _ = self.stop_process(mode);
        reap_failed(child);
        bail!("核心未就绪，请检查回环端口和 /proc 权限")
    }

    pub fn start_service(&self, mode: Start<'_>) -> Result<()> {
        ensure!(self.store.exists(ACTIVE), "请先添加配置");
        config::migrate_before_use(self)?;
        let plan = network::read_access(&self.store)?;
        ensure!(
            plan.network != "loopback" || !self.opts.private_proxy,
            "仅本机代理与私有认证冲突，请检查设置"
        );
        let mut target = self.resolve(&plan)?;
        let fresh = self.pid().is_none();
        let wifi = fresh && !target.is_empty() && matches!(plan.matched_wifi(), Ok(Some(_)));
        if wifi {
            target = Target::default();
        }
        let started = if fresh {
            let base = self.store.read(ACTIVE)?;
            let bytes = if target.is_empty() {
                base
            } else {
                self.overlay(&base, &target)?
            };
            self.store.save("startup.yaml", &bytes)?;
            let result = self.launch(mode);
            let _ = self.store.remove("startup.yaml");
            result?
        } else {
            self.launch(mode)?
        };
        self.activate_scope(mode, &plan, &target, |writer, next| {
            if started.is_some() && !next.is_empty() {
                // The new process already loaded the validated listeners.
                network::preflight(next, writer.run)?;
                if !next.dns.is_empty() {
                    self.sync_choice()?;
                }
                writer.attach(&mut network::new_session(next.clone())?)
            } else {
                writer.set_runtime(next)
            }
        })
        .inspect_err(|_| {
            if let Some(child) = started {
                reap_failed(child);
            }
        })?;
        if wifi {
            self.store.save(PAUSED, WIFI_PAUSE)?;
        }
        Ok(())
    }

    pub(super) fn activate_scope(
        &self,
        mode: Start<'_>,
        plan: &AccessPlan,
        target: &Target,
        apply: impl FnOnce(&Writer<'_>, &Target) -> Result<()>,
    ) -> Result<()> {
        let protect = plan.protect && !target.apps.is_empty();
        let mut staged = false;
        let writer = self.writer()?;
        let install = || {
            self.authorized(mode)?;
            staged = network::prepare_protection(&self.store, protect, target, writer.run)?;
            apply(&writer, target)?;
            if !self.store.exists(ACCESS_FILE) {
                self.store.save_json(ACCESS_FILE, plan)?;
            }
            self.authorized(mode)?;
            let _ = self.store.remove(PAUSED);
            if matches!(mode, Start::Manual) {
                self.store.save(ENABLED, b"1\n")?;
            }
            Ok(())
        };
        if let Err(err) = install() {
            if matches!(mode, Start::Manual) {
                let _ = self.store.remove(ENABLED);
            }
            drop(writer);
            // Waiting for a supervisor with network.lock held would deadlock
            // against the independent cleanup path.
            let mut error = joined(err, self.stop_process(mode));
            let writer = self.writer()?;
            if staged {
                error = joined(
                    error,
                    network::release_guard(&self.store, NEXT_PROTECTION, writer.run),
                );
            }
            writer.fault(&error.to_string());
            return Err(error);
        }
        let _ = self.store.remove(FAULT);
        let _ = self.store.remove(INTERRUPTED);
        let _ = self.store.remove("route-event.json");
        network::commit_protection(&self.store, protect, staged, writer.run)
    }

    pub fn boot(&self) -> Result<bool> {
        if self.pid().is_some() {
            return Ok(self.opts.resume && self.store.exists(ENABLED));
        }
        {
            let writer = self.writer()?;
            // A delayed boot retry must not supersede this boot's guardian.
            if self.opts.resume
                && self.restart_wanted()
                && let Some(lease) = Lease::current(&self.store, now())
                && lease.boot == network::boot_id()?
            {
                return Ok(true);
            }
            writer.cancel();
            let _ = self.store.remove(BUDGET);
            writer.cleanup(false)?;
        }
        if !self.opts.resume || !self.store.exists(ENABLED) {
            return Ok(false);
        }
        self.start_service(Start::Boot)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn failed_generation_reaps_without_waiting_on_a_live_process() -> Result<()> {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        // Keep the pipe writer outside Child so wait() cannot close it.
        let mut cmd = Command::new("/bin/cat");
        cmd.stdin(Stdio::piped()).stdout(Stdio::null());
        let mut child = crate::platform::spawn(&mut cmd)?;
        let input = child.stdin.take().unwrap();
        let path = std::path::PathBuf::from(format!("/proc/{}", child.id()));
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            reap_failed(child);
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(1))?;
        assert!(path.exists());
        drop(input);
        worker.join().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while path.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn boot_retry_leaves_ongoing_recovery_in_charge() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        ctl.opts.auto_restart = true;
        s.save(ENABLED, b"1\n")?;
        let at = now();
        let lease = Lease::new(at)?;
        s.save_json(LEASE, &lease)?;
        s.save_json(BUDGET, &[at])?;
        assert!(ctl.boot()?);
        assert!(lease.active(s, at));
        assert_eq!(recent(s, at)?, [at]);
        Ok(())
    }

    #[test]
    fn boot_install_failure_keeps_enabled_for_retry() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        s.save(ENABLED, b"original")?;
        let plan = network::read_access(s)?;
        let target = Target::default();
        let failure = ctl.activate_scope(Start::Boot, &plan, &target, |_, _| bail!("rules"));
        assert_eq!(failure.unwrap_err().to_string(), "rules");
        assert_eq!(s.read(ENABLED)?, b"original");
        ctl.activate_scope(Start::Boot, &plan, &target, |_, _| Ok(()))?;
        assert_eq!(s.read(ENABLED)?, b"original");
        assert!(!s.exists(FAULT));
        Ok(())
    }

    #[test]
    fn recovery_install_does_not_rewrite_intent() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        ctl.opts.auto_restart = true;
        let plan = network::read_access(s)?;
        let target = Target::default();
        let lease = Lease::new(now())?;
        let mode = Start::Recovery(&lease);
        s.save_json(LEASE, &lease)?;
        s.save(ENABLED, b"original")?;
        {
            let fail = "rules";
            let failure = ctl.activate_scope(mode, &plan, &target, |_, _| bail!("{fail}"));
            assert_eq!(failure.unwrap_err().to_string(), fail);
            assert_eq!(s.read(ENABLED)?, b"original");
            assert!(lease.active(s, now()));
            assert!(!s.exists(ACCESS_FILE));
        }
        ctl.activate_scope(mode, &plan, &target, |_, _| Ok(()))?;
        assert_eq!(s.read(ENABLED)?, b"original");
        assert!(s.exists(ACCESS_FILE));
        assert!(!s.exists(FAULT));
        ctl.stop_service()?;
        assert!(
            ctl.activate_scope(Start::Manual, &plan, &target, |_, _| bail!("rules"))
                .is_err()
        );
        assert!(!s.exists(ENABLED) && !s.exists(LEASE));
        Ok(())
    }
    #[test]
    fn reject_damaged_protection_before_install_preserves_intent() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        ctl.opts.auto_restart = true;
        let plan = network::read_access(s)?;
        let lease = Lease::new(now())?;
        s.save_json(LEASE, &lease)?;
        s.save(ENABLED, b"original")?;
        s.save(network::PROTECTION_FILE, b"broken")?;
        let result = ctl.activate_scope(
            Start::Recovery(&lease),
            &plan,
            &Target::default(),
            |_, _| panic!("installed despite damaged protection"),
        );
        assert!(result.unwrap_err().to_string().contains("异常阻断记录损坏"));
        assert_eq!(s.read(ENABLED)?, b"original");
        assert_eq!(s.read(network::PROTECTION_FILE)?, b"broken");
        assert!(lease.active(s, now()));
        Ok(())
    }
    #[test]
    fn never_recreate_intent_or_erase_replaced_lease() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        ctl.opts.auto_restart = true;
        let plan = network::read_access(s)?;
        let lease = Lease::new(now())?;
        let next = Lease::new(now())?;
        s.save_json(LEASE, &lease)?;
        s.save(ENABLED, b"1\n")?;
        let result = ctl.activate_scope(
            Start::Recovery(&lease),
            &plan,
            &Target::default(),
            |_, _| {
                s.remove(ENABLED)?;
                s.save_json(LEASE, &next)
            },
        );
        assert!(result.is_err());
        assert!(!s.exists(ENABLED));
        assert!(next.active(s, now()));
        Ok(())
    }
}
