//! Transaction boundaries shared by CLI, supervisor and guardian.
//! Never wait on control.lock or a process exit while holding network.lock.
use crate::{
    Controller, config,
    core::CONTROL,
    network::{self, NetRun, system_run},
    pause,
    recovery::*,
    settings::{self, Preferences},
    store::Store,
};
use anyhow::{Result, anyhow, bail};
use std::fs::File;

#[derive(Clone, Copy)]
pub enum Start<'a> {
    Manual,
    Boot,
    Recovery(&'a Lease),
}

/// Proof of ownership for a network transition. Do not hand the descriptor
/// to the supervisor. Only its separate generation lock crosses exec.
pub struct Writer<'a> {
    ctl: &'a Controller,
    store: &'a Store,
    run: &'a NetRun<'a>,
    _lock: File,
}

impl Controller {
    pub fn load_state(&mut self) -> Result<()> {
        settings::recover(&self.store)?;
        self.opts = Preferences::load(&self.store)?;
        config::recover_library(&self.store, &self.opts)
    }

    /// Called under control.lock before a configuration-only operation.
    /// A new installation cannot have an independent writer until a start
    /// or boot creates its first generation. For old data or a lookup error
    /// take the full lock and recheck live state under it.
    fn untouched_network(&self) -> bool {
        [
            NETWORK_LOCK,
            SUPERVISOR_LOCK,
            CONTROL,
            LEASE,
            network::CAPTURE_FILE,
            network::PROTECTION_FILE,
            network::NEXT_PROTECTION,
        ]
        .iter()
        .all(|name| matches!(self.store.path(name).try_exists(), Ok(false)))
    }

    pub fn writer(&self) -> Result<Writer<'_>> {
        Ok(self.writer_for(self.store.lock(NETWORK_LOCK)?, &system_run))
    }

    fn writer_for<'a>(&'a self, lock: File, run: &'a NetRun<'a>) -> Writer<'a> {
        Writer {
            ctl: self,
            store: &self.store,
            run,
            _lock: lock,
        }
    }

    fn wait_stopped(&self, mode: Start<'_>) -> Result<()> {
        for _ in 0..65 {
            if let Some(_generation) = self.store.try_lock(SUPERVISOR_LOCK)? {
                let writer = self.writer()?;
                writer.cancel_manual(mode);
                writer.forget_process();
                return Ok(());
            }
            pause();
        }
        bail!("停止超时，保留运行数据")
    }

    fn halt_and_wait(&self, mode: Start<'_>) -> Result<()> {
        self.halt();
        self.wait_stopped(mode)
    }

    /// Restart or roll back a child. Keep committed protection in place.
    fn stop_process(&self, mode: Start<'_>) -> Result<()> {
        {
            let writer = self.writer()?;
            writer.cancel_manual(mode);
            writer.cleanup(false)?;
        }
        self.halt_and_wait(mode)
    }

    pub fn restart_stop(&self) -> Result<()> {
        self.stop_process(Start::Manual)
    }

    pub fn stop_service(&self) -> Result<()> {
        // control.lock serializes intent. Publish the stop before waiting
        // for an ongoing guardian cleanup, which must see the cancellation.
        self.store.remove(ENABLED)?;
        {
            let writer = self.writer()?;
            writer.cancel();
            writer.cleanup(false)?;
        }
        self.halt_and_wait(Start::Manual)?;
        let writer = self.writer()?;
        network::release_protection(&self.store, writer.run)?;
        for key in [BUDGET, FAULT, INTERRUPTED, PAUSED] {
            let _ = self.store.remove(key);
        }
        Ok(())
    }
}

impl Writer<'_> {
    pub fn fault(&self, message: &str) {
        let _ = self.store.save(FAULT, message.as_bytes());
    }

    fn cancel(&self) {
        let _ = self.store.remove(LEASE);
    }
    fn cancel_manual(&self, mode: Start<'_>) {
        if matches!(mode, Start::Manual) {
            self.cancel();
        }
    }

    pub fn forget_process(&self) {
        let _ = self.store.remove(CONTROL);
        let _ = self.store.remove("started");
    }

    pub fn cleanup(&self, revert: bool) -> Result<()> {
        if network::detach_current(self.store, self.run)? && revert && self.ctl.pid().is_some() {
            let base = self.store.read(crate::ACTIVE)?;
            self.ctl
                .apply_config(&base, true)
                .map_err(|_| anyhow!("已撤销转发，关闭额外监听失败，请重启核心"))?;
            // A reused UDP tuple would reply through the cancelled listener.
            self.ctl.close_tproxy_udp();
        }
        Ok(())
    }

    /// Independent of preferences, the profile library, and a responsive core.
    pub fn cleanup_after_crash(&self) -> Result<()> {
        let mut result = Ok(());
        for _ in 0..3 {
            result = self.cleanup(false);
            if result.is_ok() {
                break;
            }
            pause();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn stop_revokes_intent_without_waiting_for_rollback() -> Result<()> {
        let tmp = TestDir::new();
        let s = &tmp.store;
        s.save(ENABLED, b"1\n")?;
        s.save_json(LEASE, &Lease::new(crate::now())?)?;
        let writer = s.lock(NETWORK_LOCK)?;
        let ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        let task = std::thread::spawn(move || -> Result<()> {
            let _command = ctl.store.lock(CONTROL_LOCK)?;
            ctl.stop_service()
        });
        let start = std::time::Instant::now();
        while s.exists(ENABLED) && start.elapsed().as_secs() < 2 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!s.exists(ENABLED) && !task.is_finished());
        drop(writer);
        task.join().unwrap()?;
        assert!(!s.exists(LEASE));
        Ok(())
    }
    #[test]
    fn shared_ownership_and_stop_intent() -> Result<()> {
        let tmp = TestDir::new();
        let ctl = Controller::new(tmp.store.clone(), tmp.store.path("ctl"));
        let s = &ctl.store;
        let lease = Lease::new(1000)?;
        s.save(ENABLED, b"1\n")?;
        s.save_json(LEASE, &lease)?;
        s.save_json(BUDGET, &[1000])?;
        let guard = ctl.writer()?;
        assert!(s.try_lock(NETWORK_LOCK)?.is_none());
        drop(guard);
        ctl.stop_process(Start::Recovery(&lease))?;
        assert!(s.exists(ENABLED) && lease.active(s, 1001));
        ctl.stop_service()?;
        assert!(!s.exists(ENABLED) && !s.exists(LEASE) && !s.exists(BUDGET));
        Ok(())
    }
}
mod guardian;
mod inspect;
mod scope;
mod start;
mod transaction;
mod wifi;
