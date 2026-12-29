//! Independent guardian and bounded retry. On a pipe break the inherited
//! generation descriptor stays open through the last inverse operation. No
//! control lock or valid configuration is needed to get the network back.
use super::*;
use crate::{
    network::{CAPTURE_FILE, NEXT_PROTECTION},
    now,
    process::receive,
};
use std::time::Duration;

const INCOMPLETE: &str = "异常退出后仍有规则待清理，请点停止重试";
const FAILED: &str = "自动重启失败，请检查端口、配置和应用范围";

impl Controller {
    pub fn guard_supervisor(&mut self) -> Result<()> {
        let Some((generation, reason)) = receive(&self.store) else {
            return Ok(());
        };
        let lease = self.after_loss(reason, now())?;
        drop(generation);
        if let Some(lease) = lease {
            self.retry(&lease, now, std::thread::sleep, |ctl| {
                ctl.start_service(Start::Recovery(&lease))
            })?;
        }
        Ok(())
    }

    fn after_loss(&self, reason: u8, at: i64) -> Result<Option<Lease>> {
        let writer = self.writer()?;
        writer.forget_process();
        writer.fault(if reason == b'c' { CRASHED } else { LOST });
        if writer.cleanup_after_crash().is_err() {
            writer.fault(INCOMPLETE);
            return Ok(None);
        }
        let mut saved = Controller::new(self.store.clone(), self.exe.clone());
        saved.opts = Preferences::load(&self.store)?;
        if !saved.restart_wanted() {
            return Ok(None);
        }
        let lease = Lease::new(at)?;
        self.store.save_json(LEASE, &lease)?;
        Ok(Some(lease))
    }

    fn retry(
        &mut self,
        lease: &Lease,
        clock: impl Fn() -> i64,
        mut sleep: impl FnMut(Duration),
        mut start: impl FnMut(&Self) -> Result<()>,
    ) -> Result<()> {
        loop {
            if let Some(wait) = delay(&self.store, clock()) {
                sleep(wait);
            }
            if !lease.active(&self.store, clock()) {
                break;
            }
            let _command = self.store.lock(CONTROL_LOCK)?;
            if !self.try_once(lease, &clock, &mut start)? {
                break;
            }
        }
        Ok(())
    }

    fn try_once(
        &mut self,
        lease: &Lease,
        clock: impl Fn() -> i64,
        start: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<bool> {
        // Always recheck under both locks after the delay. A new generation
        // may have already created another lease while this one was waiting.
        {
            let lock = self.store.lock(NETWORK_LOCK)?;
            if !lease.active(&self.store, clock()) {
                return Ok(false);
            }
            let loaded = self.load_state().is_ok();
            let writer = self.writer_for(lock, &system_run);
            let at = clock();
            if !lease.active(&self.store, at) {
                return Ok(false);
            }
            if !loaded || !self.restart_wanted() || !self.vacant()? {
                writer.cancel();
                return Ok(false);
            }
            if charge(&self.store, at)
                .and_then(|log| self.store.save_json(BUDGET, &log))
                .is_err()
            {
                writer.cancel();
                writer.fault(EXHAUSTED);
                return Ok(false);
            }
        }
        let _ = self.store.remove(crate::cli::DOWNLOAD);
        let result = start(self);
        self.record_event("recover", result.is_ok());
        let writer = self.writer()?;
        if !lease.active(&self.store, clock()) {
            return Ok(false);
        }
        if result.is_ok() {
            writer.cancel();
            return Ok(false);
        }
        writer.fault(FAILED);
        if !self.restart_wanted() || !self.vacant()? {
            writer.cancel();
            return Ok(false);
        }
        // Intent and the original lease survived a clean rollback. Never
        // recreate them from a snapshot taken before the attempt.
        Ok(true)
    }

    fn vacant(&self) -> Result<bool> {
        Ok(!self.store.exists(CAPTURE_FILE)
            && !self.store.exists(NEXT_PROTECTION)
            && self.store.try_lock(SUPERVISOR_LOCK)?.is_some()
            && self.pid().is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{network::Target, store::TestDir};
    use std::cell::Cell;

    fn installation() -> Result<(TestDir, Controller, Lease)> {
        let dir = TestDir::new();
        let s = &dir.store;
        let ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        s.save(
            settings::SETTINGS,
            br#"{"autoRestart":true,"resume":false}"#,
        )?;
        s.save(ENABLED, b"saved")?;
        let lease = ctl.after_loss(b'c', now())?.unwrap();
        Ok((dir, ctl, lease))
    }

    #[test]
    fn retry_install_failure_then_success_with_same_authorization() -> Result<()> {
        let (dir, mut ctl, lease) = installation()?;
        let s = &dir.store;
        let original = s.read(LEASE)?;
        let plan = network::read_access(s)?;
        let start = now();
        let time = Cell::new(start);
        let count = Cell::new(0);
        ctl.retry(
            &lease,
            || time.get(),
            |wait| {
                for key in [CONTROL_LOCK, NETWORK_LOCK, SUPERVISOR_LOCK] {
                    assert!(s.try_lock(key).unwrap().is_some());
                }
                assert_eq!(s.read(ENABLED).unwrap(), b"saved");
                assert_eq!(s.read(LEASE).unwrap(), original);
                if count.get() == 0 {
                    assert_eq!(wait.as_secs(), 1);
                } else {
                    assert_eq!(count.get(), 1);
                    assert_eq!(wait.as_secs(), 3);
                    assert_eq!(recent(s, time.get()).unwrap(), [start + 1]);
                    assert_eq!(s.read(FAULT).unwrap(), FAILED.as_bytes());
                    assert!(!s.exists(CAPTURE_FILE) && !s.exists(NEXT_PROTECTION));
                }
                time.set(time.get() + wait.as_secs() as i64);
            },
            |ctl| {
                count.set(count.get() + 1);
                assert!(s.try_lock(CONTROL_LOCK)?.is_none());
                assert_eq!(recent(s, time.get())?.len(), count.get());
                ctl.activate_scope(
                    Start::Recovery(&lease),
                    &plan,
                    &Target::default(),
                    |_, _| {
                        if count.get() == 1 {
                            bail!("injected install failure");
                        }
                        Ok(())
                    },
                )
            },
        )?;
        let history = ctl.history();
        let events = history["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["ok"], false);
        assert_eq!(events[1]["ok"], true);
        assert_eq!(recent(s, time.get())?, [start + 1, start + 4]);
        assert_eq!(s.read(ENABLED)?, b"saved");
        assert!(!s.exists(LEASE) && !s.exists(FAULT));
        Ok(())
    }

    #[test]
    fn three_failed_installations_exhaust_one_budget() -> Result<()> {
        let (dir, mut ctl, lease) = installation()?;
        let s = &dir.store;
        let plan = network::read_access(s)?;
        let start = now();
        let time = Cell::new(start);
        ctl.retry(
            &lease,
            || time.get(),
            |wait| time.set(time.get() + wait.as_secs() as i64),
            |ctl| {
                ctl.activate_scope(
                    Start::Recovery(&lease),
                    &plan,
                    &Target::default(),
                    |_, _| bail!("reject"),
                )
            },
        )?;
        assert_eq!(recent(s, time.get())?, [start + 1, start + 4, start + 14]);
        assert!(!s.exists(LEASE));
        assert_eq!(s.read(FAULT)?, EXHAUSTED.as_bytes());
        assert_eq!(s.read(ENABLED)?, b"saved");
        let history = ctl.history();
        assert_eq!(history["events"].as_array().unwrap().len(), 3);
        Ok(())
    }

    #[test]
    fn current_worker_is_inert_on_cancel_expiry_or_replacement() -> Result<()> {
        let (dir, mut ctl, lease) = installation()?;
        let s = &dir.store;
        let next = Lease::new(now())?;
        s.save_json(LEASE, &next)?;
        let denied = |_: &Controller| panic!("ran without valid lease");
        assert!(!ctl.try_once(&lease, now, denied)?);
        assert!(next.active(s, now()));
        s.remove(LEASE)?;
        assert!(!ctl.try_once(&next, now, denied)?);
        assert!(!s.exists(LEASE));
        s.save_json(LEASE, &lease)?;
        assert!(!ctl.try_once(&lease, || now() + 120, denied)?);
        assert!(!s.exists(BUDGET));
        Ok(())
    }

    #[test]
    fn stop_disable_interruption_or_pending_cleanup_blocks_restart() -> Result<()> {
        for key in [
            ENABLED,
            "disable",
            "remove",
            PAUSED,
            INTERRUPTED,
            CAPTURE_FILE,
            NEXT_PROTECTION,
        ] {
            let (dir, mut ctl, lease) = installation()?;
            let s = &dir.store;
            s.save(crate::cli::DOWNLOAD, b"manual")?;
            ctl.retry(
                &lease,
                now,
                |_| {
                    if key == ENABLED {
                        s.remove(key).unwrap();
                    } else {
                        s.save(key, b"1").unwrap();
                    }
                },
                |_| panic!("ignored cancellation {key}"),
            )?;
            assert!(!s.exists(BUDGET) && !s.exists(LEASE));
            assert_eq!(s.read(crate::cli::DOWNLOAD)?, b"manual");
        }
        Ok(())
    }

    #[test]
    fn independent_cleanup_precedes_reading_preferences_and_stops_on_error() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        let _command = s.lock(CONTROL_LOCK)?;
        s.save(settings::SETTINGS, b"{")?;
        for key in ["started", crate::core::CONTROL] {
            s.save(key, b"1")?;
        }
        assert!(ctl.after_loss(0, now()).is_err());
        assert_eq!(s.read(FAULT)?, LOST.as_bytes());
        assert!(!s.exists("started") && !s.exists(crate::core::CONTROL));
        s.save(CAPTURE_FILE, b"broken")?;
        assert!(ctl.after_loss(b'c', now())?.is_none());
        assert_eq!(s.read(FAULT)?, INCOMPLETE.as_bytes());
        assert!(s.exists(CAPTURE_FILE) && !s.exists(LEASE));
        Ok(())
    }
}
