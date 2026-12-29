//! Queries can retire orphaned records only after proving that the writer
//! is gone. Deep kernel readback belongs to explicit inspect, never polling.
use super::*;
#[cfg(test)]
use crate::network::CAPTURE_FILE;
use crate::network::{Hits, IdentityChanged};
use serde_json::{Value, json};

const UNFINISHED: &str = "上次接管未完成，请重新应用已保存的范围。";
const GUARD_FAULT: &str = "protection.fault";

impl Controller {
    /// Called under control.lock. A guardian in mid-rollback needs no command
    /// lock. In particular Ready=false is not sufficient evidence of failure.
    pub fn refresh(&mut self) -> Result<Value> {
        if self.untouched_network() {
            self.load_state()?;
            return Ok(self.status());
        }
        let Some(lock) = self.store.try_lock(NETWORK_LOCK)? else {
            self.opts = Preferences::load(&self.store)?;
            return Ok(self.status());
        };
        self.load_state()?;
        let result = {
            let writer = self.writer_for(lock, &system_run);
            let _ = network::purge_stale_protection(&self.store);
            writer.recover_interrupted()
        };
        let mut out = self.status();
        if let Err(e) = result {
            out["networkFault"] = e.to_string().into();
        }
        Ok(out)
    }

    pub fn inspect(&self) -> Result<Value> {
        let hits = self.writer()?.inspect()?;
        let mut out = self.status();
        out["hits"] = json!(hits);
        Ok(out)
    }
}

impl Writer<'_> {
    fn recover_interrupted(&self) -> Result<()> {
        let Some(s) = network::read_session(self.store)? else {
            return Ok(());
        };
        // detach_current validates the boot before any kernel operation.
        // Keep the orphan fault even if only an old record can be retired.
        // Never wait for a generation while holding the network lock.
        let generation = self.store.try_lock(SUPERVISOR_LOCK)?;
        if !s.ready {
            if generation.is_none() && self.ctl.pid().is_none() {
                // The guardian still owns the generation. It may be between
                // the supervisor's first cleanup and its own final attempt.
                return Ok(());
            }
            let _ = self.store.save(INTERRUPTED, UNFINISHED.as_bytes());
            self.cleanup(true)
        } else if generation.is_some() {
            self.fault(LOST);
            self.cleanup(false)
        } else {
            Ok(())
        }
    }

    fn inspect(&self) -> Result<Hits> {
        let session =
            network::read_session(self.store)?.ok_or_else(|| anyhow!("没有正在接管的应用"))?;
        if let Err(e) = network::inspect_protection(self.store, &session, self.run) {
            if e.is::<IdentityChanged>() {
                return Err(self.interrupt(e));
            }
            let _ = self.store.save(GUARD_FAULT, b"1");
            return Err(e);
        }
        let _ = self.store.remove(GUARD_FAULT);
        if let Err(e) = self.verify(&session) {
            return Err(self.interrupt(e));
        }
        network::counters(&session, self.run)
    }

    fn interrupt(&self, error: anyhow::Error) -> anyhow::Error {
        let mut detail = "转发检查失败，已中断接管。请检查网络设置后重新应用。";
        let mut undo = self.cleanup(true);
        if error.is::<IdentityChanged>() {
            detail = "应用身份已变化，已中断接管。请检查应用名单后重新应用。";
            if let Err(e) = network::prune_protection(self.store, self.run) {
                let _ = self.store.save(GUARD_FAULT, b"1");
                undo = Err(match undo {
                    Ok(()) => e,
                    Err(previous) => anyhow!("{previous}\n{e}"),
                });
            }
        }
        let _ = self.store.save(INTERRUPTED, detail.as_bytes());
        match undo {
            Ok(()) => anyhow!("{error}，已结束接管"),
            Err(undo) => anyhow!("{error}\n{undo}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Identity, Session, Target};
    use crate::store::TestDir;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn app_identity_errors_survive_context() {
        let target = Target {
            apps: vec![Identity {
                package: "one.app".into(),
                uid: 10001,
            }],
            ..Target::default()
        };
        let error = target
            .check(&|_, _| Ok("package:one.app uid:10002\n".into()))
            .unwrap_err();
        assert_eq!(error.to_string(), network::ERR_IDENTITY);
        assert!(error.context("guard readback").is::<IdentityChanged>());
        assert!(!anyhow!(network::ERR_IDENTITY).is::<IdentityChanged>());
    }

    fn pending(count: usize) -> Result<Session> {
        let mut session = network::new_session(Target {
            apps: vec![Identity {
                package: "one.app".into(),
                uid: 10001,
            }],
            ..Default::default()
        })?;
        session.count = count;
        Ok(session)
    }

    #[test]
    fn first_status_leaves_only_the_command_lock() -> Result<()> {
        let dir = TestDir::new();
        let store = &dir.store;
        let mut ctl = Controller::new(store.clone(), store.path("bin/ctl"));
        assert_eq!(ctl.run("status", std::io::empty())?["enabled"], false);
        assert!(store.exists(CONTROL_LOCK));
        assert!(!store.exists(NETWORK_LOCK) && !store.exists(SUPERVISOR_LOCK));
        Ok(())
    }

    #[test]
    fn status_during_guardian_cleanup_is_observational() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        s.save_json(CAPTURE_FILE, &pending(1)?)?;
        s.save(ENABLED, b"1\n")?;
        let owner_store = s.clone();
        let (at_hook, entered) = mpsc::sync_channel(0);
        let (resume, released) = mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || -> Result<()> {
            let owner = Controller::new(owner_store.clone(), owner_store.path("bin/ctl"));
            let _generation = owner.store.lock(SUPERVISOR_LOCK)?;
            let run = |_: &str, args: &[&str]| {
                if args.contains(&"14567") || args.contains(&"--set-xmark") {
                    return Ok(String::new());
                }
                at_hook.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(4)).unwrap();
                Ok(String::new())
            };
            let writer = owner.writer_for(owner.store.lock(NETWORK_LOCK)?, &run);
            writer.cleanup_after_crash()
        });
        entered.recv_timeout(Duration::from_secs(3))?;
        let before = s.read(CAPTURE_FILE)?;
        for _ in 0..3 {
            let _command = s.lock(CONTROL_LOCK)?;
            let out = ctl.refresh()?;
            assert_eq!(out["enabled"], true);
            assert_eq!(out["running"], false);
            assert!(!s.exists(INTERRUPTED) && !s.exists(BUDGET) && !s.exists(LEASE));
            assert_eq!(s.read(CAPTURE_FILE)?, before);
        }
        resume.send(())?;
        worker.join().unwrap()?;
        assert!(!s.exists(CAPTURE_FILE) && !s.exists(INTERRUPTED));
        assert_eq!(s.read(ENABLED)?, b"1\n");
        Ok(())
    }

    #[test]
    fn stale_generation_is_rechecked_under_lock() -> Result<()> {
        let dir = TestDir::new();
        let s = &dir.store;
        let mut ctl = Controller::new(s.clone(), s.path("bin/ctl"));
        let _command = s.lock(CONTROL_LOCK)?;
        s.save_json(CAPTURE_FILE, &pending(0)?)?;
        let generation = s.lock(SUPERVISOR_LOCK)?;
        ctl.refresh()?;
        assert!(s.exists(CAPTURE_FILE) && !s.exists(INTERRUPTED));
        drop(generation);
        ctl.refresh()?;
        assert!(!s.exists(CAPTURE_FILE));
        assert_eq!(s.read(INTERRUPTED)?, UNFINISHED.as_bytes());
        Ok(())
    }
}
