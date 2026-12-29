//! Intent, authorization and attempt history have different lifetimes.
//! All decisions take an explicit timestamp. Backoff runs outside all locks.
use crate::{
    Controller,
    store::{Store, random_hex},
    wire::decode_checked,
};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const LEASE: &str = "recovering.json";
pub const BUDGET: &str = "recoveries.json";
pub const ENABLED: &str = "enabled";
pub const PAUSED: &str = "paused";
pub const WIFI_PAUSE: &[u8] = b"wifi";
pub const INTERRUPTED: &str = "interrupted";
pub const FAULT: &str = "fault";
pub const SUPERVISOR_LOCK: &str = "supervisor.lock";
pub const NETWORK_LOCK: &str = "network.lock";
pub const CONTROL_LOCK: &str = "control.lock";
pub const LOST: &str = "监督进程已退出，请重新启动代理。";
pub const CRASHED: &str = "核心意外退出，请检查端口和配置";
pub const EXHAUSTED: &str = "已暂停自动重启，请检查端口和配置后手动启动";

const BACKOFF: [u64; 3] = [1, 3, 10];
const DAMAGED: &str = "自动重启记录异常，请先手动停止";

#[derive(Default, Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Lease {
    #[serde(rename = "Boot")]
    pub(crate) boot: String,
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Until")]
    until: i64,
}

impl Lease {
    pub fn new(now: i64) -> Result<Self> {
        Ok(Self {
            boot: crate::network::boot_id()?,
            id: random_hex(16)?,
            until: now + 120,
        })
    }
    pub fn current(store: &Store, now: i64) -> Option<Self> {
        let bytes = store.read(LEASE).ok()?;
        let found: Self = decode_checked(&bytes, &["Boot", "ID", "Until"], |k, v| {
            if k == "Until" {
                v.is_i64()
            } else {
                v.is_string()
            }
        })
        .ok()?;
        (found.id.len() == 32 && now < found.until).then_some(found)
    }
    pub fn active(&self, store: &Store, now: i64) -> bool {
        Self::current(store, now).as_ref() == Some(self)
    }
}

pub fn recent(store: &Store, now: i64) -> Result<Vec<i64>> {
    let load = || -> Result<_> {
        let Some(bytes) = store.optional(BUDGET)? else {
            return Ok(Vec::new());
        };
        let log: Option<Vec<Option<i64>>> = serde_json::from_slice(&bytes)?;
        let times = log.unwrap_or_default();
        ensure!(times.len() <= BACKOFF.len(), DAMAGED);
        Ok(times
            .into_iter()
            .map(Option::unwrap_or_default)
            .filter(|at| *at > now - 300 && *at <= now)
            .collect())
    };
    load().map_err(|_| anyhow!(DAMAGED))
}

pub fn delay(store: &Store, now: i64) -> Option<Duration> {
    let attempts = recent(store, now).ok()?.len();
    BACKOFF.get(attempts).copied().map(Duration::from_secs)
}

/// Return the complete next durable log, never a fresh budget on read errors.
pub fn charge(store: &Store, now: i64) -> Result<Vec<i64>> {
    let mut log = recent(store, now)?;
    ensure!(log.len() < BACKOFF.len(), EXHAUSTED);
    log.push(now);
    Ok(log)
}

impl Controller {
    pub(crate) fn module_dir(&self) -> Option<&std::path::Path> {
        self.core.parent()?.parent()
    }

    pub fn module_disabled(&self) -> bool {
        self.module_dir()
            .is_some_and(|dir| dir.join("disable").exists() || dir.join("remove").exists())
    }
    pub fn restart_wanted(&self) -> bool {
        self.opts.auto_restart
            && self.store.exists(ENABLED)
            && !self.store.exists(PAUSED)
            && !self.store.exists(INTERRUPTED)
            && !self.module_disabled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn recovery_budget_and_cancellation() -> Result<()> {
        let tmp = TestDir::new();
        let s = &tmp.store;
        let now = 1000;
        s.save_json(BUDGET, &[now - 300, now - 299, now])?;
        assert_eq!(recent(s, now)?, [now - 299, now]);
        s.save_json(BUDGET, &[now, now + 1, now + 3600])?;
        assert_eq!(recent(s, now)?, [now]);
        assert_eq!(delay(s, now), Some(Duration::from_secs(3)));
        for bad in ["[] []", "{", "[1,2,3,4]"] {
            s.save(BUDGET, bad.as_bytes())?;
            assert!(recent(s, now).is_err());
            assert!(charge(s, now).is_err());
        }
        let old = Lease::new(now)?;
        let next = Lease::new(now)?;
        assert_ne!(old.id, next.id);
        s.save_json(LEASE, &next)?;
        assert!(!old.active(s, now));
        assert_eq!(Lease::current(s, now).as_ref(), Some(&next));
        s.remove(LEASE)?;
        assert!(!next.active(s, now) && !s.exists(LEASE));
        s.save_json(LEASE, &old)?;
        assert!(old.active(s, now + 119));
        assert!(Lease::current(s, now + 120).is_none());
        Ok(())
    }

    #[test]
    fn backoff_consumes_successes_and_failures() -> Result<()> {
        let tmp = TestDir::new();
        let s = &tmp.store;
        let mut now = 2000;
        for seconds in [1, 3, 10] {
            assert_eq!(delay(s, now), Some(Duration::from_secs(seconds)));
            now += seconds as i64;
            s.save_json(BUDGET, &charge(s, now)?)?;
        }
        assert!(delay(s, now).is_none());
        assert_eq!(charge(s, now).unwrap_err().to_string(), EXHAUSTED);
        assert_eq!(delay(s, 2301), Some(Duration::from_secs(10)));
        assert_eq!(delay(s, 2314), Some(Duration::from_secs(1)));
        Ok(())
    }
}
