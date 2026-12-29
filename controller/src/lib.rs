//! Concord for Root's command, configuration and service controller.
pub const MAX_INPUT: usize = 2 << 20;
pub mod config;
pub mod core;
pub mod http;
pub mod network;
pub mod platform;
pub mod settings;
pub mod store;
pub mod subscription;
mod uri;
pub mod wire;

use settings::Preferences;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use store::Store;

pub const OFFLINE: &str = "核心未运行";
pub const ACTIVE: &str = "active.yaml";

/// One CLI invocation or service role. Never share mutable preferences
/// between processes. Reload the snapshot after acquiring the command lock.
pub struct Controller {
    pub store: Store,
    pub opts: Preferences,
    pub exe: PathBuf,
    pub core: PathBuf,
}

impl Controller {
    pub fn new(store: Store, exe: PathBuf) -> Self {
        let core = exe.with_file_name("concord");
        Self {
            store,
            opts: Preferences::defaults(),
            exe,
            core,
        }
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Bounded readiness and cleanup loops only. Steady state uses blocking events.
pub fn pause() {
    std::thread::sleep(Duration::from_millis(100));
}

mod cli;
pub mod process;
pub mod query;
pub mod recovery;
pub mod service;
pub mod watch;
