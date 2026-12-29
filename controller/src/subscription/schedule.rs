//! The supervisor owns this thread. Stop and pause invalidate the normal download ticket.
use crate::{
    Controller,
    cli::DOWNLOAD,
    config, now,
    recovery::{CONTROL_LOCK, ENABLED, PAUSED},
};
use anyhow::Result;
use serde_json::json;
use std::{thread, time::Duration};

impl Controller {
    pub(crate) fn schedule_updates(&self) {
        let mut ctl = Controller::new(self.store.clone(), self.exe.clone());
        thread::spawn(move || {
            loop {
                let _ = ctl.sync_due();
                thread::sleep(Duration::from_secs(3600));
            }
        });
    }

    fn sync_due(&mut self) -> Result<()> {
        // Startup releases the command lock after publishing the running state.
        let mut command = Some(self.store.lock(CONTROL_LOCK)?);
        if !self.store.exists(ENABLED) || self.store.exists(PAUSED) || self.store.exists(DOWNLOAD) {
            return Ok(());
        }
        self.load_state()?;
        for id in config::due_subscriptions(&self.store, now())? {
            let request = serde_json::to_vec(&json!({"id":id}))?;
            let result = config::command_with(self, "sync", &request, &mut |link, agent, via| {
                self.download(&mut command, link, agent, via)
            });
            if command.is_none() {
                break;
            }
            self.record_event("sync", result.is_ok());
        }
        Ok(())
    }
}
