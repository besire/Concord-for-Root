//! Only preferences, package lists and named local rules cross the backup boundary.
use super::{Library, PriorityRule};
use crate::{
    Controller,
    config::rules::effective,
    network, now,
    store::{Store, json_bytes},
};
use anyhow::{Result, anyhow};
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup<'a> {
    #[serde(borrow)]
    settings: &'a RawValue,
    #[serde(borrow)]
    access: &'a RawValue,
    profiles: Vec<ProfileRules>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRules {
    name: String,
    rules: Vec<PriorityRule>,
}

impl Controller {
    pub(crate) fn backup(&self, downloads: &Store) -> Result<Value> {
        let library = Library::load(&self.store)?;
        let profiles: Vec<_> = library
            .items
            .iter()
            .map(|item| json!({"name":item.name,"rules":item.custom()}))
            .collect();
        let data = json!({"settings":self.opts,"access":network::read_access(&self.store)?,"profiles":profiles});
        let name = format!("Concord-{}.json", now());
        downloads.init()?;
        downloads.save_json(&name, &data)?;
        Ok(json!({"path":downloads.path(&name)}))
    }

    pub(crate) fn restore_settings(&mut self, data: &[u8]) -> Result<Vec<String>> {
        let Backup {
            settings,
            access,
            mut profiles,
        } = serde_json::from_slice(data).map_err(|_| anyhow!("备份文件格式不正确"))?;
        let mut library = Library::load(&self.store)?;
        let mut active = None;
        // Consume each match once, including repeated default profile names.
        for item in &mut library.items {
            let Some(index) = profiles.iter().position(|p| p.name == item.name) else {
                continue;
            };
            let rules = profiles.remove(index).rules;
            if rules == item.custom() {
                continue;
            }
            let source = item.source(&self.store)?;
            effective(&source, &rules)?;
            if item.id == library.active {
                let mut next = item.clone();
                next.rules = Some(rules);
                active = Some((next, source));
            } else {
                item.rules = Some(rules);
            }
        }

        // Loopback cannot coexist with private proxy authentication. Disable
        // authentication before entering loopback, leave loopback before enabling it.
        let settings = settings.get().as_bytes();
        let access = access.get().as_bytes();
        let old_settings = json_bytes(&self.opts);
        let old_access = json_bytes(&network::read_access(&self.store)?);
        let private = self.opts.private_proxy;
        if private {
            self.change_preferences(settings)?;
            if let Err(e) = self.store_access(access) {
                self.change_preferences(&old_settings)?;
                return Err(e);
            }
        } else {
            self.store_access(access)?;
            if let Err(e) = self.change_preferences(settings) {
                self.store_access(&old_access)?;
                return Err(e);
            }
        }
        let result = if let Some((next, source)) = active {
            library.activate(self, next, &source)
        } else if !library.items.is_empty() {
            library.save(&self.store)
        } else {
            Ok(())
        };
        if let Err(e) = result {
            if private {
                self.store_access(&old_access)?;
                self.change_preferences(&old_settings)?;
            } else {
                self.change_preferences(&old_settings)?;
                self.store_access(&old_access)?;
            }
            return Err(e);
        }
        Ok(profiles.into_iter().map(|p| p.name).collect())
    }
}
