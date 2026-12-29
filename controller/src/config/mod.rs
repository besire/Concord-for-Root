//! Parse user data, plan policy groups and maintain the versioned library.
mod legacy;
mod library;
mod links;
mod metadata;
mod profile;
mod rules;
#[cfg(test)]
mod tests;
mod yaml;

pub use library::{
    Runtime, command, configured_mode, default_target, describe_profiles, migrate_before_use,
    primary_group, recover_library, rule_page, with_mode,
};
pub(crate) use library::{active_id, command_with, due_subscriptions, mode_of, saved_choices};
pub use metadata::{DataPlan, read_quota};
pub(crate) use profile::layout;
pub use profile::{GroupSpec, Layout, common_rules, profile, read_layout, valid_name};
pub use yaml::{decode, encode};

/// Apply listener changes without losing tags on untouched YAML nodes.
pub(crate) fn rewrite(
    bytes: &[u8],
    edit: impl FnOnce(&mut serde_json::Value) -> anyhow::Result<()>,
) -> anyhow::Result<Vec<u8>> {
    let mut source =
        yaml::document(bytes, false).map_err(|_| anyhow::anyhow!("无法读取当前配置"))?;
    anyhow::ensure!(source.data.is_object(), "无法读取当前配置");
    edit(&mut source.data)?;
    source.encode()
}
