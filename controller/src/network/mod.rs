//! Application identity, reversible forwarding policy, and independent egress
//! protection. The lifecycle coordinator owns network.lock. It may read
//! snapshots without taking the lock, but must re-read before any mutation.

mod access;
mod batch;
mod filters;
mod inspect;
mod journal;
mod policy;
mod protection;
mod runner;
#[cfg(test)]
mod tests;

pub use access::{
    ACCESS_FILE, AccessPlan, ERR_IDENTITY, Identity, IdentityChanged, Target, list_apps,
    parse_access, read_access,
};
pub use filters::{Bypass, domain_name};
pub use inspect::{Hits, counters, verify_policy};
pub use journal::{
    CAPTURE_FILE, Session, attach, boot_id, detach, detach_current, new_session, read_session,
};
pub use policy::{preflight, replace_users};
pub use protection::{
    NEXT_PROTECTION, PROTECTION_FILE, commit_protection, describe_protection, has_protection,
    inspect_protection, prepare_protection, prune_protection, purge_stale_protection,
    release_guard, release_protection,
};
pub use runner::{NetRun, RunError, system_run};

fn is_false(value: &bool) -> bool {
    !value
}
