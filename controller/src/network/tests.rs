use super::*;

mod batch;
mod identity;
mod journal;
mod rules;

const SERVER: &str = "device";

pub(super) fn single() -> Target {
    Target {
        apps: vec![Identity {
            package: "test.concord.one".into(),
            uid: 10100,
        }],
        dns: SERVER.into(),
        ..Target::default()
    }
}
