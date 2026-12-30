//! Capture is a boot-scoped write-ahead journal. Count is the number of
//! potentially applied operations and is deliberately advanced before each
//! command. Every inverse is reconstructed from validated local fields.

use std::fs;

use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::store::{Store, random_hex};
use crate::wire::decode_scoped;

use super::batch::{finish_batch, operations};
use super::filters::FILTER_FIELDS;
use super::policy::valid_id;
use super::{NetRun, Target, is_false};

pub const CAPTURE_FILE: &str = "capture.json";
const DAMAGED: &str = "转发记录损坏，请重启并检查模块";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Session {
    pub target: Target,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offload: Option<[String; 2]>,
    #[serde(skip_serializing_if = "is_false")]
    pub batch: bool,
    #[serde(rename = "ID")]
    pub id: String,
    pub boot: String,
    pub count: usize,
    pub ready: bool,
}

pub(super) fn valid_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b,b'0'..=b'9'|b'a'..=b'f'),
        })
}

pub fn boot_id() -> Result<String> {
    let text = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    ensure!(valid_boot(text.trim()), "无法读取系统启动标识");
    Ok(text.trim().to_owned())
}

pub fn new_session(target: Target) -> Result<Session> {
    Ok(Session {
        target,
        batch: true,
        boot: boot_id()?,
        id: random_hex(4)?,
        ..Session::default()
    })
}

pub(super) const IDENTITY: &[&str] = &["package", "uid"];

/// Record numbers were originally signed machine integers. Validate their
/// range and the identity order on the final snapshot, after duplicate keys.
pub(super) fn journal_field(key: &str, v: &Value) -> bool {
    match key {
        "Boot" | "ID" | "package" | "dns" => v.is_string(),
        "Count" | "uid" | "proxyPort" | "resolverPort" => v.is_i64(),
        "Ready" | "Batch" | "ipv6" | "rejectIpv6" => v.is_boolean(),
        "Target" | "filter" | "tether" => v.is_object(),
        "users" | "missing" | "interfaces" | "local" | "Offload" => v.is_array(),
        "Apps" | "apps" => v
            .as_array()
            .is_some_and(|apps| apps.iter().all(|a| a.is_object() || a.is_null())),
        _ => super::filters::filter_field(key, v),
    }
}

pub fn read_session(store: &Store) -> Result<Option<Session>> {
    let Some(bytes) = store.optional(CAPTURE_FILE)? else {
        return Ok(None);
    };
    const FIELDS: &[&str] = &["Target", "Batch", "ID", "Boot", "Count", "Ready", "Offload"];
    const TARGET: &[&str] = &[
        "filter",
        "proxyPort",
        "resolverPort",
        "users",
        "apps",
        "missing",
        "tether",
        "ipv6",
        "rejectIpv6",
        "dns",
    ];
    let s: Session = decode_scoped(
        &bytes,
        &[
            FIELDS,
            TARGET,
            IDENTITY,
            FILTER_FIELDS,
            &["interfaces", "local"],
        ]
        .concat(),
        journal_field,
        |parent, key| match parent {
            "" => FIELDS.contains(&key),
            "Target" => TARGET.contains(&key),
            "tether" => matches!(key, "interfaces" | "local"),
            "filter" => FILTER_FIELDS.contains(&key),
            "apps" => IDENTITY.contains(&key),
            _ => false,
        },
    )
    .map_err(|_| anyhow!(DAMAGED))?;
    ensure!(valid_boot(&s.boot) && valid_id(&s.id), DAMAGED);
    let n = operations(&s.target, &s.id, s.batch).len();
    ensure!(n > 0 && s.count <= n && (!s.ready || s.count == n), DAMAGED);
    Ok(Some(s))
}

fn rollback(store: &Store, s: &mut Session, run: &NetRun<'_>, cause: anyhow::Error) -> Result<()> {
    match detach(store, s, run) {
        Ok(()) => Err(cause),
        Err(undo) => bail!("{cause}\n{undo}"),
    }
}

const OFFLOAD: [(&str, &str, &str, &str); 2] = [
    ("settings", "global", "tether_offload_disabled", "1"),
    (
        "device_config",
        "connectivity",
        "override_tether_enable_bpf_offload",
        "false",
    ),
];

fn disable_offload(store: &Store, s: &mut Session, run: &NetRun<'_>) -> Result<()> {
    let [hardware, bpf] = OFFLOAD
        .map(|(tool, scope, key, _)| run(tool, &["get", scope, key]).map(|v| v.trim().to_owned()));
    s.offload = Some([hardware?, bpf?]);
    store.save_json(CAPTURE_FILE, s)?;
    for (tool, scope, key, value) in OFFLOAD {
        run(tool, &["put", scope, key, value])?;
    }
    Ok(())
}

fn restore_offload(s: &Session, run: &NetRun<'_>) {
    let Some(values) = &s.offload else { return };
    for ((tool, scope, key, disabled), value) in OFFLOAD.into_iter().zip(values) {
        if !run(tool, &["get", scope, key]).is_ok_and(|v| v.trim() == disabled) {
            continue;
        }
        let _ = if value == "null" {
            run(tool, &["delete", scope, key])
        } else {
            run(tool, &["put", scope, key, value])
        };
    }
}

pub fn attach(store: &Store, s: &mut Session, run: &NetRun<'_>) -> Result<()> {
    let ops = operations(&s.target, &s.id, s.batch);
    ensure!(
        !ops.is_empty() && valid_boot(&s.boot) && !s.ready && s.count == 0,
        "接管参数无效"
    );
    if s.target.tether.is_some()
        && let Err(e) = disable_offload(store, s, run)
    {
        return rollback(store, s, run, e);
    }
    for (i, op) in ops.iter().enumerate() {
        s.count = i + 1;
        if let Err(error) = store.save_json(CAPTURE_FILE, s) {
            s.count = i;
            return rollback(store, s, run, error);
        }
        if let Err(error) = op.execute(run, false) {
            // A certain rejection must never delete an existing object. A
            // timeout, however, may already have changed kernel state.
            if !error.timed_out {
                s.count = i;
            }
            let cause = if op.args[0].starts_with("*filter") {
                anyhow!(
                    "IPv6 拒绝规则安装失败，请检查 ip6tables 的 filter 和 REJECT 支持，或更改 IPv6 模式"
                )
            } else {
                anyhow!("第 {} 步 {} 安装失败，检查内核与规则冲突", i + 1, op.tool)
            };
            return rollback(store, s, run, cause);
        }
    }
    // Only the coordinator can publish Ready, after listener, identity
    // and policy readback. Until then the disk journal remains pending.
    s.ready = true;
    Ok(())
}

pub(super) fn absent(output: &str) -> bool {
    [
        "Bad rule (does a matching rule exist in that chain?)",
        "No chain/target/match by that name",
        "RTNETLINK answers: No such process",
        "RTNETLINK answers: No such file or directory",
        "Couldn't load target `CFR_",
    ]
    .iter()
    .any(|known| output.contains(known))
}

pub fn detach(store: &Store, s: &mut Session, run: &NetRun<'_>) -> Result<()> {
    let ops = operations(&s.target, &s.id, s.batch);
    ensure!(
        !ops.is_empty() && valid_boot(&s.boot) && s.count <= ops.len(),
        DAMAGED
    );
    s.ready = false;
    // Lack of disk space cannot be allowed to block a teardown attempt.
    let _ = store.save_json(CAPTURE_FILE, s);
    while s.count > 0 {
        let op = &ops[s.count - 1];
        if let Err(error) = op.execute(run, true) {
            let removed = if s.batch && op.tool.ends_with("-restore") {
                finish_batch(op, run).is_ok()
            } else {
                absent(&error.output)
            };
            if !removed {
                let _ = store.save_json(CAPTURE_FILE, s);
                bail!("仍有本模块规则待清理，请重试结束接管");
            }
        }
        s.count -= 1;
        let _ = store.save_json(CAPTURE_FILE, s);
    }
    for &family in s.target.families() {
        let tool = if family == "-4" {
            "iptables"
        } else {
            "ip6tables"
        };
        let _ = run(
            "ip",
            &format!(
                "{family} rule del pref 14567 fwmark {} lookup {}",
                super::policy::MARK,
                super::policy::TABLE
            )
            .split_whitespace()
            .collect::<Vec<_>>(),
        );
        let _ = run(
            tool,
            &format!(
                "-w 2 -t mangle -D INPUT -i lo -m mark --mark {} -j MARK --set-xmark 0x0/0xf000000",
                super::policy::MARK
            )
            .split_whitespace()
            .collect::<Vec<_>>(),
        );
    }
    restore_offload(s, run);
    store.remove(CAPTURE_FILE)
}

/// Under the network lock, discard old-boot state without touching any
/// current kernel object. Only an actual detach can need listener rollback.
pub fn detach_current(store: &Store, run: &NetRun<'_>) -> Result<bool> {
    let Some(mut s) = read_session(store)? else {
        return Ok(false);
    };
    if s.boot != boot_id()? {
        restore_offload(&s, run);
        store.remove(CAPTURE_FILE)?;
        return Ok(false);
    }
    detach(store, &mut s, run)?;
    Ok(true)
}
