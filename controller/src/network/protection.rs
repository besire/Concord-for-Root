//! Committed protection outlives a capture session. A new generation must
//! be verified in both families while the previous hooks are still present.
//! Only callers holding network.lock may advance or retire these journals.

use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

use crate::store::{Store, random_hex};
use crate::wire::decode_strict;

use super::access::{current_apps, valid_apps};
use super::journal::{IDENTITY, journal_field, valid_boot};
use super::policy::{local_networks, valid_id};
use super::{Identity, NetRun, Session, Target, boot_id, read_access};

pub const PROTECTION_FILE: &str = "protection.json";
pub const NEXT_PROTECTION: &str = "protection.next";
const FAULT: &str = "protection.fault";
const FIREWALL: [&str; 2] = ["iptables", "ip6tables"];
const DAMAGED: &str = "异常阻断记录损坏，请重启并检查模块";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "PascalCase")]
struct Protection {
    boot: String,
    #[serde(rename = "ID")]
    id: String,
    apps: Vec<Identity>,
    count: usize,
    ready: bool,
}

pub fn has_protection(store: &Store) -> bool {
    store.exists(PROTECTION_FILE) || store.exists(NEXT_PROTECTION)
}

fn load(store: &Store, path: &str) -> Result<Option<Protection>> {
    let Some(bytes) = store.optional(path)? else {
        return Ok(None);
    };
    const FIELDS: &[&str] = &["Boot", "ID", "Apps", "Count", "Ready"];
    // The protection journal is strict even inside each saved identity.
    let p: Protection = decode_strict(
        &bytes,
        &[FIELDS, IDENTITY].concat(),
        journal_field,
        |parent, name| match parent {
            "" => FIELDS.contains(&name),
            "Apps" => IDENTITY.contains(&name),
            _ => false,
        },
    )
    .map_err(|_| anyhow!(DAMAGED))?;
    ensure!(
        valid_id(&p.id)
            && valid_boot(&p.boot)
            && valid_apps(&p.apps)
            && p.count <= FIREWALL.len()
            && (!p.ready || p.count == FIREWALL.len()),
        DAMAGED
    );
    Ok(Some(p))
}

/// Only the coordinator can decide a stale journal is safe to retire.
/// Never issue any kernel command for a previous boot's generation.
fn current(store: &Store, path: &str) -> Result<Option<Protection>> {
    let Some(p) = load(store, path)? else {
        return Ok(None);
    };
    if p.boot != boot_id()? {
        store.remove(path)?;
        return Ok(None);
    }
    Ok(Some(p))
}

pub fn purge_stale_protection(store: &Store) -> Result<()> {
    let committed = current(store, PROTECTION_FILE);
    let pending = current(store, NEXT_PROTECTION);
    committed?;
    pending?;
    Ok(())
}

fn list_mangle(tool: &str, run: &NetRun<'_>) -> Result<String> {
    Ok(run(tool, &["-w", "2", "-t", "mangle", "-S"])?)
}

impl Protection {
    fn chains(&self) -> (String, String) {
        (format!("CFB_{}_U", self.id), format!("CFB_{}_B", self.id))
    }

    // A mark alone cannot show that a route still exists. Check the final
    // egress after policy routing and DNS redirection. Keep loopback and local destinations exempt.
    fn rules(&self, v6: bool) -> Vec<String> {
        let (users, block) = self.chains();
        let mut rows = vec![
            format!("-A POSTROUTING -j {users}"),
            format!("-A {users} -o lo -j RETURN"),
        ];
        for uid in super::access::ranges(&self.apps) {
            rows.push(format!("-A {users} -m owner --uid-owner {uid} -j {block}"));
        }
        for net in local_networks(v6) {
            rows.push(format!("-A {block} -d {net} -j RETURN"));
        }
        rows.push(format!("-A {block} -p tcp -j DROP"));
        rows.push(format!("-A {block} -p udp -j DROP"));
        rows
    }

    fn install(&self, v6: bool) -> String {
        let (users, block) = self.chains();
        let rows = self.rules(v6);
        format!(
            "*mangle\n-N {users}\n-N {block}\n{}\n-I {}\nCOMMIT\n",
            rows[1..].join("\n"),
            rows[0].trim_start_matches("-A ")
        )
    }

    fn matches(&self, dump: &str, v6: bool) -> bool {
        let (users, block) = self.chains();
        let mut first = String::new();
        let mut selected = Vec::new();
        let mut drops = Vec::new();
        for line in dump.lines() {
            let mut fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 3 || fields[0] != "-A" {
                continue;
            }
            match fields[1] {
                "POSTROUTING" if first.is_empty() => first = fields.join(" "),
                chain if chain == users => selected.push(fields.join(" ")),
                chain if chain == block => {
                    if v6 && fields.len() == 6 && fields[2] == "-d" {
                        fields[3] = match fields[3] {
                            "::" => "::/128",
                            "::1" => "::1/128",
                            "::ffff:0.0.0.0/96" => "::ffff:0:0/96",
                            other => other,
                        };
                    }
                    drops.push(fields.join(" "));
                }
                _ => {}
            }
        }
        std::iter::once(first)
            .chain(selected)
            .chain(drops)
            .eq(self.rules(v6))
    }

    fn verify(&self, run: &NetRun<'_>) -> Result<()> {
        for (i, tool) in FIREWALL.into_iter().enumerate() {
            ensure!(
                list_mangle(tool, run).is_ok_and(|table| self.matches(&table, i == 1)),
                "{tool} 异常阻断规则未通过读回检查"
            );
        }
        Ok(())
    }

    fn remove(&self, dump: &str) -> String {
        let (users, block) = self.chains();
        let hook = &self.rules(false)[0];
        let mut rows = Vec::new();
        let declarations = [format!("-N {users}"), format!("-N {block}")];
        let mut present = [false; 2];
        for line in dump.lines() {
            let entry = line.split_whitespace().collect::<Vec<_>>().join(" ");
            if entry == *hook {
                rows.push(format!("-D {}", hook.trim_start_matches("-A ")));
            }
            for (i, decl) in declarations.iter().enumerate() {
                present[i] |= entry == *decl;
            }
        }

        for (exists, chain) in present.into_iter().zip([users, block]) {
            if exists {
                rows.push(format!("-F {chain}"));
                rows.push(format!("-X {chain}"));
            }
        }
        if rows.is_empty() {
            return String::new();
        }
        format!("*mangle\n{}\nCOMMIT\n", rows.join("\n"))
    }

    fn release_family(&self, tool: &str, run: &NetRun<'_>) -> Result<()> {
        let undo = self.remove(&list_mangle(tool, run)?);
        if !undo.is_empty() {
            run(&format!("{tool}-restore"), &[&undo])?;
        }
        let after = list_mangle(tool, run)?;
        ensure!(!after.contains(&format!("CFB_{}_", self.id)), "仍有规则");
        Ok(())
    }

    fn stage(&mut self, store: &Store, run: &NetRun<'_>) -> Result<()> {
        for (i, tool) in FIREWALL.into_iter().enumerate() {
            self.count = i + 1;
            store.save_json(NEXT_PROTECTION, self)?;
            ensure!(
                run(&format!("{tool}-restore"), &[&self.install(i == 1)]).is_ok(),
                "{tool} 无法安装异常阻断，请检查内核支持"
            );
        }
        self.verify(run)?;
        self.ready = true;
        store.save_json(NEXT_PROTECTION, self)
    }
}

pub fn release_guard(store: &Store, path: &str, run: &NetRun<'_>) -> Result<()> {
    ensure!(matches!(path, PROTECTION_FILE | NEXT_PROTECTION), DAMAGED);
    let Some(p) = current(store, path)? else {
        return Ok(());
    };
    let mut errors = Vec::new();
    for &tool in &FIREWALL[..p.count] {
        if p.release_family(tool, run).is_err() {
            errors.push(format!("{tool} 异常阻断尚未解除，请点停止重试"));
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    store.remove(path)
}

pub fn release_protection(store: &Store, run: &NetRun<'_>) -> Result<()> {
    let mut errors = Vec::new();
    for name in [NEXT_PROTECTION, PROTECTION_FILE] {
        if let Err(e) = release_guard(store, name, run) {
            errors.push(e.to_string());
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    let _ = store.remove(FAULT);
    Ok(())
}

pub fn prepare_protection(store: &Store, on: bool, t: &Target, run: &NetRun<'_>) -> Result<bool> {
    let existing = current(store, PROTECTION_FILE)?;
    ensure!(
        matches!(current(store, NEXT_PROTECTION), Ok(None)),
        "上次阻断切换未完成，请先停止服务以清理规则"
    );
    if !on {
        return Ok(false);
    }
    t.check(run)?;
    ensure!(valid_apps(&t.apps), "白名单不完整，无法启用异常阻断");
    if existing.is_some_and(|p| p.ready && p.apps == t.apps && p.verify(run).is_ok()) {
        return Ok(false);
    }
    let mut p = Protection {
        boot: boot_id()?,
        id: random_hex(4)?,
        apps: t.apps.clone(),
        ..Protection::default()
    };
    let marker = format!("CFB_{}_", p.id);
    for tool in FIREWALL {
        ensure!(
            list_mangle(tool, run).is_ok_and(|table| !table.contains(&marker)),
            "异常阻断需要 IPv4 和 IPv6 的 mangle 支持，未更改应用范围"
        );
    }
    if let Err(error) = p.stage(store, run) {
        if let Err(undo) = release_guard(store, NEXT_PROTECTION, run) {
            bail!("{error}\n{undo}");
        }
        return Err(error);
    }
    Ok(true)
}

pub fn commit_protection(store: &Store, on: bool, staged: bool, run: &NetRun<'_>) -> Result<()> {
    if !on || staged {
        release_guard(store, PROTECTION_FILE, run)?;
        if staged {
            store.rename(NEXT_PROTECTION, PROTECTION_FILE)?;
        }
    }
    let _ = store.remove(FAULT);
    Ok(())
}

/// If Android recycled a UID, keep only the original identities that still
/// match. Do not transfer coverage to any newly installed package.
pub fn prune_protection(store: &Store, run: &NetRun<'_>) -> Result<()> {
    let Some(p) = current(store, PROTECTION_FILE)? else {
        return Ok(());
    };
    let keep = Target {
        apps: current_apps(&p.apps, run)?.cloned().collect(),
        ..Target::default()
    };
    let on = !keep.apps.is_empty();
    let staged = prepare_protection(store, on, &keep, run)?;
    commit_protection(store, on, staged, run)
}

pub fn inspect_protection(store: &Store, s: &Session, run: &NetRun<'_>) -> Result<()> {
    let plan = read_access(store)?;
    if !plan.protect {
        ensure!(
            !has_protection(store),
            "仍有异常阻断待清理，请停止服务后再试"
        );
        return Ok(());
    }
    // Reinstall a missing hook before detaching the live proxy. Never add
    // coverage outside the explicitly committed allow list.
    ensure!(
        plan.allow.len() == s.target.apps.len()
            && s.target
                .apps
                .iter()
                .all(|a| plan.allow.binary_search(&a.package).is_ok()),
        "白名单与运行范围不一致，请重新应用"
    );
    let staged = prepare_protection(store, true, &s.target, run)?;
    commit_protection(store, true, staged, run)
}

pub fn describe_protection(store: &Store, out: &mut Value) {
    let mut count = 0;
    let mut partial = store.exists(FAULT);
    for name in [PROTECTION_FILE, NEXT_PROTECTION] {
        match load(store, name) {
            Err(_) => partial = true,
            Ok(None) => {}
            Ok(Some(p)) => match boot_id() {
                Ok(boot) if boot == p.boot => {
                    count = count.max(p.apps.len());
                    partial |= name == NEXT_PROTECTION || !p.ready;
                }
                Ok(_) => {}
                Err(_) => partial = true,
            },
        }
    }
    if count == 0 && !partial {
        return;
    }
    let blocked = partial
        || out.get("capture").is_none()
        || out["running"] != true
        || !out["networkFault"].is_null();
    out["protection"] = json!({"count":count,"blocked":blocked});
    if partial {
        out["networkFault"] = json!("异常阻断状态未确认，请点停止并解除阻断");
    }
}
