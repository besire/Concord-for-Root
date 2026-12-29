//! A noflush restore prepares all private chains in one table. Routes and
//! hooks stay individually reversible. Verify the ordered result from -S,
//! including jumps from outside the chains we own.

use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::{Result, ensure};

use super::policy::{Operation, OwnerTable, policy};
use super::{NetRun, Target};

pub(super) fn operations(target: &Target, id: &str, batch: bool) -> Vec<Operation> {
    let raw = policy(target, id);
    if !batch || raw.is_empty() {
        return raw;
    }
    let mut result = Vec::new();
    for table in target.tables() {
        let (rows, hooks) = table.plan(&raw);
        if rows.is_empty() || hooks.is_empty() {
            return Vec::new();
        }
        let chains: Vec<_> = rows
            .iter()
            .filter_map(|line| line.strip_prefix("-N "))
            .collect();
        let undo: Vec<_> = chains
            .iter()
            .map(|chain| format!("-F {chain}"))
            .chain(chains.iter().map(|chain| format!("-X {chain}")))
            .collect();
        let wrap = |body: &[String]| vec![format!("*{}\n{}\nCOMMIT\n", table.tab, body.join("\n"))];
        result.push(Operation {
            tool: table.restore(),
            args: wrap(&rows),
            undo: wrap(&undo),
        });
    }
    result.extend(
        raw.into_iter()
            .filter(|op| op.tool == "ip" || op.args.get(4).is_some_and(|flag| flag == "-I")),
    );
    result
}

impl OwnerTable {
    pub fn plan(self, raw: &[Operation]) -> (Vec<String>, Vec<String>) {
        let mut rows = Vec::new();
        let mut hooks = Vec::new();
        for op in raw {
            if op.tool == self.restore() {
                let mut lines = op.args[0].lines();
                if lines.next().and_then(|s| s.strip_prefix('*')) == Some(self.tab) {
                    // Newly created selector chains are already empty.
                    rows.extend(
                        lines
                            .skip_while(|line| line.starts_with("-F "))
                            .take_while(|line| *line != "COMMIT")
                            .map(String::from),
                    );
                }
            } else if op.tool == self.tool && op.args[3] == self.tab {
                if op.args[4] == "-I" {
                    hooks.push(format!("-A {}", op.args[5..].join(" ")));
                } else {
                    rows.push(op.args[4..].join(" "));
                }
            }
        }
        (rows, hooks)
    }
}

/// Missing chains abort a full restore. On retry, issue only the planned
/// inverses for remaining owned chains. A failed read is never an absence.
pub(super) fn finish_batch(op: &Operation, run: &NetRun<'_>) -> Result<()> {
    let mut lines = op.undo[0].lines();
    let header = lines.next().unwrap();
    let tool = op.tool.trim_end_matches("-restore");
    let dump = run(
        tool,
        &["-w", "2", "-t", header.trim_start_matches('*'), "-S"],
    )?;
    let present = declared_chains(&dump);
    let mut retry = vec![header];
    for line in lines {
        if let Some((_, chain)) = line.split_once(' ')
            && present.contains(chain)
        {
            retry.push(line);
        }
    }
    if retry.len() > 1 {
        run(op.tool, &[&format!("{}\nCOMMIT\n", retry.join("\n"))])?;
    }
    Ok(())
}

pub(super) fn declared_chains(dump: &str) -> HashSet<&str> {
    dump.lines()
        .filter_map(|line| line.trim().strip_prefix("-N "))
        .collect()
}

pub(super) fn foreign_jump(fields: &[&str], declared: &HashSet<&str>) -> bool {
    matches!(fields, [.., "-j", name] if declared.contains(name)
        && !name.starts_with("CFR_") && !name.starts_with("CFB_"))
}

/// Normalize only documented spelling differences. A missing RETURN, a
/// reordered hook, or an additional match option must still fail readback.
fn canonical_rule(line: &str) -> String {
    let mut fields: Vec<String> = line.split_whitespace().map(String::from).collect();
    let mut i = 2;
    while i < fields.len() {
        match fields[i].as_str() {
            "-d" if i + 1 < fields.len() => {
                let address = &mut fields[i + 1];
                if address == "::ffff:0.0.0.0/96" {
                    *address = "::ffff:0:0/96".into();
                }
                if !address.contains('/') {
                    address.push_str(if address.contains(':') { "/128" } else { "/32" });
                }
            }
            "--on-ip" if i + 3 < fields.len() && fields[i + 2] == "--on-port" => {
                fields[i..i + 4].rotate_left(2);
            }
            "-p" if i + 3 < fields.len()
                && matches!(fields[i + 1].as_str(), "tcp" | "udp")
                && fields[i + 2] == "-m"
                && fields[i + 3] == fields[i + 1] =>
            {
                fields.drain(i + 2..i + 4);
            }
            _ => {}
        }
        i += 1;
    }
    fields.join(" ")
}

impl OwnerTable {
    pub fn matches(self, dump: &str, raw: &[Operation]) -> bool {
        let (rows, hooks) = self.plan(raw);
        if hooks.is_empty() || rows.is_empty() {
            return false;
        }
        let mut want: HashMap<&str, VecDeque<String>> = HashMap::new();
        let mut first: HashMap<&str, VecDeque<String>> = HashMap::new();
        for line in &rows {
            let Some(chain) = line.split_whitespace().nth(1) else {
                return false;
            };
            let expected = want.entry(chain).or_default();
            if !line.starts_with("-N ") {
                expected.push_back(canonical_rule(line));
            }
        }
        for line in &hooks {
            let Some(chain) = line.split_whitespace().nth(1) else {
                return false;
            };
            first
                .entry(chain)
                .or_default()
                .push_front(canonical_rule(line));
        }
        let declared = declared_chains(dump);
        for line in dump.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 2 {
                continue;
            }
            let chain = fields[1];
            if fields[0] != "-A" {
                continue;
            }
            if let Some(expected) = want.get_mut(chain) {
                if expected.pop_front() != Some(canonical_rule(line)) {
                    return false;
                }
            } else if foreign_jump(&fields, &declared) {
                continue;
            } else if let Some(required) = first.get_mut(chain).and_then(VecDeque::pop_front) {
                if canonical_rule(line) != required {
                    return false;
                }
            } else if fields
                .windows(2)
                .any(|p| matches!(p[0], "-j" | "-g") && want.contains_key(p[1]))
            {
                return false;
            }
        }
        first.values().all(VecDeque::is_empty)
            && want
                .iter()
                .all(|(chain, left)| declared.contains(chain) && left.is_empty())
    }
}

pub(super) fn check_tables(target: &Target, id: &str, run: &NetRun<'_>) -> Result<()> {
    let raw = policy(target, id);
    ensure!(!raw.is_empty(), "接管参数无效");
    for table in target.tables() {
        let dump = run(table.tool, &["-w", "2", "-t", table.tab, "-S"]);
        ensure!(
            dump.is_ok_and(|text| table.matches(&text, &raw)),
            "{} {} 应用转发规则或顺序未通过读回检查",
            table.tool,
            table.tab
        );
    }
    Ok(())
}
