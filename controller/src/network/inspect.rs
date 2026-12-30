//! Only manual inspection samples traffic. Route events verify policy alone.
//! The fast status snapshot never executes firewall or routing commands.

use anyhow::{Result, anyhow, ensure};
use serde::Serialize;

use super::batch::check_tables;
use super::policy::{MARK, PRIORITY, TABLE, check_local_rule};
use super::{NetRun, Session};

pub(super) fn has_route(lines: &str, pattern: &str) -> bool {
    let terms: Vec<_> = pattern.split_whitespace().collect();
    if terms.is_empty() {
        return false;
    }
    let prefix = if terms.len() > 1 && terms[0] == "local" {
        2
    } else {
        1
    };
    let (pairs, tail) = terms[prefix..].as_chunks::<2>();
    if !tail.is_empty() {
        return false;
    }
    lines.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() >= terms.len()
            && fields[..prefix] == terms[..prefix]
            && pairs
                .iter()
                .all(|pair| fields[1..].windows(2).any(|w| w == pair))
    })
}

pub fn verify_policy(s: &Session, run: &NetRun<'_>) -> Result<()> {
    // An empty data whitelist still intercepts netd DNS under UID 0.
    let t = &s.target;
    let uid = if t.users.is_empty() {
        t.apps.first().map_or(0, |app| app.uid)
    } else {
        (10000..20000)
            .find(|uid| t.apps.binary_search_by_key(uid, |app| app.uid).is_err())
            .unwrap_or(0)
    }
    .to_string();
    for &family in s.target.families() {
        let rules = run("ip", &[family, "rule", "show"])?;
        check_local_rule(&s.target, &rules)?;
        ensure!(
            has_route(
                &rules,
                &format!("{PRIORITY}: from all fwmark {MARK} lookup {TABLE}")
            ),
            "策略路由优先级或标记不匹配"
        );
        let routes = run("ip", &[family, "route", "show", "table", TABLE])?;
        let (all, probe) = if family == "-6" {
            ("::/0", "2001:db8::1")
        } else {
            ("0.0.0.0/0", "192.0.2.1")
        };
        ensure!(
            has_route(&routes, "local default dev lo proto 219")
                || has_route(&routes, &format!("local {all} dev lo proto 219")),
            "本机转发表缺少回环路由"
        );
        // A preceding policy can shadow an installed rule. Ask for an
        // actual kernel lookup without transmitting a packet.
        let mark = MARK.split('/').next().unwrap();
        let selected = run(
            "ip",
            &[family, "route", "get", probe, "mark", mark, "uid", &uid],
        );
        ensure!(
            selected.is_ok_and(|route| has_route(&route, &format!("local {probe} dev lo"))),
            "转发标记未命中本机路由，请检查更高优先级的策略"
        );
    }
    check_tables(&s.target, &s.id, run)
}

#[derive(Debug, Default, Serialize)]
pub struct Hits {
    pub tcp: u64,
    pub udp: u64,
    pub dns: u64,
    pub dns_tcp: u64,
    pub dns_udp: u64,
    pub dns_tcp6: u64,
    pub dns_udp6: u64,
    pub data_bytes: u64,
    pub dns_bytes: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub tcp6: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub udp6: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

pub fn counters(s: &Session, run: &NetRun<'_>) -> Result<Hits> {
    read_chain(s, run, false)
}

fn read_chain(s: &Session, run: &NetRun<'_>, marks: bool) -> Result<Hits> {
    let mut h = Hits::default();
    let (suffix, target) = if marks {
        ("O", "MARK")
    } else {
        ("I", "TPROXY")
    };
    let chain = format!("CFR_{}_{suffix}", s.id);
    for table in s.target.tables() {
        let v6 = table.tool == "ip6tables";
        if table.tab != "mangle" || marks && v6 && !s.target.ipv6 {
            continue;
        }
        let text = run(
            table.tool,
            &["-w", "2", "-t", "mangle", "-n", "-v", "-x", "-L", &chain],
        )?;
        let mut seen = 0;
        for line in text.lines() {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.len() < 4 || f[2] != target {
                continue;
            }
            let tcp = match f[3] {
                "tcp" | "6" => true,
                "udp" | "17" => false,
                _ => continue,
            };
            let dns = f.contains(&"dpt:53")
                || f.windows(2)
                    .any(|w| w[0] == "--on-port" && w[1].parse() == Ok(s.target.resolver_port()));
            let parse = |v: &str| {
                v.parse::<u64>()
                    .ok()
                    .filter(|_| !v.starts_with('+'))
                    .ok_or_else(|| anyhow!("无法读取规则计数"))
            };
            let (count, bytes) = (parse(f[0])?, parse(f[1])?);
            seen |= 1 << (usize::from(tcp) + 2 * usize::from(dns));
            if dns {
                h.dns = h.dns.wrapping_add(count);
                h.dns_bytes = h.dns_bytes.wrapping_add(bytes);
                let n = match (v6, tcp) {
                    (false, true) => &mut h.dns_tcp,
                    (false, false) => &mut h.dns_udp,
                    (true, true) => &mut h.dns_tcp6,
                    (true, false) => &mut h.dns_udp6,
                };
                *n = n.wrapping_add(count);
            } else {
                h.data_bytes = h.data_bytes.wrapping_add(bytes);
                let (total, six) = if tcp {
                    (&mut h.tcp, &mut h.tcp6)
                } else {
                    (&mut h.udp, &mut h.udp6)
                };
                *total = total.wrapping_add(count);
                if v6 {
                    *six = six.wrapping_add(count);
                }
            }
        }
        let expected = if !v6 || s.target.ipv6 { 3 } else { 0 }
            | if !marks && s.target.dns == "device" {
                12
            } else {
                0
            };
        ensure!(seen == expected, "缺少 TCP 或 UDP 规则计数");
    }
    Ok(h)
}

impl Hits {
    fn data_packets(&self) -> [u64; 4] {
        [
            self.tcp.wrapping_sub(self.tcp6),
            self.udp.wrapping_sub(self.udp6),
            self.tcp6,
            self.udp6,
        ]
    }
}

/// Sample the TPROXY window around the MARK window so a packet delivered
/// between two reads cannot look lost. DNS uses a separate marking chain.
pub fn inspect_traffic(s: &Session, run: &NetRun<'_>) -> Result<Option<Hits>> {
    let received = counters(s, run)?.data_packets();
    let marked = read_chain(s, run, true)?.data_packets();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let next_marked = read_chain(s, run, true)?.data_packets();
    let hits = counters(s, run)?;
    let next_received = hits.data_packets();
    let stalled = (0..4).any(|i| next_marked[i] > marked[i] && next_received[i] <= received[i]);
    Ok((!stalled).then_some(hits))
}
