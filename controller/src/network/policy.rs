//! The order of these operations is an on-disk contract. Older journals
//! count each rule individually. Both formats derive their inverses from the
//! validated target, never from free-form command text on disk.

use anyhow::{Result, bail, ensure};

use super::access::ranges;
use super::{NetRun, Target};

pub(super) const MARK: &str = "0x6000000/0xf000000";
pub(super) const PRIORITY: &str = "9000";
pub(super) const TABLE: &str = "17892";
pub const FAKE_IP: &str = "198.19.0.0/16";
const CORE: &str = "-m owner --uid-owner 0 --gid-owner 3005 -j RETURN";

#[derive(Debug, Clone)]
pub(super) struct Operation {
    pub tool: &'static str,
    pub args: Vec<String>,
    pub undo: Vec<String>,
}

impl Operation {
    pub fn execute(&self, run: &NetRun<'_>, undo: bool) -> Result<String, super::RunError> {
        let params = if undo { &self.undo } else { &self.args };
        let args: Vec<_> = params.iter().map(String::as_str).collect();
        run(self.tool, &args)
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 8 && id.bytes().all(|b| matches!(b, b'0'..=b'9'|b'a'..=b'f'))
}

pub(super) fn local_networks(v6: bool) -> &'static [&'static str] {
    if v6 {
        &[
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ]
    } else {
        &[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ]
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct OwnerTable {
    pub tool: &'static str,
    pub tab: &'static str,
}

const V4: OwnerTable = OwnerTable {
    tool: "iptables",
    tab: "mangle",
};
const V6: OwnerTable = OwnerTable {
    tool: "ip6tables",
    tab: "mangle",
};
const FILTER6: OwnerTable = OwnerTable {
    tool: "ip6tables",
    tab: "filter",
};

impl OwnerTable {
    pub fn restore(self) -> &'static str {
        if self.tool == V6.tool {
            "ip6tables-restore"
        } else {
            "iptables-restore"
        }
    }

    fn users(self, id: &str, target: &Target) -> Operation {
        let source = format!("CFR_{id}_U");
        let tether = format!("CFR_{id}_T");
        let mut head = format!("*{}\n-F {source}\n", self.tab);
        let shared = target.tether.as_ref().filter(|_| self.tab == "mangle");
        if shared.is_some() {
            head.push_str(&format!("-F {tether}\n"));
        }
        let mut body = head.clone();
        // netd also hands synthetic answers to system UIDs. They must reach
        // the core even when the physical interface or protocol is bypassed.
        if target.dns == "fake-ip" && self.tool == V4.tool {
            body.push_str(&format!("-A {source} {CORE}\n"));
            for proto in ["tcp", "udp"] {
                body.push_str(&format!(
                    "-A {source} -d {FAKE_IP} -p {proto} -j MARK --set-xmark {MARK}\n"
                ));
            }
            body.push_str(&format!("-A {source} -d {FAKE_IP} -j RETURN\n"));
        }
        if self.tab == "filter" {
            // Let kernel-generated resets on lo pass before matching socket owners.
            body.push_str(&format!(
                "-A {source} -o lo -j RETURN\n-A {source} -o tun+ -j RETURN\n"
            ));
        }
        let output = format!("CFR_{id}_O");
        let jump = if target.users.is_empty() {
            &output
        } else {
            "RETURN"
        };
        for uid in ranges(&target.apps) {
            body.push_str(&format!(
                "-A {source} -m owner --uid-owner {uid} -j {jump}\n"
            ));
        }
        for user in &target.users {
            let base = user * 100000;
            body.push_str(&format!(
                "-A {source} -m owner --uid-owner {}-{} -j {output}\n",
                base + 10000,
                base + 19999
            ));
        }
        if let Some(shared) = shared {
            let v6 = self.tool == V6.tool;
            for net in local_networks(v6) {
                body.push_str(&format!("-A {tether} -d {net} -j RETURN\n"));
            }
            for ip in shared.local.iter().filter(|ip| ip.is_ipv6() == v6) {
                body.push_str(&format!("-A {tether} -d {ip} -j RETURN\n"));
            }
            for interface in &shared.interfaces {
                body.push_str(&format!("-A {tether} -i {interface} -j CFR_{id}_I\n"));
            }
        }
        body.push_str("COMMIT\n");
        Operation {
            tool: self.restore(),
            args: vec![body],
            undo: vec![format!("{head}COMMIT\n")],
        }
    }

    fn firewall(self, action: &str, chain: &str, spec: &str) -> Operation {
        let command = format!("-w 2 -t {} {action} {chain} {spec}", self.tab);
        let args: Vec<_> = command.split_whitespace().map(String::from).collect();
        let mut undo = args.clone();
        undo[4] = if action == "-N" { "-X" } else { "-D" }.into();
        Operation {
            tool: self.tool,
            args,
            undo,
        }
    }
}

impl Target {
    pub(super) fn tables(&self) -> &'static [OwnerTable] {
        match (self.ipv6 || !self.dns.is_empty(), self.reject_ipv6) {
            (true, true) => &[V4, V6, FILTER6],
            (true, false) => &[V4, V6],
            (false, true) => &[V4, FILTER6],
            (false, false) => &[V4],
        }
    }

    pub(super) fn families(&self) -> &'static [&'static str] {
        if self.ipv6 || !self.dns.is_empty() {
            &["-4", "-6"]
        } else {
            &["-4"]
        }
    }
}

/// One --noflush transaction per table. Only UID and interface selectors change;
/// listeners, routes, and unrelated traffic stay untouched.
pub fn replace_users(id: &str, target: &Target, run: &NetRun<'_>) -> Result<()> {
    ensure!(valid_id(id) && target.valid(), "接管参数无效");
    for table in target.tables() {
        table.users(id, target).execute(run, false)?;
    }
    Ok(())
}

pub(super) fn policy(target: &Target, id: &str) -> Vec<Operation> {
    if !target.valid() || !valid_id(id) {
        return Vec::new();
    }
    let mut ops = Vec::new();
    let mut output = Vec::new();
    family_policy(target, id, false, &mut ops, &mut output);
    if target.ipv6 || !target.dns.is_empty() {
        family_policy(target, id, true, &mut ops, &mut output);
    }
    if target.reject_ipv6 {
        let users = format!("CFR_{id}_U");
        let out = format!("CFR_{id}_O");
        ops.push(FILTER6.firewall("-N", &users, ""));
        ops.push(FILTER6.firewall("-N", &out, ""));
        ops.push(FILTER6.users(id, target));
        if !target.dns.is_empty() {
            // filter OUTPUT can still see the original interface after _D marked DNS for lo.
            ops.push(FILTER6.firewall("-A", &out, &format!("-m mark --mark {MARK} -j RETURN")));
        }
        bypass(target, FILTER6, &out, &mut ops);
        ops.push(FILTER6.firewall("-A", &out, "-p tcp -j REJECT --reject-with tcp-reset"));
        ops.push(FILTER6.firewall("-A", &out, "-j REJECT --reject-with icmp6-port-unreachable"));
        output.push(FILTER6.firewall("-I", "OUTPUT", &format!("-j {users}")));
    }
    // OUTPUT is published last, after routes and both PREROUTING hooks.
    // Reverse teardown removes it before any of the dependencies.
    ops.extend(output);
    ops
}

fn route(family: &str, noun: &str, spec: &str) -> Operation {
    let mut args = vec![family.into(), noun.into(), "add".into()];
    args.extend(spec.split_whitespace().map(String::from));
    let mut undo = args.clone();
    undo[2] = "del".into();
    Operation {
        tool: "ip",
        args,
        undo,
    }
}

fn bypass(t: &Target, table: OwnerTable, out: &str, ops: &mut Vec<Operation>) {
    let v6 = table.tool == V6.tool;
    for selector in t.filter.selectors(v6) {
        ops.push(table.firewall("-A", out, &format!("{selector} -j RETURN")));
    }
    if t.filter.tcp_only {
        ops.push(table.firewall("-A", out, "-p udp -j RETURN"));
    } else {
        if t.filter.skip_quic {
            ops.push(table.firewall("-A", out, "-p udp --dport 443 -j RETURN"));
        }
        if t.filter.skip_ike {
            ops.push(table.firewall("-A", out, "-p udp --dport 500 -j RETURN"));
            ops.push(table.firewall("-A", out, "-p udp --dport 4500 -j RETURN"));
        }
    }
    for net in local_networks(v6) {
        ops.push(table.firewall("-A", out, &format!("-d {net} -j RETURN")));
    }
}

fn family_policy(
    t: &Target,
    id: &str,
    v6: bool,
    ops: &mut Vec<Operation>,
    output: &mut Vec<Operation>,
) {
    let (mangle, family, loopback, anywhere) = if v6 {
        (V6, "-6", "::1", "::/0")
    } else {
        (V4, "-4", "127.0.0.1", "0.0.0.0/0")
    };
    let data = !v6 || t.ipv6;
    let device = !t.dns.is_empty();
    let prefix = format!("CFR_{id}");
    let out = format!("{prefix}_O");
    let input = format!("{prefix}_I");
    let dns = format!("{prefix}_D");
    let clear = format!("{prefix}_L");
    for chain in [&out, &input, &format!("{prefix}_U"), &clear] {
        ops.push(mangle.firewall("-N", chain, ""));
    }
    if t.tether.is_some() {
        ops.push(mangle.firewall("-N", &format!("{prefix}_T"), ""));
    }
    const FREE: &str = "-m mark --mark 0x0/0xf000000";
    ops.push(mangle.firewall("-A", &clear, "-j MARK --set-xmark 0x0/0xf000000"));
    if device {
        ops.push(mangle.firewall("-N", &dns, ""));
        let local = if v6 { "::1/128" } else { "127.0.0.0/8" };
        for spec in [
            CORE,
            "-o lo -j RETURN",
            "-o tun+ -j RETURN",
            &format!("-d {local} -j RETURN"),
        ] {
            ops.push(mangle.firewall("-A", &dns, spec));
        }
        for interface in t.filter.interfaces() {
            ops.push(mangle.firewall("-A", &dns, &format!("{interface} -j RETURN")));
        }
        ops.push(mangle.firewall("-A", &dns, &format!("-j MARK --set-xmark {MARK}")));
        for proto in ["tcp", "udp"] {
            ops.push(mangle.firewall("-A", &input, &format!("-p {proto} --dport 53 -j TPROXY --on-ip {loopback} --on-port {} --tproxy-mark {MARK}", t.resolver_port())));
        }
    }
    ops.push(mangle.firewall("-A", &out, CORE));
    ops.push(mangle.firewall("-A", &out, "-o lo -j RETURN"));
    bypass(t, mangle, &out, ops);
    if data {
        for proto in ["tcp", "udp"] {
            ops.push(mangle.firewall(
                "-A",
                &out,
                &format!("-p {proto} ! --dport 53 -j MARK --set-xmark {MARK}"),
            ));
            ops.push(mangle.firewall("-A",&input,&format!("-p {proto} ! --dport 53 -j TPROXY --on-ip {loopback} --on-port {} --tproxy-mark {MARK}",t.proxy_port())));
        }
    }
    ops.push(mangle.users(id, t));
    ops.push(route(
        family,
        "route",
        &format!("local {anywhere} dev lo table {TABLE} proto 219"),
    ));
    ops.push(route(
        family,
        "rule",
        &format!("pref {PRIORITY} fwmark {MARK} lookup {TABLE}"),
    ));
    ops.push(mangle.firewall(
        "-I",
        "PREROUTING",
        &format!("-i lo -m mark --mark {MARK} -j {input}"),
    ));
    if t.tether.is_some() {
        ops.push(mangle.firewall("-I", "PREROUTING", &format!("-j {prefix}_T")));
    }
    // Clear only our bits before Android copies the mark to a reply socket.
    let ingress = if t.tether.is_some() { "" } else { "-i lo " };
    ops.push(mangle.firewall(
        "-I",
        "INPUT",
        &format!("{ingress}-m mark --mark {MARK} -j {clear}"),
    ));
    // -I prepends each rule. DNS must run before the data selector.
    if data {
        output.push(mangle.firewall("-I", "OUTPUT", &format!("{FREE} -j {prefix}_U")));
    }
    if device {
        for proto in ["udp", "tcp"] {
            output.push(mangle.firewall(
                "-I",
                "OUTPUT",
                &format!("-p {proto} --dport 53 {FREE} -j {dns}"),
            ));
        }
    }
}

fn mark_value(spec: &str) -> Option<u32> {
    let token = spec.split('/').next()?;
    let (radix, digits) = match token.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &token[2..]),
        [b'0', b'o' | b'O', ..] => (8, &token[2..]),
        [b'0', b'b' | b'B', ..] => (2, &token[2..]),
        [b'0', _, ..] => (8, &token[1..]),
        _ => (10, token),
    };
    if digits.contains('+') {
        return None;
    }
    // Legacy base detection permits separators between digits and directly
    // after a radix prefix. A malformed mark must still signal a conflict.
    if digits.contains('_') {
        if token.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
            return None;
        }
        return u32::from_str_radix(&digits.replace('_', ""), radix).ok();
    }
    u32::from_str_radix(digits, radix).ok()
}

pub(super) fn occupied(text: &str) -> bool {
    text.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() == Some(&"-A") {
            return matches!(fields.get(1), Some(&"OUTPUT" | &"PREROUTING"))
                && fields.windows(2).any(|p| match p[0] {
                    "-j" => p[1] == "TPROXY",
                    "--mark" | "--set-xmark" | "--set-mark" | "--or-mark" => {
                        mark_value(p[1]).is_some_and(|v| v & 0x0f000000 == 0x06000000)
                    }
                    _ => false,
                });
        }
        fields.first().and_then(|s| s.strip_suffix(':')) == Some(PRIORITY)
            || fields
                .windows(2)
                .any(|p| matches!(p[0], "table" | "lookup") && p[1] == TABLE)
    })
}

pub(super) fn check_local_rule(_t: &Target, rules: &str) -> Result<()> {
    let mut fields = rules
        .lines()
        .find(|s| !s.trim().is_empty())
        .unwrap_or_default()
        .split_whitespace();
    ensure!(
        fields.by_ref().take(4).eq(["0:", "from", "all", "lookup"])
            && matches!(fields.next(), Some("local" | "255"))
            && fields.next().is_none(),
        "本机路由表未优先匹配，无法保证本机与广播流量直连"
    );
    Ok(())
}

pub fn preflight(t: &Target, run: &NetRun<'_>) -> Result<()> {
    for &family in t.families() {
        let tool = if family == "-6" { V6.tool } else { V4.tool };
        let queries: [(&str, &[&str]); 3] = [
            ("ip", &[family, "rule", "show"]),
            ("ip", &[family, "route", "show", "table", "all"]),
            (tool, &["-w", "2", "-t", "mangle", "-S"]),
        ];
        for (name, args) in queries {
            let text = match run(name, args) {
                Err(_) if family == "-6" => {
                    bail!("缺少 IPv6 策略路由或 ip6tables 支持，未启用双栈")
                }
                result => result?,
            };
            ensure!(
                !occupied(&text),
                "策略路由、标记或 TProxy 规则已有占用，未接管"
            );
            if matches!(args, [_, "rule", "show"]) {
                check_local_rule(t, &text)?;
            }
        }
    }
    Ok(())
}
