use super::*;
use crate::network::batch::{finish_batch, operations};
use crate::network::policy::policy;
use std::cell::Cell;

#[test]
fn reject_ipv6_uses_uid_scope_without_an_ipv6_route() {
    let t = Target {
        dns: String::new(),
        reject_ipv6: true,
        users: vec![0],
        ..single()
    };
    assert_eq!(t.families(), ["-4"]);
    let raw = policy(&t, "12345678");
    let table = t.tables()[1];
    assert_eq!(table.tab, "filter");
    let (mut rows, hooks) = table.plan(&raw);
    rows.extend(hooks);
    let dump = rows.join("\n");
    assert!(table.matches(&dump, &raw));
    assert!(dump.contains("-o lo -j RETURN\n-A CFR_12345678_U -o tun+ -j RETURN"));
    assert!(dump.contains("--uid-owner 10100 -j RETURN"));
    assert!(dump.contains("--uid-owner 10000-19999 -j CFR_12345678_O"));
    assert!(!table.matches(&dump.replace("tcp-reset", "icmp6-port-unreachable"), &raw));
}

// batch_test.go: TestReadbackOrder
#[test]
fn readback_order() {
    let mut app = single();
    app.ipv6 = true;
    app.filter = Bypass {
        no_wifi: true,
        no_mobile: true,
        skip_quic: true,
        skip_ike: true,
        cidrs: "198.18.0.1/32 2001:db8::1/128".into(),
        ..Default::default()
    };
    app.apps.insert(
        0,
        Identity {
            package: "test.concord.before".into(),
            uid: 10002,
        },
    );
    let raw = policy(&app, "12345678");
    assert_eq!(app.tables().len(), 2);
    for table in app.tables() {
        let (rows, hooks) = table.plan(&raw);
        let joined: Vec<_> = hooks
            .iter()
            .rev()
            .chain(&rows)
            .map(String::as_str)
            .collect();
        let dump = format!("{}\n-A OUTPUT -j OTHER\n", joined.join("\n"))
            .replace("::ffff:0:0/96", "::ffff:0.0.0.0/96")
            .replace("-p udp --dport", "-p udp -m udp --dport")
            .replace("-p tcp !", "-p tcp -m tcp !")
            .replace("-d 198.18.0.1/32", "-d 198.18.0.1")
            .replace("--on-ip ::1 --on-port 17892", "--on-port 17892 --on-ip ::1");
        assert!(table.matches(&dump, &raw), "{table:?}\n{dump}");
        for selector in app.filter.interfaces() {
            assert!(dump.contains(&format!("-A CFR_12345678_D {selector} -j RETURN")));
        }
        assert!(!dump.contains("-A CFR_12345678_D -d 198.18."));
        assert!(!dump.contains("-A CFR_12345678_D -d 2001:db8:"));
        let wifi = "-A OUTPUT -o wlan0 -m owner --uid-owner 0-4294967294 -j tc_limiter_OUTPUT";
        assert!(!table.matches(&format!("{wifi}\n{dump}"), &raw));
        let foreign = format!(
            "-N tc_limiter_OUTPUT\n-N rom\n{wifi}\n-A INPUT -j rom\n-A PREROUTING -j rom\n"
        );
        assert!(table.matches(&format!("{foreign}{dump}"), &raw));
        let mixed = dump.replacen("-A OUTPUT -p udp", "-A OUTPUT -j rom\n-A OUTPUT -p udp", 1);
        assert!(table.matches(&format!("{foreign}{mixed}"), &raw));
        for line in &joined {
            let less: Vec<_> = joined.iter().filter(|s| *s != line).copied().collect();
            assert!(!table.matches(&less.join("\n"), &raw), "missing {line}");
        }
        let chain = rows[0].split_whitespace().nth(1).unwrap();
        for extra in [
            format!("-A {chain} -j RETURN"),
            format!("-N rom\n-A {chain} -j rom"),
            "-N CFR_deadbeef_U\n-A OUTPUT -j CFR_deadbeef_U".into(),
            "-A INPUT -j ACCEPT".into(),
            "-A PREROUTING -j RETURN".into(),
            "-A OUTPUT -j MARK --set-mark 1".into(),
            "-A PREROUTING -j TPROXY".into(),
            "-A OUTPUT -j DROP".into(),
            hooks[0].clone(),
            format!("-A FOREIGN -j {chain}"),
            format!("-A FOREIGN -g {chain}"),
        ] {
            assert!(!table.matches(&format!("{extra}\n{dump}"), &raw), "{extra}");
        }
        assert!(!table.matches(&format!("{dump}{}", hooks[0]), &raw));
        assert!(!table.matches(&dump.replacen("-o wlan+", "-o wlan0", 1), &raw));
    }
}

// batch_test.go: TestReadbackPartialRemoval
#[test]
fn readback_partial_removal() {
    let ops = operations(&single(), "12345678", true);
    for present in [true, false] {
        let steps = Cell::new(0);
        let run = |name: &str, args: &[&str]| {
            steps.set(steps.get() + 1);
            if steps.get() == 1 {
                assert_eq!(name, "iptables");
                assert_eq!(args, ["-w", "2", "-t", "mangle", "-S"]);
                let mut rows = "-N OTHER\n-N CFR_deadbeef_I\n".to_string();
                if present {
                    rows.push_str("-N CFR_12345678_I\n");
                }
                return Ok(rows);
            }
            assert_eq!(name, "iptables-restore");
            assert_eq!(
                args,
                ["*mangle\n-F CFR_12345678_I\n-X CFR_12345678_I\nCOMMIT\n"]
            );
            Err(RunError::rejected("denied"))
        };
        assert_eq!(finish_batch(&ops[0], &run).is_err(), present);
        assert_eq!(steps.get(), if present { 2 } else { 1 });
    }
}
