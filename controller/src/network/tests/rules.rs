use super::*;
use crate::network::policy::{occupied, policy};

// settings_test.go: TestJournalFilters
#[test]
fn journal_filters() {
    let old = single();
    let legacy = policy(&old, "1234abcd");
    assert!(!legacy.is_empty());
    for filter in [
        Bypass {
            cidrs: "10.0.0.1/8".into(),
            ..Default::default()
        },
        Bypass {
            cidrs: "127.0.0.1/32 -j MARK".into(),
            ..Default::default()
        },
        Bypass {
            cidrs: "::/0".into(),
            ..Default::default()
        },
        Bypass {
            cidrs: "::1/128 ::1/128".into(),
            ..Default::default()
        },
        Bypass {
            cidrs: "192.168.0.1/33".into(),
            ..Default::default()
        },
        Bypass {
            hosts: "127.0.0.1 cfr-probe.invalid".into(),
            ..Default::default()
        },
        Bypass {
            hosts: "127.0.0.1 dup.test\n::1 DUP.test".into(),
            ..Default::default()
        },
        Bypass {
            hosts: "1.1.1.1 bad;name.invalid".into(),
            ..Default::default()
        },
        Bypass {
            secondary: "8.8.8.8 -t nat".into(),
            ..Default::default()
        },
    ] {
        let next = Target {
            filter,
            ..old.clone()
        };
        assert!(
            !next.valid() && policy(&next, "1234abcd").is_empty(),
            "{next:?}"
        );
    }
    let next = Target {
        ipv6: true,
        filter: Bypass {
            no_wifi: true,
            no_mobile: true,
            cidrs: "198.18.0.0/24 2001:db8:33::/48".into(),
            hosts: "192.0.2.3 test.invalid\n::1 test6.invalid".into(),
            skip_ike: true,
            skip_quic: true,
            secondary: "198.18.0.3".into(),
            ..Default::default()
        },
        proxy_port: 28860,
        resolver_port: 28861,
        ..old.clone()
    };
    assert!(next.valid() && !old.same_listeners(&next));
    for op in policy(&next, "1234abcd") {
        let s = op.args.join(" ");
        if s.contains("198.18.0.0/24") {
            assert_eq!(op.tool, "iptables");
        }
        if s.contains("2001:db8:33::/48") {
            assert_eq!(op.tool, "ip6tables");
        }
    }
    assert_eq!(old.proxy_port(), 17892);
    assert_eq!(old.resolver_port(), 11053);
    assert_eq!(policy(&old, "1234abcd").len(), legacy.len());
    assert!(serde_json::to_string(&next).unwrap().contains("proxyPort"));
}

#[test]
fn conflict_detection() {
    for row in [
        "9000: from all lookup main",
        "local default dev lo table 17892",
        "-A PREROUTING -j TPROXY",
        "-A OUTPUT -j MARK --set-xmark 0x6000000/0xf000000",
    ] {
        assert!(occupied(row));
    }
    for row in [
        "-A routectrl_mangle_INPUT -j MARK --set-xmark 0x30064/0x7fefffff",
        "-A POSTROUTING -j MARK --set-xmark 0x0/0xffffffff",
        "-A OUTPUT -j CONNMARK --set-xmark 0x30000000/0x30000000",
        "-A OUTPUT -j onelink_nat_chain",
        "10999: from all lookup main",
    ] {
        assert!(!occupied(row));
    }
}

#[test]
fn compact_dual_stack_policy() {
    for dns in ["", "device"] {
        for ipv6 in [false, true] {
            let t = Target {
                dns: dns.into(),
                ipv6,
                ..single()
            };
            let ops = policy(&t, "1234abcd");
            assert_eq!(
                t.tables().len(),
                if ipv6 || !dns.is_empty() { 2 } else { 1 }
            );
            for table in t.tables() {
                let (rows, hooks) = table.plan(&ops);
                assert_eq!(
                    rows.iter().filter(|r| r.starts_with("-N ")).count(),
                    if dns.is_empty() { 4 } else { 5 }
                );
                let body = rows.join("\n");
                assert!(body.contains("-A CFR_1234abcd_L -j MARK --set-xmark 0x0/0xf000000"));
                assert!(!body.contains("addrtype") && !body.contains("REDIRECT"));
                assert!(body.contains("--uid-owner 0 --gid-owner 3005 -j RETURN"));
                assert_eq!(
                    body.matches("--on-port 11053").count(),
                    if dns.is_empty() { 0 } else { 2 }
                );
                assert_eq!(
                    hooks.iter().filter(|r| r.contains("--dport 53")).count(),
                    if dns.is_empty() { 0 } else { 2 }
                );
                assert_eq!(
                    body.matches("--on-port 17892").count(),
                    if ipv6 || table.tool == "iptables" {
                        2
                    } else {
                        0
                    }
                );
            }
        }
    }
}

#[test]
fn local_route_must_be_first_and_unconditional_for_both_families() {
    let target = Target {
        ipv6: true,
        ..single()
    };
    let check = |bad_family: &str, rule: &str| {
        preflight(&target, &|_, args| {
            Ok(match args {
                [family, "rule", "show"] if *family == bad_family => rule.into(),
                [_, "rule", "show"] => "0: from all lookup local".into(),
                _ => String::new(),
            })
        })
    };
    for family in ["-4", "-6"] {
        assert!(
            check(
                family,
                "0:\tfrom all lookup local \n100: from all lookup main"
            )
            .is_ok()
        );
        assert!(check(family, "0: from all lookup 255").is_ok());
        for rule in [
            "",
            "0: from all lookup local2",
            "0: from all lookup local suppress_prefixlength 0",
            "0: from all iif lo lookup local",
            "100: from all lookup local",
            "0: from all lookup main\n0: from all lookup local",
        ] {
            assert!(
                check(family, rule)
                    .unwrap_err()
                    .to_string()
                    .contains("本机路由表"),
                "{rule}"
            );
        }
    }
}

#[test]
fn numeric_and_named_hit_counters() {
    let session = Session {
        id: "1234abcd".into(),
        target: Target {
            ipv6: true,
            ..single()
        },
        ..Session::default()
    };
    let run = |tool: &str, args: &[&str]| {
        let ["-w", "2", "-t", table, "-n", "-v", "-x", "-L", chain] = args else {
            panic!("{args:?}")
        };
        Ok(match (tool, *table, *chain) {
            ("iptables", "mangle", "CFR_1234abcd_I") => "11 123 TPROXY tcp dpt:!53\n2 5 TPROXY 17\n8 123 TPROXY 6 tcp dpt:53\n1 7 TPROXY udp udp dpt:53",
            ("ip6tables", "mangle", "CFR_1234abcd_I") => "4 6 TPROXY 6\n7 2 TPROXY udp\n2 9 TPROXY tcp --on-port 11053\n3 11 TPROXY 17 udp dpt:53",
            _ => panic!("{tool} {args:?}"),
        }
        .into())
    };
    assert_eq!(
        serde_json::to_value(counters(&session, &run).unwrap()).unwrap(),
        serde_json::json!({"tcp":15,"udp":9,"dns":14,"tcp6":4,"udp6":7,"dns_tcp":8,"dns_udp":1,"dns_tcp6":2,"dns_udp6":3,"dns_bytes":150,"data_bytes":136})
    );
    for text in [
        "1 2 TPROXY 6",
        "3 4 TPROXY 17",
        "bad 4 TPROXY 6\n1 3 TPROXY 17",
    ] {
        assert!(counters(&session, &|_, _| Ok(text.to_owned())).is_err());
    }
}
