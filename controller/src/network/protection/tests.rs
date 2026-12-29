use std::cell::RefCell;
use std::collections::HashMap;

use super::*;
use crate::network::RunError;
use crate::network::tests::single;
use crate::store::TestDir;

// protection_test.go: TestGuardReadbackAndTeardown
#[test]
fn guard_readback_and_teardown() {
    let p = Protection {
        id: "fedcba98".into(),
        apps: single().apps,
        ..Protection::default()
    };
    for v6 in [false, true] {
        let rows = p.rules(v6);
        let (users, drop) = p.chains();
        let build = |lines: &[String]| {
            format!(
                "-P POSTROUTING ACCEPT\n-N {users}\n-N {drop}\n{}\n-A POSTROUTING -j FOREIGN\n",
                lines.join("\n")
            )
        };
        let dump = build(&rows);
        assert!(p.matches(&dump, v6));
        let jump = "-A POSTROUTING -o wlan0 -j rom";
        assert!(!p.matches(&format!("-N rom\n{jump}\n-A rom -j ACCEPT\n{dump}"), v6));
        assert!(!p.matches(&format!("{jump}\n{dump}"), v6));
        assert!(!p.matches(&format!("{dump}{}", rows[0]), v6));
        assert!(!p.matches(&format!("-N rom\n-A {users} -j rom\n{dump}"), v6));
        assert!(p.matches(&dump.replacen("::ffff:0:0/96", "::ffff:0.0.0.0/96", 1), v6));
        for i in 0..rows.len() {
            let mut less = rows.clone();
            less.remove(i);
            assert!(!p.matches(&build(&less), v6), "missing rule {i}");
        }
        assert!(!p.matches(&format!("-A POSTROUTING -j ACCEPT\n{dump}"), v6));
        assert!(!p.matches(&format!("{dump}-A {users} -j RETURN\n"), v6));
        assert!(!p.remove(&dump).contains("FOREIGN"));
        assert!(p.remove(&dump).contains("-D POSTROUTING"));
        assert!(p.remove("-P OUTPUT DROP\n").is_empty());
    }
}

// protection_test.go: TestGuardAtomicFailureAndReboot
#[test]
fn guard_atomic_failure_and_reboot() {
    let dir = TestDir::new();
    let store = &dir.store;
    for failure in ["iptables-restore", "ip6tables-restore", "readback", ""] {
        let block: RefCell<HashMap<String, String>> = RefCell::default();
        const OTHER: &str = "-N OTHER\n-A POSTROUTING -j OTHER\n";
        let run = |name: &str, args: &[&str]| {
            let mut block = block.borrow_mut();
            match name {
                "cmd" => Ok("package:test.concord.one uid:10100\n".into()),
                "iptables" | "ip6tables" => Ok(format!(
                    "{}{OTHER}",
                    block.get(name).map(String::as_str).unwrap_or_default()
                )),

                "iptables-restore" | "ip6tables-restore" => {
                    assert_eq!(args.len(), 1);
                    assert!(!args[0].contains("OTHER"));
                    let tool = name.strip_suffix("-restore").unwrap();
                    if args[0].contains("-X ") {
                        assert!(!block.get(tool).unwrap().is_empty());
                        assert!(args[0].contains("-D POSTROUTING "));
                        block.remove(tool);
                        return Ok(String::new());
                    }
                    if failure == name {
                        return Err(RunError::rejected("test error"));
                    }
                    let p = current(store, NEXT_PROTECTION).unwrap().unwrap();
                    assert!(!p.ready);
                    let v6 = tool == "ip6tables";
                    assert_eq!(p.count, if v6 { 2 } else { 1 });
                    assert_eq!(args[0], p.install(v6));
                    let (users, drop) = p.chains();
                    let mut rows = format!("-N {users}\n-N {drop}\n{}\n", p.rules(v6).join("\n"));
                    if failure == "readback" {
                        rows.push_str(&format!("-A {users} -j RETURN\n"));
                    }
                    block.insert(tool.to_string(), rows);
                    Ok(String::new())
                }
                _ => panic!("{name}"),
            }
        };
        let result = prepare_protection(store, true, &single(), &run);
        if !failure.is_empty() {
            assert!(result.is_err());
            assert!(block.borrow().is_empty());
            assert!(!has_protection(store));
            continue;
        }
        assert!(result.unwrap());
        assert_eq!(block.borrow().len(), 2);
        commit_protection(store, true, true, &run).unwrap();
        let p = current(store, PROTECTION_FILE).unwrap().unwrap();
        assert!(p.ready);
        assert!(!prepare_protection(store, true, &single(), &run).unwrap());
        block.borrow_mut().clear();
        assert!(repair_protection(store, &run).unwrap());
        assert!(!repair_protection(store, &run).unwrap());
        let mut replacement = current(store, PROTECTION_FILE).unwrap().unwrap();
        assert_ne!(replacement.id, p.id);
        assert_eq!(replacement.apps, p.apps);
        replacement.boot = "00000000-0000-0000-0000-000000000000".into();
        store.save_json(PROTECTION_FILE, &replacement).unwrap();
        release_guard(store, PROTECTION_FILE, &run).unwrap();
        assert!(!has_protection(store));
        assert_eq!(block.borrow().len(), 2);
    }
}

#[test]
fn observing_partial_and_old_protection_never_writes() {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut p = Protection {
        apps: single().apps,
        boot: boot_id().unwrap(),
        id: "c0dec0de".into(),
        count: 1,
        ..Protection::default()
    };
    store.save_json(NEXT_PROTECTION, &p).unwrap();
    let before = store.read(NEXT_PROTECTION).unwrap();
    let mut out = json!({"running":true,"capture":{"count":1}});
    describe_protection(store, &mut out);
    assert_eq!(out["protection"], json!({"count":1,"blocked":true}));
    assert_eq!(
        out["networkFault"],
        "异常阻断状态未确认，请点停止并解除阻断"
    );
    assert_eq!(store.read(NEXT_PROTECTION).unwrap(), before);
    assert!(!store.exists(PROTECTION_FILE));

    p.boot = "00000000-0000-0000-0000-000000000000".into();
    store.save_json(NEXT_PROTECTION, &p).unwrap();
    let mut out = json!({});
    describe_protection(store, &mut out);
    assert_eq!(out, json!({}));
    assert!(store.exists(NEXT_PROTECTION));
    let _lock = store.lock("network.lock").unwrap();
    purge_stale_protection(store).unwrap();
    assert!(!has_protection(store));
}

#[test]
fn refused_guard_removal_keeps_retry_evidence() {
    let dir = TestDir::new();
    let store = &dir.store;
    let p = Protection {
        apps: single().apps,
        boot: boot_id().unwrap(),
        id: "c0dec0de".into(),
        count: 2,
        ready: true,
    };
    store.save_json(PROTECTION_FILE, &p).unwrap();
    let before = store.read(PROTECTION_FILE).unwrap();
    let run = |tool: &str, args: &[&str]| match tool {
        "iptables" | "ip6tables" => Ok(format!("-N {}\n", p.chains().0)),
        "iptables-restore" | "ip6tables-restore" => {
            assert_eq!(
                args,
                ["*mangle\n-F CFB_c0dec0de_U\n-X CFB_c0dec0de_U\nCOMMIT\n"]
            );
            Err(RunError::rejected("denied"))
        }
        _ => panic!("{tool}"),
    };
    assert_eq!(
        release_protection(store, &run).unwrap_err().to_string(),
        "iptables 异常阻断尚未解除，请点停止重试\nip6tables 异常阻断尚未解除，请点停止重试"
    );
    assert_eq!(store.read(PROTECTION_FILE).unwrap(), before);
    release_protection(store, &|_, _| Ok(String::new())).unwrap();
    assert!(!has_protection(store));
}

#[test]
fn protection_record_requires_known_fields_at_every_level() {
    let dir = TestDir::new();
    let store = &dir.store;
    let data = format!(
        r#""Boot":"{}","ID":"c0dec0de","Ready":true,"Count":2,"Apps":[{{"package":"test.app","uid":10101}}]"#,
        boot_id().unwrap()
    );
    let save = |member: &str| {
        store
            .save(PROTECTION_FILE, format!("{{{member},{data}}}").as_bytes())
            .unwrap();
    };
    for member in [
        r#""uid":null"#,
        r#""APPS":[{"Boot":null}]"#,
        r#""APPS":[{"UID":"10101"}]"#,
        r#""Count":true"#,
        r#""Extra":null"#,
    ] {
        save(member);
        let before = store.read(PROTECTION_FILE).unwrap();
        let blocked = release_guard(store, PROTECTION_FILE, &|_, _| {
            panic!("malformed journal executed a command")
        });
        assert_eq!(blocked.unwrap_err().to_string(), DAMAGED, "{member}");
        assert_eq!(store.read(PROTECTION_FILE).unwrap(), before);
    }
    // A null struct initializes an empty slot. A later object can fill it.
    save(r#""APPS":[null]"#);
    assert!(load(store, PROTECTION_FILE).unwrap().unwrap().ready);
}

#[test]
fn recycled_uid_is_pruned_only_after_both_new_hooks_are_verified() {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut old = Protection {
        boot: boot_id().unwrap(),
        id: "aa55aa55".into(),
        apps: single().apps,
        ready: true,
        count: 2,
    };
    old.apps.push(Identity {
        package: "test.concord.two".into(),
        uid: 10101,
    });
    store.save_json(PROTECTION_FILE, &old).unwrap();
    let before = store.read(PROTECTION_FILE).unwrap();
    let live = RefCell::new([vec![old.clone()], vec![old.clone()]]);
    let reject_v6 = std::cell::Cell::new(true);
    let run = |name: &str, args: &[&str]| {
        if name == "cmd" {
            return Ok("package:test.concord.one uid:10100\npackage:test.reassigned uid:10101\npackage:test.concord.two uid:10301\n".into());
        }
        let v6 = match name.trim_end_matches("-restore") {
            "iptables" => false,
            "ip6tables" => true,
            _ => panic!("{name}"),
        };
        let i = usize::from(v6);
        let mut families = live.borrow_mut();
        let mut dump = String::new();
        for p in &families[i] {
            let (users, drop) = p.chains();
            dump.push_str(&format!(
                "-N {users}\n-N {drop}\n{}\n",
                p.rules(v6).join("\n")
            ));
        }
        if !name.ends_with("-restore") {
            assert_eq!(args, ["-w", "2", "-t", "mangle", "-S"]);
            return Ok(dump);
        }
        let next = load(store, NEXT_PROTECTION).unwrap().unwrap();
        assert_eq!(next.apps, single().apps);
        assert_eq!(store.read(PROTECTION_FILE).unwrap(), before);
        if args[0].contains("-X ") {
            let remove = if next.ready {
                assert!(
                    families
                        .iter()
                        .all(|rules| rules.first().unwrap().id == next.id)
                );
                &old
            } else {
                assert!(
                    families
                        .iter()
                        .all(|rules| rules.last().unwrap().id == old.id)
                );
                &next
            };
            assert_eq!(args, [remove.remove(&dump)]);
            families[i].retain(|p| p.id != remove.id);
        } else {
            assert!(!next.ready);
            assert_eq!(args, [next.install(v6)]);
            assert!(
                families
                    .iter()
                    .all(|rules| rules.last().unwrap().id == old.id)
            );
            if v6 && reject_v6.replace(false) {
                return Err(RunError::rejected("injected IPv6 failure"));
            }
            families[i].insert(0, next);
        }
        Ok(String::new())
    };

    let plan = crate::network::parse_access(br#"{"network":"apps","enabled":true,"mode":"include","protect":true,"allow":["test.concord.one","gone.app"],"deny":[]}"#).unwrap();
    let target = plan.resolve(&run, 17892, 11053).unwrap();
    assert_eq!(target.missing, ["gone.app"]);
    assert!(prepare_protection(store, true, &target, &run).is_err());
    assert!(!store.exists(NEXT_PROTECTION));
    assert_eq!(store.read(PROTECTION_FILE).unwrap(), before);
    old.verify(&run).unwrap();
    assert!(live.borrow().iter().all(|rules| rules.len() == 1));

    let staged = prepare_protection(store, true, &target, &run).unwrap();
    commit_protection(store, true, staged, &run).unwrap();
    let new = load(store, PROTECTION_FILE).unwrap().unwrap();
    assert!(new.ready && new.id != old.id);
    assert_eq!(new.apps, single().apps);
    assert!(!store.exists(NEXT_PROTECTION));
    new.verify(&run).unwrap();
    assert!(live.borrow().iter().all(|rules| rules.len() == 1));
}
