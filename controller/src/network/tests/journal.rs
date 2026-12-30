use super::*;
use crate::network::{batch::operations, policy::policy};
use crate::store::TestDir;
use std::cell::Cell;

// network_test.go: TestRollbackEveryStep and rollbackEachOperation
#[test]
fn rollback_every_step() {
    for batch in [false, true] {
        let dir = TestDir::new();
        let store = &dir.store;
        for (v6, dns, reject) in [
            (false, "", false),
            (false, SERVER, false),
            (true, "", false),
            (true, SERVER, false),
            (false, SERVER, true),
        ] {
            let app = Target {
                ipv6: v6,
                reject_ipv6: reject,
                dns: dns.into(),
                ..single()
            };
            let mut base = new_session(app).unwrap();
            base.batch = batch;
            let ops = operations(&base.target, &base.id, batch);
            assert!(ops.len() >= 5);
            if batch {
                assert_eq!(
                    ops.len(),
                    if dns.is_empty() {
                        6 + 6 * usize::from(v6)
                    } else {
                        15 + usize::from(v6) + 2 * usize::from(reject)
                    }
                );
            } else {
                assert!(ops.len() >= 20);
            }
            assert!(ops.last().unwrap().args.join(" ").contains("OUTPUT "));
            for fail in 0..=ops.len() {
                let mut s = base.clone();
                let installed = Cell::new(0usize);
                let undo = Cell::new(false);
                let run = |name: &str, args: &[&str]| {
                    if args.contains(&"14567")
                        || (args.contains(&"INPUT") && args.contains(&"--set-xmark"))
                    {
                        return Ok(String::new());
                    }
                    let n = installed.get();
                    let journal = store.load::<Session>(CAPTURE_FILE).unwrap();
                    assert!(!journal.ready);
                    assert_eq!(journal.count, if undo.get() { n } else { n + 1 });
                    if undo.get() {
                        assert!(n > 0, "removed extra object");
                        installed.set(n - 1);
                        let op = &ops[n - 1];
                        assert_eq!(op.tool, name);
                        assert_eq!(args, op.undo, "failure at {fail}, undo at {n}");
                        return Ok(String::new());
                    }
                    let op = &ops[n];
                    assert_eq!(op.tool, name);
                    assert_eq!(args, op.args, "install at {n}");
                    if n == fail {
                        undo.set(true);
                        return Err(RunError::rejected("injected add failure"));
                    }
                    installed.set(n + 1);
                    Ok(String::new())
                };

                let result = attach(store, &mut s, &run);
                if fail == ops.len() {
                    result.unwrap();
                    let mut saved = read_session(store).unwrap().unwrap();
                    assert!(saved.target.equal(&s.target));
                    assert_eq!(saved.count, s.count);
                    assert!(!saved.ready && s.ready);
                    undo.set(true);
                    detach(store, &mut saved, &run).unwrap();
                } else {
                    assert!(result.is_err(), "missed failure at {fail}");
                }
                assert_eq!(installed.get(), 0, "incomplete rollback at {fail}");
                assert!(!store.exists(CAPTURE_FILE));
            }
        }
    }
}

// network_test.go: TestInterruptedCleanup
#[test]
fn interrupted_cleanup() {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut s = new_session(single()).unwrap();
    s.batch = false;
    let n = Cell::new(0);
    let run = |_: &str, _: &[&str]| {
        n.set(n.get() + 1);
        match n.get() {
            5 => Err(RunError::timeout()),
            7 => {
                let mut e = RunError::rejected("denied");
                e.output = "Permission denied".into();
                Err(e)
            }
            _ => Ok(String::new()),
        }
    };
    assert!(attach(store, &mut s, &run).is_err());
    let mut saved = read_session(store).unwrap().unwrap();
    assert_eq!(saved.count, 4);
    assert!(!saved.ready);
    detach(store, &mut saved, &run).unwrap();
    assert!(!store.exists(CAPTURE_FILE));
    assert_eq!(n.get(), 15);

    s.boot = "00000000-0000-0000-0000-000000000000".into();
    store.save_json(CAPTURE_FILE, &s).unwrap();
    assert!(!detach_current(store, &run).unwrap());
    assert!(!store.exists(CAPTURE_FILE));
    assert_eq!(n.get(), 15);

    s.id = "not_shell; echo".into();
    store.save_json(CAPTURE_FILE, &s).unwrap();
    assert!(read_session(store).is_err());
    assert!(policy(&s.target, &s.id).is_empty());
}

#[test]
fn capture_keeps_unknown_extensions_but_rejects_malformed_fields() {
    let dir = TestDir::new();
    let store = &dir.store;
    let data = format!(
        r#""Boot":"{}","ID":"c0dec0de","Ready":false,"Count":1,"Target":{{"apps":[{{"package":"test.app","uid":10101}}]}}"#,
        boot_id().unwrap()
    );
    let save = |member: &str| {
        store
            .save(CAPTURE_FILE, format!("{{{member},{data}}}").as_bytes())
            .unwrap();
    };
    for member in [
        r#""uid":true"#,
        r#""EXTRA":{"Boot":1}"#,
        r#""TARGET":{"apps":[null]}"#,
        r#""Target":{"filter":{"Ready":null},"Count":false}"#,
        r#""TARGET":{"apps":[{"ID":true,"filter":false}]}"#,
    ] {
        save(member);
        assert_eq!(read_session(store).unwrap().unwrap().count, 1, "{member}");
    }
    for member in [
        r#""COUNT":"1""#,
        r#""BOOT":true"#,
        r#""TARGET":{"apps":[{"UID":"10101"}]}"#,
        r#""TARGET":{"apps":[["test.app",10101]]}"#,
        r#""Target":{"filter":{"tcpOnly":4}}"#,
        r#""Target":{"dns":false}"#,
    ] {
        save(member);
        let before = store.read(CAPTURE_FILE).unwrap();
        let blocked = detach_current(store, &|_, _| {
            panic!("malformed journal executed a command")
        });
        assert_eq!(
            blocked.unwrap_err().to_string(),
            "转发记录损坏，请重启并检查模块",
            "{member}"
        );
        assert_eq!(store.read(CAPTURE_FILE).unwrap(), before);
    }
}
