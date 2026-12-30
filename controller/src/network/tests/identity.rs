use serde_json::json;

use super::*;
use crate::network::access::ranges;

fn parse(plan: &AccessPlan) -> anyhow::Result<AccessPlan> {
    parse_access(&serde_json::to_vec(plan)?)
}

#[test]
fn ipv6_rejection_is_only_the_new_install_default() -> anyhow::Result<()> {
    let dir = crate::store::TestDir::new();
    let s = &dir.store;
    let mut plan = read_access(s)?;
    assert!(plan.reject_ipv6 && parse(&plan)?.reject_ipv6);
    plan.ipv6 = true;
    assert!(parse(&plan).is_err());
    s.save(
        ACCESS_FILE,
        br#"{"network":"apps","mode":"exclude","allow":[],"deny":[]}"#,
    )?;
    assert!(!read_access(s)?.reject_ipv6);
    Ok(())
}

#[test]
fn fake_ip_requires_all_apps() -> anyhow::Result<()> {
    let dir = crate::store::TestDir::new();
    let mut plan = read_access(&dir.store)?;
    plan.dns = "fake-ip".into();
    let target = parse(&plan)?.resolve(&|_, _| Ok(String::new()), 17892, 11053)?;
    assert_eq!(target.dns, "fake-ip");
    assert!(target.valid());
    plan.enabled = true;
    for mode in ["include", "exclude"] {
        plan.mode = mode.into();
        assert!(parse(&plan).is_err());
    }
    plan.enabled = false;
    plan.network = "loopback".into();
    assert!(parse(&plan).is_err());
    Ok(())
}

#[test]
fn tether_uses_only_netd_downstreams() {
    let rules = "21000: from all iif ap0 lookup wlan0
                 21000: from all iif ap0 lookup rmnet0
                 21000: from all iif rndis0 lookup 1023
                 21000: from all iif bt-pan lookup wlan0
                 21000: from all iif wlan+ lookup 1023
                 21000: from all iif lo lookup 1023
                 22000: from all iif wlan0 lookup 1023
                 21000: from all iif wlan0 unreachable";
    let state = tether_state(&|_, args| {
        Ok(if args[0] == "-4" {
            rules.into()
        } else {
            "2: wlan0 inet6 2001:db8::5/64 scope global".into()
        })
    })
    .unwrap();
    assert_eq!(state.interfaces, ["ap0", "bt-pan", "rndis0"]);
    assert_eq!(state.local[0].to_string(), "2001:db8::5");
}

// network_test.go: TestAccessPlan
#[test]
fn access_plan() {
    let packages = "package:test.concord.one uid:10100\npackage:test.concord.two uid:10101\npackage:test.concord.other uid:10200\npackage:test.concord.shared uid:10001\npackage:test.other uid:10001\npackage:system.low uid:1000\n";
    let run = |name: &str, args: &[&str]| {
        assert_eq!(name, "cmd");
        if args == ["user", "list"] {
            return Ok(String::new());
        }
        assert_eq!(args, ["package", "list", "packages", "-U", "--user", "0"]);
        Ok(packages.to_owned())
    };
    let resolve = |plan: &AccessPlan| plan.resolve(&run, 17892, 11053);
    let mut a = AccessPlan {
        network: "apps".into(),
        mode: "include".into(),
        enabled: true,
        allow: vec!["test.concord.one".into()],
        deny: vec!["test.concord.other".into()],
        dns: SERVER.into(),
        ..AccessPlan::default()
    };
    let configuration = parse(&a).unwrap();
    assert!(resolve(&configuration).unwrap().equal(&single()));
    a.mode = "exclude".into();
    let excluded = resolve(&a).unwrap();
    assert_eq!(excluded.users, [0]);
    assert_eq!(ranges(&excluded.apps), ["10200"]);
    a.enabled = false;
    let got = resolve(&a).unwrap();
    assert_eq!(got.users, [0]);
    assert!(got.apps.is_empty() && got.valid());
    a.mode = "include".into();
    a.enabled = true;
    a.allow = vec![
        "test.old".into(),
        "test.concord.shared".into(),
        "test.other".into(),
    ];
    let shared = resolve(&a).unwrap();
    assert_eq!(ranges(&shared.apps), ["10001"]);
    assert_eq!(shared.missing, ["test.old"]);
    assert!(shared.check(&run).is_ok());
    a.allow.clear();
    assert!(resolve(&a).unwrap().apps.is_empty());
    let trailing = format!("{} {{}}", serde_json::to_string(&a).unwrap());
    for input in ["{}", "null", &trailing] {
        assert!(parse_access(input.as_bytes()).is_err(), "{input}");
    }
    for invalid in ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "a;echo"] {
        a.dns = invalid.into();
        assert!(parse(&a).is_err(), "{invalid}");
    }
}

#[test]
fn allow_list_tracks_reinstalled_and_missing_packages() -> anyhow::Result<()> {
    let p = parse_access(br#"{"network":"apps","enabled":true,"mode":"include","allow":["a.one","a.two"],"deny":[],"protect":true}"#)?;
    let resolve = |packages: &str| p.resolve(&|_, _| Ok(packages.to_owned()), 17892, 11053);
    let old = resolve("package:a.one uid:10042\npackage:a.two uid:10043")?;
    let next = resolve("package:a.one uid:10046\npackage:another.app uid:10043")?;
    assert!(old.same_listeners(&next) && !old.equal(&next));
    assert_eq!(next.missing, ["a.two"]);
    assert_eq!(ranges(&next.apps), ["10046"]);
    let empty = resolve("package:another.app uid:10043")?;
    assert!(empty.valid() && empty.apps.is_empty());
    assert_eq!(empty.missing, p.allow);
    replace_users("1234abcd", &empty, &|_, args| {
        assert_eq!(args, ["*mangle\n-F CFR_1234abcd_U\nCOMMIT\n"]);
        Ok(String::new())
    })?;
    Ok(())
}

#[test]
fn locked_profile_is_skipped_only_when_browsing_or_unselected() {
    let run = |_: &str, args: &[&str]| match args {
        ["user", "list"] => Ok("UserInfo{10:Work:30}".to_owned()),
        [.., "--user", "10"] => Err(RunError::timeout()),
        [.., "--user", "0"] => Ok("package:a.app uid:10100".to_owned()),
        _ => panic!("unexpected command"),
    };
    let mut plan = AccessPlan {
        enabled: true,
        mode: "include".into(),
        allow: vec!["a.app".into(), "10:b.work".into()],
        protect: true,
        ..Default::default()
    };
    assert_eq!(list_apps(&run).unwrap()["apps"][0]["uid"], 10100);
    assert!(plan.resolve(&run, 17892, 11053).is_err());
    plan.allow.pop();
    let owner_only = |name: &str, args: &[&str]| {
        assert_ne!(args.last(), Some(&"10"));
        run(name, args)
    };
    let target = plan.resolve(&owner_only, 17892, 11053).unwrap();
    assert_eq!(target.apps[0].uid, 10100);
    target.check(&owner_only).unwrap();
    assert!(list_apps(&|_, _| Err(RunError::rejected("denied"))).is_err());
}

// protection_test.go: TestGuardAccessRequiresExplicitScope
#[test]
fn guard_access_requires_explicit_scope() {
    let mut p = AccessPlan {
        network: "apps".into(),
        enabled: true,
        mode: "include".into(),
        allow: vec!["test.app.one".into()],
        protect: true,
        ..AccessPlan::default()
    };
    parse(&p).unwrap();
    for exceptions in [
        json!({"noWifi":true}),
        json!({"noMobile":true}),
        json!({"tcpOnly":true}),
        json!({"skipIke":true}),
        json!({"skipQuic":true}),
        json!({"cidrs":"198.18.0.0/24"}),
    ] {
        p.filter = serde_json::from_value(exceptions).unwrap();
        assert!(parse(&p).is_err(), "{:?}", p.filter);
    }
    p.filter = Bypass::default();
    for transform in [
        |q: &mut AccessPlan| q.allow.clear(),
        |q: &mut AccessPlan| q.network = "loopback".into(),
        |q: &mut AccessPlan| q.enabled = false,
        |q: &mut AccessPlan| q.mode = "exclude".into(),
    ] {
        let mut q = p.clone();
        transform(&mut q);
        assert!(parse(&q).is_err(), "{q:?}");
    }
}

#[test]
fn hidden_uid_shares_and_ambiguous_packages_are_labelled() {
    let run = |name: &str, args: &[&str]| {
        assert_eq!(name, "cmd");
        if args == ["user", "list"] {
            return Ok(String::new());
        }
        Ok(match args {
            ["package","list","packages","-U","--user","0"] =>
                "package:z.system uid:11001\npackage:a.work uid:11002\npackage:unlisted uid:11002\npackage:b.app uid:11004\npackage:b.app uid:11005\npackage:c.good uid:11999\npackage:user.ten uid:1011999\n",
            ["package","list","packages","-3","--user","0"] =>
                "package:a.work\npackage:b.app\npackage:c.good\n",
            _=>panic!("unexpected command"),
        }.to_owned())
    };
    assert_eq!(
        list_apps(&run).unwrap(),
        json!({"apps":[
            {"package":"a.work","uid":11002,"shared":true},
            {"package":"b.app","uid":11005,"shared":true},
            {"package":"c.good","uid":11999},
            {"package":"z.system","uid":11001,"system":true}
        ]})
    );
    let plan =
        parse_access(br#"{"network":"apps","mode":"exclude","allow":[],"deny":[]}"#).unwrap();
    let t = plan.resolve(&run, 21111, 21112).unwrap();
    assert_eq!(t.users, [0]);
    assert!(t.apps.is_empty());
    assert_eq!((t.proxy_port(), t.resolver_port()), (21111, 21112));
    assert!(t.check(&run).is_ok());
}

#[test]
fn whole_user_ranges_follow_shared_uid_exceptions() -> anyhow::Result<()> {
    let run = |_: &str, args: &[&str]| {
        Ok(match args {
            ["user", "list"] => "UserInfo{10:work:0}",
            [.., "0"] => "package:a.one uid:10042\npackage:a.two uid:10042",
            [.., "10"] => "package:a.one uid:1010042",
            _ => unreachable!(),
        }
        .to_owned())
    };
    let mut p = parse_access(br#"{"network":"apps","enabled":true,"mode":"exclude","allow":[],"deny":["gone.app","a.one","a.two"]}"#)?;
    let target = p.resolve(&run, 17892, 11053)?;
    assert_eq!(target.apps.len(), 1);
    replace_users("1234abcd", &target, &|_, args| {
        assert_eq!(
            args[0],
            "*mangle\n-F CFR_1234abcd_U\n-A CFR_1234abcd_U -m owner --uid-owner 10042 -j RETURN\n-A CFR_1234abcd_U -m owner --uid-owner 10000-19999 -j CFR_1234abcd_O\n-A CFR_1234abcd_U -m owner --uid-owner 1010000-1019999 -j CFR_1234abcd_O\nCOMMIT\n"
        );
        Ok(String::new())
    })?;
    p.enabled = false;
    let all = p.resolve(
        &|_, args| {
            assert_eq!(args, ["user", "list"]);
            Ok("UserInfo{10:work:0}".into())
        },
        17892,
        11053,
    )?;
    assert_eq!(all.users, [0, 10]);
    assert!(all.apps.is_empty() && !all.is_empty());
    all.check(&|_, _| panic!("whole ranges do not depend on installed packages"))?;
    Ok(())
}

#[test]
fn bypass_includes_clat_interfaces() {
    let filter = Bypass {
        no_mobile: true,
        ..Default::default()
    };
    let mobile = filter.selectors(false);
    assert!(mobile.iter().any(|s| s == "-o v4-rmnet+"));
    assert!(mobile.iter().any(|s| s == "-o v4-ccmni+"));
    assert!(mobile.iter().any(|s| s == "-o v4-pdp+"));
    assert!(mobile.iter().any(|s| s == "-o v4-wwan+"));
    assert!(!mobile.iter().any(|s| s == "-o v4-wlan+"));
    let wifi = Bypass {
        no_wifi: true,
        ..Default::default()
    };
    assert_eq!(wifi.selectors(false), ["-o wlan+", "-o v4-wlan+"]);
}

#[test]
fn filters_validate_canonical_networks_and_host_names() {
    for text in [
        "0.0.0.0/0",
        "10.0.0.0/08",
        "10.0.0.0/+8",
        "::ffff:10.0.0.0/104",
        "fe80::%wlan/64",
        "2001:0db8::/32 2001:db8::/32",
    ] {
        let filter = Bypass {
            cidrs: text.into(),
            ..Default::default()
        };
        assert!(filter.check().is_err(), "{text}");
    }
    let filter = Bypass {
        cidrs: "192.0.2.4/32 2001:0db8:0:1::/64".into(),
        hosts: "192.0.2.17 One.Example\n::1 two.example".into(),
        ..Default::default()
    };
    filter.check().unwrap();
    assert_eq!(filter.selectors(false), ["-d 192.0.2.4/32"]);
    assert_eq!(filter.selectors(true), ["-d 2001:db8:0:1::/64"]);
    let hosts = filter.host_map().unwrap();
    assert_eq!(hosts["cfr-probe.invalid"], "192.0.2.37");
    assert_eq!(hosts["one.example"], "192.0.2.17");
    assert_eq!(hosts["two.example"], "::1");
    for name in [
        "127.0.0.1",
        "::1",
        "bad_name",
        "bad..name",
        "-bad.name",
        "bad-.name",
    ] {
        assert!(!domain_name(name), "{name}");
    }
}

#[test]
fn access_preserves_ordered_member_validation() {
    let input = br#"{"network":"apps","mode":"include","allow":["x.test","y.test"],"ALLOW":[null],"deny":[],"enabled":true,"ENABLED":null,"filter":{"noWifi":true},"FILTER":{"TCPONLY":true}}"#;
    let plan = parse_access(input).unwrap();
    assert_eq!(plan.allow, ["x.test"]);
    assert!(plan.enabled && plan.filter.no_wifi && plan.filter.tcp_only);

    for member in [
        r#""NETWORK":true"#,
        r#""ALLOW":[1]"#,
        r#""Enabled":7"#,
        r#""FILTER":{"tcpOnly":"bad"}"#,
        r#""filter":{"enabled":null}"#,
    ] {
        let input = format!(
            r#"{{{member},"network":"apps","mode":"include","allow":[],"deny":[],"enabled":false,"filter":{{"tcpOnly":false}}}}"#
        );
        assert_eq!(
            parse_access(input.as_bytes()).unwrap_err().to_string(),
            "应用访问控制设置不完整"
        );
    }
    let input = br#"{"network":"apps","mode":"include","allow":[null],"deny":[]}"#;
    assert_eq!(
        parse_access(input).unwrap_err().to_string(),
        "名单中有无效应用，请重新选择"
    );
}

#[test]
fn duplicate_package_in_other_users() {
    let run = |_: &str, args: &[&str]| {
        Ok(match args {
            ["user", "list"] => "UserInfo{0:owner:0}\nUserInfo{10:work:0}\nUserInfo{999:clone:0}",
            [.., "0"] => "package:test.app uid:10134",
            [.., "10"] => "package:test.app uid:1010134\npackage:wrong.app uid:99910134",
            [.., "999"] => "package:test.app uid:99910134",
            _ => unreachable!(),
        }
        .to_owned())
    };
    let p=parse_access(br#"{"network":"apps","mode":"include","enabled":true,"allow":["0:test.app","test.app","999:test.app","10:test.app"],"deny":[],"dns":"device"}"#).unwrap();
    let t = p.resolve(&run, 17892, 11053).unwrap();
    assert_eq!(ranges(&t.apps), ["10134", "1010134", "99910134"]);
    assert!(t.valid() && t.check(&run).is_ok());
    let unavailable = |name: &str, args: &[&str]| {
        if args == ["user", "list"] {
            Err(RunError::timeout())
        } else {
            run(name, args)
        }
    };
    assert!(p.resolve(&unavailable, 17892, 11053).is_err());
}
