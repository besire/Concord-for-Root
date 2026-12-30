//! Deterministic library tests. All fixtures are private and every download
//! is supplied in order, including failed submissions and inactive previews.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;

use anyhow::{Result, ensure};
use serde_json::{Value, json};

use super::*;
use crate::settings::Preferences;
use crate::store::{Store, TestDir, json_bytes, sha256};

struct Fixture {
    dir: TestDir,
    prefs: Preferences,
    replies: RefCell<VecDeque<(String, String, String, String)>>,
    checked: RefCell<Vec<String>>,
    reject: Cell<bool>,
    id: Cell<usize>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: TestDir::new(),
            prefs: Preferences::defaults(),
            replies: RefCell::default(),
            checked: RefCell::default(),
            reject: Cell::default(),
            id: Cell::default(),
        }
    }
    fn reply(&self, link: &str, agent: &str, body: &str, quota: &str) {
        self.replies
            .borrow_mut()
            .push_back((link.into(), agent.into(), body.into(), quota.into()));
    }
    fn run(&self, action: &str, data: Value) -> Result<()> {
        command(self, action, &json_bytes(&data))
    }
    fn public(&self) -> Value {
        let mut out = json!({});
        describe_profiles(self.store(), &mut out);
        out
    }
    fn active(&self, expected: &str, secret: &str) -> Result<Value> {
        let data = String::from_utf8(self.store().read("active.yaml")?)?;
        assert!(data.contains(expected) && !data.contains(secret));
        assert!(!self.public().to_string().contains(secret));
        self.store().load("profiles.json")
    }
}

impl Runtime for Fixture {
    fn store(&self) -> &Store {
        &self.dir.store
    }
    fn preferences(&self) -> &Preferences {
        &self.prefs
    }
    fn updated_at(&self) -> i64 {
        1_780_000_000
    }
    fn fresh_id(&self) -> Result<String> {
        self.id.set(self.id.get() + 1);
        Ok(format!("{:016x}", self.id.get()))
    }
    fn fetch_as(&self, link: &str, agent: &str) -> Result<(Vec<u8>, Option<DataPlan>)> {
        let (expected, client, data, header) = self
            .replies
            .borrow_mut()
            .pop_front()
            .expect("unexpected fetch");
        assert_eq!(link, expected);
        assert_eq!(agent, client);
        Ok((data.into_bytes(), read_quota(&header)))
    }
    fn validate(&self, name: &str) -> Result<Vec<String>> {
        self.checked.borrow_mut().push(name.into());
        ensure!(!self.reject.get(), "拒绝候选");
        read_layout(&self.store().read(name)?)?;
        Ok(Vec::new())
    }
    fn replace_checked(&self, new: &[u8], old: &[u8]) -> Result<()> {
        assert_eq!(
            self.store().optional("active.yaml")?.unwrap_or_default(),
            old
        );
        if old == new {
            return Ok(());
        }
        self.store().save("candidate.yaml", new)?;
        if let Err(err) = self.validate("candidate.yaml") {
            self.store().remove("candidate.yaml")?;
            return Err(err);
        }
        self.store().rename("candidate.yaml", "active.yaml")
    }
}

fn source(name: &str) -> String {
    format!("proxies: [{{name: {name}, type: socks5, server: '127.0.0.1', port: 31001}}]")
}

#[test]
fn subscription_lifecycle() -> Result<()> {
    let fixture = Fixture::new();
    let link = "https://127.0.0.1/profile?key=dummy-token";
    for text in [
        source("First"),
        source("Second"),
        "proxies: []".into(),
        source("Third"),
    ] {
        fixture.reply(link, "", &text, "");
    }
    fixture.run("add", json!({"name":"订阅","link":link}))?;
    let read = |name: &str| fixture.active(name, "dummy-token");
    let id = read("First")?["Active"].clone();
    let sync = || fixture.run("sync", json!({"id":id}));
    sync()?;
    let second = read("Second")?;
    assert_eq!(second["Active"], id);
    assert_eq!(second["Items"].as_array().unwrap().len(), 1);
    assert!(second["Back"].is_object());
    let before = fixture.store().read("profiles.json")?;
    assert!(sync().is_err());
    assert_eq!(read("Second")?, second);
    assert_eq!(fixture.store().read("profiles.json")?, before);
    fixture.run("rollback", Value::Null)?;
    read("First")?;
    fixture.run("add", json!({"content":source("Local")}))?;
    let other = read("Local")?["Active"].clone();
    sync()?;
    assert_eq!(read("Local")?["Active"], other);
    assert_eq!(fixture.checked.borrow().last().unwrap(), "preview.yaml");
    assert!(!fixture.store().exists("preview.yaml"));
    fixture.run("activate", json!({"id":id}))?;
    read("Third")?;
    assert!(fixture.replies.borrow().is_empty());
    for name in ["profiles.json", "active.yaml", "secret"] {
        assert_eq!(
            fixture.store().path(name).metadata()?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn subscription_overrides() -> Result<()> {
    let fixture = Fixture::new();
    let secret = "secret-path-never-shown";
    let agent = "Example/1.0";
    let url = |path: &str| format!("https://127.0.0.1/{path}");
    let quota = format!("upload=21; download=43; total=100; expire=2000000000; ignored={secret}");
    for path in [secret, secret, "broken", "regroup", "new"] {
        let group = if path == "regroup" { "Unknown" } else { "Work" };
        let body = if path == "broken" {
            "proxies: []".to_string()
        } else {
            format!(
                "{}\nproxy-groups: [{{name: {group}, type: select, proxies: [Entry]}}]\n",
                source("Entry")
            )
        };
        fixture.reply(&url(path), agent, &body, &quota);
    }
    fixture.run(
        "add",
        json!({"name":"First","agent":agent,"link":url(secret)}),
    )?;
    let page = rule_page(fixture.store(), b"{}")?;
    let local = json!([
        {"type":"DOMAIN","value":"my.test","target":"Work"},
        {"type":"IP-CIDR6","value":"2001:db8::/32","target":"DIRECT"},
        {"type":"NETWORK","value":"udp","target":"REJECT"}
    ]);
    fixture.run(
        "override",
        json!({"id":page["id"], "revision":page["revision"],"custom":local}),
    )?;
    let public = fixture.public();
    assert!(!public.to_string().contains(secret));
    assert_eq!(public["profiles"][0]["quota"]["download"], 43);
    assert_eq!(public["profiles"][0]["quota"]["expire"], 2000000000);
    let id = public["active"].clone();
    fixture.run("sync", json!({"ID":id}))?;
    let current = String::from_utf8(fixture.store().read("active.yaml")?)?;
    assert!(current.contains("my.test,Work"));
    assert_eq!(current.matches("my.test").count(), 1);
    let before = fixture.store().read("profiles.json")?;
    for path in ["broken", "regroup"] {
        assert!(
            fixture
                .run(
                    "edit",
                    json!({"ID":id,"Name":"Different","Agent":agent,"Link":url(path)})
                )
                .is_err()
        );
        assert_eq!(fixture.store().read("profiles.json")?, before);
        assert_eq!(fixture.store().read("active.yaml")?, current.as_bytes());
    }
    assert!(
        fixture
            .run("edit", json!({"ID":id,"Name":"Different","Agent":"X\r\nY"}))
            .is_err()
    );
    fixture.run(
        "edit",
        json!({"ID":id,"Name":"Second","Agent":agent,"Link":url("new")}),
    )?;
    fixture.run("rollback", Value::Null)?;
    let library = fixture.active("my.test,Work", secret)?;
    assert_eq!(library["Items"][0]["ID"], id);
    assert_eq!(library["Items"][0]["Link"], url(secret));
    assert!(fixture.replies.borrow().is_empty());
    Ok(())
}

#[test]
fn failed_publication_preserves_prior_revision() -> Result<()> {
    let mut fixture = Fixture::new();
    fixture.prefs.engine.sniff = false;
    fixture.prefs.engine.override_destination = false;
    let store = fixture.store();
    store.save("secret", &[b'a'; 64])?;
    command(&fixture, "import", source("First").as_bytes())?;
    let old = store.read("active.yaml")?;
    let index = store.read("profiles.json")?;
    fixture.reject.set(true);
    assert!(command(&fixture, "import", source("Second").as_bytes()).is_err());
    assert_eq!(store.read("active.yaml")?, old);
    assert_eq!(store.read("profiles.json")?, index);
    assert!(!store.exists("profiles.next"));
    assert!(!store.exists("candidate.yaml"));
    let files: Vec<_> = std::fs::read_dir(&store.root)?
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("profile-"))
        .collect();
    assert_eq!(files, [format!("profile-{}.yaml", sha256(&old))]);
    fixture.reject.set(false);
    command(&fixture, "import", source("Second").as_bytes())?;
    let proposal = store.read("profiles.json")?;
    let active = store.read("active.yaml")?;
    for matches in [false, true] {
        store.save("profiles.json", &index)?;
        store.save("profiles.next", &proposal)?;
        let mut live = active.clone();
        if !matches {
            live.push(b'\n');
        }
        store.save("active.yaml", &live)?;
        recover_library(store, fixture.preferences())?;
        assert!(!store.exists("profiles.next"));
        assert_eq!(store.read("active.yaml")?, live);
        assert_eq!(
            &store.read("profiles.json")?,
            if matches { &proposal } else { &index }
        );
    }
    Ok(())
}

#[test]
fn strict_and_lenient_cli_member_types() -> Result<()> {
    let fixture = Fixture::new();
    let store = fixture.store();
    for data in [
        r#"[]"#,
        r#"["a"]"#,
        r#"{"name":true,"Name":"valid"}"#,
        r#"{"content":[],"CONTENT":"text"}"#,
        r#"{"Id":0,"ID":"x"}"#,
        r#"{"agent":{},"Agent":"x"}"#,
        r#"{"viaCurrent":"true"}"#,
        r#"{"viacurrent":1,"viaCurrent":true}"#,
        r#"{"link":true,"link":null,"link":""}"#,
    ] {
        assert_eq!(
            command(&fixture, "add", data.as_bytes())
                .unwrap_err()
                .to_string(),
            "配置参数有误",
            "{data}"
        );
    }
    let valid = format!(
        r#"{{"unknown":{{"id":false}},"NAME":"test","name":null,"content":"{}"}}"#,
        source("A")
    );
    command(&fixture, "add", valid.as_bytes())?;
    for data in [
        "[]",
        r#"{"query":1,"Query":"abc"}"#,
        r#"{"offset":1.0,"Offset":1}"#,
        r#"{"offset":9223372036854775808,"offset":1}"#,
        r#"{"unknown":null}"#,
    ] {
        assert_eq!(
            rule_page(store, data.as_bytes()).unwrap_err().to_string(),
            "搜索参数无效",
            "{data}"
        );
    }
    let page = rule_page(store, br#"{"query":null,"Offset":5,"offset":null}"#)?;
    assert_eq!(page["name"], "test");
    assert!(page["custom"].is_null());
    for data in [
        "{}",
        r#"{"id":false,"ID":"abc","custom":[]}"#,
        r#"{"custom":{},"Custom":[]}"#,
        r#"{"custom":[{"extra":null}],"custom":[]}"#,
        r#"{"custom":[{"id":null}]}"#,
        r#"{"custom":[],"target":null}"#,
        r#"{"custom":[{"type":1,"tyPe":"DOMAIN"}]}"#,
        r#"{"custom":[{"disabled":1,"Disabled":true}]}"#,
        r#"{"custom":[["x"]]}"#,
        r#"{"custom":[],"custom":null}"#,
    ] {
        assert_eq!(
            command(&fixture, "override", data.as_bytes())
                .unwrap_err()
                .to_string(),
            "请确认本地规则",
            "{data}"
        );
    }
    let edit = json!({"id":page["id"],"revision":page["revision"],"custom":[null]});
    assert_eq!(
        fixture.run("override", edit).unwrap_err().to_string(),
        "第 1 条本地规则，找不到对应策略组，请检查本地规则"
    );
    Ok(())
}

#[test]
fn old_index_preserves_explicit_empty_rules_until_saved() -> Result<()> {
    let fixture = Fixture::new();
    let store = fixture.store();
    command(&fixture, "import", source("A").as_bytes())?;
    let original = rule_page(store, b"{}")?;
    let mut library: Value = store.load("profiles.json")?;
    library["Items"][0]["Rules"] = json!([]);
    store.save_json("profiles.json", &library)?;
    let page = rule_page(store, b"{}")?;
    assert_eq!(page["custom"], json!([]));
    assert_ne!(page["revision"], original["revision"]);
    assert_eq!(
        page["revision"],
        sha256(&json_bytes(&json!([library["Items"][0]["Hash"], []])))
    );
    fixture.run(
        "override",
        json!({"id":page["id"],"revision":page["revision"],"custom":[]}),
    )?;
    assert_eq!(rule_page(store, b"{}")?, original);
    assert_eq!(fixture.public()["rollback"], false);
    Ok(())
}

#[test]
fn frozen_revisions_and_effective_bytes() -> Result<()> {
    // f21707d's raw hashes cover escaping and the exact field order, as
    // well as the separation between the version and the effective policy.
    let mut fixture = Fixture::new();
    fixture.prefs.engine.sniff = false;
    fixture.prefs.engine.override_destination = false;
    let store = fixture.store();
    store.save("secret", &[b'a'; 64])?;
    let text = r#"base: &local {type: socks5, port: 31001, server: 127.0.0.1}
proxies:
  - {<<: *local, name: "yes", udp: true}
  - {<<: *local, name: '02', port: 31002}
proxy-groups:
  - {name: "入口/一 & 二", proxies: [AI, Google, DIRECT], type: select}
  - {name: Google, type: select, proxies: ['02'], include-all: true, hidden: true}
  - {name: AI, type: select, proxies: ["yes", '02']}
rules:
  - DOMAIN,example.test,Google
  - MATCH,入口/一 & 二
"#;
    command(&fixture, "import", text.as_bytes())?;
    let hash = "0b2aacd5151ef355a065cc52189100412930ddcc65dfa6c5cf22da3ce4f70bd2";
    let original = store.read("active.yaml")?;
    assert_eq!(sha256(&original), hash);
    let page = rule_page(store, b"null")?;
    assert_eq!(
        page["revision"],
        "56ccae9616357cc32bf96b8e8e2371450a63104225c98f73924ce987900b8ba8"
    );
    assert_eq!(
        page["targets"],
        json!(["DIRECT", "REJECT", "入口/一 & 二", "Google", "AI"])
    );
    let custom = json!([
        {"type":"DST-PORT","value":"00053","target":"入口/一 & 二"},
        {"type":"DOMAIN","value":"LOCAL.test","target":"AI","disabled":true}
    ]);
    let edit = json!({"id":page["id"],"revision":page["revision"],"custom":custom});
    fixture.run("override", edit.clone())?;
    let edited = rule_page(store, b"{}")?;
    assert_eq!(
        edited["revision"],
        "238fa3bf812e5db4915fe74e1cfc83fa69493368f364d5d0aa7642026424bc1e"
    );
    assert_eq!(edited["custom"], custom);
    let effective = store.read("active.yaml")?;
    assert_eq!(
        sha256(&effective),
        "87f66183af66cfbfa2cddd915591e3e7985f3fc68105831026ddb541470464f3"
    );
    assert!(fixture.run("override", edit).is_err());
    assert_eq!(store.read("active.yaml")?, effective);
    let settings = fixture
        .preferences()
        .proposal(br#"{"engine":{"level":"info","sniff":true,"idle":31}}"#)?;
    let tuned = with_mode(store, &settings, &effective, "direct")?;
    assert_eq!(
        sha256(&tuned),
        "17b1caacc6e94867893acb6225d99b6f0809da09c5a543cfa8bfbd512292e0dd"
    );
    assert_eq!(store.read(&format!("profile-{hash}.yaml"))?, original);
    Ok(())
}

#[test]
fn yaml_types_and_anchors_keep_inline_boundaries() -> Result<()> {
    let fixture = Fixture::new();
    let store = fixture.store();
    let node = |option: &str| {
        format!(
            "proxies: [{{name: Node, type: socks5, server: 127.0.0.1, port: 31001, opts: {option}}}]\n"
        )
    };
    for x in [
        "2024-02-29",
        "!!timestamp 2001-12-14T21:59:43.10-05:00",
        "{false: yes}",
        "[{0: value}]",
    ] {
        let error = profile(store, node(x).as_bytes(), false)
            .unwrap_err()
            .to_string();
        assert_eq!(error, "第 1 个节点包含不支持的文件或路由选项", "{x}");
    }
    for x in ["!!timestamp 2024", "http://x/?a=b", "{x: 1, x: 2}"] {
        assert_eq!(
            profile(store, node(x).as_bytes(), false)
                .unwrap_err()
                .to_string(),
            "请导入单份 Clash YAML 配置",
            "{x}"
        );
    }
    let forbidden = format!("secret: &bad {{private_key: x}}\n{}", node("*bad"));
    assert!(profile(store, forbidden.as_bytes(), false).is_err());
    assert!(!store.exists("secret"));
    let source = format!(
        "ignored: {{x: 0, x: 1}}\n{}rules: [null, ~]\n",
        node(r#"["2024-02-29","2015-02-29",.NaN,.Inf,-.inf,".nan",-,foo:,'-,:}']"#)
    );
    command(&fixture, "import", source.as_bytes())?;
    let live = store.read("active.yaml")?;
    let text = std::str::from_utf8(&live)?;
    assert!(text.contains("MATCH,PROXY"));
    for line in [
        r#"- "2024-02-29""#,
        "- 2015-02-29",
        "- .nan",
        "- .inf",
        "- -.inf",
        r#"- ".nan""#,
        "- '-'",
        "- 'foo:'",
        "- -,:}",
    ] {
        assert!(text.contains(line), "{line}");
    }
    assert_eq!(
        with_mode(store, fixture.preferences(), &live, "rule")?,
        live
    );
    Ok(())
}

#[test]
fn bom_and_directive_compatibility() -> Result<()> {
    let fixture = Fixture::new();
    let node = source("节点");
    let base = profile(fixture.store(), node.as_bytes(), false)?;
    let expected = with_mode(fixture.store(), fixture.preferences(), &base, "rule")?;
    for little in [false, true] {
        let bytes = std::iter::once(0xfeff)
            .chain(node.encode_utf16())
            .flat_map(|ch| {
                if little {
                    ch.to_le_bytes()
                } else {
                    ch.to_be_bytes()
                }
            })
            .collect::<Vec<_>>();
        command(&fixture, "import", &bytes)?;
        assert_eq!(fixture.store().read("active.yaml")?, expected);
    }
    for invalid in [b"\xff\xfe\x41".as_slice(), b"\xfe\xff\xd8\x00"] {
        assert!(command(&fixture, "import", invalid).is_err());
    }
    for version in ["1.1", "1.2", "1.3", "2.0"] {
        let file = format!("%YAML {version}\n---\n{node}");
        assert_eq!(
            profile(fixture.store(), file.as_bytes(), false).is_ok(),
            version == "1.1"
        );
    }
    Ok(())
}

#[test]
fn provider_and_chain_imports() -> Result<()> {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut ctl = crate::Controller::new(store.clone(), store.path("ctl"));
    ctl.core = std::fs::canonicalize(
        std::env::var_os("CFR_TEST_CORE").unwrap_or_else(|| "../work/concord".into()),
    )?;
    command(&ctl, "import", include_bytes!("fixtures/chain.yaml"))?;
    let doc = decode(&store.read("active.yaml")?)?;
    assert_eq!(doc["proxies"][1]["dialer-proxy"], "Relay");
    assert_eq!(doc["rules"][4], "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT");
    for invalid in ["MATCH,unknown", "RULE-SET,missing,DIRECT"] {
        assert!(
            command(
                &ctl,
                "import",
                format!("{}\nrules: ['{invalid}']", source("A")).as_bytes()
            )
            .is_err()
        );
    }
    command(&ctl, "import", include_bytes!("fixtures/providers.yaml"))?;
    let active = store.read("active.yaml")?;
    let doc = decode(&active)?;
    assert!(doc["proxy-providers"]["remote"].get("path").is_none());
    assert_eq!(doc["proxy-groups"][1]["filter"], "^(?!.*Trial).*US");
    let remote = &doc["proxy-providers"]["remote"];
    assert_eq!(remote["exclude-type"], "http|easytier|tailscale");
    assert_eq!(remote["override"]["interface-name"], "");
    assert_eq!(remote["override"]["routing-mark"], 0);
    let view = ctl.groups()?;
    assert_eq!(view["groups"]["Main"]["all"], json!([]));
    assert!(!view.to_string().contains("example.test"));
    let target = crate::network::Target {
        dns: "device".into(),
        ipv6: true,
        ..Default::default()
    };
    let overlay = ctl.overlay(&active, &target)?;
    assert_eq!(decode(&overlay)?["proxy-groups"][3]["proxies"][0], "Main");
    store.save("startup.yaml", &overlay)?;
    ctl.validate("startup.yaml")?;
    Ok(())
}

#[test]
fn update_from_static_to_provider_group() -> Result<()> {
    let fixture = Fixture::new();
    let url = "https://example.test/sub";
    fixture.reply(url, "", include_str!("fixtures/chain.yaml"), "");
    fixture.reply(url, "", include_str!("fixtures/providers.yaml"), "");
    fixture.run("add", json!({"link":url}))?;
    let runtime = Store::new(fixture.store().path("runtime"));
    runtime.init()?;
    runtime.save_json("selected.bin", &json!({"Main":"Exit"}))?;
    fixture.run("sync", json!({"id":fixture.public()["active"]}))?;
    assert_eq!(fixture.public()["profiles"][0]["nodes"], 0);
    Ok(())
}

#[test]
fn deleted_selection_only_blocks_a_direct_fallback() -> Result<()> {
    let url = "https://example.test/sub";
    for (members, reject) in [
        ("[DIRECT, Next]", true),
        ("[Next, DIRECT]", false),
        ("[Auto, DIRECT]", false),
        ("[DIRECT, Next], default-selected: Next", false),
        ("[Next, DIRECT], default-selected: DIRECT", true),
    ] {
        let f = Fixture::new();
        f.reply(url, "", &source("Exit"), "");
        let next = format!(
            "{}
proxy-groups:
  - {{name: PROXY, type: select, proxies: {members}}}
  - {{name: Auto, type: url-test, proxies: [Next]}}",
            source("Next")
        );
        f.reply(url, "", &next, "");
        f.run("add", json!({"link":url}))?;
        let runtime = Store::new(f.store().path("runtime"));
        runtime.init()?;
        runtime.save_json("selected.bin", &json!({"PROXY":"Exit"}))?;
        let before = f.store().read("active.yaml")?;
        let result = f.run("sync", json!({"id":f.public()["active"]}));
        if reject {
            assert!(result.unwrap_err().to_string().contains("请先切换节点"));
            assert_eq!(f.store().read("active.yaml")?, before);
        } else {
            result?;
            assert_eq!(f.public()["selectionChanges"][0]["previous"], "Exit");
        }
    }
    Ok(())
}

#[test]
fn quarantined_selection_cannot_fall_back_to_direct_with_providers() -> Result<()> {
    let f = Fixture::new();
    let url = "https://example.test/sub";
    let source = "proxies: [{name: Exit, type: socks5, server: 192.0.2.1, port: 1080}]
proxy-providers: {remote: {type: http, url: 'https://example.test/nodes'}}
proxy-groups: [{name: Main, type: select, proxies: [DIRECT, Exit], use: [remote]}]";
    f.reply(url, "", source, "");
    f.reply(url, "", &source.replace("socks5", "tailscale"), "");
    f.run("add", json!({"link":url}))?;
    let runtime = Store::new(f.store().path("runtime"));
    runtime.init()?;
    runtime.save_json("selected.bin", &json!({"Main":"Exit"}))?;
    let before = f.store().read("active.yaml")?;
    assert!(f.run("sync", json!({"id":f.public()["active"]})).is_err());
    assert_eq!(f.store().read("active.yaml")?, before);
    Ok(())
}

#[test]
fn quarantine_import_keeps_only_available_members() -> Result<()> {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut ctl = crate::Controller::new(store.clone(), store.path("ctl"));
    ctl.core = std::fs::canonicalize(
        std::env::var_os("CFR_TEST_CORE").unwrap_or_else(|| "../work/concord".into()),
    )?;
    let out = ctl.run(
        "import",
        include_bytes!("fixtures/quarantine.yaml").as_slice(),
    )?;
    assert_eq!(out["profiles"][0]["nodes"], 1);
    assert_eq!(
        out["profiles"][0]["skipped"],
        json!(["ET", "TS", "Chained", "Bad"])
    );
    let view = ctl.groups()?;
    assert_eq!(view["groups"]["Main"]["all"], json!(["Good"]));
    assert_eq!(
        view["groups"]["GLOBAL"]["all"],
        json!(["Main", "Good", "DIRECT"])
    );
    let live = String::from_utf8(store.read("active.yaml")?)?;
    assert!(!live.contains("password") && !live.contains("Bad") && !live.contains("easytier"));
    assert!(live.contains("192.0.2.0/24,REJECT,no-resolve"));
    assert!(live.contains("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"));
    for bad in [
        "type: nosuch",
        "type: tailscale",
        "type: http, server: x, port: 65536",
    ] {
        assert!(
            command(
                &ctl,
                "import",
                format!("proxies: [{{name: A, {bad}}}]").as_bytes()
            )
            .is_err()
        );
        assert_eq!(store.read("active.yaml")?, live.as_bytes());
    }
    Ok(())
}

#[test]
fn subscription_schedule_and_failed_update() -> Result<()> {
    let f = Fixture::new();
    let url = "https://example.test/sub";
    f.reply(url, "", &source("A"), "");
    f.run(
        "add",
        json!({"link":url, "name":"Remote", "updateHours":12}),
    )?;
    let id = f.public()["active"].clone();
    let due = |seconds| due_subscriptions(f.store(), f.updated_at() + seconds);
    assert!(due(12 * 3600 - 1)?.is_empty());
    assert_eq!(due(12 * 3600)?, [id.as_str().unwrap()]);
    for invalid in [json!(1), json!(48), json!("12")] {
        assert!(
            f.run(
                "edit",
                json!({"id":id,"name":"Remote","updateHours":invalid})
            )
            .is_err()
        );
    }
    f.run(
        "edit",
        json!({"id":id,"name":"Remote","updateHours":24, "viaCurrent":true}),
    )?;
    assert!(due(12 * 3600)?.is_empty());
    assert_eq!(due(24 * 3600)?.len(), 1);
    let before = f.store().read("profiles.json")?;
    let mut seen = false;
    let result = command_with(
        &f,
        "sync",
        &json_bytes(&json!({"id":id})),
        &mut |link, _, via| {
            seen = via && link == url;
            anyhow::bail!("offline")
        },
    );
    assert!(seen && result.is_err());
    assert_eq!(f.store().read("profiles.json")?, before);
    f.run("edit", json!({"id":id,"name":"Remote","updateHours":0}))?;
    assert!(due(48 * 3600)?.is_empty());
    assert!(f.public()["profiles"][0].get("updateHours").is_none());
    Ok(())
}

#[test]
fn backup_excludes_credentials_and_restores_named_rules() -> Result<()> {
    let dir = TestDir::new();
    let store = &dir.store;
    let mut ctl = crate::Controller::new(store.clone(), store.path("ctl"));
    ctl.core = std::fs::canonicalize(
        std::env::var_os("CFR_TEST_CORE").unwrap_or_else(|| "../work/concord".into()),
    )?;
    let access = json!({"network":"loopback","mode":"include","allow":["org.example.app"],"deny":[],"dns":"system","enabled":true,"tether":true,"rejectIpv6":true,"wifiPause":["家, 5G"],"wifiOnly":true});
    ctl.run("access", json_bytes(&access).as_slice())?;
    ctl.run("preferences", br#"{"timeout":3100}"#.as_slice())?;
    let sub =
        json!({"name":"Personal","link":"https://example.test/token","agent":"PrivateClient"});
    command_with(&ctl, "add", &json_bytes(&sub), &mut |_, _, _| {
        Ok((b"proxies: [{name: HiddenNode, type: socks5, server: 192.0.2.1, port: 1080, username: name, password: HiddenPassword}]".to_vec(), None))
    })?;
    let page = rule_page(store, b"{}")?;
    let rules = json!([{"type":"DOMAIN","value":"site.test","target":"DIRECT"}]);
    command(
        &ctl,
        "override",
        &json_bytes(&json!({"id":page["id"],"revision":page["revision"],"custom":rules})),
    )?;
    let out = ctl.backup(&Store::new(store.path("Download")))?;
    let text = std::fs::read_to_string(out["path"].as_str().unwrap())?;
    let mut data: Value = serde_json::from_str(&text)?;
    assert_eq!(
        data,
        json!({"settings":ctl.opts,"access":access,"profiles":[{"name":"Personal","rules":rules}]})
    );
    assert!(!text.contains("Hidden") && !text.contains("token") && !text.contains("PrivateClient"));

    ctl.run("preferences", br#"{"timeout":2000}"#.as_slice())?;
    let mut empty = access.clone();
    empty["allow"] = json!([]);
    empty["tether"] = json!(false);
    empty["rejectIpv6"] = json!(false);
    empty["wifiPause"] = json!([]);
    ctl.run("access", json_bytes(&empty).as_slice())?;
    let page = rule_page(store, b"{}")?;
    command(
        &ctl,
        "override",
        &json_bytes(&json!({"id":page["id"],"revision":page["revision"],"custom":[]})),
    )?;
    command(
        &ctl,
        "add",
        &json_bytes(&json!({"name":"Local","content":source("LocalNode")})),
    )?;
    data["profiles"] = json!([{"name":"Missing","rules":[]},{"name":"Local","rules":rules},{"name":"Personal","rules":rules}]);
    store.save("first-start", b"")?;
    for (key, value) in [
        ("settings", json!({"timeout":-1})),
        ("access", json!({})),
        (
            "profiles",
            json!([{"name":"Personal","rules":[{"target":"Missing"}]}]),
        ),
    ] {
        let mut invalid = data.clone();
        invalid[key] = value;
        assert!(
            ctl.run("restore-settings", json_bytes(&invalid).as_slice())
                .is_err()
        );
        assert_eq!(ctl.opts.timeout, 2000);
        assert!(crate::network::read_access(store)?.allow.is_empty());
    }
    let before = store.read("profiles.json")?;
    let core = std::mem::replace(&mut ctl.core, store.path("unavailable"));
    assert!(
        ctl.run("restore-settings", json_bytes(&data).as_slice())
            .is_err()
    );
    ctl.core = core;
    assert_eq!(crate::settings::Preferences::load(store)?.timeout, 2000);
    assert!(crate::network::read_access(store)?.allow.is_empty());
    assert_eq!(store.read("profiles.json")?, before);
    assert!(store.exists("first-start"));
    let restored = ctl.run("restore-settings", json_bytes(&data).as_slice())?;
    assert!(restored.get("firstStart").is_none());
    assert_eq!(restored["skippedProfiles"], json!(["Missing"]));
    assert_eq!(restored["settings"]["timeout"], 3100);
    assert_eq!(restored["wifiConfigured"], true);
    assert!(restored["access"].get("wifiPause").is_none());
    assert_eq!(json!(crate::network::read_access(store)?), access);
    assert_eq!(rule_page(store, b"{}")?["custom"], rules);
    assert!(String::from_utf8(store.read("active.yaml")?)?.contains("site.test,DIRECT"));
    command(&ctl, "activate", &json_bytes(&json!({"id":page["id"]})))?;
    assert_eq!(rule_page(store, b"{}")?["custom"], rules);
    Ok(())
}

#[test]
fn local_rule_files_follow_subscription_and_keep_order() -> Result<()> {
    let f = Fixture::new();
    let link = "https://example.org/profile";
    let profile = |node| {
        format!(
            r#"{}
rule-providers:
  本地(一): {{type: file, behavior: domain, path: /never/read.list, payload: [untrusted]}}
  本地(一)2: {{type: inline, behavior: domain, payload: [example.org]}}
rules:
  - RULE-SET,本地(一)2,DIRECT
  - RULE-SET,本地(一),PROXY
  - AND,((NETWORK,TCP),(NOT,((RULE-SET,本地(一))))),REJECT
  - SUB-RULE,(RULE-SET,本地(一)),test
  - MATCH,DIRECT
sub-rules:
  test:
    - OR,((RULE-SET,本地(一),no-resolve),(RULE-SET,本地(一)2)),PROXY
    - MATCH,REJECT
"#,
            source(node)
        )
    };
    f.reply(link, "", &profile("One"), "");
    f.run("add", json!({"link":link}))?;
    let state = f.public();
    let id = &state["active"];
    assert_eq!(
        state["profiles"][0]["ruleFiles"],
        json!([{"name":"本地(一)","loaded":false}])
    );
    let active = || decode(&f.store().read("active.yaml")?);
    let skipped = active()?;
    assert_eq!(
        skipped["rules"],
        json!(["RULE-SET,本地(一)2,DIRECT", "MATCH,DIRECT"])
    );
    assert!(skipped["rule-providers"]["本地(一)"].is_null());
    assert_eq!(skipped["sub-rules"]["test"], json!(["MATCH,REJECT"]));
    let put = |text| {
        f.run(
            "rule-file",
            json!({"id":id,"name":"本地(一)","content":text}),
        )
    };
    put("# comment\n+.local.test\n\nexample.test")?;
    let loaded = active()?;
    assert_eq!(loaded["rules"], decode(profile("One").as_bytes())?["rules"]);
    assert_eq!(
        loaded["sub-rules"],
        decode(profile("One").as_bytes())?["sub-rules"]
    );
    assert_eq!(
        loaded["rule-providers"]["本地(一)"],
        json!({"type":"inline","behavior":"domain","payload":["+.local.test","example.test"]})
    );
    assert_eq!(f.public()["profiles"][0]["ruleFiles"][0]["loaded"], true);
    put("payload:\n  - updated.test\n")?;
    assert!(put("payload: []").is_err());
    f.run("rollback", json!({}))?;
    assert_eq!(active()?, loaded);
    f.run("rollback", json!({}))?;
    f.reply(link, "", &profile("Two"), "");
    f.run("sync", json!({"id":id}))?;
    assert_eq!(active()?["proxies"][0]["name"], "Two");
    assert_eq!(
        active()?["rule-providers"]["本地(一)"]["payload"],
        json!(["updated.test"])
    );
    assert_eq!(active()?["rules"], loaded["rules"]);
    f.run("sample", json!({}))?;
    put("replacement.test")?;
    f.run("rollback", json!({}))?;
    assert_eq!(
        active()?["rule-providers"]["本地(一)"]["payload"],
        json!(["replacement.test"])
    );
    Ok(())
}

#[test]
fn missing_rule_file_does_not_remove_a_different_provider() -> Result<()> {
    let f = Fixture::new();
    let profile = format!(
        "{}
rule-providers:
  local: {{type: file, behavior: domain, path: list}}
  local)other: {{type: inline, behavior: domain, payload: [test.example]}}
rules:
  - RULE-SET,local)other,REJECT
  - RULE-SET,local,PROXY
  - MATCH,DIRECT",
        source("One")
    );
    f.run("add", json!({"content":profile}))?;
    assert_eq!(
        decode(&f.store().read("active.yaml")?)?["rules"],
        json!(["RULE-SET,local)other,REJECT", "MATCH,DIRECT"])
    );
    Ok(())
}
