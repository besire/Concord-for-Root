//! The real downloader and profile transactions, with only the test TLS root
//! and the path to the checked Linux Concord injected into this fixture.
use super::*;
use crate::{
    ACTIVE, Controller,
    config::{self, DataPlan, Runtime},
    settings::Preferences,
    store::Store,
};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    ctl: Controller,
    origin: Origin,
    _data: TestDir,
}

impl Fixture {
    fn new() -> Result<Self> {
        let data = TestDir::new();
        let mut ctl = Controller::new(data.store.clone(), data.store.path("bin/ctl"));
        ctl.core = std::fs::canonicalize(
            std::env::var_os("CFR_TEST_CORE").unwrap_or_else(|| "../work/concord".into()),
        )?;
        Ok(Self {
            ctl,
            origin: Origin::start()?,
            _data: data,
        })
    }
    fn run(&self, action: &str, payload: Value) -> Result<()> {
        config::command(self, action, &serde_json::to_vec(&payload)?)
    }
    fn index(&self, name: &str) -> Result<Value> {
        let text = String::from_utf8(self.store().read(ACTIVE)?)?;
        assert!(text.contains(name) && !text.contains("dummy-token"));
        assert!(!self.ctl.status().to_string().contains("dummy-token"));
        self.store().load("profiles.json")
    }
}
impl Runtime for Fixture {
    fn store(&self) -> &Store {
        &self.ctl.store
    }
    fn preferences(&self) -> &Preferences {
        &self.ctl.opts
    }
    fn fetch_as(&self, link: &str, agent: &str) -> Result<(Vec<u8>, Option<DataPlan>)> {
        let url = parse(link, None)?;
        let (data, header) = download(
            url,
            agent,
            Instant::now() + Duration::from_secs(20),
            self.origin.tls.clone(),
        )?;
        Ok((data, config::read_quota(&header)))
    }
    fn validate(&self, path: &str) -> Result<Vec<String>> {
        self.ctl.validate(path)
    }
    fn replace_checked(&self, new: &[u8], old: &[u8]) -> Result<()> {
        self.ctl.replace_checked(new, old)
    }
}

#[test]
fn subscription_lifecycle() -> Result<()> {
    let mut f = Fixture::new()?;
    let link = format!("{}/profile?key=dummy-token", f.origin.base);
    f.run("add", json!({"name":"订阅","link":link}))?;
    let first = f.index("First")?;
    let id = first["Active"].as_str().unwrap();
    let sync = || f.run("sync", json!({"id":id}));
    sync()?;
    let second = f.index("Second")?;
    assert_eq!(second["Active"], id);
    assert_eq!(second["Items"].as_array().unwrap().len(), 1);
    assert!(second["Back"].is_object());
    let before = f.store().read("profiles.json")?;
    assert!(sync().is_err());
    assert_eq!(f.index("Second")?, second);
    assert_eq!(f.store().read("profiles.json")?, before);
    f.run("rollback", json!({}))?;
    f.index("First")?;
    f.run("add",json!({"content":"proxies: [{name: Local, type: socks5, server: '127.0.0.1', port: 31001}]"}))?;
    let other = f.index("Local")?["Active"].clone();
    sync()?;
    assert_eq!(f.index("Local")?["Active"], other);
    f.run("activate", json!({"id":id}))?;
    f.index("Third")?;
    for name in ["profiles.json", ACTIVE, "secret"] {
        assert_eq!(
            f.store().path(name).metadata()?.permissions().mode() & 0o777,
            0o600
        );
    }
    writeln!(f.origin.process.stdin.as_mut().unwrap(), "count")?;
    let mut count = String::new();
    BufReader::new(f.origin.process.stdout.as_mut().unwrap()).read_line(&mut count)?;
    assert_eq!(count.trim(), "0");
    Ok(())
}

#[test]
fn subscription_overrides() -> Result<()> {
    let f = Fixture::new()?;
    let base = &f.origin.base;
    let secrets = "secret-path-never-shown";
    let agent = "Example/1.0";
    let link = format!("{base}/{secrets}");
    f.run("add", json!({"name":"First","agent":agent,"link":link}))?;
    let q = config::rule_page(f.store(), b"{}")?;
    let local = json!([
        {"type":"DOMAIN","value":"my.test","target":"Work","disabled":false},
        {"type":"IP-CIDR6","value":"2001:db8::/32","target":"DIRECT","disabled":false},
        {"type":"NETWORK","value":"udp","target":"REJECT","disabled":false}
    ]);
    f.run(
        "override",
        json!({"id":q["id"],"revision":q["revision"],"custom":local}),
    )?;
    let public = f.ctl.status();
    assert!(!public.to_string().contains(secrets));
    assert_eq!(public["profiles"][0]["quota"]["download"], 43);
    assert_eq!(public["profiles"][0]["quota"]["expire"], 2000000000);
    let id = &public["active"];
    f.run("sync", json!({"id":id}))?;
    let current = f.store().read(ACTIVE)?;
    let text = std::str::from_utf8(&current)?;
    assert!(text.contains("my.test,Work") && text.matches("my.test").count() == 1);
    let before = f.store().read("profiles.json")?;
    for field in ["/broken", "/regroup"] {
        assert!(
            f.run(
                "edit",
                json!({"id":id,"name":"Different","agent":agent,"link":format!("{base}{field}")})
            )
            .is_err()
        );
        assert_eq!(f.store().read("profiles.json")?, before);
        assert_eq!(f.store().read(ACTIVE)?, current);
    }
    assert!(
        f.run("edit", json!({"id":id,"name":"Different","agent":"X\r\nY"}))
            .is_err()
    );
    f.run(
        "edit",
        json!({"id":id,"name":"Second","agent":agent,"link":format!("{base}/new")}),
    )?;
    f.run("rollback", json!({}))?;
    let lib: Value = f.store().load("profiles.json")?;
    assert!(
        lib["Items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["ID"] == *id && item["Link"] == link)
    );
    Ok(())
}
