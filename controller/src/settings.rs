//! Installation settings and the durable intent for coordinated YAML changes.
use crate::store::{Store, sha256};
use crate::wire::{decode_strict, merge_strict};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};

pub const SETTINGS: &str = "settings.json";
pub const STAGED: &str = "settings.next";
pub const PROXY_KEY: &str = "mixed.secret";
pub const PROXY_USER: &str = "concord";
pub const CHECKPOINTS: [(&str, &str); 3] = [
    ("google", "https://www.gstatic.com/generate_204"),
    ("cloudflare", "https://cp.cloudflare.com/generate_204"),
    (
        "huawei",
        "https://connectivitycheck.platform.hicloud.com/generate_204",
    ),
];
const FIELDS: &[&str] = &[
    "autoRestart",
    "privateProxy",
    "resume",
    "disconnect",
    "timeout",
    "site",
    "dohDomestic",
    "dohForeign",
    "ports",
    "engine",
    "mixed",
    "api",
    "tproxy",
    "dns",
    "concurrent",
    "unified",
    "sniff",
    "override",
    "idle",
    "interval",
    "level",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Ports {
    #[serde(deserialize_with = "port")]
    pub mixed: u16,
    #[serde(deserialize_with = "port")]
    pub api: u16,
    #[serde(deserialize_with = "port")]
    pub tproxy: u16,
    #[serde(deserialize_with = "port")]
    pub dns: u16,
}

// Out-of-range integers go through the same validation as port zero.
fn port<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    Ok(i64::deserialize(d)?.try_into().unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Engine {
    pub concurrent: bool,
    pub unified: bool,
    pub sniff: bool,
    #[serde(rename = "override")]
    pub override_destination: bool,
    pub idle: i64,
    pub interval: i64,
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, Default)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Preferences {
    pub auto_restart: bool,
    pub private_proxy: bool,
    pub resume: bool,
    pub disconnect: bool,
    pub timeout: i64,
    pub site: String,
    #[serde(default = "domestic")]
    pub doh_domestic: Vec<String>,
    #[serde(default = "foreign")]
    pub doh_foreign: Vec<String>,
    pub ports: Ports,
    pub engine: Engine,
}

fn domestic() -> Vec<String> {
    vec![
        "https://223.5.5.5/dns-query".into(),
        "https://1.12.12.12/dns-query".into(),
    ]
}

fn foreign() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".into(),
        "https://8.8.8.8/dns-query".into(),
    ]
}

fn field_in(parent: &str, key: &str) -> bool {
    match parent {
        "" | "Next" => matches!(
            key,
            "autoRestart"
                | "privateProxy"
                | "resume"
                | "disconnect"
                | "timeout"
                | "site"
                | "dohDomestic"
                | "dohForeign"
                | "ports"
                | "engine"
        ),
        "engine" => matches!(
            key,
            "concurrent" | "unified" | "sniff" | "override" | "idle" | "interval" | "level"
        ),
        "ports" => matches!(key, "mixed" | "api" | "tproxy" | "dns"),
        _ => false,
    }
}

fn field_type(name: &str, v: &Value) -> bool {
    match name {
        "timeout" | "idle" | "interval" | "mixed" | "api" | "tproxy" | "dns" => v.is_i64(),
        "ports" | "engine" | "Next" => v.is_object(),
        "dohDomestic" | "dohForeign" => v.is_array(),
        "site" | "level" | "Digest" => v.is_string(),
        "autoRestart" | "privateProxy" | "resume" | "disconnect" | "concurrent" | "unified"
        | "sniff" | "override" => v.is_boolean(),
        _ => true,
    }
}
impl Preferences {
    pub fn defaults() -> Self {
        Self {
            resume: true,
            timeout: 2200,
            site: "google".into(),
            doh_domestic: domestic(),
            doh_foreign: foreign(),
            ports: Ports {
                mixed: 17891,
                api: 19091,
                tproxy: 17892,
                dns: 11053,
            },
            engine: Engine {
                sniff: true,
                override_destination: true,
                level: "warning".into(),
                ..Engine::default()
            },
            ..Self::default()
        }
    }

    pub fn load(store: &Store) -> Result<Self> {
        let read = || {
            let mut defaults = Self::defaults();
            if crate::network::read_access(store).is_ok_and(|p| p.dns == "device") {
                defaults.engine.override_destination = false;
            }
            match store.optional(SETTINGS)? {
                Some(data) => defaults.decode(&data),
                None => Ok(defaults),
            }
        };
        read().map_err(|_| anyhow!("模块设置损坏，请检查 settings.json"))
    }

    fn decode(&self, data: &[u8]) -> Result<Self> {
        let p: Self = merge_strict(data, FIELDS, json!(self), field_type, field_in)
            .map_err(|_| anyhow!("设置格式不正确"))?;
        p.check()?;
        Ok(p)
    }

    pub fn proposal(&self, data: &[u8]) -> Result<Self> {
        ensure!(data.trim_ascii_start().starts_with(b"{"), "设置格式不正确");
        self.decode(data)
    }

    pub fn changes_listener(&self, old: &Self) -> bool {
        self.ports != old.ports || self.private_proxy != old.private_proxy
    }

    pub fn checkpoint(&self) -> Option<&'static str> {
        CHECKPOINTS
            .iter()
            .find_map(|(name, site)| (*name == self.site).then_some(*site))
    }

    fn check(&self) -> Result<()> {
        let Ports {
            mixed,
            api,
            tproxy,
            dns,
        } = self.ports;
        let mut ports = [mixed, api, tproxy, dns];
        ports.sort_unstable();
        ensure!(
            ports[0] >= 1024 && ports.windows(2).all(|p| p[0] != p[1]),
            "端口请填 1024 至 65535 之间互不重复的整数"
        );
        ensure!(
            (500..=10000).contains(&self.timeout) && self.checkpoint().is_some(),
            "请检查测速站点和超时，范围为 500 至 10000 毫秒"
        );
        for urls in [&self.doh_domestic, &self.doh_foreign] {
            ensure!(
                !urls.is_empty() && urls.iter().all(|url| crate::uri::doh(url)),
                "国内、国外 DoH 各需至少一个主机为 IP 的 HTTPS 地址，不含 #"
            );
        }
        let t = &self.engine;
        ensure!(!t.override_destination || t.sniff, "请先启用域名嗅探");
        ensure!(
            matches!(
                t.level.as_str(),
                "silent" | "error" | "warning" | "info" | "debug"
            ),
            "无效的日志等级"
        );
        ensure!(
            (0..=3600).contains(&t.idle) && (0..=600).contains(&t.interval),
            "保活空闲时间需在 0 至 3600 秒之间，间隔需在 0 至 600 秒之间"
        );
        Ok(())
    }

    pub fn check_ports(&self) -> Result<()> {
        let Ports {
            mixed,
            api,
            tproxy,
            dns,
        } = self.ports;
        for n in [mixed, api, tproxy, dns] {
            let addr = (Ipv4Addr::LOCALHOST, n);
            ensure!(
                TcpListener::bind(addr).is_ok(),
                "TCP 端口 {n} 已占用或不可用"
            );
            if n == dns || n == tproxy {
                ensure!(UdpSocket::bind(addr).is_ok(), "UDP 端口 {n} 已占用或不可用");
            }
        }
        Ok(())
    }

    // Only locally saved settings may supply listeners and authentication.
    pub fn apply(&self, store: &Store, doc: &mut Value) -> Result<()> {
        let map = doc
            .as_object_mut()
            .ok_or_else(|| anyhow!("无法读取当前配置"))?;
        for name in [
            "authentication",
            "skip-auth-prefixes",
            "tcp-concurrent",
            "unified-delay",
            "keep-alive-idle",
            "keep-alive-interval",
            "sniffer",
        ] {
            map.remove(name);
        }
        doc["mixed-port"] = json!(self.ports.mixed);
        doc["external-controller"] = json!(format!("127.0.0.1:{}", self.ports.api));
        doc["bind-address"] = json!("127.0.0.1");
        doc["allow-lan"] = json!(false);
        if self.private_proxy {
            let password = store.credential(PROXY_KEY)?;
            doc["authentication"] = json!([format!("{PROXY_USER}:{password}")]);
        }
        let t = &self.engine;
        doc["log-level"] = json!(t.level);
        if t.concurrent {
            doc["tcp-concurrent"] = json!(true);
        }
        if t.unified {
            doc["unified-delay"] = json!(true);
        }
        if t.idle != 0 {
            doc["keep-alive-idle"] = json!(t.idle);
        }
        if t.interval != 0 {
            doc["keep-alive-interval"] = json!(t.interval);
        }
        if t.sniff {
            doc["sniffer"] = json!({"enable":true,"parse-pure-ip":true,"override-destination":t.override_destination,
                "sniff":{"HTTP":{"ports":[80,8080]},"TLS":{"ports":[443,8443]},"QUIC":{"ports":[443,8443]}}});
        }
        Ok(())
    }

    pub fn stage(&self, store: &Store, candidate: &[u8]) -> Result<()> {
        store.save_json(
            STAGED,
            &Commit {
                digest: sha256(candidate),
                next: self.clone(),
            },
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Commit {
    #[serde(default)]
    digest: String,
    next: Preferences,
}

pub fn recover(store: &Store) -> Result<()> {
    if !store.exists(STAGED) {
        return Ok(());
    }
    let read = || -> Result<Commit> {
        let fields = [FIELDS, &["Digest", "Next"]].concat();
        let pending: Commit = decode_strict(&store.read(STAGED)?, &fields, field_type, |p, k| {
            if p.is_empty() {
                matches!(k, "Digest" | "Next")
            } else {
                field_in(p, k)
            }
        })?;
        pending.next.check()?;
        Ok(pending)
    };
    let pending = read().map_err(|_| anyhow!("待提交设置损坏"))?;
    if sha256(&store.read("active.yaml")?) == pending.digest {
        store.save_json(SETTINGS, &pending.next)?;
    }
    store.remove(STAGED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;

    #[test]
    fn doh_defaults_and_ip_hosts() -> Result<()> {
        let dir = TestDir::new();
        dir.store
            .save(SETTINGS, br#"{"timeout":2222,"ports":{"dns":12053}}"#)?;
        let p = Preferences::load(&dir.store)?;
        assert_eq!(p.ports.dns, 12053);
        assert_eq!(
            p.doh_domestic,
            [
                "https://223.5.5.5/dns-query",
                "https://1.12.12.12/dns-query"
            ]
        );
        assert_eq!(
            p.doh_foreign,
            ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"]
        );
        let q = p.proposal(br#"{"dohDomestic":["https://[2001:db8::1]:8443/dns-query"]}"#)?;
        assert_eq!(q.doh_domestic, ["https://[2001:db8::1]:8443/dns-query"]);
        assert_eq!(q.doh_foreign, p.doh_foreign);
        for bad in [
            json!([]),
            json!("https://1.2.3.4/"),
            json!(["http://1.2.3.4/"]),
            json!(["https://dns.example.test/"]),
            json!(["https://user@1.2.3.4/"]),
            json!(["https://1.2.3.4/#DIRECT"]),
            json!(["https://1.2.3.4:99999/"]),
        ] {
            assert!(
                p.proposal(&serde_json::to_vec(&json!({"dohForeign":bad}))?)
                    .is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_changes_preserve_recovered_memory_and_disk() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let temp = TestDir::new();
        let store = &temp.store;
        let mut saved = Preferences::defaults();
        saved.ports.mixed = 20156;
        let active = b"pending-active";
        saved.stage(store, active)?;
        store.save(crate::ACTIVE, active)?;
        let mut ctl = crate::Controller::new(store.clone(), store.path("ctl"));
        ctl.load_state()?;
        assert_eq!(ctl.opts, saved);
        let bytes = store.read(SETTINGS)?;
        let original = std::fs::File::open(store.path(SETTINGS))?;
        for data in [
            "null",
            "{}{}",
            "[]",
            r#"{"resume":0}"#,
            r#"{"ports":{"api":1023}}"#,
            r#"{"engine":{"sniff":false,"override":true}}"#,
        ] {
            assert!(ctl.change_preferences(data.as_bytes()).is_err(), "{data}");
            assert_eq!(ctl.opts, saved);
            assert_eq!(store.read(SETTINGS)?, bytes);
            assert_eq!(
                store.path(SETTINGS).metadata()?.ino(),
                original.metadata()?.ino()
            );
            assert_eq!(Preferences::load(store)?, saved);
            assert!(!store.exists(STAGED));
            assert_eq!(store.read(crate::ACTIVE)?, active);
        }
        Ok(())
    }

    #[test]
    fn prepared_settings_recovery() -> Result<()> {
        let temp = TestDir::new();
        let store = &temp.store;
        let mut proposal = Preferences::defaults();
        proposal.ports.mixed = 20156;
        let active = b"pending-active";
        for written in [false, true] {
            proposal.stage(store, active)?;
            store.save("active.yaml", if written { active } else { b"old" })?;
            recover(store)?;
            assert!(!store.exists(STAGED));
            assert_eq!(Preferences::load(store)? == proposal, written);
        }
        for data in [
            "null",
            "{}{}",
            "[]",
            r#"{"resume":0}"#,
            r#"{"ports":{"api":1023}}"#,
            r#"{"engine":{"sniff":false,"override":true}}"#,
        ] {
            assert!(proposal.proposal(data.as_bytes()).is_err());
            assert_eq!(Preferences::load(store)?, proposal);
        }
        Ok(())
    }

    #[test]
    fn malformed_occurrences_are_not_masked() {
        let initial = Preferences::defaults();
        for data in [
            br#"{"site":1,"Site":"google"}"#.as_slice(),
            br#"{"ports":{"site":null}}"#,
            br#"{"engine":{"idle":"0","IDLE":0}}"#,
        ] {
            assert_eq!(
                initial.proposal(data).unwrap_err().to_string(),
                "设置格式不正确"
            );
        }
    }

    #[test]
    fn partial_settings_preserve_current_values() -> Result<()> {
        let defaults = Preferences::defaults();
        let next=defaults.proposal(br#"{"timeout":501,"TIMEOUT":500,"timeout":null,"site":null,"ports":{"mixed":26001},"PORTS":{"API":19092}}"#)?;
        assert_eq!(next.timeout, 500);
        assert_eq!(next.site, defaults.site);
        assert_eq!(
            next.ports,
            Ports {
                mixed: 26001,
                api: 19092,
                ..defaults.ports
            }
        );
        for v in [
            br#"{"unknown":null}"#.as_slice(),
            br#"{"ports":{"mixed":-1}}"#,
            br#"{"ports":{"api":65536}}"#,
            br#"{"engine":{"level":"bad"}}"#,
        ] {
            assert!(next.proposal(v).is_err());
        }
        Ok(())
    }
}
