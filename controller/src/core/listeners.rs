//! Synthesise one local-only runtime profile for startup, reload and recovery.
use super::owns_ports;
use crate::{
    Controller, config,
    network::{Target, read_session},
    pause,
};
use anyhow::{Result, anyhow, bail, ensure};
use serde_json::{Value, json};

pub(super) const EGRESS: &str = "CFR-DNS-EGRESS";

fn dns_egress(ctl: &Controller, doc: &mut Value, layout: &config::Layout) -> Result<()> {
    let nodes = doc["proxies"].as_array().unwrap();
    let names: Vec<_> = nodes
        .iter()
        .filter(|n| {
            !matches!(
                n["type"].as_str(),
                Some("direct" | "reject" | "dns" | "pass" | "compatible")
            )
        })
        .filter_map(|n| n["name"].as_str())
        .collect();
    let proxy_group = |g: &config::GroupSpec| {
        (g.dynamic || !g.members.is_empty())
            && g.members.iter().all(|m| names.contains(&m.as_str()))
    };
    let picks = config::saved_choices(&ctl.store)?;
    let mut key = if config::mode_of(doc) == "global" {
        "GLOBAL"
    } else {
        layout.entry()
    };
    for _ in 0..layout.groups.len() {
        let Some(g) = layout.groups.iter().find(|g| g.name == key) else {
            break;
        };
        // Follow a pure proxy group directly so automatic and manual changes take effect.
        if proxy_group(g) {
            break;
        }
        let Some(next) = picks
            .get(key)
            .filter(|n| g.members.contains(n))
            .or(g.default_selected.as_ref())
            .or(g.members.first())
        else {
            break;
        };
        key = next;
    }
    let via = if names.contains(&key)
        || layout
            .groups
            .iter()
            .any(|g| g.name == key && proxy_group(g))
    {
        key
    } else {
        names
            .first()
            .copied()
            .or_else(|| {
                layout
                    .groups
                    .iter()
                    .find(|g| g.dynamic)
                    .map(|g| g.name.as_str())
            })
            .ok_or_else(|| anyhow!("设备 DNS 需要代理节点"))?
    };
    // Keep the initial choice first. Live changes of mixed groups can switch
    // this selector without closing listeners or reloading all providers.
    let mut exits = vec![via.to_owned()];
    exits.extend(names.iter().filter(|n| **n != via).map(|n| n.to_string()));
    exits.extend(
        layout
            .groups
            .iter()
            .filter(|g| g.name != via && proxy_group(g))
            .map(|g| g.name.clone()),
    );
    doc["proxy-groups"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":EGRESS,"type":"select","hidden":true,"proxies":exits}));
    Ok(())
}

fn dns_overlay(ctl: &Controller, doc: &mut Value, target: &Target) -> Result<()> {
    let layout = config::layout(doc)?;
    let nodes = doc["proxies"]
        .as_array()
        .ok_or_else(|| anyhow!("设备 DNS 需要代理节点"))?;
    ensure!(
        !nodes
            .iter()
            .any(|n| matches!(n["name"].as_str(), Some("CFR-DNS" | EGRESS)))
            && !layout
                .groups
                .iter()
                .any(|g| matches!(g.name.as_str(), "CFR-DNS" | EGRESS)),
        "内部 DNS 名称冲突"
    );
    doc["proxies"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"CFR-DNS","type":"dns"}));
    doc["ipv6"] = true.into();
    for (name, addr) in [("CFR-DNS4", "127.0.0.1"), ("CFR-DNS6", "::1")] {
        doc["listeners"].as_array_mut().unwrap().push(json!({"name":name,"type":"tproxy","listen":addr,"port":target.resolver_port(),"udp":true,"proxy":"CFR-DNS"}));
    }
    let direct = &ctl.opts.doh_domestic;
    let nameservers = if config::mode_of(doc) == "direct" {
        direct.clone()
    } else {
        dns_egress(ctl, doc, &layout)?;
        ctl.opts
            .doh_foreign
            .iter()
            .map(|url| format!("{url}#{EGRESS}"))
            .collect()
    };
    let mut policy = json!({"+.cn":direct});
    let cn = &doc["rule-providers"]["cn"];
    if cn["behavior"] == "domain"
        && cn["format"] == "mrs"
        && cn["url"].as_str().is_some_and(|u| {
            u.to_ascii_lowercase()
                .starts_with("https://raw.githubusercontent.com/metacubex/meta-rules-dat/")
                && u.ends_with("/geosite/cn.mrs")
        })
        && layout.rules.iter().any(|r| r == "RULE-SET,cn,DIRECT")
    {
        policy["rule-set:cn"] = json!(direct);
    }
    doc["dns"] = json!({"enable":true,"ipv6":true,"enhanced-mode":"redir-host",
        "use-hosts":true,"use-system-hosts":false,"respect-rules":false,
        "default-nameserver":direct,"proxy-server-nameserver":direct,
        "nameserver":nameservers,"nameserver-policy":policy});
    if target.dns == "fake-ip" {
        doc["dns"]["enhanced-mode"] = "fake-ip".into();
        doc["dns"]["fake-ip-range"] = crate::network::FAKE_IP.into();
        // Apps may retain an answer across a pause or a core restart.
        doc["profile"]["store-fake-ip"] = true.into();
    }
    doc["hosts"] = json!(target.filter.host_map()?);
    Ok(())
}

impl Controller {
    pub(crate) fn overlay(&self, bytes: &[u8], target: &Target) -> Result<Vec<u8>> {
        config::rewrite(bytes, |doc| {
            doc["tproxy-port"] = target.proxy_port().into();
            doc["listeners"] = json!([]);
            if target.ipv6 {
                doc["ipv6"] = true.into();
                doc["listeners"] = json!([{"name":"CFR-V6","type":"tproxy","listen":"::1","port":target.proxy_port(),"udp":true}]);
            }
            if !target.dns.is_empty() {
                dns_overlay(self, doc, target)?;
            }
            // A domain-only private rule set cannot prove the SOCKS echo route.
            if let Some(rules) = doc["rules"].as_array_mut()
                && rules.iter().any(|r| r == "RULE-SET,private,DIRECT")
            {
                rules.insert(0, json!("IP-CIDR,127.0.0.1/32,DIRECT,no-resolve"));
            }
            Ok(())
        })
    }

    pub fn ready(&self, target: &Target) -> Result<()> {
        let mut ports = vec![target.proxy_port()];
        let mut six = Vec::new();
        if target.ipv6 {
            six.push(target.proxy_port());
        }
        if !target.dns.is_empty() {
            ports.push(target.resolver_port());
            six.push(target.resolver_port());
        }
        for _ in 0..20 {
            if let Some(pid) = self.pid()
                && (six.is_empty()
                    || owns_ports(pid, "tcp6", &six) && owns_ports(pid, "udp6", &six))
                && owns_ports(pid, "tcp", &ports)
                && owns_ports(pid, "udp", &ports)
            {
                return Ok(());
            }
            pause();
        }
        bail!("透明代理 TCP 或 UDP 端口未就绪，检查双栈支持、权限与端口占用")
    }

    pub fn reload(&self, bytes: &[u8]) -> Result<()> {
        if let Some(session) = read_session(&self.store)? {
            ensure!(session.ready, "请先结束接管");
            self.apply_config(&self.overlay(bytes, &session.target)?, false)?;
            self.ready(&session.target)
        } else {
            self.apply_config(bytes, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn device_dns_keeps_the_sniffer_setting() -> Result<()> {
        use crate::settings::{Preferences, SETTINGS};
        let dir = TestDir::new();
        let store = &dir.store;
        let ctl = Controller::new(store.clone(), store.path("bin/ctl"));
        let mut plan = crate::network::read_access(store)?;
        plan.dns = "device".into();
        store.save_json(crate::network::ACCESS_FILE, &plan)?;
        let target = Target {
            dns: plan.dns,
            ..Default::default()
        };
        let bytes = b"proxies: [{name: A, type: socks5}]\nproxy-groups: [{name: Main, type: select, proxies: [A]}]\nrules: [\"MATCH,Main\"]\n";
        for expected in [true, false] {
            if !expected {
                store.save_json(SETTINGS, &json!({"engine":{"override":false}}))?;
            }
            let opts = Preferences::load(store)?;
            let base = config::with_mode(store, &opts, bytes, "rule")?;
            let doc = config::decode(&ctl.overlay(&base, &target)?)?;
            assert_eq!(doc["sniffer"]["override-destination"], expected);
        }
        Ok(())
    }

    #[test]
    fn dual_dns_is_local_and_bootstraps_independently() -> Result<()> {
        let dir = TestDir::new();
        let mut ctl = Controller::new(dir.store.clone(), dir.store.path("bin/ctl"));
        let target = Target {
            dns: "device".into(),
            ipv6: true,
            ..Default::default()
        };
        let bytes=b"proxies: [{name: A, type: socks5}]\nproxy-groups: [{name: Main, type: select, proxies: [DIRECT, A]}]\nrules: [\"MATCH,Main\"]\n";
        let d = config::decode(&ctl.overlay(bytes, &target)?)?;
        assert_eq!(d["listeners"].as_array().unwrap().len(), 3);
        assert_eq!(d["listeners"][1]["listen"], "127.0.0.1");
        assert_eq!(d["listeners"][2]["listen"], "::1");
        assert_eq!(
            d["dns"]["proxy-server-nameserver"],
            json!(ctl.opts.doh_domestic)
        );
        assert_eq!(
            d["dns"]["nameserver"],
            json!([
                "https://1.1.1.1/dns-query#CFR-DNS-EGRESS",
                "https://8.8.8.8/dns-query#CFR-DNS-EGRESS"
            ])
        );
        ctl.opts.doh_domestic = vec!["https://192.0.2.1/dns".into()];
        ctl.opts.doh_foreign = vec!["https://[2001:db8::1]/dns".into()];
        let custom = config::decode(&ctl.overlay(bytes, &target)?)?;
        assert_eq!(
            custom["dns"]["default-nameserver"],
            json!(ctl.opts.doh_domestic)
        );
        assert_eq!(
            custom["dns"]["nameserver-policy"]["+.cn"],
            json!(ctl.opts.doh_domestic)
        );
        assert_eq!(
            custom["dns"]["nameserver"][0],
            "https://[2001:db8::1]/dns#CFR-DNS-EGRESS"
        );
        assert!(
            config::decode(&ctl.overlay(bytes, &Target::default())?)?
                .get("dns")
                .is_none()
        );
        let direct = [b"mode: direct\n".as_slice(), bytes].concat();
        let direct = config::decode(&ctl.overlay(&direct, &target)?)?;
        assert_eq!(direct["dns"]["nameserver"], json!(ctl.opts.doh_domestic));
        assert!(!direct.to_string().contains(EGRESS));
        assert_eq!(d["proxy-groups"][1]["proxies"][0], "A");
        assert!(d["dns"]["listen"].is_null());
        Ok(())
    }
}
