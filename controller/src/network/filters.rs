use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::is_false;

/// These selectors travel with the capture journal so that rollback never
/// depends on a newer, possibly incomplete, settings change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Bypass {
    #[serde(skip_serializing_if = "is_false")]
    pub no_wifi: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub no_mobile: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub tcp_only: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub skip_ike: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub skip_quic: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cidrs: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secondary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hosts: String,
}

pub(super) const FILTER_FIELDS: &[&str] = &[
    "noWifi",
    "noMobile",
    "tcpOnly",
    "skipIke",
    "skipQuic",
    "cidrs",
    "secondary",
    "hosts",
];

pub(super) fn filter_field(name: &str, value: &serde_json::Value) -> bool {
    match name {
        "noWifi" | "noMobile" | "tcpOnly" | "skipIke" | "skipQuic" => value.is_boolean(),
        "cidrs" | "secondary" | "hosts" => value.is_string(),
        _ => false,
    }
}

pub(super) fn valid_dns(s: &str) -> bool {
    s.is_empty()
        || s.parse::<Ipv4Addr>().is_ok_and(|ip| {
            ip.octets()[0] != 0
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_link_local()
                && !ip.is_broadcast()
        })
}

pub fn domain_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Require an explicit, canonical network. A host/mask would otherwise be
/// silently broadened by the kernel when the rule is installed.
fn prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, width) = text.split_once('/')?;
    let ip = addr.parse::<IpAddr>().ok()?;
    let bits = width.parse::<u8>().ok()?;
    if bits == 0 || width.starts_with(['0', '+']) {
        return None;
    }
    let aligned = match ip {
        IpAddr::V4(v4) => bits <= 32 && v4.to_bits().trailing_zeros() >= u32::from(32 - bits),
        IpAddr::V6(v6) => {
            bits <= 128
                && v6.to_ipv4_mapped().is_none()
                && v6.to_bits().trailing_zeros() >= u32::from(128 - bits)
        }
    };
    aligned.then_some((ip, bits))
}

impl Bypass {
    pub(super) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(super) fn has_exceptions(&self) -> bool {
        self.no_wifi
            || self.no_mobile
            || self.tcp_only
            || self.skip_ike
            || self.skip_quic
            || !self.cidrs.trim().is_empty()
    }

    pub fn host_map(&self) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::from([("cfr-probe.invalid".into(), "192.0.2.37".into())]);
        ensure!(self.hosts.len() <= 16384, "Hosts 内容过长");
        for (idx, line) in self.hosts.lines().enumerate() {
            let mut fields = line.split_whitespace();
            let Some(address) = fields.next() else {
                continue;
            };
            let n = idx + 1;
            let (Some(host), None) = (fields.next(), fields.next()) else {
                bail!("Hosts 第 {n} 行请填写 IP 和域名");
            };
            let key = host.to_lowercase();
            let ip = address
                .parse::<IpAddr>()
                .ok()
                .filter(|ip| !ip.to_canonical().is_multicast());
            match ip {
                Some(ip) if domain_name(&key) && !out.contains_key(&key) => {
                    out.insert(key, ip.to_string());
                }
                _ => bail!("Hosts 第 {n} 行地址无效或域名重复"),
            }
        }
        ensure!(out.len() <= 129, "最多设置 128 个域名");
        Ok(out)
    }

    pub(super) fn check(&self) -> Result<()> {
        ensure!(
            valid_dns(&self.secondary),
            "第二 DNS 服务器需为有效 IPv4 地址"
        );
        self.host_map()?;
        ensure!(
            self.cidrs.len() <= 2048 && self.cidrs.split_whitespace().count() <= 24,
            "最多添加 24 个直连网段"
        );
        let mut seen = HashSet::new();
        for (i, text) in self.cidrs.split_whitespace().enumerate() {
            ensure!(
                prefix(text).is_some_and(|p| seen.insert(p)),
                "第 {} 个直连网段格式有误或重复，请填网络地址和前缀长度",
                i + 1
            );
        }
        Ok(())
    }

    pub(super) fn interfaces(&self) -> Vec<String> {
        let mut rules = Vec::new();
        if self.no_wifi {
            rules.push("-o wlan+".into());
            rules.push("-o v4-wlan+".into());
        }
        if self.no_mobile {
            rules.extend(
                [
                    "-o rmnet+",
                    "-o v4-rmnet+",
                    "-o ccmni+",
                    "-o v4-ccmni+",
                    "-o pdp+",
                    "-o v4-pdp+",
                    "-o wwan+",
                    "-o v4-wwan+",
                ]
                .map(String::from),
            );
        }
        rules
    }

    pub(super) fn selectors(&self, v6: bool) -> Vec<String> {
        let mut rules = self.interfaces();
        for (ip, bits) in self.cidrs.split_whitespace().filter_map(prefix) {
            if ip.is_ipv6() == v6 {
                rules.push(format!("-d {ip}/{bits}"));
            }
        }
        rules
    }
}
