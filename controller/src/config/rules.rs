//! Per-profile rules are an overlay. Keep the imported bytes immutable and
//! revalidate targets on every activation, including sync and crash recovery.
use std::net::IpAddr;

use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::profile::document_layout;
use super::{Layout, read_layout, valid_name};
use crate::network::domain_name;
use crate::wire::{decode_checked, decode_strict};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct PriorityRule {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    target: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    disabled: bool,
}

fn destinations(layout: &Layout) -> Vec<&str> {
    let mut out = vec!["DIRECT", "REJECT"];
    out.extend(
        layout
            .groups
            .iter()
            .map(|g| g.name.as_str())
            .filter(|s| *s != "GLOBAL"),
    );
    out
}

fn cidr(text: &str, ipv4: bool) -> Option<String> {
    let (address, prefix) = text.split_once('/')?;
    let ip = address.parse::<IpAddr>().ok()?;
    let bits = prefix.parse::<u32>().ok()?;
    if ip.is_ipv4() != ipv4 || bits.to_string() != prefix {
        return None;
    }
    let (width, trailing) = match ip {
        IpAddr::V4(ip) => (32_u32, ip.to_bits().trailing_zeros()),
        IpAddr::V6(ip) => (128_u32, ip.to_bits().trailing_zeros()),
    };
    (width.checked_sub(bits)? <= trailing).then(|| format!("{ip}/{bits}"))
}

impl PriorityRule {
    fn line(&self, targets: &[&str]) -> Result<String> {
        ensure!(
            targets.contains(&self.target.as_str()) && valid_name(&self.target),
            "找不到对应策略组，请检查本地规则"
        );
        let s = self.value.trim();
        ensure!(
            valid_name(s) && !s.contains([' ', '\t']),
            "请填写有效匹配值"
        );
        let mut suffix = "";
        let value = match self.kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                ensure!(domain_name(s), "域名请省略协议和路径");
                s.to_lowercase()
            }
            "DOMAIN-KEYWORD" => {
                ensure!(!s.contains(['/', ':', '*']), "无效域名关键词");
                s.to_owned()
            }
            "IP-CIDR" | "IP-CIDR6" => {
                suffix = ",no-resolve";
                cidr(s, self.kind == "IP-CIDR")
                    .ok_or_else(|| anyhow!("请检查 IP 版本、网络地址和前缀长度"))?
            }
            "DST-PORT" => {
                let port = s.parse::<u16>().unwrap_or_default();
                ensure!(
                    port != 0 && !s.starts_with('+'),
                    "目的端口范围为 1 至 65535"
                );
                port.to_string()
            }
            "NETWORK" => {
                let proto = s.to_uppercase();
                ensure!(
                    matches!(proto.as_str(), "UDP" | "TCP"),
                    "传输协议应为 TCP 或 UDP"
                );
                proto
            }
            _ => bail!("不支持此类型"),
        };
        Ok(format!("{},{value},{}{suffix}", self.kind, self.target))
    }
}

pub(super) fn effective(data: &[u8], rules: &[PriorityRule]) -> Result<Vec<u8>> {
    if rules.is_empty() {
        return Ok(data.to_vec());
    }
    ensure!(rules.len() <= 128, "每份配置最多 128 条本地规则");
    let (mut doc, layout) = document_layout(data)?;
    let targets = destinations(&layout);
    let mut merged = Vec::with_capacity(rules.len() + layout.rules.len());
    for (i, rule) in (1..).zip(rules) {
        let line = rule
            .line(&targets)
            .map_err(|e| anyhow!("第 {i} 条本地规则，{e}"))?;
        if !rule.disabled {
            merged.push(line);
        }
    }
    merged.extend(layout.rules);
    doc.data["rules"] = json!(merged);
    doc.encode()
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Query {
    query: String,
    offset: i64,
}

impl Query {
    pub(super) fn parse(data: &[u8]) -> Result<Self> {
        let q: Self = decode_checked(data, &["query", "offset"], |key, v| match key {
            "offset" => v.is_i64(),
            _ => v.is_string(),
        })
        .map_err(|_| anyhow!("搜索参数无效"))?;
        ensure!(q.offset >= 0 && q.query.len() <= 512, "搜索参数无效");
        Ok(q)
    }

    pub(super) fn page(&self, data: &[u8]) -> Result<Value> {
        let layout = read_layout(data)?;
        let pattern = self.query.trim().to_lowercase();
        let mut hits = 0;
        let mut rows = Vec::new();
        for (index, line) in (1..).zip(&layout.rules) {
            if !pattern.is_empty() && !line.to_lowercase().contains(&pattern) {
                continue;
            }
            if hits >= self.offset && rows.len() < 60 {
                let text = if line.len() > 1024 {
                    line.chars().take(512).chain(['…']).collect()
                } else {
                    line.clone()
                };
                rows.push(json!({"index":index,"line":text}));
            }
            hits += 1;
        }
        Ok(
            json!({"targets":destinations(&layout), "rules":rows, "count":layout.rules.len(), "hits":hits}),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Override {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub revision: String,
    #[serde(deserialize_with = "decode_rows")]
    pub custom: Vec<PriorityRule>,
}

fn decode_rows<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<PriorityRule>, D::Error> {
    // A null element in a newly allocated slice leaves the row zeroed.
    let rows = Vec::<Option<PriorityRule>>::deserialize(de)?;
    Ok(rows.into_iter().map(Option::unwrap_or_default).collect())
}

impl Override {
    pub(super) fn parse(data: &[u8]) -> Result<Self> {
        // Apply strict, level-specific keys to each occurrence on the editing
        // API. The same row type in the persisted index tolerates extra keys.
        decode_strict(
            data,
            &[
                "id", "revision", "custom", "type", "value", "target", "disabled",
            ],
            |key, value| match key {
                "custom" => value
                    .as_array()
                    .is_some_and(|rows| rows.iter().all(|row| row.is_null() || row.is_object())),
                "disabled" => value.is_boolean(),
                _ => value.is_string(),
            },
            |parent, key| match parent {
                "" => matches!(key, "id" | "revision" | "custom"),
                "custom" => matches!(key, "type" | "value" | "target" | "disabled"),
                _ => false,
            },
        )
        .map_err(|_| anyhow!("请确认本地规则"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_rule_boundaries() {
        assert_eq!(
            cidr("2001:0db8:00::/32", false).as_deref(),
            Some("2001:db8::/32")
        );
        assert_eq!(cidr("0.0.0.0/0", true).as_deref(), Some("0.0.0.0/0"));
        assert_eq!(cidr("192.0.2.1/32", true).as_deref(), Some("192.0.2.1/32"));
        for text in ["192.0.2.1/24", "192.0.2.1/033", "192.0.2.1/33", "::/0"] {
            assert!(cidr(text, true).is_none());
        }
        assert!(Override::parse(br#"{"custom":[{"type":"NETWORK","extra":null}]}"#).is_err());
        assert!(Override::parse(br#"{"custom":[]}"#).is_ok());
        assert!(Override::parse(br#"{"custom":null}"#).is_err());
    }
}
