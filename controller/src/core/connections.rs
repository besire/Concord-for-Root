//! Redacted, in-memory flow views. Never serialize arbitrary metadata.
use crate::{Controller, http, wire::decode_checked};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Metadata {
    host: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    sniff_host: String,
    #[serde(rename = "destinationIP", skip_serializing_if = "String::is_empty")]
    destination_ip: String,
    destination_port: String,
    network: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Flow {
    id: String,
    metadata: Metadata,
    rule: String,
    rule_payload: String,
    chains: Option<Vec<String>>,
    upload: i64,
    download: i64,
    start: String,
}

#[derive(Deserialize)]
struct View {
    connections: Option<Vec<Flow>>,
}

impl View {
    fn project(self) -> Value {
        let mut items = self.connections.unwrap_or_default();
        let count = items.len();
        items.sort_by(|a, b| b.start.cmp(&a.start));
        items.truncate(200);
        json!({"connections":items,"count":count})
    }
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Stats {
    download_total: i64,
    upload_total: i64,
    memory: i64,
    connections: Option<Vec<serde::de::IgnoredAny>>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Disconnect {
    id: String,
    all: bool,
}

fn target(data: &[u8]) -> Result<String> {
    let bad = "请选择要关闭的连接";
    let arg: Disconnect = decode_checked(data, &["all", "id"], |key, v| {
        if key == "all" {
            v.is_boolean()
        } else {
            v.is_string()
        }
    })
    .map_err(|_| anyhow!(bad))?;
    ensure!(arg.all == arg.id.is_empty(), bad);
    if arg.all {
        return Ok("/connections".into());
    }
    ensure!(
        arg.id.parse::<u64>().is_ok_and(|n| n.to_string() == arg.id),
        "连接编号无效"
    );
    Ok(format!("/connections/{}", arg.id))
}

impl Controller {
    pub fn connections(&self) -> Result<Value> {
        Ok(self.get::<View>("/connections")?.project())
    }
    pub(super) fn group_connections(&self, group: &str) -> Result<Vec<u64>> {
        let flows = self
            .get::<View>("/connections")?
            .connections
            .unwrap_or_default();
        flows
            .into_iter()
            .filter(|f| f.chains.iter().flatten().any(|name| name == group))
            .map(|f| Ok(f.id.parse()?))
            .collect()
    }
    pub(crate) fn close_tproxy_udp(&self) {
        if let Ok(view) = self.get::<View>("/connections") {
            let ids: Vec<_> = view
                .connections
                .into_iter()
                .flatten()
                .filter(|f| f.metadata.kind == "TProxy" && f.metadata.network == "udp")
                .filter_map(|f| f.id.parse().ok())
                .collect();
            self.close_connections(&ids);
        }
    }
    pub(crate) fn close_connections(&self, ids: &[u64]) -> usize {
        if ids.is_empty() {
            return 0;
        }
        // Keep the whole batch on the verified socket. Concord returns a
        // bodyless 204 even if a listed connection has already ended.
        let Ok((mut socket, auth)) = self.api_socket(Duration::from_secs(3)) else {
            return 0;
        };
        let host = super::local(self.opts.ports.api).to_string();
        ids.iter()
            .take_while(|id| {
                http::exchange(
                    &mut socket,
                    "DELETE",
                    &host,
                    &format!("/connections/{id}"),
                    &[("Authorization", &auth)],
                    &[],
                )
                .is_ok_and(|r| r.status == 204)
            })
            .count()
    }
    pub fn close_flows(&self, data: &[u8]) -> Result<Value> {
        self.call("DELETE", &target(data)?, None)?;
        self.connections()
    }
    pub fn describe_stats(&self, out: &mut Value) {
        if let Ok(stats) = self.get::<Stats>("/connections") {
            out["down"] = stats.download_total.into();
            out["up"] = stats.upload_total.into();
            out["memory"] = stats.memory.into();
            out["connectionCount"] = stats.connections.unwrap_or_default().len().into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_connection_ids() {
        for input in [
            r#"{"id":"01"}"#,
            r#"{"id":"-1"}"#,
            r#"{"id":"18446744073709551616"}"#,
            r#"{"all":true,"id":"1"}"#,
            r#"{"All":false}"#,
            r#"{"id":"1","unknown":true}"#,
        ] {
            assert!(target(input.as_bytes()).is_err());
        }
        assert_eq!(
            target(br#"{"ID":"18446744073709551615"}"#).unwrap(),
            "/connections/18446744073709551615"
        );
        assert_eq!(target(br#"{"All":true}"#).unwrap(), "/connections");
    }
    #[test]
    fn stable_whitelist() {
        let entries=(0..208).map(|i|json!({"metadata":{"host":"test","sourceIP":"private"},"id":i.to_string(),"start":if i==201{"b"}else{"a"},"process":"private"})).collect::<Vec<_>>();
        let view: View = serde_json::from_value(json!({"connections":entries})).unwrap();
        let out = view.project();
        assert_eq!(out["count"], 208);
        assert_eq!(out["connections"].as_array().unwrap().len(), 200);
        assert_eq!(out["connections"][0]["id"], "201");
        assert_eq!(out["connections"][1]["id"], "0");
        assert!(!out.to_string().contains("private"));
    }
}
