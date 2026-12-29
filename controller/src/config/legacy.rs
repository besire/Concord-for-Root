//! Adopt a profile predating the library. Preserve custom policies verbatim.
//! Only an exact match of the generated alpha.1 template is transformed.
use anyhow::Result;
use serde_json::{Value, json};

use super::library::{Item, Library, Runtime};
use super::profile::{API, group_members, profile};
use super::{decode, encode};
use crate::network::read_access;
use crate::store::{json_bytes, sha256};

const TEMPLATE: &str = "3c79fc19c28c58a8f0499a35d12dcb44ccda156b6e218dfc6293fe1d13bde9a5";

fn generated(data: &[u8]) -> Option<Vec<Value>> {
    let doc = decode(data).ok()?;
    if doc.as_object()?.len() != 10
        || doc["mixed-port"] != 17891
        || doc["allow-lan"] != false
        || doc["bind-address"] != "127.0.0.1"
        || doc["mode"] != "rule"
        || doc["external-controller"] != API
        || doc["log-level"] != "warning"
        || doc["secret"].is_null()
    {
        return None;
    }
    let groups = doc["proxy-groups"].as_array()?;
    let rules = doc["rules"].as_array()?;
    if groups.len() != 3 || rules.len() != 32 {
        return None;
    }
    let nodes = match &doc["proxies"] {
        Value::Null => Vec::new(),
        Value::Array(nodes) => nodes.clone(),
        _ => return None,
    };
    let mut members = Vec::new();
    for node in &nodes {
        members.push(node["name"].as_str()?.to_owned());
    }
    if members.is_empty() {
        members.push("DIRECT".to_string());
    }
    let mut names = Vec::new();
    for (i, group) in groups.iter().enumerate() {
        if group.as_object()?.len() != 3 || group["type"] != "select" {
            return None;
        }
        names.push(group["name"].as_str()?);
        if i == 1 {
            members.insert(0, "PROXY".into());
        }
        if group_members(group, &[]).ok()? != members {
            return None;
        }
    }
    (sha256(&json_bytes(&(names, rules))) == TEMPLATE).then_some(nodes)
}

pub(super) fn adopt_legacy(rt: &impl Runtime, lib: &mut Library) -> Result<()> {
    let store = rt.store();
    if !lib.items.is_empty() || !store.exists("active.yaml") {
        return Ok(());
    }
    // Resolve the previous scope while the absence of an index still proves
    // this was a loopback installation, before publishing any profile item.
    if !store.exists("access.json") {
        store.save_json("access.json", &read_access(store)?)?;
    }
    let old = store.read("active.yaml")?;
    let mut item = Item::default();
    item.name = "原有配置".into();
    if let Some(nodes) = generated(&old) {
        item.sample = nodes.is_empty();
        if item.sample {
            item.name = "直连测试".into();
        }
        let input = encode(&json!({"proxies":nodes}))?;
        let next = profile(store, &input, item.sample)?;
        if !store.exists("legacy-original.yaml") {
            store.save("legacy-original.yaml", &old)?;
        }
        item.record(rt, &next)?;
        lib.activate(rt, item, &next)
    } else {
        item.record(rt, &old)?;
        lib.active.clone_from(&item.id);
        lib.items.push(item);
        lib.save(store)
    }
}
