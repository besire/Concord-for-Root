//! One writer (the command holding control.lock) owns configuration changes.
//! Publish the prepared index only after replacing/reading back the active
//! document. The immutable source and the previous revision stay recoverable.

mod backup;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::decode;
use super::legacy::adopt_legacy;
use super::metadata::{DataPlan, check_meta};
use super::profile::{document_layout, import_profile, remove_nodes, skip_rule_files};
use super::rules::{Override, PriorityRule, Query, effective};
use super::yaml::document;
use crate::MAX_INPUT;
use crate::settings::Preferences;
use crate::store::{Store, decode as from_json, json_bytes, random_hex, sha256};
use crate::wire::decode_scoped;

const INDEX: &str = "profiles.json";
const PENDING: &str = "profiles.next";
const ACTIVE: &str = "active.yaml";
const PREVIEW: &str = "preview.yaml";
type Fetch<'a> = &'a mut dyn FnMut(&str, &str, bool) -> Result<(Vec<u8>, Option<DataPlan>)>;

/// Application boundary. No timer, download or core process in the profile
/// parser. Callers provide the validated settings snapshot held by the writer.
pub trait Runtime {
    fn store(&self) -> &Store;
    fn preferences(&self) -> &Preferences;
    fn fetch_as(&self, link: &str, agent: &str) -> Result<(Vec<u8>, Option<DataPlan>)>;
    fn validate(&self, path: &str) -> Result<Vec<String>>;
    fn replace_checked(&self, new: &[u8], old: &[u8]) -> Result<()>;

    fn updated_at(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }

    fn fresh_id(&self) -> Result<String> {
        random_hex(8)
    }
}

pub fn configured_mode(bytes: &[u8]) -> &'static str {
    decode(bytes).as_ref().map_or("rule", mode_of)
}

pub(crate) fn mode_of(doc: &Value) -> &'static str {
    match doc["mode"].as_str() {
        Some("direct") => "direct",
        Some("global") => "global",
        _ => "rule",
    }
}

pub fn with_mode(store: &Store, opts: &Preferences, bytes: &[u8], mode: &str) -> Result<Vec<u8>> {
    ensure!(matches!(mode, "direct" | "global" | "rule"), "无效出站模式");
    let mut source = document(bytes, false).map_err(|_| anyhow!("无法读取当前配置"))?;
    ensure!(source.data.is_object(), "无法读取当前配置");
    source.data["mode"] = mode.into();
    opts.apply(store, &mut source.data)?;
    source.encode()
}

fn replace(rt: &impl Runtime, bytes: &[u8]) -> Result<()> {
    let old = rt.store().optional(ACTIVE)?.unwrap_or_default();
    let new = with_mode(rt.store(), rt.preferences(), bytes, configured_mode(&old))?;
    rt.replace_checked(&new, &old)
}

fn valid_digest(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RuleFile {
    name: String,
    hash: String,
}

fn copy_path(hash: &str) -> String {
    format!("profile-{hash}.yaml")
}

fn read_copy(store: &Store, hash: &str) -> Result<Vec<u8>> {
    ensure!(valid_digest(hash), "配置索引损坏");
    let data = store
        .read(&copy_path(hash))
        .map_err(|_| anyhow!("配置副本损坏或丢失"))?;
    ensure!(sha256(&data) == hash, "配置副本损坏或丢失");
    Ok(data)
}

// Field order and capitalization are part of the old disk format.
// Revisions hash [Hash, null] when Rules is absent.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(super) struct Item {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    via_current: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_hours: Option<u8>,
    #[serde(skip_serializing_if = "String::is_empty")]
    agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota: Option<DataPlan>,
    #[serde(skip_serializing_if = "empty_rules")]
    rules: Option<Vec<PriorityRule>>,
    #[serde(rename = "ID")]
    pub(super) id: String,
    pub(super) name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    link: String,
    entry: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    default: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    no_visible: bool,
    nodes: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rule_files: Vec<RuleFile>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    removed_choices: BTreeMap<String, String>,
    hash: String,
    updated: i64,
    pub(super) sample: bool,
}

fn empty_rules(rules: &Option<Vec<PriorityRule>>) -> bool {
    rules.as_ref().is_none_or(Vec::is_empty)
}

impl Item {
    fn custom(&self) -> &[PriorityRule] {
        self.rules.as_deref().unwrap_or_default()
    }

    fn revision(&self) -> String {
        // An explicitly empty array in an old index is distinct from a
        // missing field until the next save omits it.
        if self.rule_files.is_empty() {
            sha256(&json_bytes(&(&self.hash, &self.rules)))
        } else {
            sha256(&json_bytes(&(&self.hash, &self.rules, &self.rule_files)))
        }
    }

    fn source(&self, store: &Store) -> Result<Vec<u8>> {
        self.apply_files(store, read_copy(store, &self.hash)?)
    }

    fn apply_files(&self, store: &Store, data: Vec<u8>) -> Result<Vec<u8>> {
        if self.rule_files.is_empty() {
            return Ok(data);
        }
        super::rewrite(&data, |doc| {
            for file in &self.rule_files {
                if !file.hash.is_empty() {
                    let provider = &mut doc["rule-providers"][&file.name];
                    provider["type"] = json!("inline");
                    provider["payload"] = serde_json::from_slice(&read_copy(store, &file.hash)?)?;
                }
            }
            skip_rule_files(doc);
            Ok(())
        })
    }

    pub(super) fn record(&mut self, rt: &impl Runtime, data: &[u8]) -> Result<()> {
        let (source, layout) = document_layout(data)?;
        self.nodes = match &source.data["proxies"] {
            Value::Null => 0,
            Value::Array(nodes) if nodes.iter().all(|n| n.is_object() || n.is_null()) => {
                nodes.len() as i64
            }
            _ => bail!("读取节点失败"),
        };
        self.entry = layout.entry().into();
        self.default = layout.match_target().into();
        self.no_visible = layout.groups.iter().all(|g| g.hidden);
        self.hash = sha256(data);
        self.updated = rt.updated_at();
        if self.id.is_empty() {
            self.id = rt.fresh_id()?;
        }
        if self.name.is_empty() {
            self.name = "本地配置".into();
        }
        rt.store().save(&copy_path(&self.hash), data)
    }

    fn preview(&self, rt: &impl Runtime, data: &[u8]) -> Result<Vec<String>> {
        let draft = effective(data, self.custom())?;
        let bytes = with_mode(rt.store(), rt.preferences(), &draft, "rule")?;
        rt.store().save(PREVIEW, &bytes)?;
        let result = rt.validate(PREVIEW);
        let _ = rt.store().remove(PREVIEW);
        result
    }

    fn public_info(&self) -> Value {
        let mut info = json!({
            "id": self.id, "name": self.name, "nodes": self.nodes,
            "remote": !self.link.is_empty(), "updated": self.updated,
            "sample": self.sample, "agent": self.agent, "quota": self.quota,
            "overrides": self.custom().len()
        });
        if !self.skipped.is_empty() {
            info["skipped"] = json!(self.skipped);
        }
        if !self.rule_files.is_empty() {
            info["ruleFiles"] = self
                .rule_files
                .iter()
                .map(|f| json!({"name":f.name,"loaded":!f.hash.is_empty()}))
                .collect();
        }
        if let Some(hours) = self.update_hours {
            info["updateHours"] = hours.into();
        }
        if self.via_current {
            info["viaCurrent"] = true.into();
        }
        info
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(super) struct Library {
    pub(super) active: String,
    pub(super) items: Vec<Item>,
    #[serde(skip_serializing_if = "Option::is_none")]
    back: Option<Item>,
}

impl Library {
    fn find(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|item| item.id == id)
    }

    fn current(&self) -> Option<&Item> {
        self.find(&self.active)
    }

    fn parse(data: &[u8]) -> Option<Self> {
        let fields = [
            "Active",
            "ViaCurrent",
            "UpdateHours",
            "Items",
            "Back",
            "Agent",
            "Quota",
            "Rules",
            "ID",
            "Name",
            "Link",
            "Entry",
            "Default",
            "NoVisible",
            "Nodes",
            "Skipped",
            "RuleFiles",
            "Hash",
            "Updated",
            "Sample",
            "upload",
            "download",
            "total",
            "expire",
            "type",
            "value",
            "target",
            "disabled",
        ];
        let index: Self = from_json(data, &fields).ok()?;
        index.current()?;
        Some(index)
    }

    fn load(store: &Store) -> Result<Self> {
        let message = "配置索引不可读，请检查文件";
        match store.optional(INDEX).map_err(|_| anyhow!(message))? {
            None => Ok(Self::default()),
            Some(data) => Self::parse(&data).ok_or_else(|| anyhow!(message)),
        }
    }

    pub(super) fn save(&mut self, store: &Store) -> Result<()> {
        // Switching back must not undo edits made to the inactive profile.
        if let Some(back) = &self.back
            && back.id != self.active
        {
            self.back = self.find(&back.id).cloned();
        }
        store.save_json(INDEX, self)
    }

    fn prune(&self, store: &Store) {
        let keep: HashSet<_> = self
            .items
            .iter()
            .chain(self.back.iter())
            .flat_map(|item| {
                std::iter::once(&item.hash).chain(item.rule_files.iter().map(|f| &f.hash))
            })
            .map(|hash| copy_path(hash))
            .collect();
        let Ok(files) = fs::read_dir(&store.root) else {
            return;
        };
        for file in files.flatten() {
            let name = file.file_name();
            let Some(name) = name.to_str() else { continue };
            if !keep.contains(name)
                && name
                    .strip_prefix("profile-")
                    .and_then(|n| n.strip_suffix(".yaml"))
                    .is_some_and(valid_digest)
            {
                let _ = store.remove(name);
            }
        }
    }

    pub(super) fn activate(&mut self, rt: &impl Runtime, item: Item, data: &[u8]) -> Result<()> {
        let store = rt.store();
        let merged = effective(data, item.custom()).inspect_err(|_| self.prune(store))?;
        if let Some(old) = self.current()
            && (old.id != item.id
                || old.hash != item.hash
                || old.link != item.link
                || old.custom() != item.custom()
                || old.rule_files != item.rule_files)
        {
            self.back = Some(old.clone());
        }
        self.active.clone_from(&item.id);
        if let Some(slot) = self.items.iter_mut().find(|slot| slot.id == item.id) {
            *slot = item;
        } else {
            self.items.push(item);
        }
        store.save_json(PENDING, self)?;
        if let Err(error) = replace(rt, &merged) {
            let _ = store.remove(PENDING);
            if let Ok(old) = Self::load(store) {
                old.prune(store);
            }
            return Err(error);
        }
        store
            .rename(PENDING, INDEX)
            .map_err(|_| anyhow!("配置已应用，索引待恢复，请刷新状态"))?;
        self.prune(store);
        Ok(())
    }
}

pub fn recover_library(store: &Store, opts: &Preferences) -> Result<()> {
    if !store.exists(PENDING) {
        return Ok(());
    }
    let index = store
        .read(PENDING)
        .ok()
        .and_then(|bytes| Library::parse(&bytes))
        .ok_or_else(|| anyhow!("待提交配置索引损坏"))?;
    if store.exists(ACTIVE) {
        let live = store.read(ACTIVE)?;
        let item = index.current().expect("validated index");
        let merged = effective(&item.source(store)?, item.custom())?;
        if let Ok(same) = with_mode(store, opts, &merged, configured_mode(&live))
            && same == live
        {
            return store.rename(PENDING, INDEX);
        }
    }
    store.remove(PENDING)
}

pub fn migrate_before_use(rt: &impl Runtime) -> Result<()> {
    if !rt.store().exists(INDEX) && rt.store().exists(ACTIVE) {
        adopt_legacy(rt, &mut Library::default())?;
    }
    Ok(())
}

pub(crate) fn due_subscriptions(store: &Store, now: i64) -> Result<Vec<String>> {
    Ok(Library::load(store)?
        .items
        .into_iter()
        .filter(|item| {
            !item.link.is_empty()
                && item
                    .update_hours
                    .is_some_and(|h| item.updated <= now - i64::from(h) * 3600)
        })
        .map(|item| item.id)
        .collect())
}

pub fn primary_group(store: &Store) -> String {
    Library::load(store)
        .ok()
        .and_then(|lib| lib.current().map(|p| p.entry.clone()))
        .unwrap_or_else(|| "PROXY".to_owned())
}

pub(crate) fn active_id(store: &Store) -> Result<String> {
    Ok(Library::load(store)?.active)
}

pub fn default_target(store: &Store) -> Option<String> {
    let library = Library::load(store).ok()?;
    library
        .current()
        .filter(|p| !p.default.is_empty())
        .map(|p| p.default.clone())
}

pub fn describe_profiles(store: &Store, out: &mut Value) {
    match Library::load(store) {
        Err(e) => out["fault"] = e.to_string().into(),
        Ok(lib) => {
            if let Some(active) = lib.current() {
                out["hasVisibleGroups"] = (!active.no_visible || out["mode"] == "global").into();
                if !active.removed_choices.is_empty() {
                    out["selectionChanges"] = active
                        .removed_choices
                        .iter()
                        .map(|(group, name)| json!({"group":group, "previous":name}))
                        .collect();
                }
                out["active"] = lib.active.into();
                out["rollback"] = lib.back.is_some().into();
                out["profiles"] = Value::Array(lib.items.iter().map(Item::public_info).collect());
            }
        }
    }
}

pub fn rule_page(store: &Store, data: &[u8]) -> Result<Value> {
    let query = Query::parse(data)?;
    let lib = Library::load(store)?;
    let item = lib.current().ok_or_else(|| anyhow!("请先添加配置"))?;
    let mut page = query.page(&item.source(store)?)?;
    page["id"] = json!(item.id);
    page["name"] = json!(item.name);
    page["revision"] = item.revision().into();
    page["custom"] = json!(item.rules);
    Ok(page)
}

fn save_rules(rt: &impl Runtime, data: &[u8]) -> Result<()> {
    let request = Override::parse(data)?;
    let mut lib = Library::load(rt.store())?;
    let mut next = lib
        .current()
        .filter(|item| item.id == request.id && item.revision() == request.revision)
        .ok_or_else(|| anyhow!("配置已变化，请重新打开分流规则"))?
        .clone();
    next.rules = Some(request.custom);
    let data = next.source(rt.store())?;
    lib.activate(rt, next, &data)
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    id: String,
    #[serde(rename = "viaCurrent")]
    via_current: Option<bool>,
    #[serde(rename = "updateHours")]
    update_hours: Option<u8>,
    name: String,
    link: String,
    agent: String,
    #[serde(deserialize_with = "content_bytes")]
    content: Vec<u8>,
}

fn content_bytes<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
    Ok(String::deserialize(de)?.into_bytes())
}

// Concord persists explicit choices as a JSON string map, including pinned
// automatic groups. A transient winner of a latency test isn't a user choice.
// Ignore old entries that aren't part of the active graph.
pub(crate) fn saved_choices(store: &Store) -> Result<BTreeMap<String, String>> {
    ensure!(
        !store.path("runtime").is_symlink() && !store.path("runtime/selected.bin").is_symlink(),
        "节点选择记录路径异常"
    );
    match store.optional("runtime/selected.bin")? {
        Some(bytes) => {
            serde_json::from_slice(&bytes).map_err(|_| anyhow!("无法核对已选节点，已保留原配置"))
        }
        None => Ok(Default::default()),
    }
}

fn removed_choices(
    store: &Store,
    next: &[u8],
    skipped: &[String],
) -> Result<BTreeMap<String, String>> {
    let mut picks = saved_choices(store)?;
    if picks.is_empty() {
        return Ok(picks);
    }
    let previous = super::read_layout(&store.read(ACTIVE)?)?;
    picks.retain(|key, name| {
        previous
            .groups
            .iter()
            .any(|g| g.name == *key && g.members.contains(name))
    });
    for group in super::read_layout(next)?.groups {
        let Some(pick) = picks.get(&group.name) else {
            continue;
        };
        if group.members.contains(pick) {
            picks.remove(&group.name);
            continue;
        }
        if pick != "DIRECT" && group.kind == "select" {
            let fallback = group
                .default_selected
                .as_ref()
                .filter(|n| group.members.contains(n))
                .or_else(|| group.members.first());
            ensure!(
                fallback.is_none_or(|n| n != "DIRECT"),
                "已选节点下线后将改为直连，已保留原配置。请先切换节点再更新"
            );
        }
        if group.dynamic && !skipped.contains(pick) {
            picks.remove(&group.name);
        }
    }
    Ok(picks)
}

fn add(rt: &impl Runtime, req: Request, sample: bool, fetch: Fetch<'_>) -> Result<()> {
    ensure!(req.content.len() <= MAX_INPUT, "文件超过 2 MiB");
    ensure!(
        req.link.len() <= 8192 && (req.content.is_empty() || req.link.is_empty()),
        "请提供一份本地文件或单个订阅地址"
    );
    let store = rt.store();
    let mut lib = Library::load(store)?;
    adopt_legacy(rt, &mut lib)?;
    let mut item = Item {
        name: req.name.trim().into(),
        link: req.link.trim().into(),
        agent: req.agent.trim().into(),
        sample,
        ..Item::default()
    };
    check_meta(&item.name, &item.agent)?;
    if !req.id.is_empty() {
        let prev = lib
            .find(&req.id)
            .filter(|item| !item.link.is_empty())
            .ok_or_else(|| anyhow!("该配置没有可更新的订阅"))?;
        item = prev.clone();
        if !req.name.is_empty() {
            item.name = req.name.trim().into();
            item.agent = req.agent.trim().into();
        }
        if !req.link.is_empty() {
            item.link = req.link.trim().into();
        }
    }
    // A reimport of the same URL keeps its explicitly selected route. Do
    // not silently fall back to direct when the current service is offline.
    if !item.link.is_empty() {
        let prior = lib.items.iter().find(|p| p.link == item.link);
        if item.id.is_empty()
            && let Some(prev) = prior
        {
            item.rule_files.clone_from(&prev.rule_files);
        }
        item.update_hours = req
            .update_hours
            .or_else(|| prior.and_then(|p| p.update_hours))
            .or(item.update_hours)
            .filter(|&h| h != 0);
        item.via_current = req
            .via_current
            .unwrap_or_else(|| prior.map_or(item.via_current, |p| p.via_current));
    }
    let mut bytes = req.content;
    if !item.link.is_empty() {
        (bytes, item.quota) = fetch(&item.link, &item.agent, item.via_current)?;
        if item.name.is_empty() {
            item.name = "远程订阅".into();
        }
    }
    if sample {
        item.name = "直连测试".into();
    }
    item.skipped.clear();
    item.removed_choices.clear();
    let source = import_profile(store, &bytes, sample, &mut item.skipped)?;
    item.rule_files = source.data["rule-providers"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, entry)| entry["type"] == "file")
        .map(|(name, _)| {
            item.rule_files
                .iter()
                .find(|f| f.name == *name)
                .cloned()
                .unwrap_or_else(|| RuleFile {
                    name: name.clone(),
                    hash: String::new(),
                })
        })
        .collect();
    let mut source = source.encode()?;
    let mut draft = item.apply_files(store, source.clone())?;
    let inactive = !req.id.is_empty() && lib.active != req.id;
    if !sample {
        let mut skipped = item.preview(rt, &draft)?;
        if !skipped.is_empty() {
            source = super::rewrite(&source, |doc| remove_nodes(doc, &mut skipped))?;
            item.skipped.extend(skipped);
            draft = item.apply_files(store, source.clone())?;
            if inactive {
                item.preview(rt, &draft)?;
            }
        }
    }
    let hash = sha256(&source);
    // Re-importing the same local content or subscription reuses both ID
    // and overrides, even when the library is already at capacity.
    if item.id.is_empty()
        && let Some(prev) = lib
            .items
            .iter()
            .find(|p| p.link == item.link && (!item.link.is_empty() || p.hash == hash))
    {
        item.id.clone_from(&prev.id);
        item.rules.clone_from(&prev.rules);
        if item.link.is_empty() && !prev.rule_files.is_empty() {
            item.rule_files.clone_from(&prev.rule_files);
            draft = item.apply_files(store, source.clone())?;
        }
        if req.name.is_empty() {
            item.name.clone_from(&prev.name);
        }
    }
    ensure!(
        lib.items.len() < 32 || !item.id.is_empty(),
        "配置过多，请先移除不用的配置"
    );
    if !item.link.is_empty() && !item.id.is_empty() && item.id == lib.active {
        item.removed_choices = removed_choices(store, &source, &item.skipped)?;
    }
    item.record(rt, &source)?;
    if inactive {
        let slot = lib
            .items
            .iter_mut()
            .find(|p| p.id == req.id)
            .expect("existing subscription");
        *slot = item;
        lib.save(store)?;
        lib.prune(store);
        return Ok(());
    }
    lib.activate(rt, item, &draft)
}

fn rule_payload(data: &[u8]) -> Result<Vec<String>> {
    ensure!(data.len() <= MAX_INPUT, "文件超过 2 MiB");
    let text = std::str::from_utf8(data)?.trim_start_matches('\u{feff}');
    ensure!(
        !text.contains(['\0', '\u{fffd}']),
        "不支持二进制 MRS，请选择 UTF-8 文本或 YAML"
    );
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with(['#', '!']))
        .peekable();
    let payload: Vec<String> = if lines.peek().is_some_and(|s| {
        s.starts_with("payload:")
            || s.starts_with("- ")
            || s.starts_with("---")
            || s.starts_with(['{', '['])
    }) {
        let mut yaml = decode(data).map_err(|_| anyhow!("无法解析规则集 YAML"))?;
        let items = yaml.get_mut("payload").map(Value::take).unwrap_or(yaml);
        serde_json::from_value(items).map_err(|_| anyhow!("请提供含 payload 列表的 YAML 规则集"))?
    } else {
        lines.map(str::to_owned).collect()
    };
    ensure!(!payload.is_empty(), "规则集为空");
    Ok(payload)
}

fn edit(rt: &impl Runtime, action: &str, data: &[u8], fetch: Fetch<'_>) -> Result<()> {
    const REQUEST: &[&str] = &[
        "id",
        "name",
        "agent",
        "link",
        "content",
        "viaCurrent",
        "updateHours",
    ];
    let mut req: Request = decode_scoped(
        data,
        REQUEST,
        |key, v| {
            if key == "updateHours" {
                matches!(v.as_u64(), Some(0 | 12 | 24))
            } else if key == "viaCurrent" {
                v.is_boolean()
            } else {
                v.is_string()
            }
        },
        |parent, key| parent.is_empty() && REQUEST.contains(&key),
    )
    .map_err(|_| anyhow!("配置参数有误"))?;
    if action == "add" {
        req.id.clear();
        return add(rt, req, false, fetch);
    }
    if action == "sync" && !req.id.is_empty() {
        return add(
            rt,
            Request {
                id: req.id,
                ..Request::default()
            },
            false,
            fetch,
        );
    }
    let store = rt.store();
    let mut lib = Library::load(store)?;
    let item = lib
        .items
        .iter_mut()
        .find(|item| item.id == req.id)
        .ok_or_else(|| anyhow!("该配置已不存在"))?;
    match action {
        "rule-file" => {
            let mut next = item.clone();
            let file = next
                .rule_files
                .iter_mut()
                .find(|f| f.name == req.name)
                .ok_or_else(|| anyhow!("配置中没有这个本地规则集"))?;
            let bytes = json_bytes(&rule_payload(&req.content)?);
            file.hash = sha256(&bytes);
            store.save(&copy_path(&file.hash), &bytes)?;
            let data = next.source(store)?;
            if req.id == lib.active {
                return lib.activate(rt, next, &data);
            }
            if let Err(error) = next.preview(rt, &data) {
                lib.prune(store);
                return Err(error);
            }
            *item = next;
            lib.save(store)?;
            lib.prune(store);
            Ok(())
        }
        "edit" => {
            req.name = req.name.trim().into();
            req.agent = req.agent.trim().into();
            req.link = req.link.trim().into();
            ensure!(!req.name.is_empty(), "请填写配置名称");
            check_meta(&req.name, &req.agent)?;
            ensure!(
                req.content.is_empty()
                    && (!item.link.is_empty() || (req.link.is_empty() && req.agent.is_empty())),
                "当前配置是本地文件"
            );
            if !req.link.is_empty() {
                ensure!(
                    !lib.items
                        .iter()
                        .any(|other| other.id != req.id && other.link == req.link),
                    "该订阅已存在"
                );
                return add(rt, req, false, fetch);
            }
            item.name = req.name;
            item.agent = req.agent;
            if !item.link.is_empty() {
                if let Some(hours) = req.update_hours {
                    item.update_hours = (hours != 0).then_some(hours);
                }
                if let Some(via) = req.via_current {
                    item.via_current = via;
                }
            }
            if let Some(back) = &mut lib.back
                && back.id == item.id
                && back.link == item.link
            {
                back.name.clone_from(&item.name);
                back.agent.clone_from(&item.agent);
                back.via_current = item.via_current;
                back.update_hours = item.update_hours;
            }
            lib.save(store)
        }
        "activate" => {
            if req.id == lib.active {
                return Ok(());
            }
            let item = item.clone();
            let data = item.source(store)?;
            lib.activate(rt, item, &data)
        }
        "remove" => {
            ensure!(req.id != lib.active, "请先切换至其他配置");
            lib.items.retain(|p| p.id != req.id);
            lib.save(store)?;
            lib.prune(store);
            Ok(())
        }
        _ => bail!("未知配置操作"),
    }
}

fn rollback(rt: &impl Runtime) -> Result<()> {
    let mut lib = Library::load(rt.store())?;
    if let Some(back) = lib.back.clone() {
        let data = back.source(rt.store())?;
        return lib.activate(rt, back, &data);
    }
    ensure!(lib.items.is_empty(), "无上一版配置");
    let data = rt
        .store()
        .read("previous.yaml")
        .map_err(|_| anyhow!("无上一版配置"))?;
    replace(rt, &data)
}

pub fn command(rt: &impl Runtime, action: &str, data: &[u8]) -> Result<()> {
    command_with(rt, action, data, &mut |link, agent, via| {
        ensure!(!via, "请先启动服务再经当前配置更新");
        rt.fetch_as(link, agent)
    })
}

pub(crate) fn command_with(
    rt: &impl Runtime,
    action: &str,
    data: &[u8],
    fetch: Fetch<'_>,
) -> Result<()> {
    match action {
        "sample" => add(rt, Request::default(), true, fetch),
        "import" => add(
            rt,
            Request {
                content: data.to_vec(),
                ..Request::default()
            },
            false,
            fetch,
        ),
        "fetch" => add(
            rt,
            Request {
                link: String::from_utf8_lossy(data).into_owned(),
                ..Request::default()
            },
            false,
            fetch,
        ),
        "add" | "edit" | "sync" | "activate" | "remove" | "rule-file" => {
            edit(rt, action, data, fetch)
        }
        "override" => save_rules(rt, data),
        "rollback" => rollback(rt),
        _ => bail!("未知配置操作"),
    }
}
