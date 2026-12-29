//! The version store hashes *bytes*. The event parser handles YAML syntax,
//! while scalar resolution, merge precedence and the block emitter below
//! preserve the on-disk representation used by the first four releases.

mod emit;
mod scalar;
mod syntax;

use anyhow::{Result, anyhow, bail, ensure};
use granit_parser::{Event, Parser, ScalarStyle, StrInput, StructureStyle, Tag};
use serde_json::{Map, Value};
use std::collections::HashMap;

pub use emit::encode;
use emit::encode_with;
use scalar::scalar;
use syntax::{legacy_flow, yaml_text};

const BREAKS: [char; 2] = ['\u{2028}', '\u{2029}'];

const INVALID: &str = "请导入单份 Clash YAML 配置";

pub fn decode(bytes: &[u8]) -> Result<Value> {
    Ok(document(bytes, false)?.data)
}

// serde_json::Value has no timestamp, non-finite number or typed map key.
// Retain this information only on affected paths. In particular, an input
// string cannot impersonate a special scalar, including through a YAML alias.
#[derive(Default, Clone)]
pub(super) struct Document {
    pub data: Value,
    hints: Hints,
}

#[derive(Default, Clone)]
struct Hints {
    kind: Option<Kind>,
    children: HashMap<String, Hints>,
}

#[derive(Clone)]
enum Kind {
    Timestamp(String),
    Float(&'static str),
    MixedKeys,
    Invalid,
}

impl Hints {
    fn insert(&mut self, key: impl ToString, child: Self) {
        if child.kind.is_some() || !child.children.is_empty() {
            self.children.insert(key.to_string(), child);
        }
    }

    fn valid(&self) -> bool {
        !matches!(self.kind, Some(Kind::Invalid)) && self.children.values().all(Self::valid)
    }

    fn safe_option(&self) -> bool {
        matches!(self.kind, None | Some(Kind::Float(_)))
            && self.children.values().all(Self::safe_option)
    }
}

impl Document {
    fn special(kind: Kind) -> Self {
        Self {
            data: Value::Null,
            hints: Hints {
                kind: Some(kind),
                ..Hints::default()
            },
        }
    }

    fn plain(data: Value) -> Self {
        Self {
            data,
            ..Self::default()
        }
    }

    pub fn safe_node(&self, index: usize) -> bool {
        // Proxies are typed string-keyed maps in the original schema. Only
        // *nested* option maps with a non-string key are unsupported.
        self.hints
            .children
            .get("proxies")
            .and_then(|nodes| nodes.children.get(&index.to_string()))
            .is_none_or(|node| node.children.values().all(Hints::safe_option))
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_with(&self.data, Some(&self.hints))
    }
}

pub(super) fn document(bytes: &[u8], inline: bool) -> Result<Document> {
    let text = yaml_text(bytes)?;
    let text = legacy_flow(text.trim_start_matches('\u{feff}'))?;
    let mut reader = Reader {
        parser: Parser::new_from_str(&text),
        anchors: HashMap::new(),
        nodes: 0,
        expansions: 0,
        expanded_bytes: 0,
        flow_depth: 0,
    };
    ensure!(matches!(reader.event()?, Event::StreamStart), INVALID);
    match reader.event()? {
        Event::DocumentStart(_, None) => (),
        Event::DocumentStart(_, Some(v)) if (v.major, v.minor) == (1, 1) => (),
        _ => bail!(INVALID),
    }
    let event = reader.event()?;
    let mut result = reader.value(event, 0)?;
    ensure!(matches!(reader.event()?, Event::DocumentEnd), INVALID);
    ensure!(matches!(reader.event()?, Event::StreamEnd), INVALID);
    if inline {
        // Like a decode into the old inline schema, ignore semantic errors
        // in discarded sections. Keep errors if a section is pulled in by
        // an alias or a merge into one of the permitted fields.
        result.hints.children.retain(|key, _| {
            matches!(
                key.as_str(),
                "proxies"
                    | "proxy-groups"
                    | "rules"
                    | "sub-rules"
                    | "proxy-providers"
                    | "rule-providers"
            )
        });
    }
    ensure!(result.hints.valid(), INVALID);
    if inline {
        result.hints.children.retain(|key, _| key == "proxies");
    }
    Ok(result)
}

fn resolve_scalar(text: &str, style: ScalarStyle, tag: Option<&Tag>) -> Document {
    let suffix = tag.map(|tag| {
        if tag.handle() == "tag:yaml.org,2002:" {
            tag.suffix()
        } else {
            "str"
        }
    });
    scalar(text, style, suffix).unwrap_or_else(|_| Document::special(Kind::Invalid))
}

struct Reader<'a> {
    parser: Parser<'a, StrInput<'a>>,
    anchors: HashMap<usize, Document>,
    nodes: usize,
    expansions: usize,
    expanded_bytes: usize,
    flow_depth: usize,
}

impl<'a> Reader<'a> {
    fn event(&mut self) -> Result<Event<'a>> {
        // Diagnostics must not echo a fragment of a subscription or a token.
        let event = self
            .parser
            .next()
            .and_then(Result::ok)
            .map(|(e, _)| e)
            .ok_or_else(|| anyhow!(INVALID))?;
        match &event {
            Event::MappingStart(StructureStyle::Flow, ..)
            | Event::SequenceStart(StructureStyle::Flow, ..) => self.flow_depth += 1,
            Event::MappingEnd | Event::SequenceEnd => {
                self.flow_depth = self.flow_depth.saturating_sub(1)
            }
            Event::Scalar(s, ScalarStyle::Plain, ..) if self.flow_depth > 0 => {
                ensure!(!s.contains('?') && !s.starts_with(':'), INVALID)
            }
            _ => (),
        }
        Ok(event)
    }

    fn value(&mut self, event: Event<'a>, depth: usize) -> Result<Document> {
        ensure!(depth <= 255, INVALID);
        self.nodes += 1;
        let (anchor, value) = match event {
            Event::Alias(id) => {
                // Register anchors only after closing the entire collection.
                // A reference into an open collection is a cycle.
                let Some(source) = self.anchors.get(&id) else {
                    return Ok(Document::special(Kind::Invalid));
                };
                let mut expanded = 0;
                measure(&source.data, depth, &mut expanded, &mut self.expanded_bytes)?;
                self.expansions += expanded;
                self.nodes += expanded;
                let scale = (self.nodes.saturating_sub(400_000) as f64 / 3_600_000.).min(1.);
                ensure!(
                    self.nodes <= 1000
                        || self.expansions as f64 <= (0.99 - scale * 0.89) * self.nodes as f64,
                    INVALID
                );
                return Ok(source.clone());
            }
            Event::Scalar(mut text, style, id, tag) => {
                // In YAML 1.1 line and paragraph separators are breaks.
                // On a continuation line the indentation isn't scalar text.
                if matches!(style, ScalarStyle::SingleQuoted | ScalarStyle::Literal)
                    && text.contains(BREAKS)
                {
                    let mut lines = text.split_inclusive(BREAKS);
                    let mut value = lines.next().unwrap().to_string();
                    for line in lines {
                        value.push_str(line.trim_start_matches([' ', '\t']))
                    }
                    text = value.into();
                }
                if style == ScalarStyle::Literal && text.starts_with('\t') {
                    return Ok(Document::special(Kind::Invalid));
                }
                (id, resolve_scalar(&text, style, tag.as_deref()))
            }
            Event::SequenceStart(_, id, _) => {
                let mut list = Vec::new();
                let mut hints = Hints::default();
                loop {
                    let e = self.event()?;
                    if e == Event::SequenceEnd {
                        break;
                    }
                    let item = self.value(e, depth + 1)?;
                    hints.insert(list.len(), item.hints);
                    list.push(item.data);
                }
                (
                    id,
                    Document {
                        data: Value::Array(list),
                        hints,
                    },
                )
            }
            Event::MappingStart(_, id, _) => (id, self.mapping(depth + 1)?),
            _ => bail!(INVALID),
        };
        if anchor != 0 {
            measure(&value.data, depth, &mut 0, &mut self.expanded_bytes)?;
            self.anchors.insert(anchor, value.clone());
        }
        Ok(value)
    }

    fn mapping(&mut self, depth: usize) -> Result<Document> {
        let mut data = Map::new();
        let mut hints = Hints::default();
        let mut merge = None;
        loop {
            let (key, is_merge) = match self.event()? {
                Event::MappingEnd => break,
                Event::Scalar(text, style, id, tag) => {
                    self.nodes += 1;
                    if id != 0 {
                        // The map stores text keys, but an alias may use this
                        // scalar as a typed value elsewhere in the profile.
                        let key = resolve_scalar(&text, style, tag.as_deref());
                        measure(&key.data, depth, &mut 0, &mut self.expanded_bytes)?;
                        self.anchors.insert(id, key);
                    }
                    let special = text == "<<"
                        && tag
                            .as_ref()
                            .map_or(style == ScalarStyle::Plain, |tag| tag.suffix() == "merge");
                    let string_key = tag.as_ref().map_or_else(
                        || {
                            style != ScalarStyle::Plain
                                || scalar(&text, style, None).is_ok_and(|s| s.data.is_string())
                        },
                        |tag| tag.suffix() == "str",
                    );
                    if !special && !string_key && hints.kind.is_none() {
                        hints.kind = Some(Kind::MixedKeys);
                    }
                    (text.into_owned(), special)
                }
                Event::Alias(id) => (
                    self.anchors
                        .get(&id)
                        .and_then(|a| a.data.as_str())
                        .ok_or_else(|| anyhow!(INVALID))?
                        .to_string(),
                    false,
                ),
                _ => bail!(INVALID),
            };
            let event = self.event()?;
            let value = self.value(event, depth)?;
            if is_merge {
                if merge.replace(value).is_some() {
                    hints.kind = Some(Kind::Invalid)
                }
            } else {
                hints.insert(&key, value.hints);
                if data.insert(key, value.data).is_some() {
                    hints.kind = Some(Kind::Invalid)
                }
            }
        }
        if let Some(source) = merge {
            // Explicit keys override any merge, even if they precede it.
            // Among the merged maps the first definition takes precedence.
            match source.data {
                Value::Array(items) => {
                    let mut sources = source.hints.children;
                    for (i, item) in items.into_iter().enumerate() {
                        let meta = sources.remove(&i.to_string()).unwrap_or_default();
                        merge_into(
                            &mut data,
                            &mut hints,
                            Document {
                                data: item,
                                hints: meta,
                            },
                        );
                    }
                }
                _ => merge_into(&mut data, &mut hints, source),
            }
        }
        Ok(Document {
            data: Value::Object(data),
            hints,
        })
    }
}

fn merge_into(data: &mut Map<String, Value>, hints: &mut Hints, mut source: Document) {
    let Value::Object(map) = source.data else {
        hints.kind = Some(Kind::Invalid);
        return;
    };
    if matches!(source.hints.kind, Some(Kind::Invalid)) {
        hints.kind = Some(Kind::Invalid);
    }
    for (key, value) in map {
        if !data.contains_key(&key) {
            if let Some(meta) = source.hints.children.remove(&key) {
                hints.insert(&key, meta)
            }
            data.insert(key, value);
        }
    }
}

// Check before copying: a long scalar behind one anchor must not defeat the
// node-ratio limit. Include keys and disallow deep chains of shallow aliases.
fn measure(v: &Value, depth: usize, nodes: &mut usize, bytes: &mut usize) -> Result<()> {
    ensure!(depth <= 255, INVALID);
    *nodes += 1;
    *bytes += std::mem::size_of::<Value>();
    match v {
        Value::String(text) => *bytes += text.len(),
        Value::Object(map) => {
            for (key, child) in map {
                *nodes += 1;
                *bytes += key.len();
                measure(child, depth + 1, nodes, bytes)?;
            }
        }
        Value::Array(list) => {
            for child in list {
                measure(child, depth + 1, nodes, bytes)?;
            }
        }
        _ => {}
    }
    ensure!(*bytes <= 64 * 1024 * 1024, INVALID);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mapping_key_aliases_retain_scalar_types() -> Result<()> {
        let profile = b"ignored: {&p 31001: x}\nproxies: [{name: A, type: socks5, server: 127.0.0.1, port: *p}]\n";
        assert_eq!(document(profile, true)?.data["proxies"][0]["port"], 31001);
        for (key, expected) in [
            ("!!int '31001'", json!(31001)),
            ("true", json!(true)),
            ("null", Value::Null),
            ("'31001'", json!("31001")),
            ("!!str 31001", json!("31001")),
            ("!custom 31001", json!("31001")),
        ] {
            let text = format!("ignored: {{&p {key}: x}}\nvalue: *p\n");
            assert_eq!(decode(text.as_bytes())?["value"], expected, "{key}");
        }
        let invalid = b"ignored: {&p !!int broken: x}\nproxies: [{port: *p}]\n";
        assert!(document(invalid, true).is_err());
        Ok(())
    }

    #[test]
    fn block_round_trip() {
        let text = r#"first:
    - name: "yes"
      port: 31001
      proxies:
        - "02"
        - "\U0001F680 日本"
        - "true"
        - 1000
        - 127.0.0.1
        - IP-CIDR6,::1/128,DIRECT,no-resolve
        - |-
          hello
          world
      server: 'a # b'
headers:
    header2: false
    header10: true
    "y": ""
last: []
"#;
        let parsed = decode(text.as_bytes()).unwrap();
        assert_eq!(encode(&parsed).unwrap(), text.as_bytes());
    }

    #[test]
    fn aliases_and_scalar_resolution() {
        let text = b"a: &one {k: yes, b: 02}\nb: &two {k: no, p: 1.5}\nobj: {b: 0x42, <<: [*one, *two], val: !!str 05}\n";
        assert_eq!(
            decode(text).unwrap()["obj"],
            json!({"k":"yes","b":66,"p":1.5,"val":"05"})
        );
        for invalid in [
            "",
            "a: 1\na: 2",
            "a: *bad",
            "[",
            "&x [*x]",
            "a: 1\n---\nb: 2",
        ] {
            assert!(decode(invalid.as_bytes()).is_err(), "{invalid}");
        }
    }
}
