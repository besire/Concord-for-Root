//! Accept one optional transport envelope. Only an actual list of node URIs
//! takes the decoder path. YAML keeps its original scalar types and aliases.
use super::yaml::{Document, document};
use crate::MAX_INPUT;
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose as b64};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

fn unwrap_base64(bytes: &[u8]) -> Option<Vec<u8>> {
    // Avoid allocating another copy for ordinary Clash documents.
    if bytes.is_empty()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b"+/-_=".contains(b))
    {
        return None;
    }
    let raw: Vec<_> = bytes
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let payload = [
        &b64::STANDARD,
        &b64::STANDARD_NO_PAD,
        &b64::URL_SAFE,
        &b64::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|e| e.decode(&raw).ok())?;
    // A base64-looking scalar alone is not a new kind of configuration.
    payload.contains(&b':').then_some(payload)
}

fn first_scheme(text: &str) -> bool {
    let Some(first) = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
    else {
        return false;
    };
    first.split_once("://").is_some_and(|(s, _)| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

pub(super) fn read(bytes: &[u8]) -> Result<Document> {
    let decoded = unwrap_base64(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes));
    let data = decoded.as_deref().unwrap_or(bytes);
    let Some(text) = std::str::from_utf8(data)
        .ok()
        .map(|s| s.trim_start_matches('\u{feff}'))
        .filter(|s| first_scheme(s))
    else {
        return document(data, true);
    };
    let mut nodes = Vec::new();
    let mut used = HashSet::new();
    let mut suffixes = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        ensure!(nodes.len() < 1000, "需要 1 至 1000 个 proxies 节点");
        let mut node = parse_node(line)
            .ok_or_else(|| anyhow!("第 {} 行节点链接无效或不支持，请检查订阅", idx + 1))?;
        let base = node["name"].as_str().unwrap_or_default().trim();
        let base = if base.is_empty() {
            format!(
                "{}:{}",
                node["server"].as_str().unwrap_or_default(),
                node["port"]
            )
        } else {
            base.to_owned()
        };
        let mut name = base.clone();
        while !used.insert(name.clone()) {
            let num = suffixes.entry(base.clone()).or_insert(0);
            *num += 1;
            name = format!("{base}-{num:02}");
        }
        node["name"] = name.into();
        nodes.push(node);
    }
    let mut source = Document::default();
    source.data["proxies"] = Value::Array(nodes);
    ensure!(source.encode()?.len() <= MAX_INPUT, "转换后配置超过 2 MiB");
    Ok(source)
}

fn parse_node(line: &str) -> Option<Value> {
    let (scheme, body) = line.split_once("://")?;
    if line.len() > 32 * 1024 || line.contains(char::is_control) {
        return None;
    }
    match scheme.to_ascii_lowercase().as_str() {
        "ss" | "trojan" | "vmess" | "vless" | "socks" | "socks5" | "socks5h" | "hysteria2"
        | "hy2" | "tuic" | "anytls" => {}
        "http" | "https" => {
            // Never confuse a pasted subscription URL with a named proxy.
            let (address, tag) = body.split_once('#').unwrap_or((body, ""));
            if address.contains(['/', '?']) || tag.is_empty() && !address.contains('@') {
                return None;
            }
        }
        _ => return None,
    }
    let mut node = Value::Object(concord_share_links::decode_one(line)?);
    if let Some(text) = node["port"].as_str() {
        node["port"] = text.parse::<u16>().ok()?.into();
    }
    let has = |key: &str| node[key].as_str().is_some_and(|s| !s.is_empty());
    if !has("server")
        || node["server"]
            .as_str()?
            .contains(['@', '/', '\\', '?', '#'])
        || node["server"].as_str()?.contains(char::is_whitespace)
        || !(1..=65535).contains(&node["port"].as_u64()?)
    {
        return None;
    }
    match node["type"].as_str()? {
        "socks5" | "http" => {
            // The upstream URI decoder unconditionally disables verification
            // on these two types. Local imports must keep the secure default.
            node.as_object_mut()?.remove("skip-cert-verify");
        }
        "vmess" | "vless" if !has("uuid") => return None,
        "ss" | "trojan" | "hysteria2" | "anytls" if !has("password") => return None,
        "tuic" if !(has("token") || has("uuid") && has("password")) => return None,
        _ => {}
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_and_plain_lists_agree() -> Result<()> {
        let links = "\u{feff}# list\r\n  socks5://[::1]:1080#台北%20一\r\n\
                     socks5://server:1081#台北%20一\nsocks5://server:1082#台北%20一-01";
        let raw = read(links.as_bytes())?.data;
        let rows = &raw["proxies"];
        assert_eq!(rows[0]["server"], "::1");
        assert_eq!(rows[0]["port"], 1080);
        assert_eq!(rows[0]["name"], "台北 一");
        assert_eq!(rows[1]["name"], "台北 一-01");
        assert_eq!(rows[2]["name"], "台北 一-01-01");
        for e in [
            b64::STANDARD,
            b64::URL_SAFE,
            b64::STANDARD_NO_PAD,
            b64::URL_SAFE_NO_PAD,
        ] {
            let value = e.encode(links);
            let wrapped = format!("  {}\r\n {}  ", &value[..32], &value[32..]);
            assert_eq!(read(wrapped.as_bytes())?.data, raw);
        }
        Ok(())
    }

    #[test]
    fn malformed_rows_never_become_partial_profiles() {
        for row in [
            "ssr://secret",
            "mailto:secret",
            "invalid",
            "https://test:443?token=secret",
            "ss://broken",
            "socks5://:80",
            "trojan://test:443",
            "socks5://invalid:0",
            "socks5://test:65536",
            "vless://test:80",
            "vmess://bad",
            "file:///secret",
        ] {
            let input = format!("# comment\nsocks://host:1#ok\n\n{row}");
            let error = read(input.as_bytes()).err().unwrap().to_string();
            assert_eq!(error, "第 4 行节点链接无效或不支持，请检查订阅");
        }
        assert!(parse_node("https://example.org:443").is_none());
        assert!(parse_node("socks://server:1080#one\nsocks://server:1080#two").is_none());
    }

    #[test]
    fn plain_yaml_never_enters_link_decoder() -> Result<()> {
        let bytes = b"# https://example.test\nproxies: []\nurl: https://example.test\n";
        let expected = document(bytes, true)?.encode()?;
        assert_eq!(read(bytes)?.encode()?, expected);
        assert_eq!(
            read(b64::STANDARD.encode(bytes).as_bytes())?.encode()?,
            expected
        );
        assert!(read(b"socks://x:12#a\n".repeat(1001).as_slice()).is_err());
        assert!(read(format!("socks://x:12#{}", "x".repeat(32768)).as_bytes()).is_err());
        Ok(())
    }
}
