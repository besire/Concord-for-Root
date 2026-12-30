//! Fixed-size, redacted projections of control history and core messages.
use crate::{Controller, now};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufReader, ErrorKind, Read};
use std::time::Duration;

const HISTORY: &str = "events.json";

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Event {
    at: i64,
    action: String,
    ok: bool,
}

fn category(message: &str) -> &'static str {
    let lower = message.to_lowercase();
    for (fragment, label) in [
        ("timeout", "请求超时"),
        ("timed out", "请求超时"),
        ("refused", "连接被拒绝"),
        ("unreachable", "网络不可达"),
        ("certificate", "证书校验"),
        ("handshake", "连接握手"),
        ("reset by peer", "远端重置连接"),
        ("broken pipe", "连接中断"),
        ("no such host", "域名不存在"),
        ("dns", "DNS 解析"),
        ("resolve", "地址解析"),
        ("listen", "入站监听"),
        ("sniff", "域名嗅探"),
        ("provider", "订阅资源"),
        ("config", "加载配置"),
        ("health", "健康检查"),
        ("dial", "建立连接"),
        ("udp", "UDP 流量"),
        ("tcp", "TCP 流量"),
        ("rule", "规则匹配"),
    ] {
        if lower.contains(fragment) {
            return label;
        }
    }
    "核心事件"
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Line {
    time: String,
    level: String,
    message: String,
}

fn valid_time(text: &str) -> bool {
    static FORMAT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^(?:[01]?[0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:[.,][0-9]+)?$").unwrap()
    });
    FORMAT.is_match(text)
}

fn read_logs(stream: impl Read) -> Result<Value> {
    let mut rows = Vec::new();
    let decoder = serde_json::Deserializer::from_reader(BufReader::new(stream.take(256 << 10)));
    for line in decoder.into_iter::<Box<serde_json::value::RawValue>>() {
        let item = match line {
            Ok(raw) => crate::wire::decode_scoped::<Line>(
                raw.get().as_bytes(),
                &["time", "level", "message"],
                |_, v| v.is_string(),
                |parent, name| parent.is_empty() && matches!(name, "time" | "level" | "message"),
            )
            .map_err(|_| anyhow::anyhow!("日志读取中断，请重试"))?,
            Err(e)
                if matches!(
                    e.io_error_kind(),
                    Some(ErrorKind::TimedOut | ErrorKind::WouldBlock)
                ) =>
            {
                break;
            }
            Err(_) => bail!("日志读取中断，请重试"),
        };
        if valid_time(&item.time)
            && matches!(item.level.as_str(), "warn" | "error" | "debug" | "info")
        {
            rows.push(
                json!({"time":item.time,"level":item.level,"category":category(&item.message)}),
            );
            if rows.len() == 48 {
                break;
            }
        }
    }
    Ok(json!({"logs":rows}))
}

impl Controller {
    pub fn log_tail(&self) -> Result<Value> {
        let level = &self.opts.engine.level;
        if level == "silent" {
            return Ok(json!({"logs":[]}));
        }
        let path = format!("/logs?format=structured&level={level}");
        read_logs(self.request("GET", &path, None, Duration::from_millis(2400))?)
    }

    fn events(&self) -> Vec<Event> {
        self.store.load(HISTORY).unwrap_or_default()
    }
    pub fn history(&self) -> Value {
        json!({"events":self.events()})
    }
    pub fn clear_history(&self) -> Result<Value> {
        self.store.save(HISTORY, b"[]")?;
        Ok(json!({"events":[]}))
    }

    /// Called while holding control.lock. Never save inputs or error text.
    pub fn record_event(&self, action: &str, ok: bool) {
        if !matches!(
            action,
            "start"
                | "stop"
                | "restart"
                | "recover"
                | "reload"
                | "boot"
                | "pause"
                | "resume"
                | "restore"
                | "sample"
                | "add"
                | "sync"
                | "edit"
                | "activate"
                | "remove"
                | "import"
                | "fetch"
                | "access"
                | "choose"
                | "unfix"
                | "mode"
                | "rollback"
                | "probe"
                | "inspect"
                | "preferences"
                | "override"
                | "rule-file"
                | "disconnect"
                | "flush-dns"
        ) {
            return;
        }
        let mut rows = self.events();
        rows.push(Event {
            at: now(),
            action: action.to_string(),
            ok,
        });
        let _ = self
            .store
            .save_json(HISTORY, &rows[rows.len().saturating_sub(120)..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::TestDir;
    #[test]
    fn category_redaction() {
        for s in [
            "https://bad.invalid/path?token=do-not-share",
            "TCP dial token=do-not-share",
            "username do-not-share TLS handshake error",
        ] {
            assert!(!category(s).contains("do-not-share"));
        }
        assert_eq!(category("TLS handshake certificate"), "证书校验");
        let line = r#"{"level":"warn","time":"12:30:59","message":"certificate private"}"#;
        let out = read_logs(line.repeat(50).as_bytes()).unwrap();
        assert_eq!(out["logs"].as_array().unwrap().len(), 48);
        assert!(!out.to_string().contains("private"));
        assert!(read_logs(b"{".as_slice()).is_err());
    }
    #[test]
    fn only_mutations_are_recorded() -> Result<()> {
        let dir = TestDir::new();
        let ctl = Controller::new(dir.store.clone(), "ctl".into());
        for action in ["status", "unknown", "watch", "uninstall"] {
            ctl.record_event(action, true);
        }
        assert!(!ctl.store.exists(HISTORY));
        ctl.record_event("recover", false);
        assert_eq!(ctl.history()["events"][0]["ok"], false);
        assert_eq!(ctl.clear_history()?, json!({"events":[]}));
        Ok(())
    }
}
mod status;
