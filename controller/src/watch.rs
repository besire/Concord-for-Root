//! Short foreground-only byte counters, independent of the command lock.
use crate::{Controller, settings::Preferences};
use anyhow::{Result, ensure};
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::json;
use serde_json::value::RawValue;
use std::io::{self, BufReader, Read, Write};
use std::time::Duration;

// Counters are an open, case-insensitive object. Validate every occurrence
// before replacing an earlier value. The core may send adjacent JSON values.
#[derive(Default)]
struct Frame {
    up: i64,
    down: i64,
}

struct Counters;

impl<'de> Visitor<'de> for Counters {
    type Value = Frame;
    fn expecting(&self, fmt: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt.write_str("traffic counters")
    }
    fn visit_unit<E>(self) -> Result<Frame, E> {
        Ok(Frame::default())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Frame, A::Error> {
        let mut frame = Frame::default();
        while let Some(key) = fields.next_key::<String>()? {
            let counter = if key.eq_ignore_ascii_case("upTotal") {
                &mut frame.up
            } else if key.eq_ignore_ascii_case("downTotal") {
                &mut frame.down
            } else {
                fields.next_value::<IgnoredAny>()?;
                continue;
            };
            if let Some(raw) = fields.next_value::<Option<Box<RawValue>>>()? {
                // Preserve lexical integers, including -0 but never -0.0.
                *counter = raw.get().parse().map_err(serde::de::Error::custom)?;
            }
        }
        Ok(frame)
    }
}

fn sample(stream: impl Read, mut output: impl Write, active: impl Fn() -> bool) -> Result<()> {
    let mut decoder = serde_json::Deserializer::from_reader(BufReader::new(stream.take(64 << 10)));
    for _ in 0..24 {
        let frame = (&mut decoder).deserialize_any(Counters)?;
        if !active() {
            return Ok(());
        }
        writeln!(output, "{}", json!({"up":frame.up,"down":frame.down}))?;
        output.flush()?;
    }
    Ok(())
}

impl Controller {
    pub fn watch(&mut self, id: &str, cancel: bool) -> Result<()> {
        ensure!(
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
            "无效采样参数"
        );
        let key = format!("watch-{id}");
        if cancel {
            return self.store.remove(&key);
        }
        self.opts = Preferences::load(&self.store)?;
        drop(self.store.create(&key)?);
        let result = self
            .request("GET", "/traffic", None, Duration::from_secs(28))
            .and_then(|stream| sample(stream, io::stdout().lock(), || self.store.exists(&key)));
        let _ = self.store.remove(&key);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_totals_are_exposed_and_bounded() -> Result<()> {
        let input = r#"{"upTotal":9,"downTotal":7,"raw":"private"}"#.repeat(25);
        let mut output = Vec::new();
        sample(input.as_bytes(), &mut output, || true)?;
        assert_eq!(
            String::from_utf8(output)?,
            "{\"down\":7,\"up\":9}\n".repeat(24)
        );
        let mut output = Vec::new();
        sample(input.as_bytes(), &mut output, || false)?;
        assert!(output.is_empty());
        assert!(sample(" ".repeat(65536).as_bytes(), &mut output, || true).is_err());
        assert!(sample(b"{}".as_slice(), &mut output, || true).is_err());
        assert_eq!(output, b"{\"down\":0,\"up\":0}\n");
        Ok(())
    }
}
