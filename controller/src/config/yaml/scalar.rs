//! Resolve only the scalar types accepted by the legacy profile schema.
//! Quoting uses the same number and calendar checks as import.
use std::sync::LazyLock;

use anyhow::{Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use granit_parser::ScalarStyle;
use regex::Regex;
use serde_json::{Number, Value};

use super::{Document, INVALID, Kind};

fn nonfinite(text: &str) -> Option<&'static str> {
    match text {
        ".nan" | ".NaN" | ".NAN" => Some(".nan"),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => Some(".inf"),
        "-.inf" | "-.Inf" | "-.INF" => Some("-.inf"),
        _ => None,
    }
}

// Only a valid calendar date resolves to a timestamp. A string containing
// one is quoted on output, whereas malformed dates remain plain text.
fn timestamp(text: &str) -> Option<String> {
    if text.as_bytes().get(4) != Some(&b'-') {
        return None;
    }
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})",
            r"(?:([Tt]| +)([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})",
            r"(?:[.,]([0-9]+))?(Z|[-+][0-9]{2}:[0-9]{2})?)?$"
        ))
        .unwrap()
    });
    let c = DATE.captures(text)?;
    let field = |i| c.get(i).map_or("0", |f| f.as_str()).parse::<u32>().ok();
    let (year, month, day) = (field(1)?, field(2)?, field(3)?);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return None,
    };
    let (hour, minute, second) = (field(5)?, field(6)?, field(7)?);
    if day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if c.get(4).is_some_and(|s| s.as_str().starts_with(['T', 't'])) != c.get(9).is_some() {
        return None;
    }
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if let Some(fraction) = c.get(8) {
        let s = fraction.as_str()[..fraction.len().min(9)].trim_end_matches('0');
        if !s.is_empty() {
            out.push('.');
            out.push_str(s)
        }
    }
    let zone = c.get(9).map_or("Z", |z| z.as_str());
    if matches!(zone, "Z" | "+00:00" | "-00:00") {
        out.push('Z')
    } else {
        if zone[1..3].parse::<u32>().ok()? > 24 || zone[4..].parse::<u32>().ok()? > 60 {
            return None;
        }
        out.push_str(zone);
    }
    Some(out)
}

pub(super) fn scalar(text: &str, style: ScalarStyle, tag: Option<&str>) -> Result<Document> {
    if tag == Some("binary") {
        let bytes = STANDARD
            .decode(text.replace(['\r', '\n'], ""))
            .map_err(|_| anyhow!(INVALID))?;
        return Ok(Document::plain(Value::String(
            String::from_utf8(bytes).map_err(|_| anyhow!(INVALID))?,
        )));
    }
    if (tag.is_none() && style != ScalarStyle::Plain)
        || tag.is_some_and(|t| !matches!(t, "bool" | "int" | "float" | "null" | "timestamp"))
    {
        return Ok(Document::plain(Value::String(text.to_owned())));
    }
    if let Some(s) = nonfinite(text) {
        ensure!(matches!(tag, None | Some("float")), INVALID);
        return Ok(Document::special(Kind::Float(s)));
    }
    if let Some(time) = timestamp(text) {
        ensure!(matches!(tag, None | Some("timestamp")), INVALID);
        return Ok(Document::special(Kind::Timestamp(time)));
    }
    let value = match text {
        "" | "null" | "Null" | "NULL" | "~" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => number(text).map_or_else(|| Value::String(text.to_owned()), Value::Number),
    };
    match tag {
        Some("bool") => ensure!(value.is_boolean(), INVALID),
        Some("null") => ensure!(value.is_null(), INVALID),
        Some("int") => ensure!(value.is_i64() || value.is_u64(), INVALID),
        Some("float") => {
            return Ok(Document::plain(Value::from(
                value.as_f64().ok_or_else(|| anyhow!(INVALID))?,
            )));
        }
        Some("timestamp") => bail!(INVALID),
        _ => {}
    }
    Ok(Document::plain(value))
}

fn number(s: &str) -> Option<Number> {
    if !matches!(s.as_bytes().first(), Some(b'0'..=b'9' | b'+' | b'-' | b'.')) {
        return None;
    }
    let plain = s.replace('_', "");
    let digits = plain.strip_prefix(['-', '+']).unwrap_or(&plain);
    let (base, raw) = match digits.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &digits[2..]),
        [b'0', b'o' | b'O', ..] => (8, &digits[2..]),
        [b'0', b'b' | b'B', ..] => (2, &digits[2..]),
        [b'0', _, ..] => (8, digits),
        _ => (10, digits),
    };
    if !raw.starts_with(['+', '-'])
        && let Ok(n) = u64::from_str_radix(raw, base)
    {
        if !plain.starts_with('-') {
            return Some(Number::from(n));
        }
        if let Ok(i) = i64::try_from(-i128::from(n)) {
            return Some(Number::from(i));
        }
    }
    Number::from_f64(plain.parse::<f64>().ok()?)
}

pub(super) fn ambiguous(s: &str) -> bool {
    static TIME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$").unwrap());
    matches!(
        s,
        "" | "~"
            | "<<"
            | "null"
            | "Null"
            | "NULL"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | "y"
            | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "on"
            | "On"
            | "ON"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "off"
            | "Off"
            | "OFF"
    ) || nonfinite(s).is_some()
        || number(s).is_some()
        || timestamp(s).is_some()
        || TIME.is_match(s)
}
