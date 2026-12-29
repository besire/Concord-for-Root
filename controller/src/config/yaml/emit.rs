//! Stable four-column block format for version hashes and recovery.
use anyhow::Result;
use serde_json::Value;
use std::cmp::Ordering;
use std::fmt::Write;

use super::scalar::ambiguous;
use super::{BREAKS, Hints, Kind};

pub fn encode(doc: &Value) -> Result<Vec<u8>> {
    encode_with(doc, None)
}

pub(super) fn encode_with(doc: &Value, hints: Option<&Hints>) -> Result<Vec<u8>> {
    let mut out = String::new();
    emit(doc, hints, 0, &mut out);
    out.push('\n');
    Ok(out.into_bytes())
}

fn indent(out: &mut String, n: usize) {
    out.push('\n');
    out.extend(std::iter::repeat_n(' ', n));
}

fn emit(doc: &Value, hints: Option<&Hints>, col: usize, out: &mut String) {
    if doc.is_null() {
        match hints.and_then(|h| h.kind.as_ref()) {
            Some(Kind::Float(s)) => return out.push_str(s),
            Some(Kind::Timestamp(s)) => return out.push_str(s),
            _ => (),
        }
    }
    match doc {
        Value::Object(map) if map.is_empty() => out.push_str("{}"),
        Value::Array(list) if list.is_empty() => out.push_str("[]"),
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| key_order(a.0, b.0));
            for (i, (key, value)) in entries.into_iter().enumerate() {
                if i > 0 {
                    indent(out, col);
                }
                let next = col + (4 - col % 4);
                string(key, next, out);
                out.push(':');
                if value.as_array().is_some_and(|v| !v.is_empty())
                    || value.as_object().is_some_and(|m| !m.is_empty())
                {
                    indent(out, next);
                } else {
                    out.push(' ');
                }
                emit(value, hints.and_then(|h| h.children.get(key)), next, out);
            }
        }
        Value::Array(list) => {
            for (i, value) in list.iter().enumerate() {
                if i > 0 {
                    indent(out, col);
                }
                out.push_str("- ");
                emit(
                    value,
                    hints.and_then(|h| h.children.get(&i.to_string())),
                    col + 2,
                    out,
                );
            }
        }
        Value::String(s) => string(s, col, out),
        Value::Number(n) if n.is_f64() => {
            let f = n.as_f64().unwrap();
            if f != 0. && !(0.0001..1e6).contains(&f.abs()) {
                let scientific = format!("{f:e}");
                let (mantissa, power) = scientific.split_once('e').unwrap();
                write!(out, "{mantissa}e{:+03}", power.parse::<i32>().unwrap()).unwrap();
            } else {
                write!(out, "{f}").unwrap();
            }
        }
        other => write!(out, "{other}").unwrap(),
    }
}

// Old profile versions sort digit runs numerically. A plain lexicographic
// sort would change a document containing header2 and header10.
fn key_order(a: &str, b: &str) -> Ordering {
    let mut left = a.chars();
    let mut right = b.chars();
    let mut after_digit = false;
    while let (Some(x), Some(y)) = (left.next(), right.next()) {
        if x == y {
            after_digit = x.is_ascii_digit();
            continue;
        }
        if x.is_alphabetic() != y.is_alphabetic() {
            let order = x.is_alphabetic().cmp(&y.is_alphabetic());
            return if after_digit { order.reverse() } else { order };
        }
        if x.is_ascii_digit() || y.is_ascii_digit() {
            let run = |c, rest: std::str::Chars<'_>| -> String {
                std::iter::once(c)
                    .chain(rest)
                    .take_while(char::is_ascii_digit)
                    .collect()
            };
            let m = run(x, left);
            let n = run(y, right);
            let p = m.trim_start_matches('0');
            let q = n.trim_start_matches('0');
            return p
                .len()
                .cmp(&q.len())
                .then(p.cmp(q))
                .then(m.len().cmp(&n.len()));
        }
        return x.cmp(&y);
    }
    a.len().cmp(&b.len())
}

fn special(c: char) -> bool {
    !matches!(c, '\n' | ' '..='~' | '\u{a0}'..='\u{fffd}')
        || matches!(c, '\u{feff}' | '\u{2028}' | '\u{2029}')
}

fn line_breaks(s: &str, col: usize, quoted: bool, out: &mut String) {
    let mut after_break = false;
    for c in s.chars() {
        if after_break && !BREAKS.contains(&c) {
            out.extend(std::iter::repeat_n(' ', col));
        }
        if quoted && c == '\'' {
            out.push('\'')
        }
        out.push(c);
        after_break = BREAKS.contains(&c);
    }
}

fn string(s: &str, col: usize, out: &mut String) {
    let block = s.contains('\n');
    let literal = !s
        .chars()
        .any(|c| special(c) && !BREAKS.contains(&c) && (!block || c != '\t'))
        && !s.contains(" \n")
        && !s.contains(" \u{2028}")
        && !s.contains(" \u{2029}")
        && !s.ends_with(' ');
    if literal
        && !block
        && s.contains(BREAKS)
        && !s.contains("\u{2028} ")
        && !s.contains("\u{2029} ")
    {
        out.push('\'');
        line_breaks(s, col, true, out);
        out.push('\'');
    } else if literal && block {
        out.push('|');
        if s.starts_with([' ', '\n']) {
            out.push('4');
        }
        if !s.ends_with('\n') {
            out.push('-');
        } else if s == "\n" || s.ends_with("\n\n") {
            out.push('+');
        }
        for line in s.split_terminator('\n') {
            indent(
                out,
                if line.is_empty() || line.starts_with(BREAKS) {
                    0
                } else {
                    col
                },
            );
            line_breaks(line, col, false, out);
        }
    } else if block || s.chars().any(special) || ambiguous(s) {
        out.push('"');
        for c in s.chars() {
            match c {
                '\0' => out.push_str("\\0"),
                '\u{7}' => out.push_str("\\a"),
                '\u{8}' => out.push_str("\\b"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\u{b}' => out.push_str("\\v"),
                '\u{c}' => out.push_str("\\f"),
                '\r' => out.push_str("\\r"),
                '\u{1b}' => out.push_str("\\e"),
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{85}' => out.push_str("\\N"),
                '\u{2028}' => out.push_str("\\L"),
                '\u{2029}' => out.push_str("\\P"),
                c if !special(c) => out.push(c),
                c if (c as u32) < 256 => write!(out, "\\x{:02X}", c as u32).unwrap(),
                c if (c as u32) < 65536 => write!(out, "\\u{:04X}", c as u32).unwrap(),
                c => write!(out, "\\U{:08X}", c as u32).unwrap(),
            }
        }
        out.push('"');
    } else if s.starts_with([
        ' ', '#', ',', '[', ']', '{', '}', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '\u{60}',
    ]) || s.starts_with("---")
        || s.starts_with("...")
        || s.strip_prefix(['?', '-', ':'])
            .is_some_and(|tail| tail.is_empty() || tail.starts_with(' '))
        || s.ends_with([' ', ':'])
        || s.contains(" #")
        || s.contains(": ")
    {
        out.push('\'');
        out.push_str(&s.replace('\'', "''"));
        out.push('\'');
    } else {
        out.push_str(s);
    }
}
