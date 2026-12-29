//! Only reconcile token representations where the old decoder and
//! serde_json disagree. Structural validation still belongs to serde_json.
use std::borrow::Cow;

/// Every declared controller field is ASCII. These are the two additional
/// Unicode simple-fold equivalents of ASCII letters. Do not fold values.
pub(super) fn field_eq(name: &str, key: &str) -> bool {
    name.eq_ignore_ascii_case(key)
        || !key.is_ascii()
            && name
                .chars()
                .map(|c| c.to_ascii_lowercase())
                .eq(key.chars().map(|c| match c {
                    'ſ' => 's',
                    'K' => 'k',
                    _ => c.to_ascii_lowercase(),
                }))
}

fn escape(data: &[u8]) -> Option<u16> {
    let hex = data.strip_prefix(br"\u")?.get(..4)?;
    u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}

fn valid_bytes(data: &[u8]) -> Cow<'_, [u8]> {
    if std::str::from_utf8(data).is_ok() {
        return Cow::Borrowed(data);
    }
    // The old decoder advanced one byte on each UTF-8 decoding error.
    // In particular a truncated multi-byte sequence gives several U+FFFDs.
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        for _ in chunk.invalid() {
            out.extend_from_slice("\u{fffd}".as_bytes());
        }
    }
    Cow::Owned(out)
}

pub(super) fn tokens(input: &[u8]) -> Cow<'_, [u8]> {
    let mut data = valid_bytes(input);
    let mut i = 0;
    let mut string = false;
    while i < data.len() {
        match data[i] {
            b'"' => string = !string,
            b'\\' if string => {
                match escape(&data[i..]) {
                    Some(0xd800..=0xdbff)
                        if matches!(escape(&data[i + 6..]), Some(0xdc00..=0xdfff)) =>
                    {
                        i += 12;
                    }
                    Some(0xd800..=0xdfff) => {
                        data.to_mut()[i + 2..i + 6].copy_from_slice(b"fffd");
                        i += 6;
                    }
                    // In particular skip both bytes of a doubled backslash.
                    _ => i += 2,
                }
                continue;
            }
            // serde_json classifies -0 as a float. Only the standalone
            // integer token can be read as zero by an integer field.
            b'-' if !string
                && data.get(i + 1) == Some(&b'0')
                && (i == 0
                    || matches!(
                        data[i - 1],
                        b' ' | b'\t' | b'\n' | b'\r' | b':' | b'[' | b','
                    ))
                && matches!(
                    data.get(i + 2),
                    None | Some(b' ' | b'\t' | b'\n' | b'\r' | b'}' | b']' | b',')
                ) =>
            {
                data.to_mut()[i] = b' ';
            }
            _ => {}
        }
        i += 1;
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escapes_preserve_pairs_literals_and_invalid_syntax() {
        for raw in [
            &br#""\ud800\udfff""#[..],
            br#""\\ud800""#,
            br#""\ud8xz""#,
            br#"{"x":" -0, \\"}"#,
            br#"[1e-0,-0e1,-0.0,-00]"#,
        ] {
            assert!(matches!(tokens(raw), Cow::Borrowed(_)));
        }
        assert_eq!(
            &*tokens(br#""\uD800\ud801\udc00\udfff""#),
            br#""\ufffd\ud801\udc00\ufffd""#
        );
        assert_eq!(&*tokens(b"\"\xEF\xAF\""), "\"��\"".as_bytes());
        assert_eq!(&*tokens(br#"[-0, {"n":-0}]"#), br#"[ 0, {"n": 0}]"#);
        assert!(field_eq("SITE", "ſite"));
        assert!(field_eq("LINK", "linK"));
        assert!(!field_eq("LINK", "lınk"));
    }
}
