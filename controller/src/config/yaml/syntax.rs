//! Decode BOMs and adapt the handful of old flow syntax differences before
//! reading YAML events. The parser still owns quoting, spans and nesting.
use super::{BREAKS, INVALID};
use anyhow::{Result, anyhow, ensure};

// In the original flow grammar, dash and trailing colon immediately
// followed by a separator are plain text. Mark the dash only for a token
// scan so the YAML 1.2 scanner can locate it. Only rewrite plain scalars
// using original source spans. Never rewrite quoted strings or comments.
pub(super) fn legacy_flow(text: &str) -> Result<std::borrow::Cow<'_, str>> {
    use granit_parser::{ScalarStyle, Scanner, StrInput, TokenType};
    use std::borrow::Cow;
    let mut mask = Cow::Borrowed(text.as_bytes());
    let mut found = false;
    for (i, pair) in text.as_bytes().windows(2).enumerate() {
        if matches!(pair, [b'-' | b':', b',' | b'}' | b']']) {
            found = true;
            if pair[0] == b'-' {
                mask.to_mut()[i] = b'_';
            }
        }
    }
    if !found {
        return Ok(Cow::Borrowed(text));
    }
    let scan = std::str::from_utf8(&mask).map_err(|_| anyhow!(INVALID))?;
    let mut out = String::new();
    let mut flow = 0_usize;
    let mut cursor = 0;
    for token in Scanner::new(StrInput::new(scan)) {
        let token = token.map_err(|_| anyhow!(INVALID))?;
        match token.token_type() {
            TokenType::FlowSequenceStart | TokenType::FlowMappingStart => flow += 1,
            TokenType::FlowSequenceEnd | TokenType::FlowMappingEnd => flow = flow.saturating_sub(1),
            TokenType::Scalar(ScalarStyle::Plain, _) if flow > 0 => {
                let Some(span) = token.span().byte_range() else {
                    continue;
                };
                let raw = &text[span.clone()];
                let next = text[span.end..].trim_start_matches([' ', '\t']);
                let end = if raw == "-" {
                    span.end
                } else if matches!(next.as_bytes(), [b':', b',' | b'}' | b']', ..]) {
                    text.len() - next.len() + 1
                } else {
                    continue;
                };
                ensure!(
                    span.start >= cursor
                        && !raw.contains(['?', '\n', '\r'])
                        && !raw.starts_with(':'),
                    INVALID
                );
                out.push_str(&text[cursor..span.start]);
                out.push('\'');
                out.push_str(&text[span.start..end].replace('\'', "''"));
                out.push('\'');
                cursor = end;
            }
            _ => (),
        }
    }
    if cursor == 0 {
        return Ok(Cow::Borrowed(text));
    }
    out.push_str(&text[cursor..]);
    Ok(Cow::Owned(out))
}

pub(super) fn yaml_text(bytes: &[u8]) -> Result<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    // The size limit applies to original bytes, including a UTF-16 BOM.
    let mut text = match bytes {
        [0xfe, 0xff, body @ ..] | [0xff, 0xfe, body @ ..] => {
            let (chunks, trailing) = body.as_chunks::<2>();
            ensure!(trailing.is_empty(), INVALID);
            let convert = if bytes[0] == 0xff {
                u16::from_le_bytes
            } else {
                u16::from_be_bytes
            };
            let words = chunks.iter().copied().map(convert);
            Cow::Owned(
                char::decode_utf16(words)
                    .collect::<Result<String, _>>()
                    .map_err(|_| anyhow!(INVALID))?,
            )
        }
        _ => Cow::Borrowed(std::str::from_utf8(bytes).map_err(|_| anyhow!(INVALID))?),
    };
    // YAML 1.1 omits block indentation on a line consisting of a single
    // line or paragraph separator. The 1.2 parser counts that as content.
    if text.contains("\n\u{2028}") || text.contains("\n\u{2029}") {
        let mut indented = String::with_capacity(text.len());
        let mut previous_indent = 0;
        for line in text.split_inclusive('\n') {
            if line.starts_with(BREAKS) {
                let rest = line.trim_start_matches(BREAKS);
                let next_indent = rest.len() - rest.trim_start_matches(' ').len();
                indented.push_str(&rest[..next_indent.min(previous_indent)]);
            } else if line != "\n" {
                previous_indent = line.len() - line.trim_start_matches(' ').len();
            }
            indented.push_str(line);
        }
        text = Cow::Owned(indented);
    }
    Ok(text)
}
