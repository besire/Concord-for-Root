//! Check a raw HTTP URI before the transport URL parser normalizes it.
//! Group test addresses are handed to Concord verbatim. Subscriptions require
//! HTTPS on every hop and never accept userinfo, even an empty username.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Usage {
    GroupTest,
    Subscription,
    Redirect,
}

fn escapes(text: &str, permitted: impl Fn(u8) -> bool) -> bool {
    text.split('%').skip(1).all(|tail| {
        tail.get(..2)
            .filter(|s| s.as_bytes().iter().all(u8::is_ascii_hexdigit))
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .is_some_and(&permitted)
    })
}

fn host_byte(b: u8) -> bool {
    !b.is_ascii() || b.is_ascii_alphanumeric() || b"!\"$&'()*+,-.;<=>_~".contains(&b)
}

fn authority(raw: &str) -> bool {
    // A numeric port outside u16 is syntactically valid here. A downloader
    // will fail to connect to it, a different error from malformed input.
    let port = if let Some(tail) = raw.strip_prefix('[') {
        let Some((host, port)) = tail.split_once(']') else {
            return false;
        };
        let addr = if let Some((addr, zone)) = host.split_once("%25") {
            if zone.is_empty()
                || !zone
                    .bytes()
                    .all(|b| host_byte(b) || matches!(b, b':' | b'%'))
                || !escapes(zone, |b| {
                    matches!(b, b'%' | b' ' | b':') || (b.is_ascii() && host_byte(b))
                })
            {
                return false;
            }
            addr
        } else {
            host
        };
        if addr.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        port
    } else {
        let (name, port) = raw.split_at(raw.find(':').unwrap_or(raw.len()));
        if name.is_empty()
            || !name.bytes().all(|b| host_byte(b) || b == b'%')
            || !escapes(name, |b| b == b'%' || !b.is_ascii())
        {
            return false;
        }
        port
    };
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn valid(link: &str, usage: Usage) -> bool {
    // The query is opaque, unlike the path and fragment.
    let (uri, fragment) = link.split_once('#').unwrap_or((link, ""));
    if uri.bytes().any(|b| b.is_ascii_control()) || !escapes(fragment, |_| true) {
        return false;
    }
    let main = uri.split('?').next().unwrap_or_default();
    let rest = if usage == Usage::Redirect && main.starts_with("//") {
        &main[2..]
    } else if let Some((scheme, rest)) = main.split_once("://").filter(|(s, _)| !s.contains('/')) {
        if !(scheme.eq_ignore_ascii_case("https")
            || usage == Usage::GroupTest && scheme.eq_ignore_ascii_case("http"))
        {
            return false;
        }
        rest
    } else {
        return usage == Usage::Redirect
            && !main.split('/').next().unwrap_or_default().contains(':')
            && escapes(main, |_| true);
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    authority(host) && escapes(path, |_| true)
}

pub(crate) fn doh(link: &str) -> bool {
    if !valid(link, Usage::Subscription) || link.contains('#') || link.contains(char::is_whitespace)
    {
        return false;
    }
    let host = link
        .split_once("://")
        .unwrap()
        .1
        .split(['/', '?'])
        .next()
        .unwrap();
    host.parse::<Ipv4Addr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .is_some_and(|h| h.parse::<Ipv6Addr>().is_ok())
        || host
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.port() != 0)
}

#[cfg(test)]
mod tests {
    use super::{Usage::*, valid};

    #[test]
    fn raw_http_reference_and_opaque_query() {
        for address in [
            "https://a:65536/ok?x=%ZZ",
            "HTTPS://[::1%25lo]:443/",
            "https://%E5%8F%B0.example/a%25#x%20",
        ] {
            assert!(valid(address, Subscription) && valid(address, GroupTest));
        }
        for address in [
            "https:///x",
            "https://@x",
            "https://x@host",
            "https://x:12:15/",
            "https://%78/",
            "https://x\\user/",
            "https://x/%xx",
            "https://x#%",
            "https://[::1%25x%0d]/",
            "https://x/\0",
            "https://[127.0.0.1]/",
        ] {
            assert!(!valid(address, Subscription) && !valid(address, GroupTest));
        }
        assert!(valid("http://x", GroupTest));
        assert!(!valid("http://x", Subscription));
        for s in [
            "http://x",
            "//user@x",
            "//x\\@y",
            "/bad%",
            "file:/tmp",
            "https:/path",
        ] {
            assert!(!valid(s, Redirect));
        }
        for s in [
            "//x:443/z",
            "../b",
            "/https://example.test",
            "?x=%gg",
            "#xyz",
            "abc/dir:123",
        ] {
            assert!(valid(s, Redirect) && !valid(s, Subscription));
        }
    }
}
