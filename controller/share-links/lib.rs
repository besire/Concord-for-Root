//! Compile just the pinned Concord decoders. The full config crate enables
//! ordered JSON objects globally, changing our legacy profile revision hashes.
//! All included sources belong to the same verified tree as the core binary.
#![forbid(unsafe_code)]

type Map = serde_json::Map<String, serde_json::Value>;

pub mod error {
    include!("../../work/core/crates/config/src/error.rs");
}

macro_rules! decoder {
    ($module:ident) => {
        mod $module {
            include!(concat!(
                "../../work/core/crates/config/src/share_link/",
                stringify!($module),
                ".rs"
            ));
        }
    };
}

decoder!(decode);
decoder!(plain_url);
decoder!(shadowsocks);
decoder!(urlx);
decoder!(v2ray);
decoder!(xhttp);

/// Concord normally skips malformed lines. The controller needs an exact
/// one-to-one result so an incomplete update cannot replace a good profile.
pub fn decode_one(line: &str) -> Option<Map> {
    let mut rows = decode::decode_subscription_text(line).ok()?;
    (rows.len() == 1).then(|| rows.remove(0))
}
