//! Compatibility with the original CLI and persisted JSON. Decode members in
//! input order: duplicate objects merge, a null scalar keeps the current value.
//! A plain serde_json::Value would lose a member before case folding.
use anyhow::Result;
use serde::Serialize;
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use std::fmt;

mod lexical;

pub fn json_bytes(data: &(impl Serialize + ?Sized)) -> Vec<u8> {
    // Profile revision hashes include the original JSON HTML escaping.
    serde_json::to_string(data)
        .expect("controller data is JSON serializable")
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .into_bytes()
}

pub fn decode<T: DeserializeOwned>(data: &[u8], fields: &[&str]) -> Result<T> {
    merge(data, fields, json!({}))
}

pub fn merge<T: DeserializeOwned>(data: &[u8], fields: &[&str], initial: Value) -> Result<T> {
    merge_checked(data, fields, initial, |_, _| true)
}

/// Check each occurrence, including those shadowed by a later key. The original
/// decoder kept a type error even when the final value had the expected type.
pub fn decode_checked<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    valid: fn(&str, &Value) -> bool,
) -> Result<T> {
    merge_checked(data, fields, json!({}), valid)
}

pub fn merge_checked<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    initial: Value,
    valid: fn(&str, &Value) -> bool,
) -> Result<T> {
    merge_strict(data, fields, initial, valid, |_, _| true)
}

pub fn decode_strict<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    valid: fn(&str, &Value) -> bool,
    valid_key: fn(&str, &str) -> bool,
) -> Result<T> {
    merge_strict(data, fields, json!({}), valid, valid_key)
}

/// Check the key in the containing object even for null values that leave a
/// scalar unchanged. Array elements keep the name of their parent field.
pub fn merge_strict<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    initial: Value,
    valid: fn(&str, &Value) -> bool,
    valid_key: fn(&str, &str) -> bool,
) -> Result<T> {
    decode_members(data, fields, initial, valid, KeyPolicy::Strict(valid_key))
}

/// Older open formats allow extensions. Ignore an entire out-of-scope member,
/// while checking every occurrence of a recognized field in its proper scope.
pub fn decode_scoped<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    valid: fn(&str, &Value) -> bool,
    known_key: fn(&str, &str) -> bool,
) -> Result<T> {
    decode_members(data, fields, json!({}), valid, KeyPolicy::Open(known_key))
}

#[derive(Clone, Copy)]
enum KeyPolicy {
    Strict(fn(&str, &str) -> bool),
    Open(fn(&str, &str) -> bool),
}

fn decode_members<T: DeserializeOwned>(
    data: &[u8],
    fields: &[&str],
    initial: Value,
    valid: fn(&str, &Value) -> bool,
    keys: KeyPolicy,
) -> Result<T> {
    let data = lexical::tokens(data);
    let mut de = serde_json::Deserializer::from_slice(&data);
    let value = Member {
        fields,
        initial,
        valid,
        keys,
        parent: "",
    }
    .deserialize(&mut de)?;
    de.end()?;
    anyhow::ensure!(value.is_object(), "expected a JSON object");
    Ok(serde_json::from_value(value)?)
}

struct Member<'a> {
    parent: &'a str,
    keys: KeyPolicy,
    fields: &'a [&'a str],
    initial: Value,
    valid: fn(&str, &Value) -> bool,
}

impl<'de> DeserializeSeed<'de> for Member<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Member<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(if self.initial.is_array() {
            Value::Null
        } else {
            self.initial
        })
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        let mut old = match self.initial {
            Value::Array(items) => items.into_iter(),
            _ => Vec::new().into_iter(),
        };
        while let Some(item) = seq.next_element_seed(Member {
            fields: self.fields,
            valid: self.valid,
            parent: self.parent,
            keys: self.keys,
            initial: old.next().unwrap_or_default(),
        })? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = match self.initial {
            Value::Object(obj) => obj,
            _ => Default::default(),
        };
        while let Some(key) = map.next_key::<String>()? {
            let field = self.fields.iter().copied().find(|n| *n == key).or_else(|| {
                self.fields
                    .iter()
                    .copied()
                    .find(|n| lexical::field_eq(n, &key))
            });
            let key = field.unwrap_or(&key);
            match self.keys {
                KeyPolicy::Strict(valid) if !valid(self.parent, key) => {
                    return Err(serde::de::Error::custom("unknown field"));
                }
                KeyPolicy::Open(known) if !known(self.parent, key) => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    continue;
                }
                _ => {}
            }
            let initial = out.remove(key).unwrap_or_default();
            let item = map.next_value_seed(Member {
                fields: if field.is_some() { self.fields } else { &[] },
                parent: field.unwrap_or_default(),
                keys: self.keys,
                valid: self.valid,
                initial,
            })?;
            if field.is_some() && !item.is_null() && !(self.valid)(key, &item) {
                return Err(serde::de::Error::custom("wrong field type"));
            }
            // Unknown keys, even null ones, must reach deny_unknown_fields.
            if !item.is_null() || field.is_none() {
                out.insert(key.to_owned(), item);
            }
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shadowed_bad_type_is_an_error() {
        let check = |_: &str, v: &Value| v.is_string();
        assert!(
            decode_checked::<Value>(br#"{"NAME":true,"name":"ok"}"#, &["name"], check).is_err()
        );
        assert!(decode_checked::<Value>(br#"{"name":null,"NAME":"ok"}"#, &["name"], check).is_ok());
        assert_eq!(
            decode::<Value>(br#"{"a":[1,2],"A":[null]}"#, &["a"]).unwrap(),
            json!({"a":[1]})
        );
    }
    #[test]
    fn object_shape_and_scope() {
        let check = |_: &str, v: &Value| v.is_string();
        assert!(decode_checked::<Value>(br#"["one"]"#, &["name"], check).is_err());
        assert!(decode_checked::<Value>(br#"{"extra":{"name":2}}"#, &["name"], check).is_ok());
        assert!(
            decode_strict::<Value>(
                br#"{"p":{"p":null}}"#,
                &["p"],
                |_, _| true,
                |p, _| p.is_empty()
            )
            .is_err()
        );
    }
    #[test]
    fn ordered_duplicate_keys_and_nulls() -> Result<()> {
        let value: Value = merge(
            br#"{"t":10,"T":2,"t":null,"N":{"x":2},"n":{"y":3},"z":null}"#,
            &["t", "n", "x", "y"],
            json!({"t":1,"n":{"a":true}}),
        )?;
        assert_eq!(value, json!({"t":2,"n":{"a":true,"x":2,"y":3},"z":null}));
        assert!(decode::<Value>(b"{} {}", &[]).is_err());
        assert_eq!(json_bytes(&"<&>一\u{2028}"), br#""\u003c\u0026\u003e"#.iter().copied()
            .chain("一\\u2028\"".bytes()).collect::<Vec<_>>());
        Ok(())
    }
}
