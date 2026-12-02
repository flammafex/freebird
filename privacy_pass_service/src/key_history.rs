//! The Issuer publishes every key that has started signing, so that anyone can verify an old
//! token offline after the key has left the directory.
//!
//! The list is derived from the key store. A started key's start time cannot change, retired
//! keys keep their public record, and a new key must start after every existing key, so the
//! list only ever grows. A hash chain makes a rewrite detectable: entry `i` carries
//! `chain_i = SHA-256(chain_{i-1} || entry_i)`, starting from a value bound to the Issuer's name.
//! Anyone who saved an earlier head can check that a later list extends it.
//!
//! A key's tokens can be issued from its `not-before` until the next key's `not-before`, and
//! the Origin accepts them for 300 seconds after that.
use crate::{fsutil::hex, key_store::KeyRecord};
use anyhow::{ensure, Result};
use base64ct::{Base64Url, Encoding};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"freebird-key-history-v1\0";
const SECONDS_PER_HOUR: u64 = 3600;
pub(crate) const PATH: &str = "/freebird/key-history";

/// One started key, in start order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub token_type: u16,
    pub spki: Vec<u8>,
    /// The key's start time in Unix seconds, a whole hour.
    pub not_before: u64,
}

/// The canonical bytes hashed for one entry: token type (2 bytes), start time (8 bytes), SPKI
/// length (4 bytes), then the SPKI, all big-endian.
fn entry_bytes(entry: &Entry) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(14 + entry.spki.len());
    bytes.extend_from_slice(&entry.token_type.to_be_bytes());
    bytes.extend_from_slice(&entry.not_before.to_be_bytes());
    bytes.extend_from_slice(&(entry.spki.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&entry.spki);
    bytes
}

/// Returns the chain value after each entry. The first value also binds the Issuer's name, so
/// two Issuers cannot share a history.
pub fn chain(issuer_name: &str, entries: &[Entry]) -> Vec<[u8; 32]> {
    let mut values = Vec::with_capacity(entries.len());
    let mut previous: Option<[u8; 32]> = None;
    for entry in entries {
        let mut hash = Sha256::new();
        match previous {
            None => {
                hash.update(DOMAIN);
                hash.update((issuer_name.len() as u16).to_be_bytes());
                hash.update(issuer_name.as_bytes());
            }
            Some(value) => hash.update(value),
        }
        hash.update(entry_bytes(entry));
        let value: [u8; 32] = hash.finalize().into();
        values.push(value);
        previous = Some(value);
    }
    values
}

/// Returns the keys that have started by `now`, in start order, from the key store's records.
/// Staged keys and scheduled keys that have not started are excluded; retired keys are kept.
pub fn started(records: &[KeyRecord], now: u64, token_type: u16) -> Vec<Entry> {
    let mut entries: Vec<Entry> = records
        .iter()
        .filter_map(|record| {
            let not_before = record.activation_hour?.checked_mul(SECONDS_PER_HOUR)?;
            (not_before <= now).then(|| Entry {
                token_type,
                spki: record.spki.clone(),
                not_before,
            })
        })
        .collect();
    entries.sort_by_key(|entry| entry.not_before);
    entries
}

/// Merge by start time and token type. New keys start in the future, and a
/// metadata genesis starts at initialization hour, keeping merged history append-only.
pub fn merge(mut a: Vec<Entry>, b: Vec<Entry>) -> Vec<Entry> {
    a.extend(b);
    a.sort_by_key(|entry| (entry.not_before, entry.token_type));
    a
}

/// Serializes the history document.
pub fn document(issuer_name: &str, entries: &[Entry]) -> String {
    let chain = chain(issuer_name, entries);
    let keys: Vec<_> = entries
        .iter()
        .zip(&chain)
        .map(|(entry, value)| {
            json!({
                "token-type": entry.token_type,
                "token-key": Base64Url::encode_string(&entry.spki),
                "not-before": entry.not_before,
                "chain": hex(value),
            })
        })
        .collect();
    json!({
        "format": "freebird-key-history-v1",
        "issuer-name": issuer_name,
        "keys": keys,
        "head": chain.last().map(|value| hex(value)),
    })
    .to_string()
}

/// Verifies the published document, including every intermediate hash and the head.
pub(crate) fn verify(body: &[u8], issuer_name: &str) -> Result<Vec<Entry>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct Key {
        token_type: u16,
        token_key: String,
        not_before: u64,
        chain: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct History {
        format: String,
        issuer_name: String,
        keys: Vec<Key>,
        head: serde_json::Value,
    }
    let history: History = serde_json::from_slice(body)?;
    ensure!(
        history.format == "freebird-key-history-v1" && history.issuer_name == issuer_name,
        "invalid key history identity"
    );
    let mut entries = Vec::with_capacity(history.keys.len());
    for key in &history.keys {
        let spki = Base64Url::decode_vec(&key.token_key)?;
        ensure!(
            Base64Url::encode_string(&spki) == key.token_key
                && key.not_before.is_multiple_of(SECONDS_PER_HOUR)
                && key.not_before <= i64::MAX as u64,
            "invalid key history entry"
        );
        entries.push(Entry {
            token_type: key.token_type,
            spki,
            not_before: key.not_before,
        });
    }
    ensure!(
        entries
            .windows(2)
            .all(|pair| (pair[0].not_before, pair[0].token_type)
                < (pair[1].not_before, pair[1].token_type)),
        "invalid key history order"
    );
    let values = chain(issuer_name, &entries);
    ensure!(
        values
            .iter()
            .zip(&history.keys)
            .all(|(value, key)| hex(value) == key.chain)
            && history.head == json!(values.last().map(|value| hex(value))),
        "invalid key history chain"
    );
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_store::KeyState;

    fn record(spki: &[u8], hour: Option<u64>, state: KeyState) -> KeyRecord {
        KeyRecord {
            key_id: Sha256::digest(spki).into(),
            spki: spki.to_vec(),
            activation_hour: hour,
            has_private: state != KeyState::Retired,
            state,
            issuance_end: None,
            acceptance_deadline: None,
        }
    }

    #[test]
    fn only_started_keys_in_start_order_including_retired() {
        let records = vec![
            record(b"next", Some(30), KeyState::Scheduled),
            record(b"current", Some(20), KeyState::Active),
            record(b"staged", None, KeyState::Staged),
            record(b"old", Some(0), KeyState::Retired),
        ];
        let now = 25 * SECONDS_PER_HOUR;
        let entries = started(&records, now, 2);
        assert_eq!(
            entries,
            vec![
                Entry {
                    token_type: 2,
                    spki: b"old".to_vec(),
                    not_before: 0
                },
                Entry {
                    token_type: 2,
                    spki: b"current".to_vec(),
                    not_before: 20 * SECONDS_PER_HOUR
                },
            ]
        );
        // At the next key's start, the history grows by one entry and keeps its prefix.
        let later = started(&records, 30 * SECONDS_PER_HOUR, 2);
        assert_eq!(later.len(), 3);
        let before = chain("issuer.test", &entries);
        let after = chain("issuer.test", &later);
        assert_eq!(after[..2], before[..]);
    }

    #[test]
    fn chain_binds_the_issuer_name_and_every_field() {
        let entries = vec![
            Entry {
                token_type: 2,
                spki: b"a".to_vec(),
                not_before: 0,
            },
            Entry {
                token_type: 2,
                spki: b"b".to_vec(),
                not_before: 3600,
            },
        ];
        let base = chain("issuer.test", &entries);
        let mut changed_type = entries.clone();
        changed_type[1].token_type = 0xDA7A;
        assert_ne!(chain("issuer.test", &changed_type)[1], base[1]);
        assert_ne!(chain("other.test", &entries), base);
        let mut moved = entries.clone();
        moved[1].not_before = 7200;
        assert_ne!(chain("issuer.test", &moved)[1], base[1]);
        assert_eq!(chain("issuer.test", &moved)[0], base[0]);
        // The first value follows the documented byte layout.
        let mut expected = Sha256::new();
        expected.update(b"freebird-key-history-v1\0");
        expected.update(11u16.to_be_bytes());
        expected.update(b"issuer.test");
        expected.update([0, 2]);
        expected.update(0u64.to_be_bytes());
        expected.update(1u32.to_be_bytes());
        expected.update(b"a");
        assert_eq!(base[0], <[u8; 32]>::from(expected.finalize()));
        // Fixed vector shared with the JavaScript verifier's tests.
        assert_eq!(
            hex(&base[0]),
            "ac8aa195d27e89b43cc352a6c0717d6a8e038dcf602d7e047bb90c4900127609"
        );
        assert_eq!(
            hex(&base[1]),
            "b024e9cd7c41213242228f1c7bc8bcf61696a65cc135ae63ba4520f084e0142d"
        );
    }

    #[test]
    fn merged_history_orders_by_start_then_type() {
        let entry = |not_before, token_type| Entry {
            spki: vec![1],
            not_before,
            token_type,
        };
        assert_eq!(
            merge(
                vec![entry(3600, 2), entry(0, 2)],
                vec![entry(3600, 0xDA7A), entry(7200, 0xDA7A)]
            ),
            vec![
                entry(0, 2),
                entry(3600, 2),
                entry(3600, 0xDA7A),
                entry(7200, 0xDA7A)
            ]
        );
    }

    #[test]
    fn mixed_chain_matches_javascript_vector() {
        let entries = vec![
            Entry {
                token_type: 2,
                spki: b"a".to_vec(),
                not_before: 0,
            },
            Entry {
                token_type: 0xDA7A,
                spki: b"b".to_vec(),
                not_before: 3600,
            },
        ];
        let values = chain("issuer.test", &entries);
        assert_eq!(
            hex(&values[0]),
            "ac8aa195d27e89b43cc352a6c0717d6a8e038dcf602d7e047bb90c4900127609"
        );
        assert_eq!(
            hex(&values[1]),
            "f2d20633b0760ca2331ae57c73d79a3ee20e238cfb8cca221b0bec5e9e70b3eb"
        );
    }

    #[test]
    fn document_lists_keys_chain_values_and_head() {
        let entries = vec![Entry {
            token_type: 2,
            spki: vec![1, 2, 3],
            not_before: 0,
        }];
        let value: serde_json::Value =
            serde_json::from_str(&document("issuer.test", &entries)).unwrap();
        assert_eq!(value["format"], "freebird-key-history-v1");
        assert_eq!(value["issuer-name"], "issuer.test");
        assert_eq!(value["keys"][0]["token-key"], "AQID");
        assert_eq!(value["keys"][0]["not-before"], 0);
        assert_eq!(value["head"], value["keys"][0]["chain"]);
        let empty: serde_json::Value = serde_json::from_str(&document("issuer.test", &[])).unwrap();
        assert!(empty["head"].is_null());
    }
}
