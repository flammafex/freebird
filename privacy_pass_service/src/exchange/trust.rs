//! Public snapshots of the exchange policy. Snapshots and policy changes commit together;
//! chain values are derived when serving, using the running Issuer's name.
use super::*;
use crate::{
    fsutil::{hex, inspect_sqlite},
    key_status::parse_key_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) const PATH: &str = "/freebird/exchange-sources";
const FORMAT: &str = "freebird-exchange-sources-v1";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PublicSource {
    pub name: String,
    pub issuer_name: String,
    pub directory: String,
    pub rate: usize,
    pub output: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub expires: Option<i64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub cutoff: Option<i64>,
    /// None is an unresolved default, recorded before the store knows the Issuer's policy.
    #[serde(with = "notice")]
    pub notice_hours: Option<u16>,
    pub active: bool,
    pub token_keys: Vec<String>,
}

mod notice {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        notice: &Option<u16>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match notice {
            Some(hours) => serializer.serialize_u16(*hours),
            None => serializer.serialize_str("default"),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u16>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Notice {
            Hours(u16),
            Label(String),
        }
        match Notice::deserialize(deserializer)? {
            Notice::Hours(hours) => Ok(Some(hours)),
            Notice::Label(label) if label == "default" => Ok(None),
            Notice::Label(_) => Err(de::Error::custom("invalid exchange notice hours")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub version: u64,
    pub sources: Vec<PublicSource>,
    pub chain: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Document {
    format: String,
    issuer_name: String,
    versions: Vec<Version>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    head: Option<String>,
}

fn valid_issuer_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= u16::MAX as usize
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b))
}

/// E_i: u64 version (numbered from 1), u32 source count, then sources in bytewise ascending
/// name order. Each source is four u16-length-prefixed ASCII strings (name, issuer name,
/// directory, output), with u16 rate immediately before the output string. Next are expiry
/// and cutoff (each tag byte 0 for absent, or 1 followed by u64), notice hours (0 for unresolved
/// default, or 1 followed by u16), one active byte (0 or 1), a u32 key count, and the raw 32-byte
/// key IDs in ascending order. All integers are big-endian. The first version is chain index 0.
fn entry_bytes(version: u64, sources: &[PublicSource]) -> Result<Vec<u8>> {
    fn text(out: &mut Vec<u8>, value: &str) -> Result<()> {
        out.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
        out.extend_from_slice(value.as_bytes());
        Ok(())
    }
    let mut out = version.to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(sources.len())?.to_be_bytes());
    let mut previous = "";
    for s in sources {
        ensure!(
            s.name.as_str() > previous
                && valid_name(&s.name)
                && PublicName::parse(&s.issuer_name).is_ok()
                && valid_directory_url(&s.directory)
                && Output::parse(&s.output)
                    .is_some_and(|output| output.valid_policy(s.rate, s.expires))
                && s.cutoff.is_none_or(|at| at >= 0)
                && s.notice_hours.is_none_or(valid_notice_hours)
                && (s.active || s.token_keys.is_empty()),
            "invalid exchange trust source"
        );
        previous = &s.name;
        text(&mut out, &s.name)?;
        text(&mut out, &s.issuer_name)?;
        text(&mut out, &s.directory)?;
        out.extend_from_slice(&u16::try_from(s.rate)?.to_be_bytes());
        text(&mut out, &s.output)?;
        for at in [s.expires, s.cutoff] {
            out.push(at.is_some().into());
            if let Some(at) = at {
                out.extend_from_slice(&(at as u64).to_be_bytes());
            }
        }
        out.push(s.notice_hours.is_some().into());
        if let Some(hours) = s.notice_hours {
            out.extend_from_slice(&hours.to_be_bytes());
        }
        out.push(s.active.into());
        out.extend_from_slice(&u32::try_from(s.token_keys.len())?.to_be_bytes());
        let mut previous_key = "";
        for key in &s.token_keys {
            let id = parse_key_id(key)
                .filter(|id| key.as_str() > previous_key && hex(id) == *key)
                .ok_or_else(|| anyhow::anyhow!("invalid exchange trust key ID"))?;
            previous_key = key;
            out.extend_from_slice(&id);
        }
    }
    Ok(out)
}

fn chain_value(issuer_name: &str, previous: Option<[u8; 32]>, entry: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    if let Some(previous) = previous {
        hash.update(previous);
    } else {
        hash.update(FORMAT);
        hash.update([0]);
        hash.update((issuer_name.len() as u16).to_be_bytes());
        hash.update(issuer_name);
    }
    hash.update(entry);
    hash.finalize().into()
}

fn chain(issuer_name: Option<&str>, versions: &[Version]) -> Result<Vec<[u8; 32]>> {
    ensure!(
        issuer_name.is_none_or(valid_issuer_name),
        "invalid exchange trust issuer name"
    );
    // Offline versions can precede the first serve. The empty name is not a public identity;
    // it gives recovery a provisional prefix to check even after the store is first bound.
    let issuer_name = issuer_name.unwrap_or("");
    let mut values = Vec::with_capacity(versions.len());
    for (index, version) in versions.iter().enumerate() {
        ensure!(
            version.version == index as u64 + 1,
            "invalid exchange trust version"
        );
        let bytes = entry_bytes(version.version, &version.sources)?;
        values.push(chain_value(issuer_name, values.last().copied(), &bytes));
    }
    Ok(values)
}

/// Checks the document's identity, ordered snapshots, intermediate hashes and head. If a
/// previous head was saved, require that it occurs in this chain (including the current head).
pub fn verify(
    body: &[u8],
    issuer_name: &str,
    previous_head: Option<&[u8; 32]>,
) -> Result<Vec<Version>> {
    let document: Document = serde_json::from_slice(body)?;
    ensure!(
        document.format == FORMAT && document.issuer_name == issuer_name,
        "invalid exchange trust identity"
    );
    let values = chain(Some(issuer_name), &document.versions)?;
    ensure!(
        document
            .versions
            .iter()
            .zip(&values)
            .all(|(version, value)| version.chain == hex(value))
            && document.head == values.last().map(|value| hex(value))
            && previous_head.is_none_or(|head| values.contains(head)),
        "invalid exchange trust chain"
    );
    Ok(document.versions)
}

pub(super) fn load(db: &Connection) -> Result<Vec<Version>> {
    let mut query = db.prepare("SELECT version,sources FROM trust_versions ORDER BY version")?;
    let mut rows = query.query([])?;
    let mut versions = Vec::new();
    while let Some(row) = rows.next()? {
        let version = u64::try_from(row.get::<_, i64>(0)?)?;
        let sources = serde_json::from_str::<Vec<PublicSource>>(&row.get::<_, String>(1)?)?;
        ensure!(
            version == versions.len() as u64 + 1,
            "invalid stored exchange trust version"
        );
        entry_bytes(version, &sources)?;
        versions.push(Version {
            version,
            sources,
            chain: String::new(),
        });
    }
    Ok(versions)
}

#[derive(Default, Serialize)]
struct SourceKeys {
    non_retired: Vec<String>,
    retired: Vec<String>,
}

/// Reads a single committed snapshot, including the WAL, without taking the Issuer's lock.
/// The shape and canonical head match `scripts/recovery-catalog.py`.
pub(crate) fn catalog(dir: &Path) -> Result<Option<Value>> {
    if !enabled(dir)? {
        return Ok(None);
    }
    inspect_sqlite(&dir.join(DB), |db| catalog_snapshot(db).map(Some))
}

fn catalog_snapshot(db: &mut Connection) -> Result<Value> {
    let tx = db.transaction()?;
    require_plain_schema(&tx)?;
    validate_schema(&tx)?;
    let name = stored_name(&tx)?;
    let versions = load(&tx)?;
    let values = chain(name.as_deref(), &versions)?;
    let mut keys: BTreeMap<String, SourceKeys> = BTreeMap::new();
    let mut statement = tx.prepare(
        "SELECT s.name,k.key_id,k.retired_at IS NOT NULL FROM sources s
         LEFT JOIN source_keys k ON s.name=k.source ORDER BY s.name,k.key_id",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let source = keys.entry(row.get(0)?).or_default();
        if let Some(id) = row.get::<_, Option<[u8; 32]>>(1)? {
            let ids = if row.get(2)? {
                &mut source.retired
            } else {
                &mut source.non_retired
            };
            ids.push(hex(&id));
        }
    }
    Ok(json!({
        "issuer_name": name,
        "version_count": versions.len(),
        "head": values.last().map(|value| hex(value)),
        "sources": keys,
    }))
}

fn stored_name(db: &Connection) -> Result<Option<String>> {
    let name: Option<String> = db
        .query_row("SELECT name FROM issuer_identity", [], |r| r.get(0))
        .optional()?;
    ensure!(
        name.as_deref().is_none_or(valid_issuer_name),
        "invalid exchange issuer identity"
    );
    Ok(name)
}

fn snapshot(tx: &Transaction<'_>) -> Result<String> {
    let mut sources = tx.prepare(
        "SELECT s.name,s.issuer_name,s.directory_url,s.rate,s.output,s.expires,s.cutoff,
                COALESCE(s.notice_hours,(SELECT notice_hours FROM issuer_identity)),s.active
         FROM sources s ORDER BY s.name",
    )?;
    let mut keys = tx.prepare(
        "SELECT key_id FROM source_keys
         WHERE source=?1 AND retired_at IS NULL AND (?2 IS NULL OR starts_at<?2) ORDER BY key_id",
    )?;
    let mut rows = sources.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let cutoff: Option<i64> = row.get(6)?;
        let active: bool = row.get(8)?;
        let token_keys = if active {
            keys.query_map(params![name, cutoff], |row| row.get::<_, [u8; 32]>(0))?
                .map(|id| id.map(|id| hex(&id)))
                .collect::<rusqlite::Result<_>>()?
        } else {
            Vec::new()
        };
        result.push(PublicSource {
            name,
            issuer_name: row.get(1)?,
            directory: row.get(2)?,
            rate: usize::from(row.get::<_, u8>(3)?),
            output: row.get(4)?,
            expires: row.get(5)?,
            cutoff,
            notice_hours: row.get(7)?,
            active,
            token_keys,
        });
    }
    Ok(serde_json::to_string(&result)?)
}

fn append_snapshot(tx: &Transaction<'_>, only_if_changed: bool) -> Result<()> {
    let sources = snapshot(tx)?;
    let previous: Option<String> = if only_if_changed {
        tx.query_row(
            "SELECT sources FROM trust_versions ORDER BY version DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    if !only_if_changed || sources != previous.as_deref().unwrap_or("[]") {
        tx.execute("INSERT INTO trust_versions(sources) VALUES(?1)", [sources])?;
    }
    Ok(())
}

pub(super) fn append(tx: &Transaction<'_>) -> Result<()> {
    append_snapshot(tx, false)
}

pub(super) fn append_if_changed(tx: &Transaction<'_>) -> Result<()> {
    append_snapshot(tx, true)
}

impl Exchange {
    /// Retain the last serving identity for offline commands. Resolving/changing the default
    /// notice can change today's public snapshot, but does not rewrite earlier offline entries.
    pub fn record_issuer(&self, issuer_name: &str, notice_hours: u16) -> Result<()> {
        ensure!(
            valid_issuer_name(issuer_name) && valid_notice_hours(notice_hours),
            "invalid exchange issuer identity"
        );
        let mut db = self.db()?;
        let tx = begin(&mut db)?;
        tx.execute(
            "INSERT INTO issuer_identity(singleton,name,notice_hours) VALUES(1,?1,?2)
             ON CONFLICT(singleton) DO UPDATE SET name=excluded.name,notice_hours=excluded.notice_hours",
            params![issuer_name, notice_hours],
        )?;
        append_if_changed(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn issuer_name(&self) -> Result<Option<String>> {
        let db = self.db()?;
        require_plain_schema(&db)?;
        stored_name(&db)
    }

    pub(crate) fn trust_document(&self, issuer_name: &str) -> Result<String> {
        let mut versions = {
            let db = self.db()?;
            require_plain_schema(&db)?;
            load(&db)?
        };
        let values = chain(Some(issuer_name), &versions)?;
        for (version, value) in versions.iter_mut().zip(&values) {
            version.chain = hex(value);
        }
        Ok(serde_json::to_string(&Document {
            format: FORMAT.to_owned(),
            issuer_name: issuer_name.to_owned(),
            versions,
            head: values.last().map(|value| hex(value)),
        })?)
    }
}

#[cfg(test)]
pub(crate) fn partner_document(active: bool) -> String {
    let dir = tempfile::tempdir().unwrap();
    initialize(dir.path()).unwrap();
    let store = Exchange::open(dir.path()).unwrap();
    let mut back = super::tests::settings(1, 1);
    back.issuer_name = "issuer.test".into();
    let key = super::tests::secret().public_key().unwrap();
    store
        .add(&back, key.to_spki(), Start::first_seen(0), 0)
        .unwrap()
        .unwrap();
    if !active {
        assert!(store.remove(&back.name).unwrap());
    }
    store.trust_document("source.test").unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_bytes_and_chain_bind_the_version_and_issuer() {
        let s = PublicSource {
            name: "a".into(),
            issuer_name: "a.test".into(),
            directory: "https://a.test/d".into(),
            rate: 1,
            output: "scoped:s".into(),
            expires: Some(3600),
            cutoff: None,
            notice_hours: Some(2),
            active: true,
            token_keys: vec!["ab".repeat(32)],
        };
        let expected = [
            b"\0\0\0\0\0\0\0\x01\0\0\0\x01".as_slice(),
            b"\0\x01a\0\x06a.test\0\x10https://a.test/d\0\x01\0\x08scoped:s",
            b"\x01\0\0\0\0\0\0\x0e\x10\0\x01\0\x02\x01\0\0\0\x01",
            &[0xab; 32],
        ]
        .concat();
        let bytes = entry_bytes(1, std::slice::from_ref(&s)).unwrap();
        assert_eq!(bytes, expected);
        let first = chain_value("b.test", None, &bytes);
        let computed: [u8; 32] = Sha256::digest(
            [
                b"freebird-exchange-sources-v1\0\0\x06b.test".as_slice(),
                &expected,
            ]
            .concat(),
        )
        .into();
        assert_eq!(first, computed);
        let second = entry_bytes(2, &[s]).unwrap();
        assert_eq!(
            chain_value("b.test", Some(first), &second),
            <[u8; 32]>::from(Sha256::digest([first.as_slice(), &second].concat())),
        );
    }

    #[test]
    fn management_snapshots_keep_prefixes_and_exclude_private_state() {
        let _guard = crate::SPAWN_LOCK.blocking_read();
        let dir = tempfile::tempdir().unwrap();
        initialize(dir.path()).unwrap();
        let store = Exchange::open(dir.path()).unwrap();
        let issuer = "issuer.test";
        let read = || store.trust_document(issuer).unwrap();
        assert!(verify(read().as_bytes(), issuer, None).unwrap().is_empty());
        let key = super::super::tests::secret().public_key().unwrap();
        let z = SourceSettings {
            name: "z".into(),
            ..super::super::tests::settings(73, 1)
        };
        store
            .add(&z, key.to_spki(), Start::first_seen(0), 0)
            .unwrap()
            .unwrap();
        let first_doc = read();
        let first = verify(first_doc.as_bytes(), issuer, None).unwrap();
        let first_head = parse_key_id(&first[0].chain).unwrap();
        assert!(first[0].sources[0].notice_hours.is_none());
        let a = super::super::tests::settings(99, 2);
        store
            .add(&a, key.to_spki(), Start::first_seen(1), 1)
            .unwrap()
            .unwrap();
        assert!(store
            .set(
                &a.name,
                &SourceChanges {
                    rate: Some(1),
                    output: Some(Output::Scoped("ballot:1".into())),
                    expires: Some(Some(7200)),
                    cutoff: Some(Some(1)),
                    ..Default::default()
                }
            )
            .unwrap());
        assert!(store.remove(&z.name).unwrap());
        store.record_issuer(issuer, 7).unwrap();
        let body = read();
        let versions = verify(body.as_bytes(), issuer, Some(&first_head)).unwrap();
        assert_eq!(versions.len(), 5);
        assert_eq!(
            versions[1]
                .sources
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["alpha", "z"]
        );
        assert_eq!(versions[1].sources[0].token_keys, [hex(&key.key_id())]);
        let a = &versions[2].sources[0];
        assert_eq!(
            (&a.output[..], a.expires, a.cutoff),
            ("scoped:ballot:1", Some(7200), Some(1))
        );
        assert!(a.token_keys.is_empty());
        assert!(!versions[3].sources[1].active && versions[3].sources[1].token_keys.is_empty());
        assert!(versions[3].sources[0].notice_hours.is_none());
        assert_eq!(versions[4].sources[0].notice_hours, Some(7));
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        let head = parse_key_id(document["head"].as_str().unwrap()).unwrap();
        assert_eq!(document["head"], versions[4].chain);
        assert!(verify(body.as_bytes(), issuer, Some(&head)).is_ok());
        assert!(verify(first_doc.as_bytes(), issuer, Some(&head)).is_err());
        assert!(verify(body.as_bytes(), "other.test", None).is_err());
        assert!(verify(body.as_bytes(), issuer, Some(&[0; 32])).is_err());
        for (field, value) in [("head", "null"), ("format", "\"bad\"")] {
            let mut corrupted = document.clone();
            corrupted[field] = serde_json::from_str(value).unwrap();
            assert!(verify(&serde_json::to_vec(&corrupted).unwrap(), issuer, None).is_err());
        }
        let source = &document["versions"][0]["sources"][0];
        assert_eq!(source["notice-hours"], "default");
        for forbidden in [
            "cap",
            "daily-cap",
            "used",
            "spends",
            "epoch",
            "ca",
            "ca-pem",
        ] {
            assert!(source.get(forbidden).is_none());
        }
        let mut corrupted = document.clone();
        corrupted["versions"][0]["sources"][0]["output"] = "credit".into();
        assert!(verify(&serde_json::to_vec(&corrupted).unwrap(), issuer, None).is_err());
        // A failed management commit must leave both policy and chain unchanged.
        store.fail_commit(true);
        assert!(store.remove("alpha").is_err());
        store.fail_commit(false);
        assert_eq!(read(), body);
        assert!(store.list(1).unwrap()[0].active);
    }
}
