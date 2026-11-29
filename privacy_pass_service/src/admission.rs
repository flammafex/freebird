//! An exclusive lock limits access to one process, and committed invitation changes persist after a crash.
//!
//! Rotate the generation before restarting the issuer so that invitations from the restored database
//! cannot be used. Stop the issuer before restoring the database. Rolling back the database alone
//! does not trigger any check that would invalidate those invitations.
//!
//! A scoped code entitles one type `0xDA7A` token for exactly one scope. The scope is bound into
//! the stored hash, so the table is unchanged: a scoped code is found only when it is presented
//! with its scope, and an unscoped code only without one. A wrong scope looks like an unknown
//! code and leaves the code unspent.

use anyhow::{ensure, Context, Result};
use base64ct::{Base64UrlUnpadded, Encoding};
use freebird_common::privacy_pass::extensions::valid_scope;
use fs2::FileExt;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

const SCHEMA: &str =
    "CREATE TABLE invitations (invite_hash BLOB PRIMARY KEY NOT NULL, expires_at INTEGER NOT NULL)";

struct State {
    db: Connection,
    generation: [u8; 32],
    healthy: bool,
}

/// Keeps the OS lock until drop, so only one process can use the invitation store.
/// Omits `Debug` to keep the generation secret out of debug output.
pub struct AdmissionStore {
    state: Mutex<State>,
    generation_path: PathBuf,
    _lock: File,
}

fn lock(db: &Path) -> Result<File> {
    let mut name: OsString = db.as_os_str().to_owned();
    name.push(".lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(PathBuf::from(name))?;
    FileExt::try_lock_exclusive(&file).context("admission store already locked")?;
    Ok(file)
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(parent(path))?.sync_all()?;
    Ok(())
}

fn random_secret() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

fn write_generation(path: &Path, secret: &[u8; 32]) -> Result<()> {
    let suffix = Base64UrlUnpadded::encode_string(&random_secret()?);
    let tmp = parent(path).join(format!(".admission-generation-{suffix}"));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(secret)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn configure(db: &Connection, initializing: bool) -> Result<()> {
    if initializing {
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        ensure!(mode.eq_ignore_ascii_case("wal"), "WAL unavailable");
    }
    let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"), "database is not WAL");
    db.pragma_update(None, "synchronous", "FULL")?;
    let synchronous: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    ensure!(synchronous == 2, "FULL synchronization unavailable");
    Ok(())
}

fn require_plain_schema(db: &Connection) -> Result<()> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type IN ('trigger','view')",
        [],
        |r| r.get(0),
    )?;
    ensure!(count == 0, "unexpected schema objects");
    Ok(())
}

impl AdmissionStore {
    /// Creates state only when both files are absent, so a retry cannot replace existing state.
    /// Repair a partial initialization manually.
    pub fn initialize(db_path: impl AsRef<Path>, generation_path: impl AsRef<Path>) -> Result<()> {
        let db_path = db_path.as_ref();
        let generation_path = generation_path.as_ref();
        ensure!(db_path != generation_path, "state paths must differ");
        let _lock = lock(db_path)?;
        ensure!(
            !db_path.try_exists()? && !generation_path.try_exists()?,
            "admission state already exists"
        );
        // Create and sync the empty database first so that an interrupted setup leaves a file
        // that blocks another attempt to initialize the store.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(db_path)?
            .sync_all()?;
        sync_parent(db_path)?;
        write_generation(generation_path, &random_secret()?)?;
        let mut db = Connection::open(db_path)?;
        configure(&db, true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_plain_schema(&tx)?;
        tx.execute_batch(SCHEMA)?;
        tx.commit()?;
        db.close().map_err(|(_, e)| e)?;
        sync_parent(db_path)?;
        Ok(())
    }

    pub fn open(db_path: impl AsRef<Path>, generation_path: impl AsRef<Path>) -> Result<Self> {
        let db_path = db_path.as_ref();
        let generation_path = generation_path.as_ref();
        let lock = lock(db_path)?;
        let mut generation = [0; 32];
        let mut file = File::open(generation_path)?;
        ensure!(file.metadata()?.len() == 32, "invalid generation length");
        file.read_exact(&mut generation)?;
        let db = Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        require_plain_schema(&db)?;
        configure(&db, false)?;
        let integrity: String = db.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        ensure!(integrity == "ok", "database integrity check failed");
        let schema: String = db.query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='invitations'",
            [],
            |r| r.get(0),
        )?;
        ensure!(schema == SCHEMA, "invalid invitation schema");
        Ok(Self {
            state: Mutex::new(State {
                db,
                generation,
                healthy: true,
            }),
            generation_path: generation_path.to_owned(),
            _lock: lock,
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("store poisoned"))?;
        ensure!(
            state.healthy,
            "store requires maintenance after failed rotation"
        );
        Ok(state)
    }

    pub fn provision(&self, now: i64) -> Result<String> {
        self.provision_for(now, None)
    }

    /// Provisions a code that buys one type `0xDA7A` token for `scope` and nothing else.
    pub fn provision_scoped(&self, now: i64, scope: &[u8]) -> Result<String> {
        ensure!(valid_scope(scope), "invalid scope");
        self.provision_for(now, Some((scope, None)))
    }

    pub fn provision_scoped_until(&self, now: i64, scope: &[u8], expires: u64) -> Result<String> {
        ensure!(
            valid_scope(scope) && expires > 0 && expires.is_multiple_of(3600),
            "invalid scoped expiry"
        );
        self.provision_for(now, Some((scope, Some(expires))))
    }

    fn provision_for(&self, now: i64, scope: Option<(&[u8], Option<u64>)>) -> Result<String> {
        let expires_at = now.checked_add(86400).context("expiration overflow")?;
        let raw = random_secret()?;
        let mut state = self.state()?;
        let hash = code_hash(&state.generation, &raw, scope);
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_plain_schema(&tx)?;
        tx.execute(
            "INSERT INTO invitations(invite_hash, expires_at) VALUES (?1, ?2)",
            params![hash.as_slice(), expires_at],
        )?;
        tx.commit()?;
        Ok(Base64UrlUnpadded::encode_string(&raw))
    }

    pub fn consume(&self, code: &str, now: i64) -> Result<bool> {
        self.consume_for(code, None, now)
    }

    /// Consumes a code provisioned for exactly `scope`. Any other code, including an unscoped
    /// one, is reported as unknown and left unspent.
    pub fn consume_scoped(&self, code: &str, scope: &[u8], now: i64) -> Result<bool> {
        if !valid_scope(scope) {
            return Ok(false);
        }
        self.consume_for(code, Some((scope, None)), now)
    }

    pub fn consume_scoped_until(
        &self,
        code: &str,
        scope: &[u8],
        expires: u64,
        now: i64,
    ) -> Result<bool> {
        if !valid_scope(scope) || expires == 0 || !expires.is_multiple_of(3600) {
            return Ok(false);
        }
        self.consume_for(code, Some((scope, Some(expires))), now)
    }

    fn consume_for(
        &self,
        code: &str,
        scope: Option<(&[u8], Option<u64>)>,
        now: i64,
    ) -> Result<bool> {
        if code.len() != 43 || !code.is_ascii() {
            return Ok(false);
        }
        let raw = match Base64UrlUnpadded::decode_vec(code) {
            Ok(raw) if raw.len() == 32 && Base64UrlUnpadded::encode_string(&raw) == code => raw,
            _ => return Ok(false),
        };
        let mut state = self.state()?;
        let hash = code_hash(&state.generation, &raw, scope);
        let tx = state
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_plain_schema(&tx)?;
        let deleted = tx.execute(
            "DELETE FROM invitations WHERE invite_hash=?1 AND expires_at>?2",
            params![hash.as_slice(), now],
        )?;
        #[cfg(test)]
        tests::consume_checkpoint("before-commit");
        tx.commit()?;
        #[cfg(test)]
        tests::consume_checkpoint("after-commit");
        Ok(deleted == 1)
    }

    /// The redemption context for standing tokens of `scope`. It is keyed by the generation
    /// secret, so recovery's generation rotation invalidates every standing token.
    pub fn standing_context(&self, scope: &[u8]) -> Result<[u8; 32]> {
        ensure!(valid_scope(scope), "invalid scope");
        let state = self.state()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&state.generation)?;
        mac.update(b"freebird-standing-v1");
        mac.update(&[u8::try_from(scope.len())?]);
        mac.update(scope);
        Ok(mac.finalize().into_bytes().into())
    }

    /// The credential context for anonymous credits issued in `epoch`. It is keyed by the
    /// generation secret, so recovery's generation rotation invalidates every credit credential.
    pub fn credit_context(&self, epoch: u64) -> Result<[u8; 32]> {
        let state = self.state()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&state.generation)?;
        mac.update(b"freebird-credit-v1");
        mac.update(&epoch.to_be_bytes());
        Ok(mac.finalize().into_bytes().into())
    }

    /// Rotates the generation to invalidate invitations from a restored database.
    /// Keep the issuer stopped during the restore. Once rotation starts writing state, the
    /// store stays disabled until both the generation update and the database commit succeed.
    pub fn rotate_generation_for_restore(&self) -> Result<()> {
        let mut state = self.state()?;
        let generation = random_secret()?;
        let State {
            db,
            generation: current_generation,
            healthy,
        } = &mut *state;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_plain_schema(&tx)?;
        *healthy = false;
        write_generation(&self.generation_path, &generation)?;
        *current_generation = generation;
        tx.execute("DELETE FROM invitations", [])?;
        tx.commit()?;
        *healthy = true;
        Ok(())
    }
}

fn invitation_hash(generation: &[u8; 32], raw: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(generation)
        .chain_update(raw)
        .finalize()
        .into()
}

/// The stored hash for a code. An unscoped code hashes exactly 64 bytes, as before. A scoped
/// code appends a label, the scope's one-byte length, and the scope, so the two kinds of input
/// never coincide and a code matches only its own scope.
fn code_hash(generation: &[u8; 32], raw: &[u8], scope: Option<(&[u8], Option<u64>)>) -> [u8; 32] {
    match scope {
        None => invitation_hash(generation, raw),
        Some((scope, None)) => Sha256::new()
            .chain_update(generation)
            .chain_update(raw)
            .chain_update(b"freebird-scope-v1\0")
            .chain_update([scope.len() as u8])
            .chain_update(scope)
            .finalize()
            .into(),
        Some((scope, Some(expires))) => Sha256::new()
            .chain_update(generation)
            .chain_update(raw)
            .chain_update(b"freebird-scope-expiry-v1\0")
            .chain_update(expires.to_be_bytes())
            .chain_update([scope.len() as u8])
            .chain_update(scope)
            .finalize()
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("admission.db");
        let generation = dir.path().join("generation");
        AdmissionStore::initialize(&db, &generation).unwrap();
        (dir, db, generation)
    }

    #[test]
    fn expiry_scoped_codes_are_bound_to_exact_expiry_and_domain_separated() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = AdmissionStore::open(db, generation).unwrap();
        let code = store
            .provision_scoped_until(1000, b"ballot:1", 86400)
            .unwrap();
        assert!(!store.consume(&code, 1000).unwrap());
        assert!(!store.consume_scoped(&code, b"ballot:1", 1000).unwrap());
        assert!(!store
            .consume_scoped_until(&code, b"ballot:1", 90000, 1000)
            .unwrap());
        assert!(!store
            .consume_scoped_until(&code, b"ballot:2", 86400, 1000)
            .unwrap());
        assert!(store
            .consume_scoped_until(&code, b"ballot:1", 86400, 1000)
            .unwrap());
        let code = store.provision_scoped(1000, b"ballot:1").unwrap();
        assert!(!store
            .consume_scoped_until(&code, b"ballot:1", 86400, 1000)
            .unwrap());
        assert!(store.consume_scoped(&code, b"ballot:1", 1000).unwrap());
        let code = store.provision(1000).unwrap();
        assert!(!store
            .consume_scoped_until(&code, b"ballot:1", 86400, 1000)
            .unwrap());
        assert!(store.consume(&code, 1000).unwrap());
        let expected: [u8; 32] = Sha256::new()
            .chain_update([1; 32])
            .chain_update([2; 32])
            .chain_update(b"freebird-scope-expiry-v1\0")
            .chain_update(86400u64.to_be_bytes())
            .chain_update([8])
            .chain_update(b"ballot:1")
            .finalize()
            .into();
        assert_eq!(
            code_hash(&[1; 32], &[2; 32], Some((b"ballot:1", Some(86400)))),
            expected
        );
    }

    fn invitations(path: &Path) -> Vec<(Vec<u8>, i64)> {
        let db =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut stmt = db
            .prepare(
                "SELECT invite_hash,expires_at FROM invitations ORDER BY invite_hash,expires_at",
            )
            .unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        rows
    }

    #[test]
    fn commit_failure_does_not_consume() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = AdmissionStore::open(&db, &generation).unwrap();
        let code = store.provision(100).unwrap();
        let before = invitations(&db);
        let attempted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed = attempted.clone();
        store
            .state()
            .unwrap()
            .db
            .commit_hook(Some(move || {
                observed.store(true, std::sync::atomic::Ordering::SeqCst);
                true
            }))
            .unwrap();
        // The commit hook makes SQLite reject `COMMIT` after `DELETE` succeeds.
        let result = store.consume(&code, 101);
        assert!(result.is_err());
        assert!(attempted.load(std::sync::atomic::Ordering::SeqCst));
        store
            .state()
            .unwrap()
            .db
            .commit_hook(None::<fn() -> bool>)
            .unwrap();
        drop(store);
        let store = AdmissionStore::open(&db, &generation).unwrap();
        assert_eq!(invitations(&db), before);
        assert!(store.consume(&code, 101).unwrap());
        assert!(!store.consume(&code, 101).unwrap());
    }

    // Only the crash-test subprocess sets a checkpoint, so other tests can consume invitations
    // concurrently without pausing here.
    std::thread_local! {
        static CHECKPOINT: std::cell::RefCell<Option<(String, PathBuf)>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn consume_checkpoint(stage: &str) {
        CHECKPOINT.with(|checkpoint| {
            let checkpoint = checkpoint.borrow();
            if let Some((selected, marker)) = checkpoint.as_ref() {
                if selected == stage {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(marker)
                        .unwrap();
                    file.write_all(b"ready").unwrap();
                    file.sync_all().unwrap();
                    loop {
                        std::thread::park();
                    }
                }
            }
        });
    }

    #[test]
    fn consume_crash_child() {
        let Some(dir) = std::env::var_os("FREEBIRD_ADMISSION_CRASH_DIR") else {
            return;
        };
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let dir = PathBuf::from(dir);
        let stage = fs::read_to_string(dir.join("stage")).unwrap();
        let code = fs::read_to_string(dir.join("invitation")).unwrap();
        let store = AdmissionStore::open(dir.join("admission.db"), dir.join("generation")).unwrap();
        CHECKPOINT.with(|checkpoint| {
            *checkpoint.borrow_mut() = Some((stage, dir.join("ready")));
        });
        let _ = store.consume(&code, 101);
        panic!("consume returned without reaching crash checkpoint");
    }

    fn crash_consume(stage: &str) {
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        let _spawn_guard = crate::SPAWN_LOCK.blocking_write();
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let (dir, db, generation) = setup();
        let store = AdmissionStore::open(&db, &generation).unwrap();
        let code = store.provision(100).unwrap();
        let before = invitations(&db);
        drop(store);
        for (name, contents) in [("stage", stage), ("invitation", code.as_str())] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.path().join(name))
                .unwrap();
            file.write_all(contents.as_bytes()).unwrap();
        }
        let mut child = KillOnDrop(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "admission::tests::consume_crash_child"])
                .env("FREEBIRD_ADMISSION_CRASH_DIR", dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        // Wait for the checkpoint file before killing the child so that the test interrupts the
        // transaction at the selected stage. The deadline only limits how long the test can wait.
        while !dir.path().join("ready").exists() {
            assert!(child.0.try_wait().unwrap().is_none(), "child exited early");
            assert!(Instant::now() < deadline, "checkpoint timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let store = AdmissionStore::open(&db, &generation).unwrap();
        if stage == "before-commit" {
            assert_eq!(invitations(&db), before);
            assert!(store.consume(&code, 101).unwrap());
        } else {
            assert!(invitations(&db).is_empty());
        }
        assert!(!store.consume(&code, 101).unwrap());
    }

    #[test]
    fn crash_after_delete_rolls_back() {
        crash_consume("before-commit");
    }

    #[test]
    fn crash_after_commit_never_refunds() {
        crash_consume("after-commit");
    }

    #[test]
    fn init_open_lock_and_restart() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        assert!(AdmissionStore::initialize(&db, &generation).is_err());
        let store = AdmissionStore::open(&db, &generation).unwrap();
        assert!(AdmissionStore::open(&db, &generation).is_err());
        let used = store.provision(100).unwrap();
        let unused = store.provision(100).unwrap();
        assert!(store.consume(&used, 100).unwrap());
        assert!(!store.consume(&used, 100).unwrap());
        drop(store);
        let store = AdmissionStore::open(&db, &generation).unwrap();
        assert!(!store.consume(&used, 100).unwrap());
        assert!(store.consume(&unused, 100).unwrap());
    }

    #[test]
    fn concurrent_one_winner() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = Arc::new(AdmissionStore::open(db, generation).unwrap());
        let code = store.provision(0).unwrap();
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let store = store.clone();
                let code = code.clone();
                std::thread::spawn(move || store.consume(&code, 0).unwrap())
            })
            .collect();
        assert_eq!(
            threads
                .into_iter()
                .filter_map(|t| t.join().unwrap().then_some(()))
                .count(),
            1
        );
    }

    #[test]
    fn expiry_and_malformed() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = AdmissionStore::open(db, generation).unwrap();
        let code = store.provision(10).unwrap();
        assert_eq!(code.len(), 43);
        assert!(!store.consume(&code, 86410).unwrap());
        let code = store.provision(10).unwrap();
        assert!(store.consume(&code, 86409).unwrap());
        for code in [
            "",
            "é",
            &"A".repeat(42),
            &"A".repeat(44),
            &format!("{}B", "A".repeat(42)),
            &"!".repeat(43),
        ] {
            assert!(!store.consume(code, 0).unwrap());
        }
        assert!(store.provision(i64::MAX).is_err());
    }

    #[test]
    fn scoped_codes_work_only_with_their_scope() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = AdmissionStore::open(&db, &generation).unwrap();
        let scoped = store.provision_scoped(0, b"ballot:1").unwrap();
        let plain = store.provision(0).unwrap();
        // The wrong scope, no scope, or an invalid scope leaves the code unspent.
        assert!(!store.consume_scoped(&scoped, b"ballot:2", 0).unwrap());
        assert!(!store.consume(&scoped, 0).unwrap());
        assert!(!store.consume_scoped(&scoped, b"bad scope", 0).unwrap());
        assert!(!store.consume_scoped(&plain, b"ballot:1", 0).unwrap());
        assert_eq!(invitations(&db).len(), 2);
        assert!(store.consume_scoped(&scoped, b"ballot:1", 0).unwrap());
        assert!(!store.consume_scoped(&scoped, b"ballot:1", 0).unwrap());
        assert!(store.consume(&plain, 0).unwrap());
        // Scoped codes expire like invitations, and invalid scopes are refused.
        let late = store.provision_scoped(10, b"pool:7").unwrap();
        assert!(!store.consume_scoped(&late, b"pool:7", 86410).unwrap());
        for scope in [&b""[..], b"has space", &[b'a'; 129]] {
            assert!(store.provision_scoped(0, scope).is_err());
        }
        // Restore rotation invalidates scoped codes too.
        let old = store.provision_scoped(0, b"ballot:1").unwrap();
        store.rotate_generation_for_restore().unwrap();
        assert!(!store.consume_scoped(&old, b"ballot:1", 0).unwrap());
    }

    #[test]
    fn rotation_invalidates_and_persists() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (_dir, db, generation) = setup();
        let store = AdmissionStore::open(&db, &generation).unwrap();
        let old = store.provision(0).unwrap();
        store.rotate_generation_for_restore().unwrap();
        assert!(!store.consume(&old, 0).unwrap());
        let new = store.provision(0).unwrap();
        drop(store);
        let store = AdmissionStore::open(db, generation).unwrap();
        assert!(!store.consume(&old, 0).unwrap());
        assert!(store.consume(&new, 0).unwrap());
    }

    #[test]
    fn unexpected_schema_objects_refuse_open_and_live_mutations() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        for (object, cleanup) in [
            (
                "CREATE TRIGGER ignore_invitation BEFORE DELETE ON invitations
                 BEGIN SELECT RAISE(IGNORE); END;",
                "DROP TRIGGER ignore_invitation",
            ),
            (
                "CREATE VIEW extra AS SELECT * FROM invitations",
                "DROP VIEW extra",
            ),
        ] {
            let (_dir, db, generation) = setup();
            let store = AdmissionStore::open(&db, &generation).unwrap();
            let code = store.provision(100).unwrap();
            let before = invitations(&db);
            let old_generation = fs::read(&generation).unwrap();
            store.state().unwrap().db.execute_batch(object).unwrap();
            for action in 0..3 {
                let error = match action {
                    0 => store.provision(101).unwrap_err(),
                    1 => store.consume(&code, 101).unwrap_err(),
                    _ => store.rotate_generation_for_restore().unwrap_err(),
                };
                assert!(
                    error.to_string().contains("unexpected schema objects"),
                    "{error:#}"
                );
                assert_eq!(invitations(&db), before);
                assert_eq!(fs::read(&generation).unwrap(), old_generation);
                assert_eq!(store.state().unwrap().generation.as_slice(), old_generation);
            }
            drop(store);
            let error = AdmissionStore::open(&db, &generation)
                .err()
                .expect("unexpected schema objects must refuse open");
            assert!(
                error.to_string().contains("unexpected schema objects"),
                "{error:#}"
            );
            assert_eq!(invitations(&db), before);
            assert_eq!(fs::read(&generation).unwrap(), old_generation);
            Connection::open(&db)
                .unwrap()
                .execute_batch(cleanup)
                .unwrap();
            let store = AdmissionStore::open(&db, &generation).unwrap();
            assert_eq!(invitations(&db), before);
            assert!(store.consume(&code, 101).unwrap());
        }
    }

    #[test]
    fn missing_and_corrupt_fail_closed() {
        let _spawn_guard = crate::SPAWN_LOCK.blocking_read();
        let (dir, db, generation) = setup();
        assert!(AdmissionStore::open(dir.path().join("missing"), &generation).is_err());
        assert!(AdmissionStore::open(&db, dir.path().join("missing-secret")).is_err());
        fs::write(&generation, [0; 31]).unwrap();
        assert!(AdmissionStore::open(&db, &generation).is_err());
        fs::write(&generation, [0; 32]).unwrap();
        fs::write(&db, b"not sqlite").unwrap();
        assert!(AdmissionStore::open(&db, &generation).is_err());
    }
}
