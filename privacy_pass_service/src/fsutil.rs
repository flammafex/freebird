//! Helpers shared by the state stores: lock files, directory syncs, schema checks, and small
//! encodings. Nothing here is public API.

use anyhow::{ensure, Context, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
};
use fs2::FileExt;
use rand::{rngs::OsRng, RngCore};
use rusqlite::Connection;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Returns the directory that holds `path`, or `.` for a bare file name.
pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Makes the directory's entries durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Makes the entry for `path` durable by syncing its parent directory.
pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    sync_dir(parent(path))
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Draws 32 bytes from the operating system's random source.
pub(crate) fn random_secret() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

/// Marks a response as uncacheable and returns it.
pub(crate) fn no_store(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Refuses a database that has triggers or views, which the stores do not expect.
pub(crate) fn require_plain_schema(db: &Connection) -> Result<()> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type IN ('trigger','view')",
        [],
        |r| r.get(0),
    )?;
    ensure!(count == 0, "unexpected schema objects");
    Ok(())
}

/// Opens the lock file at `path` (creating it with mode 0600 if needed), refuses anything that
/// is not a regular 0600 file, and takes an exclusive lock. `held` is the error for a lock that
/// another process already holds.
pub(crate) fn lock_exclusive(path: &Path, held: &'static str) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "invalid lock file");
    ensure!(
        metadata.permissions().mode() & 0o777 == 0o600,
        "lock file permissions must be 0600"
    );
    FileExt::try_lock_exclusive(&file).context(held)?;
    Ok(file)
}
