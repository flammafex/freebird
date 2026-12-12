//! Helpers shared by the state stores: lock files, directory syncs, schema checks, and small
//! encodings. Nothing here is public API.

use anyhow::{ensure, Context, Result};
use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
};
use fs2::FileExt;
use rand::{rngs::OsRng, RngCore};
use rusqlite::{ffi, Connection, OpenFlags};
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

/// Inspect a WAL store without creating or writing its WAL files. SQLite's normal read-only
/// flag still opens the WAL with CREATE and can create/write SHM in a writable directory.
pub(crate) fn inspect_sqlite<T>(
    path: &Path,
    query: impl Fn(&mut Connection) -> Result<T>,
) -> Result<T> {
    use std::{
        ffi::c_int,
        fmt::Write,
        fs,
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
        sync::OnceLock,
    };
    const VFS: &str = "freebird-read-only";
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    unsafe extern "C" fn open(
        vfs: *mut ffi::sqlite3_vfs,
        name: ffi::sqlite3_filename,
        file: *mut ffi::sqlite3_file,
        flags: c_int,
        out: *mut c_int,
    ) -> c_int {
        // SAFETY: SQLite calls this with its normal Unix VFS arguments. The base Unix
        // xOpen is registered for the lifetime of SQLite and can use the copied VFS.
        unsafe {
            let base = ffi::sqlite3_vfs_find(c"unix".as_ptr());
            let Some(open) = base.as_ref().and_then(|base| base.xOpen) else {
                return ffi::SQLITE_CANTOPEN;
            };
            let flags = if flags & ffi::SQLITE_OPEN_WAL != 0 {
                (flags & !(ffi::SQLITE_OPEN_READWRITE | ffi::SQLITE_OPEN_CREATE))
                    | ffi::SQLITE_OPEN_READONLY
            } else {
                flags
            };
            open(vfs, name, file, flags, out)
        }
    }
    unsafe extern "C" fn refuse_delete(
        _: *mut ffi::sqlite3_vfs,
        _: *const std::ffi::c_char,
        _: c_int,
    ) -> c_int {
        ffi::SQLITE_READONLY
    }
    let registered = REGISTERED.get_or_init(|| {
        // SAFETY: SQLite keeps a linked list of VFS records, so the registered record
        // deliberately outlives every connection. The default VFS is not changed.
        unsafe {
            let Some(base) = ffi::sqlite3_vfs_find(c"unix".as_ptr()).as_ref() else {
                return false;
            };
            let mut vfs = Box::new(*base);
            vfs.zName = c"freebird-read-only".as_ptr();
            vfs.xOpen = Some(open);
            vfs.xDelete = Some(refuse_delete);
            if ffi::sqlite3_vfs_register(&mut *vfs, 0) != ffi::SQLITE_OK {
                return false;
            }
            let _ = Box::into_raw(vfs);
            true
        }
    });
    ensure!(*registered, "cannot configure read-only SQLite inspection");

    let absolute = fs::canonicalize(path)?;
    let wal = absolute.with_file_name({
        let mut name = absolute
            .file_name()
            .context("missing database name")?
            .to_owned();
        name.push("-wal");
        name
    });
    let mut uri = "file:".to_owned();
    for b in absolute.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/._-".contains(b) {
            uri.push(char::from(*b));
        } else {
            write!(uri, "%{b:02X}")?;
        }
    }
    uri.push_str("?readonly_shm=1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    let metadata = || -> Result<_> {
        let db = fs::metadata(&absolute)?;
        let has_wal = wal.try_exists()?;
        Ok((
            has_wal,
            db.dev(),
            db.ino(),
            db.len(),
            db.modified()?,
            db.ctime(),
            db.ctime_nsec(),
        ))
    };
    // Without a WAL, open the fully checkpointed main file without creating sidecars.
    // If a writer starts or checkpoints during that read, discard the snapshot and retry.
    for _ in 0..3 {
        let before = metadata()?;
        let address = if before.0 {
            uri.clone()
        } else {
            format!("{uri}&immutable=1")
        };
        let result = Connection::open_with_flags_and_vfs(address, flags, VFS)
            .map_err(Into::into)
            .and_then(|mut db| query(&mut db));
        let after = metadata()?;
        if if before.0 { after.0 } else { before == after } {
            return result;
        }
    }
    anyhow::bail!("the database changed while it was being inspected; run doctor again")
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
