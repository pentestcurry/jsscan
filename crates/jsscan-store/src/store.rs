//! Opening a store: pragmas, the writer/reader split, and evacuation.
//!
//! Ported from `internal/platform/store.go`. The shape is deliberate on the Go
//! side and is preserved here:
//!
//! - **One writer.** SQLite takes one writer at a time, so the handle is behind
//!   a mutex rather than a pool. The mutex is the "single connection" the Go
//!   store's comments refer to; every deadlock warning in the query layer comes
//!   from nested use of this one handle.
//! - **A read-only pool, WAL only.** In WAL mode readers run beside the writer,
//!   so four read-only connections serve the heavy paths. In any other journal
//!   mode the Go code runs `locking_mode = EXCLUSIVE`, where a second handle
//!   cannot open at all — so the pool stays absent and reads fall back to the
//!   writer.
//! - **A DrvFS redirect.** When `JSSCAN_WORK_DIR` is set and the requested path
//!   is under `/mnt/`, the database is opened inside the work directory instead
//!   and copied back by `evacuate()`.
//!
//! The handle is an `Arc` internally so the batch writer's flush thread can own
//! a clone. That is the one structural difference from Go, where a `*Store` is
//! shared by pointer.

use std::fs;
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::migrate;

#[derive(Clone)]
pub struct Store {
    inner: Arc<StoreInner>,
}

struct StoreInner {
    db: Mutex<Connection>,
    path: PathBuf,
    /// `None` unless the journal mode is WAL. Mirrors `Store.reader`.
    reader: Option<ReadPool>,
    /// The originally requested location when the database was redirected.
    final_path: Option<PathBuf>,
}

/// Four read-only connections, handed out round-robin.
pub struct ReadPool {
    conns: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

impl ReadPool {
    fn get(&self) -> MutexGuard<'_, Connection> {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        // A poisoned lock is not a reason to panic: the connection is still
        // usable and a store read failing loudly is better than an abort.
        self.conns[index]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Store {
    /// Open (creating if necessary) the store at `requested`.
    pub fn open(requested: impl AsRef<Path>) -> Result<Self> {
        let requested = requested.as_ref();
        let work_dir = std::env::var_os("JSSCAN_WORK_DIR")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        let (open_path, final_path) = resolve_open_path(requested, work_dir.as_deref());

        if let Some(parent) = open_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
                harden_directory(parent);
            }
        }

        let mut conn = Connection::open(&open_path)
            .with_context(|| format!("open {}", open_path.display()))?;
        apply_pragmas(&conn, &open_path)?;
        migrate::migrate(&mut conn)?;
        checkpoint_after_open(&conn, &open_path);
        harden_modes(&open_path);
        let reader = open_reader(&conn, &open_path);

        Ok(Self {
            inner: Arc::new(StoreInner {
                db: Mutex::new(conn),
                path: open_path,
                reader,
                final_path,
            }),
        })
    }

    /// The handle the heavy read paths use: the read-only pool when it exists,
    /// otherwise the writer.
    pub fn read_db(&self) -> Db<'_> {
        match &self.inner.reader {
            Some(pool) => Db::Reader(pool.get()),
            None => Db::Writer(self.inner.db.lock().unwrap_or_else(|p| p.into_inner())),
        }
    }

    /// The single writer handle. Writes and migrations only.
    pub fn db(&self) -> MutexGuard<'_, Connection> {
        self.inner.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Where the database actually lives (the work-dir path when redirected).
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Where it was asked to live, when that differs from `path()`.
    pub fn final_path(&self) -> Option<&Path> {
        self.inner.final_path.as_deref()
    }

    /// Whether the WAL read-only pool is active.
    pub fn has_reader_pool(&self) -> bool {
        self.inner.reader.is_some()
    }

    /// The live journal mode (`wal`, `truncate`, …), for health reporting.
    /// A TRUNCATE-fallback store has no reader pool, so this answers "why are
    /// reads slow?" without a log hunt. Empty when the query fails.
    pub fn journal_mode(&self) -> String {
        let conn = self.read_db();
        conn.prepare_cached("PRAGMA journal_mode;")
            .and_then(|mut stmt| stmt.query_row([], |row| row.get::<_, String>(0)))
            .unwrap_or_default()
    }

    /// Copy a redirected working database back to its requested location.
    ///
    /// A no-op when the store was not redirected. WAL is checkpointed first so
    /// the copied file is self-contained. Best-effort durability, not a
    /// transactional guarantee: mid-write copying is prevented only by the
    /// caller choosing a quiet moment.
    pub fn evacuate(&self) -> Result<()> {
        let Some(final_path) = self.inner.final_path.as_deref() else {
            return Ok(());
        };

        {
            let conn = self.db();
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }

        if let Some(dir) = final_path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
            }
        }

        let wal = sidecar(final_path, "-wal");
        match fs::remove_file(&wal) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        let tmp = sidecar(final_path, ".evac-tmp");
        fs::copy(&self.inner.path, &tmp)?;
        fs::rename(&tmp, final_path)?;
        harden_modes(final_path);
        Ok(())
    }
}

/// The store holds verbatim credentials, so its directory and files are
/// owner-only where the filesystem honours modes. Best-effort: a failure must
/// not stop the server. On DrvFS the mode is advisory and the Windows ACL is
/// the boundary, which is why `data/` is documented as the trust boundary.
#[cfg(unix)]
fn harden_directory(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn harden_directory(_path: &Path) {}

#[cfg(unix)]
fn harden_modes(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for candidate in [
        path.to_path_buf(),
        sidecar(path, "-wal"),
        sidecar(path, "-shm"),
    ] {
        let _ = fs::set_permissions(candidate, fs::Permissions::from_mode(0o600));
    }
}

#[cfg(not(unix))]
fn harden_modes(_path: &Path) {}

/// A handle borrowed from the read pool or from the writer.
pub enum Db<'a> {
    Reader(MutexGuard<'a, Connection>),
    Writer(MutexGuard<'a, Connection>),
}

impl Deref for Db<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        match self {
            Db::Reader(guard) | Db::Writer(guard) => guard,
        }
    }
}

/// Decide where the database is opened.
///
/// Returns `(open_path, final_path)`. `final_path` is `Some` only when the
/// database was redirected, i.e. when it was asked to live on a DrvFS mount
/// (`/mnt/...`) and a work directory was configured.
pub fn resolve_open_path(requested: &Path, work_dir: Option<&Path>) -> (PathBuf, Option<PathBuf>) {
    let Some(work_dir) = work_dir else {
        return (requested.to_path_buf(), None);
    };
    if !requested.to_string_lossy().starts_with("/mnt/") {
        return (requested.to_path_buf(), None);
    }
    let file = requested
        .file_name()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("scans.db"));
    (work_dir.join(file), Some(requested.to_path_buf()))
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut text = path.as_os_str().to_os_string();
    text.push(suffix);
    PathBuf::from(text)
}

/// Configure SQLite for both native ext4 and WSL `/mnt/` (DrvFS) mounts.
///
/// WAL is attempted on every mount. A failure is never fatal: SQLite keeps its
/// current mode and the database stays usable.
///
/// Leftover `-wal`/`-shm` files are never removed here. A WAL left by a SIGTERM
/// stop holds committed transactions; a blind remove silently discarded them
/// (2026-10-19). Let SQLite recover it, and let a failed WAL attempt report the
/// state instead of destroying it.
fn apply_pragmas(conn: &Connection, path: &Path) -> Result<()> {
    // Go calls `Exec("PRAGMA journal_mode = WAL")`, which cannot see the value
    // SQLite returns — so on the Go side this branch is taken even when the mode
    // did not change. The port keeps the same effective behaviour: an error is
    // the only thing that reaches the fallback.
    let wal_attempt = conn.query_row("PRAGMA journal_mode = WAL;", [], |row| {
        row.get::<_, String>(0)
    });

    if wal_attempt.is_ok() {
        for pragma in [
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 10000;",
            "PRAGMA temp_store = MEMORY;",
            // 64 MiB: on the 533 MB store the history and scan-open paths touch
            // a broad page set; a 32 MiB cache thrashed between the two views.
            "PRAGMA cache_size = -65536;",
            // Cap the WAL after checkpoints. Without it the file only shrinks
            // when SQLite decides to reset it, and a 214 MB WAL was measured on
            // a store whose live data was 30 MB.
            "PRAGMA journal_size_limit = 67108864;",
        ] {
            conn.execute_batch(pragma)
                .with_context(|| format!("apply {pragma}"))?;
        }
        return Ok(());
    }

    // TRUNCATE keeps the rollback journal on disk between transactions, so a
    // crash mid-flush can still be recovered from — the MEMORY fallback lost
    // exactly that (empty main-file journal, EXCLUSIVE lock, torn page).
    let truncate_error = conn.execute_batch("PRAGMA journal_mode = TRUNCATE;").err();
    let truncate_failed_with_ioerr = truncate_error
        .as_ref()
        .is_some_and(|err| err.to_string().contains("SQLITE_IOERR"));
    if truncate_failed_with_ioerr && conn.execute_batch("PRAGMA journal_mode = MEMORY;").is_err() {
        let _ = conn.execute_batch("PRAGMA journal_mode = DELETE;");
    }

    // The pragma reports the current mode without an error when the switch
    // cannot be made — typically because another process still holds the
    // database at open (a restart race). Silence there is the exact DrvFS
    // pathology this function exists to prevent.
    if path.to_string_lossy().starts_with("/mnt/") {
        if let Ok(mode) = conn.query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0))
        {
            if mode.eq_ignore_ascii_case("wal") {
                eprintln!(
                    "warning: {} is still in WAL mode on a DrvFS path — another process held the database at open; reads will be very slow",
                    path.display()
                );
            }
        }
    }

    // EXCLUSIVE locking avoids file-locking negotiation on restricted mounts.
    let _ = conn.execute_batch("PRAGMA locking_mode = EXCLUSIVE;");

    for pragma in [
        "PRAGMA synchronous = NORMAL;",
        "PRAGMA busy_timeout = 10000;",
        "PRAGMA temp_store = MEMORY;",
        "PRAGMA cache_size = -32000;",
    ] {
        conn.execute_batch(pragma)
            .with_context(|| format!("apply {pragma}"))?;
    }
    Ok(())
}

/// Fold a leftover WAL back into the main file after a restart.
///
/// The documented stop is SIGTERM, so a stopped server is a crashed server and its
/// newest commits live in the WAL. Recovering them is mandatory; this checkpoint
/// just moves them home and truncates the file, so the next open is cheap. It is
/// bounded and best-effort: another process holding the database must not delay a
/// CLI for the full 10 s writer timeout, and a `busy` answer is reported, never
/// forced. The sidecars are never removed.
fn checkpoint_after_open(conn: &Connection, path: &Path) {
    let wal = sidecar(path, "-wal");
    let size = fs::metadata(&wal).map(|meta| meta.len()).unwrap_or(0);
    if size == 0 {
        return;
    }
    let _ = conn.busy_timeout(std::time::Duration::from_millis(250));
    match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(0) => {}
        Ok(_) => eprintln!(
            "store: WAL checkpoint busy; {} MiB still in {} (another process holds the database)",
            size / (1024 * 1024),
            wal.display()
        ),
        Err(error) => eprintln!("store: WAL checkpoint failed: {error}"),
    }
    let _ = conn.busy_timeout(std::time::Duration::from_secs(10));
}

/// Open the read-only pool when the database is in WAL mode.
///
/// A failure is a logged fallback, never fatal: the store keeps working on the
/// single connection.
fn open_reader(writer: &Connection, path: &Path) -> Option<ReadPool> {
    let mode: String = match writer.query_row("PRAGMA journal_mode;", [], |row| row.get(0)) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("store: single connection (journal mode unreadable: {err})");
            return None;
        }
    };
    if !mode.eq_ignore_ascii_case("wal") {
        eprintln!("store: single connection (journal mode {mode:?})");
        return None;
    }

    let mut conns = Vec::with_capacity(4);
    for _ in 0..4 {
        let conn = match Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("store: read-only pool unavailable: {err}");
                return None;
            }
        };
        if let Err(err) = conn.execute_batch("PRAGMA busy_timeout = 10000; PRAGMA query_only = 1;")
        {
            eprintln!("store: read-only pool unavailable: {err}");
            return None;
        }
        conns.push(Mutex::new(conn));
    }

    eprintln!("store: read-only reader pool enabled (4 connections, WAL)");
    Some(ReadPool {
        conns,
        next: AtomicUsize::new(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    #[cfg(unix)]
    #[test]
    fn the_store_and_its_directory_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let path = dir.db_path();
        let _store = Store::open(&path).expect("open");

        let file = fs::metadata(&path).expect("metadata");
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
        let parent = path.parent().expect("parent");
        assert_eq!(
            fs::metadata(parent).expect("dir").permissions().mode() & 0o777,
            0o700
        );
        for suffix in ["-wal", "-shm"] {
            let side = sidecar(&path, suffix);
            if let Ok(meta) = fs::metadata(&side) {
                assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{suffix}");
            }
        }
    }

    #[test]
    fn work_dir_redirects_only_mnt_paths() {
        let work = Path::new("/tmp/work");
        let (open, final_path) = resolve_open_path(
            Path::new("/mnt/d/Project_workspace/JS_SCANNER/data/scans.db"),
            Some(work),
        );
        assert_eq!(open, Path::new("/tmp/work/scans.db"));
        assert_eq!(
            final_path.as_deref(),
            Some(Path::new(
                "/mnt/d/Project_workspace/JS_SCANNER/data/scans.db"
            ))
        );

        let (open, final_path) = resolve_open_path(Path::new("/home/kali/scans.db"), Some(work));
        assert_eq!(open, Path::new("/home/kali/scans.db"));
        assert!(final_path.is_none());

        let (open, final_path) = resolve_open_path(Path::new("/mnt/d/x/scans.db"), None);
        assert_eq!(open, Path::new("/mnt/d/x/scans.db"));
        assert!(final_path.is_none());
    }

    #[test]
    fn opens_wal_and_starts_the_reader_pool() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");

        let mode: String = store
            .db()
            .query_row("PRAGMA journal_mode;", [], |row| row.get(0))
            .expect("journal mode");
        assert_eq!(mode.to_lowercase(), "wal");
        assert!(
            store.has_reader_pool(),
            "a WAL store must serve heavy reads from the read-only pool"
        );
    }

    #[test]
    fn the_wal_has_a_size_limit() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let limit: i64 = store
            .db()
            .query_row("PRAGMA journal_size_limit;", [], |row| row.get(0))
            .expect("journal size limit");
        assert_eq!(limit, 64 * 1024 * 1024);
    }

    #[test]
    fn read_db_answers_from_the_reader_when_available() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json) VALUES ('s1','example.com','done','2026-01-01T00:00:00Z','{}')",
                [],
            )
            .expect("insert");

        // Through the read handle, with no transaction: a reader that did not
        // see the commit would answer 0 here.
        let count: i64 = store
            .read_db()
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1);
    }

    #[test]
    fn reopening_a_store_with_a_leftover_wal_finds_the_latest_commit() {
        let dir = TestDir::new();
        let source = dir.path().join("source.db");
        let dest = dir.path().join("dest.db");

        // The writer stays open while the snapshot is taken, so the newest commit lives
        // in the WAL and not in the main file — exactly the state a SIGTERM stop leaves,
        // because the documented graceful path only listens for SIGINT.
        let store = Store::open(&source).expect("open");
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json)
                 VALUES ('s1','example.com','done','2026-01-01T00:00:00Z','{}')",
                [],
            )
            .expect("insert");

        for suffix in ["", "-wal", "-shm"] {
            let from = sidecar(&source, suffix);
            let to = sidecar(&dest, suffix);
            fs::copy(&from, &to).unwrap_or_else(|error| panic!("copy {}: {error}", from.display()));
        }

        let recovered = Store::open(&dest).expect("reopen");
        let count: i64 = recovered
            .read_db()
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 1, "recovery is the point, not an inconvenience");
        let wal_len = fs::metadata(sidecar(&dest, "-wal"))
            .map(|meta| meta.len())
            .unwrap_or(0);
        assert_eq!(
            wal_len, 0,
            "a clean open folds the recovered WAL back and truncates it"
        );
    }

    #[test]
    fn evacuate_is_a_no_op_without_redirection() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        assert!(store.final_path().is_none());
        store.evacuate().expect("evacuate");
    }

    #[test]
    fn clones_share_one_writer() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let clone = store.clone();
        store
            .db()
            .execute(
                "INSERT INTO scans (id, domain, status, created_at, options_json) VALUES ('s1','example.com','queued','2026-01-01T00:00:00Z','{}')",
                [],
            )
            .expect("insert");
        let count: i64 = clone
            .read_db()
            .query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))
            .expect("count");
        assert_eq!(
            count, 1,
            "a clone is the same store, not a second connection"
        );
    }
}
