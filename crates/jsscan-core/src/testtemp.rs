//! Scratch directories for tests.
//!
//! Port of `internal/testtemp`, which exists because removing a directory that
//! a just-written database was open in fails intermittently on Windows: the
//! handle can outlive the close by a moment (indexer, antivirus, an SQLite
//! sidecar). `t.TempDir()`'s cleanup calls `RemoveAll` once and reports the
//! failure as a test failure, which makes an unrelated test look flaky.
//!
//! So: retry the removal, and if it still will not go away, report it on
//! stderr rather than panicking — a drop that panics during unwinding aborts
//! the process and hides the actual test failure.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ATTEMPTS: u32 = 20;
const RETRY_DELAY: Duration = Duration::from_millis(25);

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// A temporary directory that is removed on drop, with retries.
pub struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub fn new() -> Self {
        Self::with_prefix("jsscan-test-")
    }

    #[allow(clippy::expect_used)]
    pub fn with_prefix(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}{}-{nanos}-{id}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create `dir/parts...` and return it.
    #[allow(clippy::expect_used)]
    pub fn sub(&self, parts: &[&str]) -> PathBuf {
        let mut path = self.path.clone();
        for part in parts {
            path.push(part);
        }
        std::fs::create_dir_all(&path).expect("create test subdir");
        path
    }

    /// The conventional scratch database path inside this directory.
    pub fn db_path(&self) -> PathBuf {
        self.path.join("scans.db")
    }
}

impl Default for TestDir {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        remove(&self.path);
    }
}

/// Remove a directory, retrying while a handle may still be open.
pub fn remove(dir: &Path) {
    for attempt in 0..ATTEMPTS {
        match std::fs::remove_dir_all(dir) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt + 1 < ATTEMPTS => std::thread::sleep(RETRY_DELAY),
            Err(err) => {
                eprintln!("testtemp: could not remove {}: {err}", dir.display());
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_removes_on_drop() {
        let dir = TestDir::new();
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        drop(dir);
        assert!(!path.exists(), "drop must remove the directory");
    }

    #[test]
    fn names_do_not_collide() {
        let a = TestDir::new();
        let b = TestDir::new();
        assert_ne!(a.path(), b.path());
    }

    #[test]
    fn sub_creates_missing_parents() {
        let dir = TestDir::new();
        let nested = dir.sub(&["store", "backups", "2026"]);
        assert!(nested.is_dir());
        assert!(nested.parent().is_some_and(Path::is_dir));
    }

    #[test]
    fn remove_tolerates_a_missing_directory() {
        let dir = TestDir::new();
        let path = dir.path().to_path_buf();
        remove(&path);
        assert!(!path.exists());
        // Second call must not panic or hang: NotFound is success.
        remove(&path);
    }

    #[test]
    fn db_path_sits_inside_the_directory() {
        let dir = TestDir::new();
        assert_eq!(dir.db_path().parent(), Some(dir.path()));
        assert_eq!(
            dir.db_path().file_name().and_then(|name| name.to_str()),
            Some("scans.db")
        );
    }
}
