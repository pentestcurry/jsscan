package platform

import (
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the SQLite persistence layer for scans.
type Store struct {
	db   *sql.DB
	path string
	// reader is a WAL-only read-only handle used by the heavy read paths. It is
	// nil whenever the journal mode is not WAL (the TRUNCATE fallback sets
	// locking_mode=EXCLUSIVE, where a second connection cannot read); readDB()
	// then falls back to the writer handle. Writes and migrations never use it.
	reader *sql.DB
	// finalPath is the originally requested location when the database has been
	// redirected to a native-filesystem work dir (JSSCAN_WORK_DIR on DrvFS mounts).
	// Empty means the database lives exactly where it was opened.
	finalPath string
}

// BatchWriter buffers records and flushes them in a single transaction
// either when the buffer reaches batchSize or when flushInterval elapses.
type BatchWriter struct {
	mu            sync.Mutex
	store         *Store
	scanID        string
	batchSize     int
	flushInterval time.Duration
	urls          []URLRow
	routes        []URLRow
	params        []ParamRow
	secrets       []SecretRow
	findings      []FindingRow
	stopCh        chan struct{}
	flushTimer    *time.Timer
	closed        bool
}

// OpenStore opens a SQLite database with WSL-safe pragmas.
//
// When JSSCAN_WORK_DIR is set and the requested path is a DrvFS (/mnt/...) location,
// the database is instead opened inside the work dir — native ext4, full WAL, no
// journal/locking compromise — and Store.Evacuate copies it atomically back to the
// requested path at scan completions and graceful shutdown.
func OpenStore(path string) (*Store, error) {
	openPath := path
	workDir := strings.TrimSpace(os.Getenv("JSSCAN_WORK_DIR"))
	redirected := workDir != "" && strings.HasPrefix(path, "/mnt/")
	if redirected {
		home := strings.TrimSpace(filepath.Base(path))
		openPath = filepath.Join(workDir, home)
	}
	if err := os.MkdirAll(filepath.Dir(openPath), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", openPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite + simple writer model
	s := &Store{db: db, path: openPath}
	if redirected {
		s.finalPath = path
	}
	if err := s.applyPragmas(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Migrations write, so the sidecars exist by now. Owner-only is the
	// default; DrvFS ignores it, and there the Windows ACL is the boundary.
	s.hardenModes()
	s.openReader()
	return s, nil
}

// hardenModes makes the store and its WAL sidecars owner-only where the
// filesystem honours modes. Best-effort: a failure must not stop the server.
func (s *Store) hardenModes() {
	for _, path := range []string{s.path, s.path + "-wal", s.path + "-shm"} {
		_ = os.Chmod(path, 0o600)
	}
}

// readDB returns the handle the heavy read paths use: the WAL read-only pool
// when it is available, otherwise the single writer handle.
func (s *Store) readDB() *sql.DB {
	if s.reader != nil {
		return s.reader
	}
	return s.db
}

// openReader opens a bounded read-only pool when the database is in WAL mode.
// WAL lets readers run beside the one writer; the TRUNCATE fallback sets
// locking_mode=EXCLUSIVE, where a second handle cannot open, so it stays nil
// there. A failure is a logged fallback, never fatal: the store keeps working
// on the single connection.
func (s *Store) openReader() {
	var mode string
	if err := s.db.QueryRow("PRAGMA journal_mode;").Scan(&mode); err != nil || !strings.EqualFold(mode, "wal") {
		log.Printf("store: single connection (journal mode %q)", mode)
		return
	}
	dsn := "file:" + filepath.ToSlash(s.path) +
		"?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"
	rdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		log.Printf("store: read-only pool unavailable: %v", err)
		return
	}
	rdb.SetMaxOpenConns(4)
	rdb.SetMaxIdleConns(4)
	if err := rdb.Ping(); err != nil {
		log.Printf("store: read-only pool unavailable: %v", err)
		_ = rdb.Close()
		return
	}
	s.reader = rdb
	log.Printf("store: read-only reader pool enabled (4 connections, WAL)")
}

// applyPragmas configures SQLite with settings that work reliably on both
// native ext4 and WSL /mnt/d/ (DrvFS) mounts. WAL is attempted on every mount
// and is what the store normally runs (the live store has been on WAL on DrvFS
// all along via relative --data paths; the old SQLITE_IOERR_SHMOPEN objection
// no longer reproduces — 2026-10-19 probe recovered a crash-left WAL on /mnt/).
// journal_mode failure is never fatal: SQLite keeps its current mode and the
// DB stays usable, with TRUNCATE as the fallback. Sidecar files are never
// deleted here — a leftover WAL is committed data for SQLite to recover.
// DB returns the underlying handle. Its intended consumers are offline tools
// (cmd/triage) that run against a *copy* of the store — not the runner's
// summary paths (gap 19: heavy reads on the live handle must not grow).
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) applyPragmas() error {
	// Never remove a leftover -wal/-shm here. The documented stop path is
	// SIGTERM (the serve graceful path listens for SIGINT only), which cannot
	// checkpoint, so a WAL on disk is the normal post-stop state — and it holds
	// committed transactions. A blind remove silently discarded them (found
	// 2026-10-19: a VDP record written seconds before a SIGTERM stop was gone
	// at the next start). Let SQLite recover the WAL; if the mount truly cannot
	// replay it, the WAL attempt below fails and the TRUNCATE fallback reports
	// the state instead of destroying it.
	isDrvFS := strings.HasPrefix(s.path, "/mnt/")
	// Try WAL mode first — native ext4 and, in practice, WSL2 DrvFS too
	// (crash-left WALs recover there as well; probe 2026-10-19).
	if _, err := s.db.Exec("PRAGMA journal_mode = WAL;"); err == nil {
		// WAL succeeded; apply remaining pragmas and return.
		for _, p := range []struct {
			pragma string
			fatal  bool
		}{
			{"PRAGMA synchronous = NORMAL;", true},
			{"PRAGMA busy_timeout = 10000;", true},
			{"PRAGMA temp_store = MEMORY;", true},
			// 64 MiB: on the 533 MB store the history and scan-open paths touch
			// a broad page set; a 32 MiB cache thrashed between the two views
			// and paid a repeat cold read. 64 MiB keeps both warm after the
			// first hit. Measured 2026-10-23 (changelog §3.66).
			{"PRAGMA cache_size = -65536;", true}, // 64MB cache
		} {
			if _, err := s.db.Exec(p.pragma); err != nil && p.fatal {
				return fmt.Errorf("failed to apply %s: %w", p.pragma, err)
			}
		}
		return nil
	}

	// Fall back: TRUNCATE journal mode keeps the rollback journal on disk between
	// transactions, so a crash mid-BatchWriter-flush can still be recovered from —
	// the previous MEMORY fallback lost exactly that (empty main-file journal,
	// EXCLUSIVE lock, torn page = unrecoverable corruption). TRUNCATE has no mmap
	// or shared-memory sidecar requirement, so it works where WAL cannot.
	_, errJ := s.db.Exec("PRAGMA journal_mode = TRUNCATE;")
	if errJ != nil && strings.Contains(errJ.Error(), "SQLITE_IOERR") {
		// TRUNCATE itself unusable here (deeply restricted mount). MEMORY at least
		// keeps the DB usable; corruption risk returns but is the mount's fault.
		if _, err := s.db.Exec("PRAGMA journal_mode = MEMORY;"); err != nil {
			// Last resort: try DELETE. Never fatal.
			_, _ = s.db.Exec("PRAGMA journal_mode = DELETE;")
		}
	}
	// The pragma reports the *current* mode without an error when the switch cannot
	// be made — typically because another process still holds the database at open
	// (a restart race). Silence there is the exact DrvFS pathology this function
	// exists to prevent: say so rather than run slowly forever in WAL.
	if isDrvFS {
		var mode string
		if err := s.db.QueryRow("PRAGMA journal_mode;").Scan(&mode); err == nil &&
			strings.EqualFold(mode, "wal") {
			log.Printf("warning: %s is still in WAL mode on a DrvFS path — another process held the database at open; reads will be very slow", s.path)
		}
	}

	// EXCLUSIVE locking avoids file-locking negotiation on restricted mounts.
	_, _ = s.db.Exec("PRAGMA locking_mode = EXCLUSIVE;")

	for _, p := range []struct {
		pragma string
		fatal  bool
	}{
		{"PRAGMA synchronous = NORMAL;", true},
		{"PRAGMA busy_timeout = 10000;", true},
		{"PRAGMA temp_store = MEMORY;", true},
		{"PRAGMA cache_size = -32000;", true}, // 32MB cache
	} {
		if _, err := s.db.Exec(p.pragma); err != nil && p.fatal {
			return fmt.Errorf("failed to apply %s: %w", p.pragma, err)
		}
	}
	return nil
}

func (s *Store) Close() error {
	if s.reader != nil {
		// Deliberately not nil-ing the field: readDB may be running on another
		// goroutine (a runner finishing a scan while a test tears down), and a
		// field write here is a data race the detector reports. A closed *sql.DB
		// answers with "database is closed", which is the honest outcome; the
		// handle is only ever assigned during OpenStore, before the store is
		// shared.
		_ = s.reader.Close()
	}
	return s.db.Close()
}

// Evacuate copies the redirected working database back to its originally requested
// location atomically (temp file + rename). It is a no-op when the database was not
// redirected. WAL is checkpointed first so the copied file is self-contained.
// Callers invoke it at scan completions and graceful shutdown; mid-write copying is
// prevented only by the caller choosing quiet moments, so treat the copy-back as
// best-effort durability, not a transactional guarantee.
func (s *Store) Evacuate() error {
	if s.finalPath == "" {
		return nil
	}
	_, _ = s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	dir := filepath.Dir(s.finalPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Remove(s.finalPath + "-wal"); err != nil && !os.IsNotExist(err) {
		return err
	}
	tmp := s.finalPath + ".evac-tmp"
	src, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	dstErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(tmp)
		return copyErr
	}
	if dstErr != nil {
		_ = os.Remove(tmp)
		return dstErr
	}
	if err := os.Rename(tmp, s.finalPath); err != nil {
		return err
	}
	_ = os.Chmod(s.finalPath, 0o600)
	return nil
}

// NewBatchWriter creates a new batched writer for the given scan.
func (s *Store) NewBatchWriter(scanID string, batchSize int, flushInterval time.Duration) *BatchWriter {
	if batchSize <= 0 {
		batchSize = 100
	}
	if flushInterval <= 0 {
		flushInterval = 500 * time.Millisecond
	}
	bw := &BatchWriter{
		store:         s,
		scanID:        scanID,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		urls:          make([]URLRow, 0, batchSize),
		routes:        make([]URLRow, 0, batchSize),
		params:        make([]ParamRow, 0, batchSize),
		secrets:       make([]SecretRow, 0, batchSize),
		findings:      make([]FindingRow, 0, batchSize),
		stopCh:        make(chan struct{}),
	}
	bw.flushTimer = time.AfterFunc(flushInterval, bw.autoFlush)
	return bw
}

func (bw *BatchWriter) autoFlush() {
	bw.mu.Lock()
	if bw.closed {
		bw.mu.Unlock()
		return
	}
	// Check if there's anything to flush
	hasData := len(bw.urls) > 0 || len(bw.routes) > 0 || len(bw.params) > 0 || len(bw.secrets) > 0 || len(bw.findings) > 0
	bw.mu.Unlock()
	if hasData {
		// A flush failure leaves the rows buffered for the next tick, but it
		// must say so — `_ =` here is how a broken secret insert hid for days.
		if err := bw.Flush(); err != nil {
			log.Printf("batch %s: flush failed (rows stay buffered for the next tick): %v", bw.scanID, err)
		}
	}
	// Reschedule
	bw.mu.Lock()
	if !bw.closed {
		bw.flushTimer = time.AfterFunc(bw.flushInterval, bw.autoFlush)
	}
	bw.mu.Unlock()
}

// AddURL adds a URL record to the buffer.
func (bw *BatchWriter) AddURL(u URLRow) error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed {
		return nil // silently drop if closed
	}
	if u.Kind == "route" {
		bw.routes = append(bw.routes, u)
	} else {
		bw.urls = append(bw.urls, u)
	}
	if len(bw.urls)+len(bw.routes) >= bw.batchSize {
		return bw.flushLocked()
	}
	return nil
}

// AddParam adds a parameter record to the buffer.
func (bw *BatchWriter) AddParam(p ParamRow) error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed {
		return nil
	}
	bw.params = append(bw.params, p)
	if len(bw.params) >= bw.batchSize {
		return bw.flushLocked()
	}
	return nil
}

// AddSecret adds a secret record to the buffer.
func (bw *BatchWriter) AddSecret(s SecretRow) error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed {
		return nil
	}
	bw.secrets = append(bw.secrets, s)
	if len(bw.secrets) >= bw.batchSize {
		return bw.flushLocked()
	}
	return nil
}

// AddFinding adds a signals finding to the buffer.
func (bw *BatchWriter) AddFinding(f FindingRow) error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed {
		return nil
	}
	bw.findings = append(bw.findings, f)
	if len(bw.findings) >= bw.batchSize {
		return bw.flushLocked()
	}
	return nil
}

// flushLocked flushes all buffers. Must be called with bw.mu held. A failed
// insert keeps that kind's rows buffered for the next flush — clearing the
// slice before the error was known is exactly how one failing insert used to
// destroy every row in the batch without a word (the crawl's secret writes
// failed at prepare time for days before anyone could see a zero turn up).
//
// §3.109: the kinds share ONE transaction. Every Begin/Commit on the /mnt/d
// store pays a 9p-grade WAL lock round-trip, and five per flush serialised the
// crawl's persistence behind the writer. If the shared transaction fails, the
// per-kind Locked fallbacks retry each kind alone — a failing kind keeps its
// rows buffered (the §3.67 semantics, unchanged), and the kinds that succeed
// alone are cleared instead of being held hostage by a sibling.
func (bw *BatchWriter) flushLocked() error {
	if bw.closed {
		return nil
	}
	if len(bw.urls) == 0 && len(bw.routes) == 0 && len(bw.params) == 0 && len(bw.secrets) == 0 && len(bw.findings) == 0 {
		return nil
	}
	tx, err := bw.store.db.Begin()
	if err == nil {
		err = bw.flushTx(tx)
		if err == nil {
			err = tx.Commit()
		}
		if err == nil {
			bw.urls = bw.urls[:0]
			bw.routes = bw.routes[:0]
			bw.params = bw.params[:0]
			bw.secrets = bw.secrets[:0]
			bw.findings = bw.findings[:0]
			return nil
		}
		_ = tx.Rollback()
	}
	// The shared transaction did not commit. Retry kind by kind: each fallback
	// is the old one-transaction-per-kind path, so a kind-specific failure
	// (prepare-time breakage, a constraint one table rejects) surfaces on its
	// own rows and clears only what actually persisted.
	var firstErr error
	if err != nil {
		firstErr = err
		log.Printf("batch %s: shared flush failed (%v); retrying per kind", bw.scanID, err)
	}
	if len(bw.urls) > 0 {
		if ferr := bw.store.insertURLsLocked(bw.scanID, bw.urls); ferr != nil {
			if firstErr == nil {
				firstErr = ferr
			}
		} else {
			bw.urls = bw.urls[:0]
		}
	}
	if len(bw.routes) > 0 {
		if ferr := bw.store.insertRoutesLocked(bw.scanID, bw.routes); ferr != nil {
			if firstErr == nil {
				firstErr = ferr
			}
		} else {
			bw.routes = bw.routes[:0]
		}
	}
	if len(bw.params) > 0 {
		if ferr := bw.store.insertParamsLocked(bw.scanID, bw.params); ferr != nil {
			if firstErr == nil {
				firstErr = ferr
			}
		} else {
			bw.params = bw.params[:0]
		}
	}
	if len(bw.secrets) > 0 {
		if ferr := bw.store.insertSecretsLocked(bw.scanID, bw.secrets); ferr != nil {
			if firstErr == nil {
				firstErr = ferr
			}
		} else {
			bw.secrets = bw.secrets[:0]
		}
	}
	if len(bw.findings) > 0 {
		if ferr := bw.store.insertFindingsLocked(bw.scanID, bw.findings); ferr != nil {
			if firstErr == nil {
				firstErr = ferr
			}
		} else {
			bw.findings = bw.findings[:0]
		}
	}
	return firstErr
}

// flushTx writes every buffered kind inside the caller's transaction.
func (bw *BatchWriter) flushTx(tx *sql.Tx) error {
	if len(bw.urls) > 0 {
		if err := bw.store.insertURLsTx(tx, bw.scanID, bw.urls); err != nil {
			return err
		}
	}
	if len(bw.routes) > 0 {
		if err := bw.store.insertRoutesTx(tx, bw.scanID, bw.routes); err != nil {
			return err
		}
	}
	if len(bw.params) > 0 {
		if err := bw.store.insertParamsTx(tx, bw.scanID, bw.params); err != nil {
			return err
		}
	}
	if len(bw.secrets) > 0 {
		if err := bw.store.insertSecretsTx(tx, bw.scanID, bw.secrets); err != nil {
			return err
		}
	}
	if len(bw.findings) > 0 {
		if err := bw.store.insertFindingsTx(tx, bw.scanID, bw.findings); err != nil {
			return err
		}
	}
	return nil
}

// Flush forces a flush of all buffered records.
func (bw *BatchWriter) Flush() error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	return bw.flushLocked()
}

// Close flushes remaining records and stops the auto-flush timer. The flush
// must happen BEFORE the writer is closed: flushLocked refuses to run once
// closed, so the closed-before-flush ordering silently dropped every row
// still buffered at teardown. On error the rows are lost — but the error is
// named to the caller rather than dropped.
func (bw *BatchWriter) Close() error {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.closed {
		return nil
	}
	err := bw.flushLocked()
	bw.closed = true
	if bw.flushTimer != nil {
		bw.flushTimer.Stop()
	}
	return err
}

// Internal batch insert methods (called with lock held by BatchWriter)
func (s *Store) insertURLsLocked(id string, urls []URLRow) error {
	if len(urls) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertURLsTx(tx, id, urls); err != nil {
		return err
	}
	return tx.Commit()
}

// insertURLsTx is the transaction-sharing body: the batch writer commits all
// five kinds in ONE transaction (§3.109), because every Begin/Commit on the
// /mnt/d store pays a 9p-grade WAL lock round-trip and five per flush owned
// the single writer. The Locked wrappers keep the old one-transaction-per-kind
// shape for callers outside a flush.
func (s *Store) insertURLsTx(tx *sql.Tx, id string, urls []URLRow) error {
	stmt, err := tx.Prepare(`INSERT INTO scan_urls
  (scan_id,host,url,status_code,content_type,title,kind,source,discovered_from,found_in,method,candidate_type,unverified,body_hash,parent_url,ws_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,url,kind) DO NOTHING`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, u := range urls {
		discoveredFrom, foundIn := splitSourceOf(u)
		if _, err := stmt.Exec(id, u.Host, u.URL, u.StatusCode, u.ContentType, u.Title, u.Kind, u.Source, discoveredFrom, foundIn, u.Method, u.CandidateType, u.Unverified, u.BodyHash, u.ParentURL, u.WSStatus); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) insertRoutesLocked(id string, routes []URLRow) error {
	if len(routes) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertRoutesTx(tx, id, routes); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertRoutesTx(tx *sql.Tx, id string, routes []URLRow) error {
	stmt, err := tx.Prepare(`INSERT INTO scan_urls
  (scan_id,host,url,status_code,content_type,title,kind,source,discovered_from,found_in,method,candidate_type,unverified,body_hash,parent_url,ws_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,url,kind) DO NOTHING`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, u := range routes {
		discoveredFrom, foundIn := splitSourceOf(u)
		if _, err := stmt.Exec(id, u.Host, u.URL, u.StatusCode, u.ContentType, u.Title, u.Kind, u.Source, discoveredFrom, foundIn, u.Method, u.CandidateType, u.Unverified, u.BodyHash, u.ParentURL, u.WSStatus); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) insertParamsLocked(id string, params []ParamRow) error {
	if len(params) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertParamsTx(tx, id, params); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertParamsTx(tx *sql.Tx, id string, params []ParamRow) error {
	stmt, err := tx.Prepare(`INSERT INTO scan_params
  (scan_id,host,param_name,source_url,param_type,http_method,endpoint,body_shape,content_type,bound,value_kind,occurrences)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,host,param_name,source_url,endpoint) DO UPDATE SET
    occurrences = CASE WHEN excluded.occurrences > occurrences THEN excluded.occurrences ELSE occurrences END,
    bound = excluded.bound,
    value_kind = excluded.value_kind`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, p := range params {
		if _, err := stmt.Exec(id, p.Host, p.ParamName, p.SourceURL, p.ParamType, p.HTTPMethod, p.Endpoint, p.BodyShape, p.ContentType, boolInt(p.Bound), p.ValueKind, occurrenceCount(p.Occurrences)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) insertSecretsLocked(id string, secrets []SecretRow) error {
	if len(secrets) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.insertSecretsTx(tx, id, secrets); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) insertSecretsTx(tx *sql.Tx, id string, secrets []SecretRow) error {
	stmt, err := tx.Prepare(`INSERT INTO scan_secrets
  (scan_id, type, value, context, source_url, line_number, severity, description, entropy, confidence, note,
   ast_sink_type, enclosing_symbol_path, webpack_module_id, token_meta_json, policy_status)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(scan_id, type, value) DO UPDATE SET occurrences = scan_secrets.occurrences + 1`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	upd, err := tx.Prepare(domainCountRefresh)
	if err != nil {
		return err
	}
	defer func() { _ = upd.Close() }()
	for _, sec := range secrets {
		sink, sym, mod, meta, pol := secretDefaults(sec)
		if _, err := stmt.Exec(id, sec.Type, sec.Value, sec.Context, sec.SourceURL, sec.LineNumber, sec.Severity, sec.Description, sec.Entropy, sec.Confidence, sec.Note, sink, sym, mod, meta, pol); err != nil {
			return err
		}
		if err := refreshDomainCount(tx, upd, sec); err != nil {
			return err
		}
	}
	return nil
}
