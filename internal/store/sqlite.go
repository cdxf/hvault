package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	google_sub TEXT UNIQUE NOT NULL,
	email TEXT UNIQUE NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	avatar_url TEXT NOT NULL DEFAULT '',
	membership_tier TEXT NOT NULL DEFAULT 'free',
	membership_status TEXT NOT NULL DEFAULT 'active',
	membership_expires_at TEXT NOT NULL DEFAULT '',
	creem_customer_id TEXT NOT NULL DEFAULT '',
	creem_subscription_id TEXT NOT NULL DEFAULT '',
	extra_storage_bytes INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_webhooks (
	event_id TEXT PRIMARY KEY,
	processed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id TEXT NOT NULL,
	token_hash TEXT UNIQUE NOT NULL,
	label TEXT NOT NULL DEFAULT 'cli',
	created_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL DEFAULT '',
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS auth_sessions (
	id TEXT PRIMARY KEY,
	poll_secret TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	user_id TEXT NOT NULL DEFAULT '',
	issued_token TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_id TEXT NOT NULL,
	name TEXT NOT NULL,
	latest_version INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'paused',
	last_agent TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL,
	UNIQUE(owner_id, name)
);

CREATE TABLE IF NOT EXISTS snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	project_id INTEGER NOT NULL,
	version INTEGER NOT NULL,
	markdown_body TEXT NOT NULL,
	last_agent TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	UNIQUE(project_id, version),
	FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS project_files (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	project_id INTEGER NOT NULL,
	path TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT 'scratch',
	content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
	size_bytes INTEGER NOT NULL DEFAULT 0,
	sha256 TEXT NOT NULL DEFAULT '',
	storage_key TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(project_id, path),
	FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS external_user_links (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	hvault_user_id TEXT NOT NULL,
	partner TEXT NOT NULL,
	external_user_id TEXT NOT NULL,
	external_email TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(partner, external_user_id),
	UNIQUE(partner, hvault_user_id),
	FOREIGN KEY(hvault_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS external_pay_sessions (
	token TEXT PRIMARY KEY,
	partner TEXT NOT NULL,
	external_user_id TEXT NOT NULL,
	external_email TEXT NOT NULL DEFAULT '',
	external_name TEXT NOT NULL DEFAULT '',
	plan_key TEXT NOT NULL DEFAULT '',
	return_url TEXT NOT NULL DEFAULT '',
	sandbox INTEGER NOT NULL DEFAULT 0,
	hvault_user_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS partner_sync_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	event_id TEXT UNIQUE NOT NULL,
	partner TEXT NOT NULL,
	hvault_user_id TEXT NOT NULL,
	external_user_id TEXT NOT NULL,
	action TEXT NOT NULL,
	plan_key TEXT NOT NULL DEFAULT '',
	days INTEGER NOT NULL DEFAULT 0,
	polar_order_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	next_retry_at TEXT NOT NULL,
	delivered_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS partner_visitor_ips (
	ip TEXT PRIMARY KEY,
	partner TEXT NOT NULL,
	tier TEXT NOT NULL DEFAULT 'normal',
	external_user_id TEXT NOT NULL DEFAULT '',
	premium_until TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_owner_updated ON projects(owner_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_project_version ON snapshots(project_id, version);
CREATE INDEX IF NOT EXISTS idx_project_files_project ON project_files(project_id, path);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_external_links_hvault_user ON external_user_links(hvault_user_id);
CREATE INDEX IF NOT EXISTS idx_partner_sync_due ON partner_sync_events(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_partner_visitor_ips_user ON partner_visitor_ips(partner, external_user_id);
CREATE INDEX IF NOT EXISTS idx_partner_visitor_ips_expires ON partner_visitor_ips(expires_at);
`

// SQLiteStore implements Store backed by a pure-Go SQLite database and blob storage.
type SQLiteStore struct {
	db      *sql.DB
	dataDir string
	memMu   sync.RWMutex
	memBlob map[string][]byte
}

// OpenSQLite opens (or creates) a SQLite database at dsn (e.g., "./hvault.db" or ":memory:") and runs migrations.
// For file-backed databases, attached project files are stored in a sibling "hvault_files" directory.
func OpenSQLite(dsn string) (*SQLiteStore, error) {
	dataDir := ""
	if dsn != ":memory:" && !strings.Contains(dsn, "mode=memory") {
		dataDir = filepath.Join(filepath.Dir(dsn), "hvault_files")
	}
	return OpenSQLiteWithDataDir(dsn, dataDir)
}

// OpenSQLiteWithDataDir opens a SQLite database and stores attached file blobs under dataDir.
// If dataDir is empty, blobs are kept in memory (useful for :memory: tests).
func OpenSQLiteWithDataDir(dsn, dataDir string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite handles concurrent writers cleanly when serialized through a single connection.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	if dsn != ":memory:" && !strings.Contains(dsn, "mode=memory") {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;")
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}

	// Backward-compatible additive migrations for existing SQLite files.
	for _, alter := range []string{
		`ALTER TABLE users ADD COLUMN membership_expires_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN creem_customer_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN creem_subscription_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN extra_storage_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE external_pay_sessions ADD COLUMN sandbox INTEGER NOT NULL DEFAULT 0`,
	} {
		_, _ = db.Exec(alter)
	}

	dataDir = strings.TrimSpace(dataDir)
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("create data dir: %w", err)
		}
	}

	st := &SQLiteStore{
		db:      db,
		dataDir: dataDir,
	}
	if dataDir == "" {
		st.memBlob = make(map[string][]byte)
	}
	return st, nil
}

func (s *SQLiteStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func (s *SQLiteStore) CreateProject(ctx context.Context, ownerID, name, initialMarkdown, agent, status string, now time.Time) (Project, Snapshot, error) {
	ts := now.UTC().Format(time.RFC3339Nano)
	if status == "" {
		status = "paused"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Project{}, Snapshot{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO projects (owner_id, name, latest_version, status, last_agent, updated_at)
		 VALUES (?, ?, 0, ?, ?, ?)`,
		ownerID, name, status, agent, ts,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return Project{}, Snapshot{}, ErrProjectExists
		}
		return Project{}, Snapshot{}, fmt.Errorf("insert project: %w", err)
	}
	projectID, err := res.LastInsertId()
	if err != nil {
		return Project{}, Snapshot{}, fmt.Errorf("project last insert id: %w", err)
	}

	snapRes, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots (project_id, version, markdown_body, last_agent, created_at)
		 VALUES (?, 0, ?, ?, ?)`,
		projectID, initialMarkdown, agent, ts,
	)
	if err != nil {
		return Project{}, Snapshot{}, fmt.Errorf("insert initial snapshot: %w", err)
	}
	snapID, err := snapRes.LastInsertId()
	if err != nil {
		return Project{}, Snapshot{}, fmt.Errorf("snapshot last insert id: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Project{}, Snapshot{}, fmt.Errorf("commit tx: %w", err)
	}

	parsedTime, _ := time.Parse(time.RFC3339Nano, ts)
	proj := Project{
		ID:            projectID,
		OwnerID:       ownerID,
		Name:          name,
		LatestVersion: 0,
		Status:        status,
		LastAgent:     agent,
		UpdatedAt:     parsedTime,
	}
	snap := Snapshot{
		ID:           snapID,
		ProjectID:    projectID,
		Version:      0,
		MarkdownBody: initialMarkdown,
		LastAgent:    agent,
		CreatedAt:    parsedTime,
	}
	return proj, snap, nil
}

func (s *SQLiteStore) PushSnapshot(ctx context.Context, ownerID, name, markdown, agent, status string, now time.Time) (Snapshot, error) {
	ts := now.UTC().Format(time.RFC3339Nano)
	if status == "" {
		status = "paused"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Snapshot{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var projectID int64
	var latestVersion int
	var prevAgent string
	err = tx.QueryRowContext(ctx,
		`SELECT id, latest_version, last_agent FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, name,
	).Scan(&projectID, &latestVersion, &prevAgent)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrProjectNotFound
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("lookup project: %w", err)
	}

	if agent == "" {
		agent = prevAgent
	}
	nextVersion := latestVersion + 1

	snapRes, err := tx.ExecContext(ctx,
		`INSERT INTO snapshots (project_id, version, markdown_body, last_agent, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		projectID, nextVersion, markdown, agent, ts,
	)
	if err != nil {
		return Snapshot{}, fmt.Errorf("insert snapshot: %w", err)
	}
	snapID, err := snapRes.LastInsertId()
	if err != nil {
		return Snapshot{}, fmt.Errorf("snapshot last insert id: %w", err)
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE projects SET latest_version = ?, status = ?, last_agent = ?, updated_at = ? WHERE id = ?`,
		nextVersion, status, agent, ts, projectID,
	); err != nil {
		return Snapshot{}, fmt.Errorf("update project: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return Snapshot{}, fmt.Errorf("commit tx: %w", err)
	}

	parsedTime, _ := time.Parse(time.RFC3339Nano, ts)
	return Snapshot{
		ID:           snapID,
		ProjectID:    projectID,
		Version:      nextVersion,
		MarkdownBody: markdown,
		LastAgent:    agent,
		CreatedAt:    parsedTime,
	}, nil
}

func (s *SQLiteStore) GetSnapshot(ctx context.Context, ownerID, name string, version *int) (Snapshot, error) {
	var projectID int64
	var latestVersion int
	err := s.db.QueryRowContext(ctx,
		`SELECT id, latest_version FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, name,
	).Scan(&projectID, &latestVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrProjectNotFound
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("lookup project: %w", err)
	}

	targetVersion := latestVersion
	if version != nil {
		targetVersion = *version
	}

	var snap Snapshot
	var createdAtStr string
	err = s.db.QueryRowContext(ctx,
		`SELECT id, project_id, version, markdown_body, last_agent, created_at
		 FROM snapshots WHERE project_id = ? AND version = ?`,
		projectID, targetVersion,
	).Scan(&snap.ID, &snap.ProjectID, &snap.Version, &snap.MarkdownBody, &snap.LastAgent, &createdAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return Snapshot{}, ErrSnapshotNotFound
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("lookup snapshot: %w", err)
	}
	snap.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAtStr)
	return snap, nil
}

func (s *SQLiteStore) GetProject(ctx context.Context, ownerID, name string) (Project, error) {
	var p Project
	var updatedAtStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, owner_id, name, latest_version, status, last_agent, updated_at
		 FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, name,
	).Scan(&p.ID, &p.OwnerID, &p.Name, &p.LatestVersion, &p.Status, &p.LastAgent, &updatedAtStr)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrProjectNotFound
	}
	if err != nil {
		return Project{}, fmt.Errorf("get project: %w", err)
	}
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAtStr)
	return p, nil
}

func (s *SQLiteStore) ListProjects(ctx context.Context, ownerID string) ([]Project, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, owner_id, name, latest_version, status, last_agent, updated_at
		 FROM projects WHERE owner_id = ?
		 ORDER BY updated_at DESC, name ASC`,
		ownerID,
	)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()

	projects := make([]Project, 0)
	for rows.Next() {
		var p Project
		var updatedAtStr string
		if err := rows.Scan(&p.ID, &p.OwnerID, &p.Name, &p.LatestVersion, &p.Status, &p.LastAgent, &updatedAtStr); err != nil {
			return nil, fmt.Errorf("scan project: %w", err)
		}
		p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAtStr)
		projects = append(projects, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate projects: %w", err)
	}
	return projects, nil
}

func (s *SQLiteStore) CountProjects(ctx context.Context, ownerID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects WHERE owner_id = ?`, ownerID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count projects: %w", err)
	}
	return count, nil
}

func (s *SQLiteStore) writeBlob(key string, data []byte) error {
	if s.dataDir == "" {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.memMu.Lock()
		s.memBlob[key] = cp
		s.memMu.Unlock()
		return nil
	}
	fullPath := filepath.Join(s.dataDir, key)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return fmt.Errorf("mkdir blob dir: %w", err)
	}
	tmpPath := fullPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return fmt.Errorf("write temp blob: %w", err)
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename blob: %w", err)
	}
	return nil
}

func (s *SQLiteStore) readBlob(key string) ([]byte, error) {
	if s.dataDir == "" {
		s.memMu.RLock()
		data, ok := s.memBlob[key]
		s.memMu.RUnlock()
		if !ok {
			return nil, ErrFileNotFound
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		return cp, nil
	}
	data, err := os.ReadFile(filepath.Join(s.dataDir, key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrFileNotFound
	}
	return data, err
}

func (s *SQLiteStore) deleteBlob(key string) {
	if key == "" {
		return
	}
	if s.dataDir == "" {
		s.memMu.Lock()
		delete(s.memBlob, key)
		s.memMu.Unlock()
		return
	}
	_ = os.Remove(filepath.Join(s.dataDir, key))
}

func newStorageKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	h := hex.EncodeToString(b)
	return filepath.Join(h[:2], h[2:]), nil
}

func (s *SQLiteStore) PutProjectFile(ctx context.Context, ownerID, projectName, relPath, category, contentType string, data []byte, now time.Time) (ProjectFile, error) {
	if category != FileCategoryExternal {
		category = FileCategoryScratch
	}
	if strings.TrimSpace(contentType) == "" {
		contentType = "application/octet-stream"
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	sizeBytes := int64(len(data))

	newKey, err := newStorageKey()
	if err != nil {
		return ProjectFile{}, fmt.Errorf("generate storage key: %w", err)
	}
	if err := s.writeBlob(newKey, data); err != nil {
		return ProjectFile{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.deleteBlob(newKey)
		return ProjectFile{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var projectID int64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, projectName,
	).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		s.deleteBlob(newKey)
		return ProjectFile{}, ErrProjectNotFound
	}
	if err != nil {
		s.deleteBlob(newKey)
		return ProjectFile{}, fmt.Errorf("lookup project: %w", err)
	}

	var existingID int64
	var oldKey, createdAtStr string
	err = tx.QueryRowContext(ctx,
		`SELECT id, storage_key, created_at FROM project_files WHERE project_id = ? AND path = ?`,
		projectID, relPath,
	).Scan(&existingID, &oldKey, &createdAtStr)

	var fileID int64
	switch {
	case err == nil:
		fileID = existingID
		if _, err := tx.ExecContext(ctx,
			`UPDATE project_files
			 SET category = ?, content_type = ?, size_bytes = ?, sha256 = ?, storage_key = ?, updated_at = ?
			 WHERE id = ?`,
			category, contentType, sizeBytes, shaHex, newKey, ts, existingID,
		); err != nil {
			s.deleteBlob(newKey)
			return ProjectFile{}, fmt.Errorf("update project file: %w", err)
		}
	case errors.Is(err, sql.ErrNoRows):
		createdAtStr = ts
		res, err := tx.ExecContext(ctx,
			`INSERT INTO project_files (project_id, path, category, content_type, size_bytes, sha256, storage_key, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			projectID, relPath, category, contentType, sizeBytes, shaHex, newKey, ts, ts,
		)
		if err != nil {
			s.deleteBlob(newKey)
			return ProjectFile{}, fmt.Errorf("insert project file: %w", err)
		}
		fileID, _ = res.LastInsertId()
	default:
		s.deleteBlob(newKey)
		return ProjectFile{}, fmt.Errorf("lookup existing file: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `UPDATE projects SET updated_at = ? WHERE id = ?`, ts, projectID); err != nil {
		s.deleteBlob(newKey)
		return ProjectFile{}, fmt.Errorf("touch project updated_at: %w", err)
	}

	if err := tx.Commit(); err != nil {
		s.deleteBlob(newKey)
		return ProjectFile{}, fmt.Errorf("commit tx: %w", err)
	}

	if oldKey != "" && oldKey != newKey {
		s.deleteBlob(oldKey)
	}

	createdAt, _ := time.Parse(time.RFC3339Nano, createdAtStr)
	updatedAt, _ := time.Parse(time.RFC3339Nano, ts)
	return ProjectFile{
		ID:          fileID,
		ProjectID:   projectID,
		Path:        relPath,
		Category:    category,
		ContentType: contentType,
		SizeBytes:   sizeBytes,
		SHA256:      shaHex,
		StorageKey:  newKey,
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
	}, nil
}

func (s *SQLiteStore) GetProjectFileMeta(ctx context.Context, ownerID, projectName, relPath string) (ProjectFile, error) {
	var projectID int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, projectName,
	).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectFile{}, ErrProjectNotFound
	}
	if err != nil {
		return ProjectFile{}, fmt.Errorf("lookup project: %w", err)
	}

	var f ProjectFile
	var createdStr, updatedStr string
	err = s.db.QueryRowContext(ctx,
		`SELECT id, project_id, path, category, content_type, size_bytes, sha256, storage_key, created_at, updated_at
		 FROM project_files WHERE project_id = ? AND path = ?`,
		projectID, relPath,
	).Scan(&f.ID, &f.ProjectID, &f.Path, &f.Category, &f.ContentType, &f.SizeBytes, &f.SHA256, &f.StorageKey, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectFile{}, ErrFileNotFound
	}
	if err != nil {
		return ProjectFile{}, fmt.Errorf("get project file meta: %w", err)
	}
	f.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return f, nil
}

func (s *SQLiteStore) GetProjectFile(ctx context.Context, ownerID, projectName, relPath string) (ProjectFile, []byte, error) {
	f, err := s.GetProjectFileMeta(ctx, ownerID, projectName, relPath)
	if err != nil {
		return ProjectFile{}, nil, err
	}
	data, err := s.readBlob(f.StorageKey)
	if err != nil {
		return ProjectFile{}, nil, err
	}
	return f, data, nil
}

func (s *SQLiteStore) ListProjectFiles(ctx context.Context, ownerID, projectName string) ([]ProjectFile, error) {
	var projectID int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, projectName,
	).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProjectNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lookup project: %w", err)
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, project_id, path, category, content_type, size_bytes, sha256, storage_key, created_at, updated_at
		 FROM project_files WHERE project_id = ? ORDER BY path ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("list project files: %w", err)
	}
	defer rows.Close()

	files := make([]ProjectFile, 0)
	for rows.Next() {
		var f ProjectFile
		var createdStr, updatedStr string
		if err := rows.Scan(&f.ID, &f.ProjectID, &f.Path, &f.Category, &f.ContentType, &f.SizeBytes, &f.SHA256, &f.StorageKey, &createdStr, &updatedStr); err != nil {
			return nil, fmt.Errorf("scan project file: %w", err)
		}
		f.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		f.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate project files: %w", err)
	}
	return files, nil
}

func (s *SQLiteStore) DeleteProjectFile(ctx context.Context, ownerID, projectName, relPath string) error {
	var projectID int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM projects WHERE owner_id = ? AND name = ?`,
		ownerID, projectName,
	).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrProjectNotFound
	}
	if err != nil {
		return fmt.Errorf("lookup project: %w", err)
	}

	var fileID int64
	var key string
	err = s.db.QueryRowContext(ctx,
		`SELECT id, storage_key FROM project_files WHERE project_id = ? AND path = ?`,
		projectID, relPath,
	).Scan(&fileID, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFileNotFound
	}
	if err != nil {
		return fmt.Errorf("lookup project file: %w", err)
	}

	if _, err := s.db.ExecContext(ctx, `DELETE FROM project_files WHERE id = ?`, fileID); err != nil {
		return fmt.Errorf("delete project file: %w", err)
	}
	s.deleteBlob(key)
	return nil
}

// TotalStorageBytes returns the total bytes stored across all snapshots and attached files for ownerID.
func (s *SQLiteStore) TotalStorageBytes(ctx context.Context, ownerID string) (int64, error) {
	var snapBytes int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(LENGTH(CAST(sn.markdown_body AS BLOB))), 0)
		 FROM snapshots sn
		 JOIN projects p ON p.id = sn.project_id
		 WHERE p.owner_id = ?`,
		ownerID,
	).Scan(&snapBytes)
	if err != nil {
		return 0, fmt.Errorf("sum snapshot bytes: %w", err)
	}

	var fileBytes int64
	err = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(pf.size_bytes), 0)
		 FROM project_files pf
		 JOIN projects p ON p.id = pf.project_id
		 WHERE p.owner_id = ?`,
		ownerID,
	).Scan(&fileBytes)
	if err != nil {
		return 0, fmt.Errorf("sum file bytes: %w", err)
	}

	return snapBytes + fileBytes, nil
}

// PurgeExpiredData deletes projects (along with their snapshots and attached files) that have
// exceeded their retention window:
//   - Free tier: 30 days after last update.
//   - Paid tier: retained while pass is active, plus 30 days after the pass ends.
func (s *SQLiteStore) PurgeExpiredData(ctx context.Context, now time.Time) (PurgeResult, error) {
	nowUTC := now.UTC()

	type candidate struct {
		projectID  int64
		ownerID    string
		updatedAt  time.Time
		tier       string
		expiresAt  *time.Time
		hasAccount bool
	}

	rows, err := s.db.QueryContext(ctx,
		`SELECT p.id, p.owner_id, p.updated_at, COALESCE(u.membership_tier, ''), COALESCE(u.membership_expires_at, ''), CASE WHEN u.id IS NOT NULL THEN 1 ELSE 0 END
		 FROM projects p
		 LEFT JOIN users u ON u.id = p.owner_id`,
	)
	if err != nil {
		return PurgeResult{}, fmt.Errorf("scan projects for retention: %w", err)
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		var updatedStr, expStr string
		var hasAcc int
		if err := rows.Scan(&c.projectID, &c.ownerID, &updatedStr, &c.tier, &expStr, &hasAcc); err != nil {
			rows.Close()
			return PurgeResult{}, fmt.Errorf("scan candidate: %w", err)
		}
		c.updatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		c.expiresAt = parseOptionalTime(expStr)
		c.hasAccount = hasAcc == 1
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return PurgeResult{}, fmt.Errorf("iterate candidates: %w", err)
	}

	var expiredIDs []int64
	for _, c := range candidates {
		// Static workspace token owners (no row in users table) default to free 30-day retention.
		u := User{
			ID:                  c.ownerID,
			MembershipTier:      c.tier,
			MembershipExpiresAt: c.expiresAt,
		}
		deadline := u.RetentionDeadline(c.updatedAt, nowUTC)
		if deadline != nil && nowUTC.After(*deadline) {
			expiredIDs = append(expiredIDs, c.projectID)
		}
	}

	var res PurgeResult
	for _, pid := range expiredIDs {
		var keys []string
		var fileBytes int64
		frows, err := s.db.QueryContext(ctx, `SELECT storage_key, size_bytes FROM project_files WHERE project_id = ?`, pid)
		if err == nil {
			for frows.Next() {
				var k string
				var sz int64
				if err := frows.Scan(&k, &sz); err == nil {
					keys = append(keys, k)
					fileBytes += sz
				}
			}
			frows.Close()
		}

		var snapBytes int64
		_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(LENGTH(CAST(markdown_body AS BLOB))), 0) FROM snapshots WHERE project_id = ?`, pid).Scan(&snapBytes)

		if _, err := s.db.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, pid); err != nil {
			return res, fmt.Errorf("delete expired project %d: %w", pid, err)
		}
		for _, k := range keys {
			s.deleteBlob(k)
		}
		res.DeletedProjects++
		res.DeletedFiles += len(keys)
		res.FreedBytes += fileBytes + snapBytes
	}

	if deletedIPs, err := s.PurgeExpiredPartnerVisitorIPs(ctx, nowUTC); err == nil {
		res.DeletedVisitorIPs = int(deletedIPs)
	}

	return res, nil
}

func (s *SQLiteStore) UpsertGoogleUser(ctx context.Context, userID, googleSub, email, name, avatarURL string, now time.Time) (User, bool, error) {
	ts := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existing User
	var expiresStr, createdStr, updatedStr string
	err = tx.QueryRowContext(ctx,
		`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
		 FROM users WHERE google_sub = ?`,
		googleSub,
	).Scan(&existing.ID, &existing.GoogleSub, &existing.Email, &existing.Name, &existing.AvatarURL,
		&existing.MembershipTier, &existing.MembershipStatus, &expiresStr, &existing.BillingCustomerID, &existing.CreemSubscriptionID, &existing.ExtraStorageBytes, &createdStr, &updatedStr)

	if err == nil {
		// Existing user: update profile fields.
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET email = ?, name = ?, avatar_url = ?, updated_at = ? WHERE id = ?`,
			email, name, avatarURL, ts, existing.ID,
		); err != nil {
			return User{}, false, fmt.Errorf("update user: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return User{}, false, fmt.Errorf("commit tx: %w", err)
		}
		existing.Email = email
		existing.Name = name
		existing.AvatarURL = avatarURL
		existing.MembershipExpiresAt = parseOptionalTime(expiresStr)
		existing.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		existing.UpdatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		return existing, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return User{}, false, fmt.Errorf("lookup user: %w", err)
	}

	// Claim an auto-provisioned temporary account with matching email (google_sub LIKE 'pending:%').
	if strings.TrimSpace(email) != "" {
		err = tx.QueryRowContext(ctx,
			`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
			 FROM users WHERE lower(email) = lower(?) AND google_sub LIKE ?`,
			strings.TrimSpace(email), PendingGoogleSubPrefix+"%",
		).Scan(&existing.ID, &existing.GoogleSub, &existing.Email, &existing.Name, &existing.AvatarURL,
			&existing.MembershipTier, &existing.MembershipStatus, &expiresStr, &existing.BillingCustomerID, &existing.CreemSubscriptionID, &existing.ExtraStorageBytes, &createdStr, &updatedStr)
		if err == nil {
			if _, err := tx.ExecContext(ctx,
				`UPDATE users SET google_sub = ?, email = ?, name = ?, avatar_url = ?, updated_at = ? WHERE id = ?`,
				googleSub, email, name, avatarURL, ts, existing.ID,
			); err != nil {
				return User{}, false, fmt.Errorf("claim pending user: %w", err)
			}
			if err := tx.Commit(); err != nil {
				return User{}, false, fmt.Errorf("commit tx: %w", err)
			}
			existing.GoogleSub = googleSub
			existing.Email = email
			existing.Name = name
			existing.AvatarURL = avatarURL
			existing.MembershipExpiresAt = parseOptionalTime(expiresStr)
			existing.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
			existing.UpdatedAt, _ = time.Parse(time.RFC3339Nano, ts)
			return existing, false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return User{}, false, fmt.Errorf("lookup pending user by email: %w", err)
		}
	}

	// Register new member on the free tier.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (id, google_sub, email, name, avatar_url, membership_tier, membership_status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
		userID, googleSub, email, name, avatarURL, TierFree, ts, ts,
	); err != nil {
		return User{}, false, fmt.Errorf("insert user: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, false, fmt.Errorf("commit tx: %w", err)
	}

	parsedTime, _ := time.Parse(time.RFC3339Nano, ts)
	return User{
		ID:               userID,
		GoogleSub:        googleSub,
		Email:            email,
		Name:             name,
		AvatarURL:        avatarURL,
		MembershipTier:   TierFree,
		MembershipStatus: "active",
		CreatedAt:        parsedTime,
		UpdatedAt:        parsedTime,
	}, true, nil
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, userID string) (User, error) {
	var u User
	var expiresStr, createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
		 FROM users WHERE id = ?`,
		userID,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL,
		&u.MembershipTier, &u.MembershipStatus, &expiresStr, &u.BillingCustomerID, &u.CreemSubscriptionID, &u.ExtraStorageBytes, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user: %w", err)
	}
	u.MembershipExpiresAt = parseOptionalTime(expiresStr)
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return u, nil
}

// ExtendUserPass idempotently extends a user's one-time pass by the given number of days.
// If eventID was already processed, it returns the current expiry with applied=false.
func (s *SQLiteStore) ExtendUserPass(ctx context.Context, eventID, userID string, days int, creemCustomerID string, now time.Time) (time.Time, bool, error) {
	nowUTC := now.UTC()
	ts := nowUTC.Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if eventID != "" {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO processed_webhooks (event_id, processed_at) VALUES (?, ?)`,
			eventID, ts,
		)
		if err != nil {
			return time.Time{}, false, fmt.Errorf("record webhook event: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			// Duplicate webhook delivery: return existing expiry without extending again.
			var existingExp string
			_ = tx.QueryRowContext(ctx, `SELECT membership_expires_at FROM users WHERE id = ?`, userID).Scan(&existingExp)
			if t := parseOptionalTime(existingExp); t != nil {
				return *t, false, nil
			}
			return time.Time{}, false, nil
		}
	}

	var currentExpStr string
	err = tx.QueryRowContext(ctx, `SELECT membership_expires_at FROM users WHERE id = ?`, userID).Scan(&currentExpStr)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, ErrUserNotFound
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("lookup user for pass extension: %w", err)
	}

	base := nowUTC
	if currentExp := parseOptionalTime(currentExpStr); currentExp != nil && currentExp.After(nowUTC) {
		base = currentExp.UTC()
	}
	newExpiry := base.Add(time.Duration(days) * 24 * time.Hour)
	newExpiryStr := newExpiry.Format(time.RFC3339Nano)

	if _, err := tx.ExecContext(ctx,
		`UPDATE users
		 SET membership_tier = ?,
		     membership_status = 'active',
		     membership_expires_at = ?,
		     creem_customer_id = CASE WHEN ? != '' THEN ? ELSE creem_customer_id END,
		     updated_at = ?
		 WHERE id = ?`,
		TierPro, newExpiryStr, creemCustomerID, creemCustomerID, ts, userID,
	); err != nil {
		return time.Time{}, false, fmt.Errorf("update user pass: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return time.Time{}, false, fmt.Errorf("commit tx: %w", err)
	}
	return newExpiry, true, nil
}

func (s *SQLiteStore) RevokeUserPass(ctx context.Context, userID string, now time.Time) error {
	ts := now.UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET membership_tier = ?, membership_status = 'active', membership_expires_at = '', updated_at = ? WHERE id = ?`,
		TierFree, ts, userID,
	)
	if err != nil {
		return fmt.Errorf("revoke user pass: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrUserNotFound
	}
	return nil
}

// AddUserExtraStorage idempotently adds (or subtracts on refund, clamped at 0)
// permanent extra storage bytes for a user from a Vault Pack purchase.
func (s *SQLiteStore) AddUserExtraStorage(ctx context.Context, eventID, userID string, deltaBytes int64, creemCustomerID string, now time.Time) (int64, bool, error) {
	ts := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if eventID != "" {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO processed_webhooks (event_id, processed_at) VALUES (?, ?)`,
			eventID, ts,
		)
		if err != nil {
			return 0, false, fmt.Errorf("record webhook event: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var existing int64
			_ = tx.QueryRowContext(ctx, `SELECT extra_storage_bytes FROM users WHERE id = ?`, userID).Scan(&existing)
			return existing, false, nil
		}
	}

	var current int64
	err = tx.QueryRowContext(ctx, `SELECT extra_storage_bytes FROM users WHERE id = ?`, userID).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, ErrUserNotFound
	}
	if err != nil {
		return 0, false, fmt.Errorf("lookup user extra storage: %w", err)
	}

	next := current + deltaBytes
	if next < 0 {
		next = 0
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE users
		 SET extra_storage_bytes = ?,
		     creem_customer_id = CASE WHEN ? != '' THEN ? ELSE creem_customer_id END,
		     updated_at = ?
		 WHERE id = ?`,
		next, creemCustomerID, creemCustomerID, ts, userID,
	); err != nil {
		return 0, false, fmt.Errorf("update user extra storage: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, false, fmt.Errorf("commit tx: %w", err)
	}
	return next, true, nil
}

func (s *SQLiteStore) CreateAPIToken(ctx context.Context, userID, tokenHash, label string, now time.Time) error {
	if label == "" {
		label = "cli"
	}
	ts := now.UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (user_id, token_hash, label, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, '')`,
		userID, tokenHash, label, ts,
	)
	if err != nil {
		return fmt.Errorf("insert api token: %w", err)
	}
	return nil
}

func (s *SQLiteStore) LookupUserByTokenHash(ctx context.Context, tokenHash string, now time.Time) (User, error) {
	var u User
	var expiresStr, createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT u.id, u.google_sub, u.email, u.name, u.avatar_url, u.membership_tier, u.membership_status, u.membership_expires_at, u.creem_customer_id, u.creem_subscription_id, u.extra_storage_bytes, u.created_at, u.updated_at
		 FROM api_tokens t
		 JOIN users u ON u.id = t.user_id
		 WHERE t.token_hash = ?`,
		tokenHash,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL,
		&u.MembershipTier, &u.MembershipStatus, &expiresStr, &u.BillingCustomerID, &u.CreemSubscriptionID, &u.ExtraStorageBytes, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrTokenNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("lookup token: %w", err)
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?`, now.UTC().Format(time.RFC3339Nano), tokenHash)
	u.MembershipExpiresAt = parseOptionalTime(expiresStr)
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return u, nil
}

func (s *SQLiteStore) CreateAuthSession(ctx context.Context, id, pollSecret string, expiresAt, now time.Time) (AuthSession, error) {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	expStr := expiresAt.UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO auth_sessions (id, poll_secret, status, user_id, issued_token, expires_at, created_at)
		 VALUES (?, ?, 'pending', '', '', ?, ?)`,
		id, pollSecret, expStr, nowStr,
	)
	if err != nil {
		return AuthSession{}, fmt.Errorf("insert auth session: %w", err)
	}
	return AuthSession{
		ID:         id,
		PollSecret: pollSecret,
		Status:     "pending",
		ExpiresAt:  expiresAt.UTC(),
		CreatedAt:  now.UTC(),
	}, nil
}

func (s *SQLiteStore) GetAuthSession(ctx context.Context, id string) (AuthSession, error) {
	var sess AuthSession
	var expStr, createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, poll_secret, status, user_id, issued_token, expires_at, created_at
		 FROM auth_sessions WHERE id = ?`,
		id,
	).Scan(&sess.ID, &sess.PollSecret, &sess.Status, &sess.UserID, &sess.IssuedToken, &expStr, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthSession{}, ErrAuthSessionNotFound
	}
	if err != nil {
		return AuthSession{}, fmt.Errorf("get auth session: %w", err)
	}
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return sess, nil
}

func (s *SQLiteStore) CompleteAuthSession(ctx context.Context, id, userID, issuedToken string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var status, expStr string
	err = tx.QueryRowContext(ctx, `SELECT status, expires_at FROM auth_sessions WHERE id = ?`, id).Scan(&status, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAuthSessionNotFound
	}
	if err != nil {
		return fmt.Errorf("lookup auth session: %w", err)
	}
	exp, _ := time.Parse(time.RFC3339Nano, expStr)
	if now.UTC().After(exp) {
		return ErrAuthSessionExpired
	}
	if status != "pending" {
		return ErrAuthSessionExpired
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_sessions SET status = 'completed', user_id = ?, issued_token = ? WHERE id = ?`,
		userID, issuedToken, id,
	); err != nil {
		return fmt.Errorf("complete auth session: %w", err)
	}
	return tx.Commit()
}

func (s *SQLiteStore) ConsumeAuthSessionToken(ctx context.Context, id, pollSecret string, now time.Time) (AuthSession, User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthSession{}, User{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var sess AuthSession
	var expStr, createdStr string
	err = tx.QueryRowContext(ctx,
		`SELECT id, poll_secret, status, user_id, issued_token, expires_at, created_at
		 FROM auth_sessions WHERE id = ?`,
		id,
	).Scan(&sess.ID, &sess.PollSecret, &sess.Status, &sess.UserID, &sess.IssuedToken, &expStr, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthSession{}, User{}, ErrAuthSessionNotFound
	}
	if err != nil {
		return AuthSession{}, User{}, fmt.Errorf("lookup auth session: %w", err)
	}
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)

	if subtle.ConstantTimeCompare([]byte(pollSecret), []byte(sess.PollSecret)) != 1 {
		return AuthSession{}, User{}, ErrAuthSessionInvalid
	}
	if now.UTC().After(sess.ExpiresAt) {
		return AuthSession{}, User{}, ErrAuthSessionExpired
	}
	if sess.Status == "pending" {
		return sess, User{}, nil
	}
	if sess.Status != "completed" || sess.IssuedToken == "" {
		return AuthSession{}, User{}, ErrAuthSessionExpired
	}

	var u User
	var uCreated, uUpdated string
	err = tx.QueryRowContext(ctx,
		`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, created_at, updated_at
		 FROM users WHERE id = ?`,
		sess.UserID,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL,
		&u.MembershipTier, &u.MembershipStatus, &uCreated, &uUpdated)
	if err != nil {
		return AuthSession{}, User{}, fmt.Errorf("load session user: %w", err)
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, uCreated)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, uUpdated)

	// Clear the issued token immediately so it can only be retrieved once.
	if _, err := tx.ExecContext(ctx,
		`UPDATE auth_sessions SET status = 'consumed', issued_token = '' WHERE id = ?`,
		id,
	); err != nil {
		return AuthSession{}, User{}, fmt.Errorf("consume auth session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AuthSession{}, User{}, fmt.Errorf("commit tx: %w", err)
	}
	return sess, u, nil
}

func isUniqueConstraintErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func parseOptionalTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return &t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t
	}
	return nil
}
