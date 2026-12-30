package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSQLiteStoreLifecycle(t *testing.T) {
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	proj, snap0, err := st.CreateProject(ctx, "alice", "checkout-refactor", "# v0", "agent-a", "paused", t0)
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if proj.LatestVersion != 0 || snap0.Version != 0 || snap0.MarkdownBody != "# v0" {
		t.Fatalf("unexpected initial state: proj=%+v snap=%+v", proj, snap0)
	}

	// Duplicate for same owner fails.
	if _, _, err := st.CreateProject(ctx, "alice", "checkout-refactor", "# dup", "agent-a", "paused", t0); !errors.Is(err, ErrProjectExists) {
		t.Fatalf("expected ErrProjectExists, got %v", err)
	}

	// Same project name for another owner succeeds (workspace isolation).
	if _, _, err := st.CreateProject(ctx, "bob", "checkout-refactor", "# bob v0", "agent-b", "paused", t0); err != nil {
		t.Fatalf("expected other owner to succeed, got %v", err)
	}

	// Push v1 and v2.
	t1 := t0.Add(time.Minute)
	snap1, err := st.PushSnapshot(ctx, "alice", "checkout-refactor", "# v1", "agent-b", "active", t1)
	if err != nil {
		t.Fatalf("PushSnapshot v1: %v", err)
	}
	if snap1.Version != 1 {
		t.Fatalf("expected v1, got v%d", snap1.Version)
	}

	t2 := t1.Add(time.Minute)
	snap2, err := st.PushSnapshot(ctx, "alice", "checkout-refactor", "# v2", "agent-c", "done", t2)
	if err != nil {
		t.Fatalf("PushSnapshot v2: %v", err)
	}
	if snap2.Version != 2 {
		t.Fatalf("expected v2, got v%d", snap2.Version)
	}

	// Get latest returns v2.
	latest, err := st.GetSnapshot(ctx, "alice", "checkout-refactor", nil)
	if err != nil {
		t.Fatalf("GetSnapshot latest: %v", err)
	}
	if latest.Version != 2 || latest.MarkdownBody != "# v2" {
		t.Fatalf("unexpected latest: %+v", latest)
	}

	// Get historical v0 is immutable.
	v0 := 0
	hist, err := st.GetSnapshot(ctx, "alice", "checkout-refactor", &v0)
	if err != nil {
		t.Fatalf("GetSnapshot v0: %v", err)
	}
	if hist.Version != 0 || hist.MarkdownBody != "# v0" {
		t.Fatalf("unexpected v0: %+v", hist)
	}

	// Nonexistent version returns ErrSnapshotNotFound.
	v99 := 99
	if _, err := st.GetSnapshot(ctx, "alice", "checkout-refactor", &v99); !errors.Is(err, ErrSnapshotNotFound) {
		t.Fatalf("expected ErrSnapshotNotFound, got %v", err)
	}

	// List projects only returns alice's projects.
	projects, err := st.ListProjects(ctx, "alice")
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects) != 1 || projects[0].LatestVersion != 2 || projects[0].Status != "done" || projects[0].LastAgent != "agent-c" {
		t.Fatalf("unexpected project list: %+v", projects)
	}
}

func TestSQLiteProjectFilesAndStorage(t *testing.T) {
	dbPath := t.TempDir() + "/test.db"
	dataDir := t.TempDir()
	st, err := OpenSQLiteWithDataDir(dbPath, dataDir)
	if err != nil {
		t.Fatalf("OpenSQLiteWithDataDir: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	if _, _, err := st.CreateProject(ctx, "alice", "demo", "# v0", "agent", "active", t0); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	// Upload a scratch file and an external file.
	scratchData := []byte("scratch notes content")
	f1, err := st.PutProjectFile(ctx, "alice", "demo", "scratch/notes.txt", FileCategoryScratch, "text/plain", scratchData, t0)
	if err != nil {
		t.Fatalf("PutProjectFile scratch: %v", err)
	}
	if f1.Category != FileCategoryScratch || f1.SizeBytes != int64(len(scratchData)) || f1.SHA256 == "" {
		t.Fatalf("unexpected scratch file: %+v", f1)
	}

	extData := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	f2, err := st.PutProjectFile(ctx, "alice", "demo", "external/arch.png", FileCategoryExternal, "image/png", extData, t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("PutProjectFile external: %v", err)
	}
	if f2.Category != FileCategoryExternal || f2.SizeBytes != int64(len(extData)) {
		t.Fatalf("unexpected external file: %+v", f2)
	}

	// Verify total storage includes snapshot + both files.
	wantBytes := int64(len("# v0")) + int64(len(scratchData)) + int64(len(extData))
	gotBytes, err := st.TotalStorageBytes(ctx, "alice")
	if err != nil {
		t.Fatalf("TotalStorageBytes: %v", err)
	}
	if gotBytes != wantBytes {
		t.Fatalf("TotalStorageBytes = %d, want %d", gotBytes, wantBytes)
	}

	// Download and verify bytes.
	gotMeta, gotData, err := st.GetProjectFile(ctx, "alice", "demo", "external/arch.png")
	if err != nil {
		t.Fatalf("GetProjectFile: %v", err)
	}
	if gotMeta.Path != "external/arch.png" || string(gotData) != string(extData) {
		t.Fatalf("unexpected downloaded file: meta=%+v len=%d", gotMeta, len(gotData))
	}

	// Overwrite scratch file and verify storage updates.
	newScratch := []byte("short")
	if _, err := st.PutProjectFile(ctx, "alice", "demo", "scratch/notes.txt", FileCategoryScratch, "text/plain", newScratch, t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("overwrite file: %v", err)
	}
	gotBytes, _ = st.TotalStorageBytes(ctx, "alice")
	if want := int64(len("# v0") + len(newScratch) + len(extData)); gotBytes != want {
		t.Fatalf("TotalStorageBytes after overwrite = %d, want %d", gotBytes, want)
	}

	// List files.
	files, err := st.ListProjectFiles(ctx, "alice", "demo")
	if err != nil {
		t.Fatalf("ListProjectFiles: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(files))
	}

	// Delete external file and verify storage decreases.
	if err := st.DeleteProjectFile(ctx, "alice", "demo", "external/arch.png"); err != nil {
		t.Fatalf("DeleteProjectFile: %v", err)
	}
	if _, _, err := st.GetProjectFile(ctx, "alice", "demo", "external/arch.png"); !errors.Is(err, ErrFileNotFound) {
		t.Fatalf("expected ErrFileNotFound after delete, got %v", err)
	}
	gotBytes, _ = st.TotalStorageBytes(ctx, "alice")
	if want := int64(len("# v0") + len(newScratch)); gotBytes != want {
		t.Fatalf("TotalStorageBytes after delete = %d, want %d", gotBytes, want)
	}
}

func TestSQLiteRetentionPolicy(t *testing.T) {
	st, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	day0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Register a Free user and a Paid user (60-day pass ending on Day 60).
	if _, _, err := st.UpsertGoogleUser(ctx, "u_free", "sub_free", "free@example.com", "Free", "", day0); err != nil {
		t.Fatalf("UpsertGoogleUser free: %v", err)
	}
	if _, _, err := st.UpsertGoogleUser(ctx, "u_paid", "sub_paid", "paid@example.com", "Paid", "", day0); err != nil {
		t.Fatalf("UpsertGoogleUser paid: %v", err)
	}
	if _, _, err := st.ExtendUserPass(ctx, "evt_paid_60", "u_paid", 60, "cust_1", day0); err != nil {
		t.Fatalf("ExtendUserPass: %v", err)
	}

	// Both create a project + attached file on Day 0.
	if _, _, err := st.CreateProject(ctx, "u_free", "free-proj", "# free", "agent", "paused", day0); err != nil {
		t.Fatalf("CreateProject free: %v", err)
	}
	if _, err := st.PutProjectFile(ctx, "u_free", "free-proj", "scratch/a.txt", FileCategoryScratch, "text/plain", []byte("hello"), day0); err != nil {
		t.Fatalf("PutProjectFile free: %v", err)
	}
	if _, _, err := st.CreateProject(ctx, "u_paid", "paid-proj", "# paid", "agent", "paused", day0); err != nil {
		t.Fatalf("CreateProject paid: %v", err)
	}
	if _, err := st.PutProjectFile(ctx, "u_paid", "paid-proj", "external/b.bin", FileCategoryExternal, "application/octet-stream", []byte("world"), day0); err != nil {
		t.Fatalf("PutProjectFile paid: %v", err)
	}

	// Day 29: neither project should be purged.
	res29, err := st.PurgeExpiredData(ctx, day0.Add(29*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredData day 29: %v", err)
	}
	if res29.DeletedProjects != 0 {
		t.Fatalf("day 29 deleted %d projects, want 0", res29.DeletedProjects)
	}

	// Day 31: Free project is purged (> 30 days), Paid project stays (pass active until Day 60).
	res31, err := st.PurgeExpiredData(ctx, day0.Add(31*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredData day 31: %v", err)
	}
	if res31.DeletedProjects != 1 || res31.DeletedFiles != 1 {
		t.Fatalf("day 31 purge = %+v, want 1 project & 1 file", res31)
	}
	if _, err := st.GetProject(ctx, "u_free", "free-proj"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("expected free-proj purged, got %v", err)
	}
	if _, err := st.GetProject(ctx, "u_paid", "paid-proj"); err != nil {
		t.Fatalf("expected paid-proj retained on day 31, got %v", err)
	}

	// Day 85 (25 days after pass ended on Day 60): Paid project STILL retained within 30-day post-pass grace period.
	res85, err := st.PurgeExpiredData(ctx, day0.Add(85*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredData day 85: %v", err)
	}
	if res85.DeletedProjects != 0 {
		t.Fatalf("day 85 deleted %d projects, want 0 (still within 30d post-pass grace)", res85.DeletedProjects)
	}

	// Day 91 (31 days after pass ended on Day 60): Paid project is now purged.
	res91, err := st.PurgeExpiredData(ctx, day0.Add(91*24*time.Hour))
	if err != nil {
		t.Fatalf("PurgeExpiredData day 91: %v", err)
	}
	if res91.DeletedProjects != 1 || res91.DeletedFiles != 1 {
		t.Fatalf("day 91 purge = %+v, want 1 project & 1 file", res91)
	}
	if _, err := st.GetProject(ctx, "u_paid", "paid-proj"); !errors.Is(err, ErrProjectNotFound) {
		t.Fatalf("expected paid-proj purged on day 91, got %v", err)
	}
}
