package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hvault/hvault/internal/client"
	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := server.New(st, map[string]string{
		"tok-alice": "alice",
		"tok-bob":   "bob",
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func TestEndToEndClientAndServer(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()

	alice := client.New(ts.URL, "tok-alice")
	bob := client.New(ts.URL, "tok-bob")
	unauth := client.New(ts.URL, "wrong-token")

	// Unauthorized call rejected.
	if _, err := unauth.ListProjects(ctx); err == nil {
		t.Fatal("expected error for invalid token")
	}

	// Create project.
	created, err := alice.CreateProject(ctx, "checkout-refactor", "agent-a")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if created.LatestVersion != 0 || !strings.Contains(created.Markdown, "# Project: checkout-refactor") {
		t.Fatalf("unexpected create result: %+v", created)
	}

	// Push v1 as raw text/markdown via client.
	mdV1 := `# Project: checkout-refactor
Status: active
Last agent: agent-a
Updated: 2026-12-29T13:05:00Z

## Goal
Migrate Stripe webhook handler to idempotent queue.

## Rationale (Why we did it this way)
- Chose SQLite outbox over direct retries to survive restarts.

## Remaining
- [ ] Add dead-letter table
`
	push1, err := alice.Push(ctx, "checkout-refactor", mdV1, "agent-a")
	if err != nil {
		t.Fatalf("Push v1: %v", err)
	}
	if push1.Version != 1 {
		t.Fatalf("expected version 1, got %d", push1.Version)
	}

	// Push v2 as application/json directly via HTTP to verify both content types.
	jsonBody, _ := json.Marshal(map[string]string{
		"markdown": strings.ReplaceAll(mdV1, "Status: active", "Status: done"),
		"agent":    "agent-b",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/projects/checkout-refactor/push", bytes.NewReader(jsonBody))
	req.Header.Set("Authorization", "Bearer tok-alice")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("JSON push request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("JSON push status = %d, want 201", resp.StatusCode)
	}

	// Pop latest -> v2.
	popLatest, err := alice.Pop(ctx, "checkout-refactor", nil)
	if err != nil {
		t.Fatalf("Pop latest: %v", err)
	}
	if popLatest.Version != 2 || !strings.Contains(popLatest.Markdown, "Status: done") {
		t.Fatalf("unexpected pop latest: %+v", popLatest)
	}

	// Pop historical v1 -> v1.
	v1 := 1
	popV1, err := alice.Pop(ctx, "checkout-refactor", &v1)
	if err != nil {
		t.Fatalf("Pop v1: %v", err)
	}
	if popV1.Version != 1 || !strings.Contains(popV1.Markdown, "Status: active") {
		t.Fatalf("unexpected pop v1: %+v", popV1)
	}

	// List projects for Alice vs Bob.
	aliceList, err := alice.ListProjects(ctx)
	if err != nil {
		t.Fatalf("ListProjects alice: %v", err)
	}
	if len(aliceList) != 1 || aliceList[0].LatestVersion != 2 || aliceList[0].Status != "done" || aliceList[0].LastAgent != "agent-b" {
		t.Fatalf("unexpected alice list: %+v", aliceList)
	}

	bobList, err := bob.ListProjects(ctx)
	if err != nil {
		t.Fatalf("ListProjects bob: %v", err)
	}
	if len(bobList) != 0 {
		t.Fatalf("expected bob to have 0 projects, got %+v", bobList)
	}
}

func TestProjectScratchAndExternalFilesAPI(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	alice := client.New(ts.URL, "tok-alice")
	bob := client.New(ts.URL, "tok-bob")

	if _, err := alice.CreateProject(ctx, "file-vault", "agent-a"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	// Upload a scratch file and an external file.
	scratchPayload := []byte("todo: benchmark sqlite WAL mode\n")
	f1, err := alice.UploadFile(ctx, "file-vault", "scratch/bench.txt", "scratch", "text/plain", scratchPayload)
	if err != nil {
		t.Fatalf("UploadFile scratch: %v", err)
	}
	if f1.Path != "scratch/bench.txt" || f1.Category != "scratch" || f1.SizeBytes != int64(len(scratchPayload)) {
		t.Fatalf("unexpected scratch metadata: %+v", f1)
	}

	extPayload := []byte{0x00, 0x01, 0x02, 0x03, 0xff}
	f2, err := alice.UploadFile(ctx, "file-vault", "external/dump.bin", "external", "application/octet-stream", extPayload)
	if err != nil {
		t.Fatalf("UploadFile external: %v", err)
	}
	if f2.Category != "external" || f2.SizeBytes != int64(len(extPayload)) {
		t.Fatalf("unexpected external metadata: %+v", f2)
	}

	// Reserved handoff.md path is rejected.
	if _, err := alice.UploadFile(ctx, "file-vault", "handoff.md", "scratch", "text/markdown", []byte("nope")); err == nil {
		t.Fatal("expected error uploading reserved handoff.md via files endpoint")
	}

	// List files returns both files and total bytes.
	list, err := alice.ListFiles(ctx, "file-vault")
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(list.Files) != 2 || list.TotalBytes != int64(len(scratchPayload)+len(extPayload)) {
		t.Fatalf("unexpected file list: %+v", list)
	}

	// Bob cannot access Alice's files.
	if _, _, err := bob.DownloadFile(ctx, "file-vault", "external/dump.bin"); err == nil {
		t.Fatal("expected bob to be denied access to alice's file")
	}

	// Download and verify content.
	meta, got, err := alice.DownloadFile(ctx, "file-vault", "external/dump.bin")
	if err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	if meta.Category != "external" || !bytes.Equal(got, extPayload) {
		t.Fatalf("downloaded file mismatch: meta=%+v data=%v", meta, got)
	}

	// Me endpoint reports storage usage and retention policy.
	me, err := alice.Me(ctx)
	if err != nil {
		t.Fatalf("Me: %v", err)
	}
	if me.StorageUsedBytes <= int64(len(scratchPayload)+len(extPayload)) || me.StorageLimitBytes != store.StorageLimitProBytes || me.RetentionDays != store.RetentionDays {
		t.Fatalf("unexpected Me storage/retention: %+v", me)
	}

	// Delete file.
	if err := alice.DeleteFile(ctx, "file-vault", "external/dump.bin"); err != nil {
		t.Fatalf("DeleteFile: %v", err)
	}
	listAfter, err := alice.ListFiles(ctx, "file-vault")
	if err != nil {
		t.Fatalf("ListFiles after delete: %v", err)
	}
	if len(listAfter.Files) != 1 {
		t.Fatalf("expected 1 file after delete, got %d", len(listAfter.Files))
	}
}
