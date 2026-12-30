package upgrade_test

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
	"github.com/hvault/hvault/internal/upgrade"
)

func TestCheckApplyAndAutoUpgrade(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	binDir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	remoteBytes := []byte("new-hvault-binary-v2-payload")
	remoteFile := filepath.Join(binDir, "hvault-"+runtime.GOOS+"-"+runtime.GOARCH+ext)
	if err := os.WriteFile(remoteFile, remoteBytes, 0o755); err != nil {
		t.Fatalf("write remote binary: %v", err)
	}

	srv := server.NewWithOptions(st, server.Options{
		BinDir:  binDir,
		DevAuth: true,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Create a local "old" executable in a temp dir.
	localDir := t.TempDir()
	localExe := filepath.Join(localDir, "hvault"+ext)
	if err := os.WriteFile(localExe, []byte("old-hvault-binary-v1"), 0o755); err != nil {
		t.Fatalf("write local exe: %v", err)
	}

	ctx := context.Background()

	// 1. Check detects that remote binary differs from local binary.
	chk, err := upgrade.Check(ctx, ts.Client(), ts.URL, localExe, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !chk.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=true, got false (local=%s remote=%s)", chk.LocalSHA256, chk.Remote.SHA256)
	}

	// 2. Apply replaces localExe atomically and matches remoteBytes.
	if err := upgrade.Apply(ctx, ts.Client(), chk.Remote.DownloadURL, localExe, chk.Remote.SHA256); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	gotBytes, err := os.ReadFile(localExe)
	if err != nil {
		t.Fatalf("read upgraded exe: %v", err)
	}
	if string(gotBytes) != string(remoteBytes) {
		t.Fatalf("upgraded binary = %q, want %q", string(gotBytes), string(remoteBytes))
	}

	// 3. Second Check reports up-to-date.
	chk2, err := upgrade.Check(ctx, ts.Client(), ts.URL, localExe, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		t.Fatalf("Check 2: %v", err)
	}
	if chk2.UpdateAvailable {
		t.Fatal("expected UpdateAvailable=false after applying upgrade")
	}

	// 4. MaybeAutoUpgrade upgrades when a newer binary appears and throttles within 24h.
	statePath := filepath.Join(t.TempDir(), "upgrade_state.json")
	v3Bytes := []byte("brand-new-hvault-binary-v3")
	if err := os.WriteFile(remoteFile, v3Bytes, 0o755); err != nil {
		t.Fatalf("write v3 binary: %v", err)
	}

	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	auto1, err := upgrade.MaybeAutoUpgrade(ctx, ts.Client(), ts.URL, localExe, statePath, t0)
	if err != nil {
		t.Fatalf("MaybeAutoUpgrade 1: %v", err)
	}
	if !auto1.Checked || !auto1.Upgraded {
		t.Fatalf("expected Checked=true Upgraded=true, got %+v", auto1)
	}
	gotV3, _ := os.ReadFile(localExe)
	if string(gotV3) != string(v3Bytes) {
		t.Fatalf("auto-upgraded binary = %q, want %q", string(gotV3), string(v3Bytes))
	}

	// Within 24 hours, MaybeAutoUpgrade skips checking.
	auto2, err := upgrade.MaybeAutoUpgrade(ctx, ts.Client(), ts.URL, localExe, statePath, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatalf("MaybeAutoUpgrade 2: %v", err)
	}
	if auto2.Checked || auto2.Upgraded {
		t.Fatalf("expected throttled skip, got %+v", auto2)
	}

	// After 24 hours, it checks again (and reports no update since already v3).
	auto3, err := upgrade.MaybeAutoUpgrade(ctx, ts.Client(), ts.URL, localExe, statePath, t0.Add(25*time.Hour))
	if err != nil {
		t.Fatalf("MaybeAutoUpgrade 3: %v", err)
	}
	if !auto3.Checked || auto3.Upgraded {
		t.Fatalf("expected Checked=true Upgraded=false, got %+v", auto3)
	}
}
