package server_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func TestDownloadCLIBinary(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	binDir := t.TempDir()
	fakeBin := []byte("fake-hvault-binary-bytes")
	if err := os.WriteFile(filepath.Join(binDir, "hvault-linux-amd64"), fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := server.NewWithOptions(st, server.Options{
		BinDir:  binDir,
		DevAuth: true,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Valid OS/arch serves the prebuilt binary.
	resp, err := http.Get(ts.URL + "/downloads/hvault/linux/amd64")
	if err != nil {
		t.Fatalf("GET binary: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(got) != string(fakeBin) {
		t.Fatalf("body = %q, want %q", string(got), string(fakeBin))
	}

	// Unsupported OS/arch is rejected with 400.
	badResp, err := http.Get(ts.URL + "/downloads/hvault/plan9/mips")
	if err != nil {
		t.Fatalf("GET invalid binary: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", badResp.StatusCode)
	}
}
