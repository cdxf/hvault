package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/version"
)

var allowedGOOS = map[string]bool{
	"linux":   true,
	"darwin":  true,
	"windows": true,
}

var allowedGOARCH = map[string]bool{
	"amd64": true,
	"arm64": true,
}

func (s *Server) handleDownloadCLI(w http.ResponseWriter, r *http.Request) {
	goos := strings.ToLower(strings.TrimSpace(r.PathValue("goos")))
	goarch := strings.ToLower(strings.TrimSpace(r.PathValue("goarch")))
	if !allowedGOOS[goos] || !allowedGOARCH[goarch] {
		writeError(w, http.StatusBadRequest, "unsupported os/arch; supported: linux/darwin/windows with amd64/arm64")
		return
	}

	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	filename := fmt.Sprintf("hvault-%s-%s%s", goos, goarch, ext)
	binPath, err := s.ensureCLIBinary(goos, goarch, filename)
	if err != nil {
		writeError(w, http.StatusNotFound, "hvault binary not available for "+goos+"/"+goarch+": "+err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="hvault%s"`, ext))
	w.Header().Set("X-Hvault-CLI-Version", version.Version)
	if sha, _, err := fileSHA256AndSize(binPath); err == nil {
		w.Header().Set("X-Hvault-CLI-SHA256", sha)
	}
	http.ServeFile(w, r, binPath)
}

type cliVersionResponse struct {
	Version     string `json:"version"`
	GOOS        string `json:"os"`
	GOARCH      string `json:"arch"`
	SHA256      string `json:"sha256"`
	SizeBytes   int64  `json:"size_bytes"`
	DownloadURL string `json:"download_url"`
}

func (s *Server) handleCLIVersion(w http.ResponseWriter, r *http.Request) {
	goos := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("os")))
	goarch := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("arch")))
	if goos == "" {
		goos = "linux"
	}
	if goarch == "" {
		goarch = "amd64"
	}
	if !allowedGOOS[goos] || !allowedGOARCH[goarch] {
		writeError(w, http.StatusBadRequest, "unsupported os/arch; supported: linux/darwin/windows with amd64/arm64")
		return
	}

	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	filename := fmt.Sprintf("hvault-%s-%s%s", goos, goarch, ext)
	binPath, err := s.ensureCLIBinary(goos, goarch, filename)
	if err != nil {
		writeError(w, http.StatusNotFound, "hvault binary not available for "+goos+"/"+goarch+": "+err.Error())
		return
	}
	sha, size, err := fileSHA256AndSize(binPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to inspect cli binary")
		return
	}

	writeJSON(w, http.StatusOK, cliVersionResponse{
		Version:     version.Version,
		GOOS:        goos,
		GOARCH:      goarch,
		SHA256:      sha,
		SizeBytes:   size,
		DownloadURL: fmt.Sprintf("%s/downloads/hvault/%s/%s", s.resolvePublicURL(r), goos, goarch),
	})
}

func fileSHA256AndSize(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func (s *Server) ensureCLIBinary(goos, goarch, filename string) (string, error) {
	dir := s.binDir
	onDemand := false
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "hvault-cli-dist")
		onDemand = true
	}
	target := filepath.Join(dir, filename)
	if !onDemand {
		if info, err := os.Stat(target); err == nil && !info.IsDir() && info.Size() > 0 {
			return target, nil
		}
	}

	// Serialize on-demand cross-compilation so concurrent downloads don't clobber each other.
	s.buildMu.Lock()
	defer s.buildMu.Unlock()

	if info, err := os.Stat(target); err == nil && !info.IsDir() && info.Size() > 0 {
		if !onDemand || !sourceNewerThan(info.ModTime()) {
			return target, nil
		}
	}

	// Auto-build on demand if running from the Go source repository.
	if _, err := os.Stat(filepath.Join("cmd", "hvault", "main.go")); err != nil {
		return "", fmt.Errorf("prebuilt binary %s not found in %s", filename, dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create bin dir: %w", err)
	}

	tmpTarget := target + ".tmp"
	cmd := exec.Command("go", "build", "-trimpath", "-o", tmpTarget, "./cmd/hvault")
	cmd.Env = append(os.Environ(),
		"GOOS="+goos,
		"GOARCH="+goarch,
		"CGO_ENABLED=0",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Remove(tmpTarget)
		return "", fmt.Errorf("build failed: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmpTarget, target); err != nil {
		_ = os.Remove(tmpTarget)
		return "", fmt.Errorf("finalize binary: %w", err)
	}
	return target, nil
}

// sourceNewerThan checks if any Go or SKILL.md source file under cmd/hvault or internal is newer than t.
func sourceNewerThan(t time.Time) bool {
	for _, root := range []string{filepath.Join("cmd", "hvault"), "internal"} {
		newer := false
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err == nil && info.ModTime().After(t) {
				newer = true
				return fs.SkipAll
			}
			return nil
		})
		if newer {
			return true
		}
	}
	return false
}
