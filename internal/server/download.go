package server

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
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
	http.ServeFile(w, r, binPath)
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
