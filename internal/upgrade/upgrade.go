package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/version"
)

const (
	AutoUpgradeInterval = 24 * time.Hour
	checkTimeout        = 5 * time.Second
	downloadTimeout     = 60 * time.Second
)

// RemoteInfo describes the latest CLI binary advertised by hvaultd.
type RemoteInfo struct {
	Version     string `json:"version"`
	GOOS        string `json:"os"`
	GOARCH      string `json:"arch"`
	SHA256      string `json:"sha256"`
	SizeBytes   int64  `json:"size_bytes"`
	DownloadURL string `json:"download_url"`
}

// CheckResult compares the local executable against the remote hvaultd binary.
type CheckResult struct {
	LocalVersion    string
	LocalSHA256     string
	Remote          RemoteInfo
	UpdateAvailable bool
}

// AutoUpgradeResult reports the outcome of a throttled auto-upgrade check.
type AutoUpgradeResult struct {
	Checked  bool
	Upgraded bool
	Version  string
	SHA256   string
}

type upgradeState struct {
	LastCheckedAt time.Time `json:"last_checked_at"`
	LastVersion   string    `json:"last_version,omitempty"`
	LastSHA256    string    `json:"last_sha256,omitempty"`
}

// DefaultStatePath returns ~/.hvault/upgrade_state.json.
func DefaultStatePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".hvault", "upgrade_state.json"), nil
}

// IsAutoUpgradeEnabled reports whether automatic CLI upgrades are enabled (default: true).
// Set HVAULT_AUTO_UPGRADE=0|false|off|no to disable.
func IsAutoUpgradeEnabled(getenv func(string) string) bool {
	if getenv == nil {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(getenv("HVAULT_AUTO_UPGRADE")))
	switch v {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// IsTemporaryGoRun reports whether exePath appears to be a temporary binary from `go run` or `go test`.
func IsTemporaryGoRun(exePath string) bool {
	clean := filepath.Clean(exePath)
	lower := strings.ToLower(clean)
	if strings.Contains(lower, "go-build") {
		return true
	}
	tmp := filepath.Clean(os.TempDir())
	if tmp != "" && strings.HasPrefix(lower, strings.ToLower(tmp)+string(filepath.Separator)) {
		return true
	}
	return false
}

// CleanupOldBinary removes any leftover <exe>.old file from a prior Windows self-upgrade.
func CleanupOldBinary(exePath string) {
	if strings.TrimSpace(exePath) == "" {
		return
	}
	_ = os.Remove(exePath + ".old")
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file on disk.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Check queries <apiURL>/v1/cli/version and compares its SHA-256 against exePath.
func Check(ctx context.Context, httpCli *http.Client, apiURL, exePath, goos, goarch string) (CheckResult, error) {
	if httpCli == nil {
		httpCli = &http.Client{Timeout: checkTimeout}
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	endpoint := fmt.Sprintf("%s/v1/cli/version?os=%s&arch=%s",
		strings.TrimRight(apiURL, "/"), url.QueryEscape(goos), url.QueryEscape(goarch))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return CheckResult{}, err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return CheckResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return CheckResult{}, fmt.Errorf("version check failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var remote RemoteInfo
	if err := json.NewDecoder(resp.Body).Decode(&remote); err != nil {
		return CheckResult{}, fmt.Errorf("decode version info: %w", err)
	}
	if remote.DownloadURL == "" {
		remote.DownloadURL = fmt.Sprintf("%s/downloads/hvault/%s/%s", strings.TrimRight(apiURL, "/"), goos, goarch)
	}

	localSHA, err := FileSHA256(exePath)
	if err != nil {
		return CheckResult{}, fmt.Errorf("hash local binary: %w", err)
	}

	updateAvailable := remote.SHA256 != "" && !strings.EqualFold(remote.SHA256, localSHA)
	return CheckResult{
		LocalVersion:    version.Version,
		LocalSHA256:     localSHA,
		Remote:          remote,
		UpdateAvailable: updateAvailable,
	}, nil
}

// Apply downloads the CLI binary from downloadURL, verifies expectedSHA256 (when non-empty),
// and atomically replaces targetPath in a Windows-safe manner.
func Apply(ctx context.Context, httpCli *http.Client, downloadURL, targetPath, expectedSHA256 string) error {
	if httpCli == nil {
		httpCli = &http.Client{Timeout: downloadTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("download failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".hvault-upgrade-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, h), resp.Body)
	closeErr := tmpFile.Close()
	if err != nil {
		return fmt.Errorf("download binary: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close temp binary: %w", closeErr)
	}
	if written == 0 {
		return errors.New("downloaded binary is empty")
	}

	gotSHA := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(gotSHA, expectedSHA256) {
		return fmt.Errorf("checksum mismatch: got %s, want %s", gotSHA, expectedSHA256)
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fmt.Errorf("chmod temp binary: %w", err)
	}

	oldPath := targetPath + ".old"
	_ = os.Remove(oldPath)

	// Rename current binary out of the way (works even on Windows while running).
	renamedOld := false
	if _, err := os.Stat(targetPath); err == nil {
		if err := os.Rename(targetPath, oldPath); err != nil {
			return fmt.Errorf("backup existing binary: %w", err)
		}
		renamedOld = true
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		if renamedOld {
			_ = os.Rename(oldPath, targetPath)
		}
		return fmt.Errorf("install upgraded binary: %w", err)
	}
	cleanupTmp = false

	// Best-effort remove backup (on Windows this may fail while current process is running;
	// CleanupOldBinary cleans it up on the next invocation).
	_ = os.Remove(oldPath)
	return nil
}

// MaybeAutoUpgrade checks for a newer CLI binary at most once per AutoUpgradeInterval and
// applies it silently when available. Errors are non-fatal for normal CLI commands.
func MaybeAutoUpgrade(ctx context.Context, httpCli *http.Client, apiURL, exePath, statePath string, now time.Time) (AutoUpgradeResult, error) {
	st := loadState(statePath)
	if !st.LastCheckedAt.IsZero() && now.UTC().Sub(st.LastCheckedAt.UTC()) < AutoUpgradeInterval {
		return AutoUpgradeResult{Checked: false}, nil
	}

	checkCtx, cancelCheck := context.WithTimeout(ctx, checkTimeout)
	defer cancelCheck()

	res, err := Check(checkCtx, httpCli, apiURL, exePath, runtime.GOOS, runtime.GOARCH)
	// Always record the check timestamp so unreachable servers don't delay every CLI call.
	st.LastCheckedAt = now.UTC()
	if err != nil {
		_ = saveState(statePath, st)
		return AutoUpgradeResult{Checked: true}, err
	}

	if !res.UpdateAvailable {
		st.LastVersion = res.Remote.Version
		st.LastSHA256 = res.Remote.SHA256
		_ = saveState(statePath, st)
		return AutoUpgradeResult{Checked: true, Upgraded: false, Version: res.Remote.Version, SHA256: res.Remote.SHA256}, nil
	}

	dlCtx, cancelDL := context.WithTimeout(ctx, downloadTimeout)
	defer cancelDL()

	if err := Apply(dlCtx, httpCli, res.Remote.DownloadURL, exePath, res.Remote.SHA256); err != nil {
		_ = saveState(statePath, st)
		return AutoUpgradeResult{Checked: true}, err
	}

	st.LastVersion = res.Remote.Version
	st.LastSHA256 = res.Remote.SHA256
	_ = saveState(statePath, st)
	return AutoUpgradeResult{
		Checked:  true,
		Upgraded: true,
		Version:  res.Remote.Version,
		SHA256:   res.Remote.SHA256,
	}, nil
}

func loadState(path string) upgradeState {
	if path == "" {
		return upgradeState{}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return upgradeState{}
	}
	var st upgradeState
	_ = json.Unmarshal(b, &st)
	return st
}

func saveState(path string, st upgradeState) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
