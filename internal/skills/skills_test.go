package skills

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectAndInstallSkills(t *testing.T) {
	home := t.TempDir()

	// Simulate Antigravity directory, OpenCode config directory, and Claude binary on PATH.
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeLookPath := func(name string) (string, error) {
		if name == "claude" {
			return "/usr/local/bin/claude", nil
		}
		return "", errors.New("not found")
	}

	tools := Detect(home, fakeLookPath)
	detected, err := Select(tools, nil, false)
	if err != nil {
		t.Fatalf("Select detected: %v", err)
	}
	if len(detected) != 3 {
		t.Fatalf("expected 3 detected tools (antigravity, claude, opencode), got %d: %+v", len(detected), detected)
	}

	results, err := Install(detected)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 install results, got %d", len(results))
	}

	for _, r := range results {
		data, err := os.ReadFile(r.Path)
		if err != nil {
			t.Fatalf("read installed skill %s: %v", r.Path, err)
		}
		if !strings.Contains(string(data), "name: hvault") || !strings.Contains(string(data), "hvault pop") {
			t.Fatalf("unexpected SKILL.md content at %s", r.Path)
		}
	}

	// Explicit --tool selection works for undetected tools too.
	cursorOnly, err := Select(tools, []string{"cursor"}, false)
	if err != nil {
		t.Fatalf("Select cursor: %v", err)
	}
	if len(cursorOnly) != 1 || cursorOnly[0].ID != "cursor" {
		t.Fatalf("unexpected cursor selection: %+v", cursorOnly)
	}

	// Unknown tool returns an error.
	if _, err := Select(tools, []string{"nonexistent"}, false); err == nil {
		t.Fatal("expected error for unknown tool")
	}

	// Workspace skill install works.
	ws := t.TempDir()
	wsPath, err := InstallWorkspace(ws)
	if err != nil {
		t.Fatalf("InstallWorkspace: %v", err)
	}
	if _, err := os.Stat(wsPath); err != nil {
		t.Fatalf("workspace skill missing at %s: %v", wsPath, err)
	}
}
