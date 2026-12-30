package skills

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed SKILL.md
var SkillMarkdown []byte

// Tool represents a supported agentic coding tool and its skill install path.
type Tool struct {
	ID        string
	Name      string
	SkillPath string
	Detected  bool
	Reason    string
}

// InstallResult describes the outcome of writing SKILL.md for a tool.
type InstallResult struct {
	Tool Tool
	Path string
}

type toolSpec struct {
	id         string
	name       string
	detectDirs []string // relative to homeDir
	detectBins []string // executable names on PATH
	skillRel   string   // relative to homeDir
}

var supportedTools = []toolSpec{
	{
		id:         "antigravity",
		name:       "Antigravity",
		detectDirs: []string{filepath.Join(".gemini", "antigravity")},
		detectBins: []string{"agy", "antigravity"},
		skillRel:   filepath.Join(".gemini", "antigravity", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "claude",
		name:       "Claude Code",
		detectDirs: []string{".claude"},
		detectBins: []string{"claude"},
		skillRel:   filepath.Join(".claude", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "cursor",
		name:       "Cursor",
		detectDirs: []string{".cursor"},
		detectBins: []string{"cursor"},
		skillRel:   filepath.Join(".cursor", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "codex",
		name:       "Codex",
		detectDirs: []string{".codex"},
		detectBins: []string{"codex"},
		skillRel:   filepath.Join(".codex", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "opencode",
		name:       "OpenCode",
		detectDirs: []string{filepath.Join(".config", "opencode")},
		detectBins: []string{"opencode"},
		skillRel:   filepath.Join(".config", "opencode", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "windsurf",
		name:       "Windsurf",
		detectDirs: []string{filepath.Join(".codeium", "windsurf")},
		detectBins: []string{"windsurf"},
		skillRel:   filepath.Join(".codeium", "windsurf", "skills", "hvault", "SKILL.md"),
	},
	{
		id:         "agents",
		name:       "Shared Agent Skills (~/.agents)",
		detectDirs: []string{".agents"},
		detectBins: nil,
		skillRel:   filepath.Join(".agents", "skills", "hvault", "SKILL.md"),
	},
}

// Detect inspects the user's home directory and PATH for supported agentic coding tools.
func Detect(homeDir string, lookPath func(string) (string, error)) []Tool {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	tools := make([]Tool, 0, len(supportedTools))
	for _, spec := range supportedTools {
		t := Tool{
			ID:        spec.id,
			Name:      spec.name,
			SkillPath: filepath.Join(homeDir, spec.skillRel),
		}
		for _, rel := range spec.detectDirs {
			full := filepath.Join(homeDir, rel)
			if info, err := os.Stat(full); err == nil && info.IsDir() {
				t.Detected = true
				t.Reason = "found " + full
				break
			}
		}
		if !t.Detected {
			for _, bin := range spec.detectBins {
				if p, err := lookPath(bin); err == nil && p != "" {
					t.Detected = true
					t.Reason = "found " + bin + " on PATH"
					break
				}
			}
		}
		tools = append(tools, t)
	}
	return tools
}

// SupportedIDs returns the list of valid --tool identifiers.
func SupportedIDs() []string {
	ids := make([]string, 0, len(supportedTools))
	for _, s := range supportedTools {
		ids = append(ids, s.id)
	}
	return ids
}

// Select filters detected tools according to requested tool IDs or all flag.
// If selectedIDs is empty and installAll is false, only auto-detected tools are returned.
func Select(tools []Tool, selectedIDs []string, installAll bool) ([]Tool, error) {
	if installAll {
		return tools, nil
	}
	if len(selectedIDs) == 0 {
		var out []Tool
		for _, t := range tools {
			if t.Detected {
				out = append(out, t)
			}
		}
		return out, nil
	}

	byID := make(map[string]Tool, len(tools))
	for _, t := range tools {
		byID[t.ID] = t
	}
	seen := make(map[string]bool)
	var out []Tool
	for _, raw := range selectedIDs {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		t, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("unknown tool %q (supported: %s)", id, strings.Join(SupportedIDs(), ", "))
		}
		seen[id] = true
		out = append(out, t)
	}
	return out, nil
}

// Install writes the embedded hvault SKILL.md into each target tool's skills directory.
func Install(targets []Tool) ([]InstallResult, error) {
	results := make([]InstallResult, 0, len(targets))
	for _, t := range targets {
		if err := os.MkdirAll(filepath.Dir(t.SkillPath), 0o755); err != nil {
			return results, fmt.Errorf("create dir for %s: %w", t.Name, err)
		}
		if err := os.WriteFile(t.SkillPath, SkillMarkdown, 0o644); err != nil {
			return results, fmt.Errorf("write skill for %s: %w", t.Name, err)
		}
		results = append(results, InstallResult{Tool: t, Path: t.SkillPath})
	}
	return results, nil
}

// InstallWorkspace writes hvault SKILL.md into <workDir>/.agents/skills/hvault/SKILL.md.
func InstallWorkspace(workDir string) (string, error) {
	p := filepath.Join(workDir, ".agents", "skills", "hvault", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", fmt.Errorf("create workspace skill dir: %w", err)
	}
	if err := os.WriteFile(p, SkillMarkdown, 0o644); err != nil {
		return "", fmt.Errorf("write workspace skill: %w", err)
	}
	return p, nil
}
