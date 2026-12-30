package handoff

import (
	"strings"
	"testing"
	"time"
)

func TestValidateProjectName(t *testing.T) {
	valid := []string{"checkout-refactor", "app_v2", "a", "proj.1-beta"}
	for _, name := range valid {
		if err := ValidateProjectName(name); err != nil {
			t.Errorf("expected %q to be valid, got %v", name, err)
		}
	}

	invalid := []string{"", "../escape", "a/b", `a\b`, "-leading", ".dot", "has space", strings.Repeat("a", 65)}
	for _, name := range invalid {
		if err := ValidateProjectName(name); err == nil {
			t.Errorf("expected %q to be invalid", name)
		}
	}
}

func TestDefaultTemplateAndParseMetadata(t *testing.T) {
	now := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	md := DefaultTemplate("checkout-refactor", "agent-a", now)

	if !strings.Contains(md, "# Project: checkout-refactor") {
		t.Fatalf("missing project title in template:\n%s", md)
	}
	for _, section := range []string{"## Goal", "## Completed", "## Relevant Files", "## Rationale", "## Remaining"} {
		if !strings.Contains(md, section) {
			t.Fatalf("missing section %q in template:\n%s", section, md)
		}
	}
	if !strings.Contains(md, "Updated: 2026-12-29T13:00:00Z") {
		t.Fatalf("missing RFC3339 timestamp in template:\n%s", md)
	}

	meta := ParseMetadata(md)
	if meta.Status != "paused" {
		t.Errorf("Status = %q, want %q", meta.Status, "paused")
	}
	if meta.LastAgent != "agent-a" {
		t.Errorf("LastAgent = %q, want %q", meta.LastAgent, "agent-a")
	}
	if meta.Updated != "2026-12-29T13:00:00Z" {
		t.Errorf("Updated = %q, want %q", meta.Updated, "2026-12-29T13:00:00Z")
	}
}

func TestParseMetadataCustomStatus(t *testing.T) {
	md := `# Project: billing
Status: active
Last agent: claude-code

## Goal
Status: done
`
	meta := ParseMetadata(md)
	if meta.Status != "active" {
		t.Errorf("Status = %q, want active (must stop at ## section)", meta.Status)
	}
	if meta.LastAgent != "claude-code" {
		t.Errorf("LastAgent = %q, want claude-code", meta.LastAgent)
	}
}
