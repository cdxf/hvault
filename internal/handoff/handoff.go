package handoff

import (
	"bufio"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"
)

var projectNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ErrInvalidProjectName is returned when a project name fails validation.
var ErrInvalidProjectName = errors.New("invalid project name: must start with alphanumeric and contain only letters, digits, '.', '_', or '-' (max 64 chars)")

// ErrInvalidFilePath is returned when an attached file path fails validation.
var ErrInvalidFilePath = errors.New("invalid file path: must be a clean relative path without '..', leading '/', or control characters (max 255 chars)")

// ValidateProjectName ensures a project name is safe for URLs and local filesystem paths.
func ValidateProjectName(name string) error {
	if !projectNameRe.MatchString(name) || strings.Contains(name, "..") {
		return ErrInvalidProjectName
	}
	return nil
}

// ValidateFilePath normalizes and validates a relative path for scratch or external files attached to a project.
func ValidateFilePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", ErrInvalidFilePath
	}
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "\x00") || len(p) > 255 {
		return "", ErrInvalidFilePath
	}
	// Reject Windows drive prefixes like "C:/..."
	if len(p) >= 2 && p[1] == ':' {
		return "", ErrInvalidFilePath
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrInvalidFilePath
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidFilePath
		}
	}
	if strings.EqualFold(cleaned, "handoff.md") {
		return "", errors.New("invalid file path: handoff.md is reserved for snapshots (use push/pop)")
	}
	return cleaned, nil
}

// DefaultTemplate generates the canonical handoff.md content for a new project.
func DefaultTemplate(project, agent string, now time.Time) string {
	if strings.TrimSpace(agent) == "" {
		agent = "unknown"
	}
	ts := now.UTC().Format(time.RFC3339)
	return fmt.Sprintf(`# Project: %s
Status: paused
Last agent: %s
Updated: %s

## Goal
One concise sentence describing the target outcome.

## Completed
- Finished milestone or change already implemented.

## Relevant Files
- path/to/file.go — What this file does and why the next agent should inspect it.

## Rationale (Why we did it this way)
- Key decision made and the reason behind it.
- Rejected approach so the next agent does not repeat it.

## Remaining
- [ ] First concrete step for the next agent
- [ ] Second step
`, project, agent, ts)
}

// Metadata holds structured fields extracted from the header of handoff.md.
type Metadata struct {
	Status    string
	LastAgent string
	Updated   string
}

// ParseMetadata extracts Status, Last agent, and Updated from the top of a handoff.md document.
func ParseMetadata(markdown string) Metadata {
	var m Metadata
	scanner := bufio.NewScanner(strings.NewReader(markdown))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "## ") {
			break
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "status:"):
			val := strings.TrimSpace(line[len("status:"):])
			if val != "" {
				// If template placeholder like "paused | active | done" is left untouched, pick first token.
				if idx := strings.Index(val, "|"); idx != -1 {
					val = strings.TrimSpace(val[:idx])
				}
				m.Status = strings.ToLower(val)
			}
		case strings.HasPrefix(lower, "last agent:"):
			m.LastAgent = strings.TrimSpace(line[len("last agent:"):])
		case strings.HasPrefix(lower, "updated:"):
			m.Updated = strings.TrimSpace(line[len("updated:"):])
		}
	}
	if m.Status == "" {
		m.Status = "paused"
	}
	return m
}
