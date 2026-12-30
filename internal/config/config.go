package config

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const DefaultAPIURL = "http://localhost:8080"

// Config holds CLI authentication and connection settings.
type Config struct {
	Token  string `json:"token"`
	APIURL string `json:"api_url"`
	Agent  string `json:"agent,omitempty"`
	Email  string `json:"email,omitempty"`
}

// Save writes configuration to ~/.hvault/config with 0600 permissions.
func Save(cfg Config) (string, error) {
	path, err := DefaultConfigPath()
	if err != nil {
		return "", err
	}
	if err := SaveTo(path, cfg); err != nil {
		return "", err
	}
	return path, nil
}

// SaveTo writes configuration to a specific file path with 0600 permissions.
func SaveTo(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	var b strings.Builder
	b.WriteString("# hvault local credentials\n")
	if cfg.Token != "" {
		b.WriteString("token = " + cfg.Token + "\n")
	}
	if cfg.APIURL != "" {
		b.WriteString("api_url = " + strings.TrimRight(cfg.APIURL, "/") + "\n")
	}
	if cfg.Email != "" {
		b.WriteString("email = " + cfg.Email + "\n")
	}
	if cfg.Agent != "" {
		b.WriteString("agent = " + cfg.Agent + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// DefaultConfigPath returns ~/.hvault/config.
func DefaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".hvault", "config"), nil
}

// Load reads configuration from ~/.hvault/config (if present) and overrides with environment variables.
func Load() (Config, error) {
	path, err := DefaultConfigPath()
	if err != nil {
		// Fall back to env-only if home dir cannot be resolved.
		path = ""
	}
	return LoadFrom(path, os.Getenv)
}

// LoadFrom reads configuration from a specific file path and environment lookup function.
func LoadFrom(path string, getenv func(string) string) (Config, error) {
	cfg := Config{
		APIURL: DefaultAPIURL,
	}

	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			if err := parseConfigBytes(data, &cfg); err != nil {
				return Config{}, fmt.Errorf("parse %s: %w", path, err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("read %s: %w", path, err)
		}
	}

	if v := strings.TrimSpace(getenv("HVAULT_TOKEN")); v != "" {
		cfg.Token = v
	}
	if v := strings.TrimSpace(getenv("HVAULT_API_URL")); v != "" {
		cfg.APIURL = v
	}
	if v := strings.TrimSpace(getenv("HVAULT_AGENT")); v != "" {
		cfg.Agent = v
	}

	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	if cfg.APIURL == "" {
		cfg.APIURL = DefaultAPIURL
	}
	return cfg, nil
}

func parseConfigBytes(data []byte, cfg *Config) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var fileCfg Config
		if err := json.Unmarshal([]byte(trimmed), &fileCfg); err != nil {
			return err
		}
		if fileCfg.Token != "" {
			cfg.Token = strings.TrimSpace(fileCfg.Token)
		}
		if fileCfg.APIURL != "" {
			cfg.APIURL = strings.TrimSpace(fileCfg.APIURL)
		}
		if fileCfg.Agent != "" {
			cfg.Agent = strings.TrimSpace(fileCfg.Agent)
		}
		if fileCfg.Email != "" {
			cfg.Email = strings.TrimSpace(fileCfg.Email)
		}
		return nil
	}

	scanner := bufio.NewScanner(strings.NewReader(trimmed))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var key, val string
		if idx := strings.Index(line, "="); idx != -1 {
			key = strings.TrimSpace(line[:idx])
			val = strings.TrimSpace(line[idx+1:])
		} else if idx := strings.Index(line, ":"); idx != -1 {
			key = strings.TrimSpace(line[:idx])
			val = strings.TrimSpace(line[idx+1:])
		} else {
			continue
		}
		val = strings.Trim(val, `"'`)
		switch strings.ToLower(key) {
		case "token", "hvault_token":
			cfg.Token = val
		case "api_url", "hvault_api_url", "url":
			cfg.APIURL = val
		case "agent", "hvault_agent":
			cfg.Agent = val
		case "email", "hvault_email":
			cfg.Email = val
		}
	}
	return scanner.Err()
}
