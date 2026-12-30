package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromKeyValueAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	content := `
# hvault config
token = file-token
api_url = https://api.example.com/
agent = file-agent
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"HVAULT_TOKEN": "env-token",
	}
	cfg, err := LoadFrom(cfgPath, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadFrom error: %v", err)
	}
	if cfg.Token != "env-token" {
		t.Errorf("Token = %q, want env-token", cfg.Token)
	}
	if cfg.APIURL != "https://api.example.com" {
		t.Errorf("APIURL = %q, want https://api.example.com", cfg.APIURL)
	}
	if cfg.Agent != "file-agent" {
		t.Errorf("Agent = %q, want file-agent", cfg.Agent)
	}
}

func TestLoadFromJSON(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	if err := os.WriteFile(cfgPath, []byte(`{"token":"json-tok","api_url":"http://127.0.0.1:9090/"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFrom(cfgPath, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadFrom error: %v", err)
	}
	if cfg.Token != "json-tok" || cfg.APIURL != "http://127.0.0.1:9090" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadFromMissingFileUsesDefaults(t *testing.T) {
	cfg, err := LoadFrom(filepath.Join(t.TempDir(), "nonexistent"), func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadFrom error: %v", err)
	}
	if cfg.APIURL != DefaultAPIURL {
		t.Errorf("APIURL = %q, want %q", cfg.APIURL, DefaultAPIURL)
	}
}

func TestSaveToAndLoadFromRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".hvault", "config")
	want := Config{
		Token:  "hv_abc123",
		APIURL: "https://vault.example.com",
		Email:  "alice@example.com",
		Agent:  "agent-a",
	}
	if err := SaveTo(path, want); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	got, err := LoadFrom(path, func(string) string { return "" })
	if err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	if got != want {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
}
