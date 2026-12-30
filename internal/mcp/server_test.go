package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hvault/hvault/internal/client"
	"github.com/hvault/hvault/internal/mcp"
	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func TestMCPStdioEndToEnd(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	apiSrv := server.New(st, map[string]string{"tok-mcp": "mcp-owner"})
	ts := httptest.NewServer(apiSrv)
	defer ts.Close()

	workDir := t.TempDir()
	mcpSrv := mcp.New(client.New(ts.URL, "tok-mcp"), "antigravity", workDir)

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hvault_push","arguments":{"project":"checkout-mcp","markdown":"# Project: checkout-mcp\nStatus: active\nLast agent: antigravity\n\n## Goal\nVerify MCP auto-create + push v1.\n\n## Remaining\n- [ ] Ship v1.5\n"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hvault_push","arguments":{"project":"checkout-mcp","markdown":"# Project: checkout-mcp\nStatus: active\nLast agent: antigravity\n\n## Goal\nVerify MCP push v2.\n\n## Remaining\n- [ ] Done\n"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hvault_pop","arguments":{"project":"checkout-mcp","previous":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"hvault_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"hvault_whoami","arguments":{}}}`,
	}

	var out bytes.Buffer
	err = mcpSrv.ServeStdio(context.Background(), strings.NewReader(strings.Join(requests, "\n")+"\n"), &out)
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 JSON-RPC responses (notification produces none), got %d:\n%s", len(lines), out.String())
	}

	// Response 1: initialize
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) || !strings.Contains(lines[0], `"name":"hvault"`) {
		t.Errorf("unexpected initialize response: %s", lines[0])
	}

	// Response 2: tools/list includes all 5 tools
	for _, toolName := range []string{"hvault_list", "hvault_create", "hvault_push", "hvault_pop", "hvault_whoami"} {
		if !strings.Contains(lines[1], toolName) {
			t.Errorf("tools/list missing %q: %s", toolName, lines[1])
		}
	}

	// Response 3 & 4: hvault_push auto-created v1 and pushed v2
	if !strings.Contains(lines[2], "Pushed checkout-mcp -> v1") {
		t.Errorf("unexpected push v1 response: %s", lines[2])
	}
	if !strings.Contains(lines[3], "Pushed checkout-mcp -> v2") {
		t.Errorf("unexpected push v2 response: %s", lines[3])
	}

	// Response 5: hvault_pop(previous=true) returns v1 markdown
	var popResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &popResp); err != nil {
		t.Fatalf("unmarshal pop response: %v", err)
	}
	if popResp.Result.IsError || len(popResp.Result.Content) == 0 || !strings.Contains(popResp.Result.Content[0].Text, "Verify MCP auto-create + push v1.") {
		t.Fatalf("unexpected previous pop result: %+v", popResp)
	}

	// Response 6: hvault_list includes checkout-mcp
	if !strings.Contains(lines[5], "checkout-mcp") {
		t.Errorf("unexpected list response: %s", lines[5])
	}

	// Response 7: hvault_whoami returns owner
	if !strings.Contains(lines[6], "mcp-owner") {
		t.Errorf("unexpected whoami response: %s", lines[6])
	}
}

func TestMCPFileToolsEndToEnd(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	apiSrv := server.New(st, map[string]string{"tok-mcp": "mcp-owner"})
	ts := httptest.NewServer(apiSrv)
	defer ts.Close()

	workDir := t.TempDir()
	// Create an external file outside workDir to verify external upload support.
	externalDir := t.TempDir()
	extFile := filepath.Join(externalDir, "design-notes.txt")
	if err := os.WriteFile(extFile, []byte("external architecture notes"), 0o644); err != nil {
		t.Fatalf("write external file: %v", err)
	}
	extFileJSON, _ := json.Marshal(extFile)

	mcpSrv := mcp.New(client.New(ts.URL, "tok-mcp"), "antigravity", workDir)
	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hvault_upload_file","arguments":{"project":"file-proj","local_path":` + string(extFileJSON) + `}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hvault_upload_file","arguments":{"project":"file-proj","remote_path":"scratch/todo.txt","content":"check retention"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hvault_list_files","arguments":{"project":"file-proj"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hvault_download_file","arguments":{"project":"file-proj","remote_path":"external/design-notes.txt"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"hvault_delete_file","arguments":{"project":"file-proj","remote_path":"scratch/todo.txt"}}}`,
	}

	var out bytes.Buffer
	if err := mcpSrv.ServeStdio(context.Background(), strings.NewReader(strings.Join(requests, "\n")+"\n"), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "external/design-notes.txt") {
		t.Errorf("expected external auto-categorized upload, got: %s", lines[0])
	}
	if !strings.Contains(lines[1], "scratch/todo.txt") {
		t.Errorf("expected scratch upload, got: %s", lines[1])
	}
	if !strings.Contains(lines[2], "external/design-notes.txt") || !strings.Contains(lines[2], "scratch/todo.txt") {
		t.Errorf("expected both files listed, got: %s", lines[2])
	}
	if !strings.Contains(lines[3], "external architecture notes") {
		t.Errorf("expected downloaded text preview, got: %s", lines[3])
	}
	if !strings.Contains(lines[4], "Deleted file-proj/scratch/todo.txt") {
		t.Errorf("expected delete confirmation, got: %s", lines[4])
	}
}
