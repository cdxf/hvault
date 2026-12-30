package mcp

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hvault/hvault/internal/client"
	"github.com/hvault/hvault/internal/handoff"
	"github.com/hvault/hvault/internal/store"
)

const (
	protocolVersion = "2024-11-05"
	maxMessageBytes = 4 << 20 // 4 MiB
)

// Server implements a Model Context Protocol (MCP) server over newline-delimited JSON-RPC 2.0 stdio.
type Server struct {
	api          *client.Client
	defaultAgent string
	workDir      string
}

// New creates a new hvault MCP server backed by an hvault HTTP API client.
func New(api *client.Client, defaultAgent, workDir string) *Server {
	return &Server{
		api:          api,
		defaultAgent: strings.TrimSpace(defaultAgent),
		workDir:      workDir,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// ServeStdio reads JSON-RPC messages line-by-line from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), maxMessageBytes)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// JSON-RPC notifications have no id and expect no response.
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"
		resp := s.handleRequest(ctx, req)
		if isNotification || resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "hvault",
					"version": "0.1.0",
				},
			},
		}
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		res := s.callTool(ctx, params.Name, params.Arguments)
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func toolDefinitions() []toolDef {
	return []toolDef{
		{
			Name:        "hvault_list",
			Description: "List all handoff projects in the hvault workspace with status, latest version, last agent, and updated timestamp.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "hvault_create",
			Description: "Create a new hvault project in the cloud and scaffold .hvault/<project>/handoff.md locally.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project"},
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Project name (alphanumeric, '.', '_', '-', max 64 chars)."},
					"agent":   map[string]any{"type": "string", "description": "Optional agent name to record in handoff.md."},
				},
			},
		},
		{
			Name:        "hvault_push",
			Description: "Push a handoff.md Markdown snapshot to hvault as a new immutable version (auto-creates the project if it does not exist). Never include API keys or secrets in markdown.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project", "markdown"},
				"properties": map[string]any{
					"project":  map[string]any{"type": "string", "description": "Project name."},
					"markdown": map[string]any{"type": "string", "description": "Full Markdown body of handoff.md (Goal, Rationale, Remaining)."},
					"agent":    map[string]any{"type": "string", "description": "Optional agent name to tag on this snapshot."},
				},
			},
		},
		{
			Name:        "hvault_pop",
			Description: "Fetch the latest, previous (previous=true), or a specific historical version (version=N) handoff.md Markdown snapshot from hvault and update the local .hvault/<project>/handoff.md cache.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project"},
				"properties": map[string]any{
					"project":  map[string]any{"type": "string", "description": "Project name."},
					"version":  map[string]any{"type": "integer", "description": "Optional specific snapshot version number (e.g., 0, 1, 2)."},
					"previous": map[string]any{"type": "boolean", "description": "If true, fetch the snapshot immediately preceding the latest version (latest - 1)."},
				},
			},
		},
		{
			Name:        "hvault_whoami",
			Description: "Check the signed-in hvault account, membership status/expiry, project quota, storage usage/limit, and retention policy.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "hvault_upload_file",
			Description: "Upload a scratch or external file (even outside the project directory) to an hvault project. Provide either local_path to read from disk or content (text or base64). Auto-creates the project if needed.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project"},
				"properties": map[string]any{
					"project":     map[string]any{"type": "string", "description": "Project name."},
					"local_path":  map[string]any{"type": "string", "description": "Local filesystem path to upload (may be a scratch file or an external file outside the workspace)."},
					"remote_path": map[string]any{"type": "string", "description": "Relative path inside the project vault (e.g. 'scratch/notes.txt' or 'external/spec.pdf'). Optional if local_path is provided."},
					"content":     map[string]any{"type": "string", "description": "Inline file content (used when local_path is omitted)."},
					"encoding":    map[string]any{"type": "string", "description": "Encoding of content: 'utf8' (default) or 'base64'."},
					"category":    map[string]any{"type": "string", "description": "File category: 'scratch' or 'external' (auto-detected if omitted)."},
				},
			},
		},
		{
			Name:        "hvault_list_files",
			Description: "List all scratch and external files attached to an hvault project.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project"},
				"properties": map[string]any{
					"project": map[string]any{"type": "string", "description": "Project name."},
				},
			},
		},
		{
			Name:        "hvault_download_file",
			Description: "Download an attached scratch or external file from an hvault project to disk (defaults to .hvault/<project>/files/<remote_path>) and return its metadata (plus inline text for small UTF-8 files).",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project", "remote_path"},
				"properties": map[string]any{
					"project":     map[string]any{"type": "string", "description": "Project name."},
					"remote_path": map[string]any{"type": "string", "description": "Relative path of the file in the project vault."},
					"local_path":  map[string]any{"type": "string", "description": "Optional local destination path to write the downloaded file."},
				},
			},
		},
		{
			Name:        "hvault_delete_file",
			Description: "Delete an attached scratch or external file from an hvault project to free storage quota.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"project", "remote_path"},
				"properties": map[string]any{
					"project":     map[string]any{"type": "string", "description": "Project name."},
					"remote_path": map[string]any{"type": "string", "description": "Relative path of the file to delete."},
				},
			},
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) toolResult {
	if s.api.Token == "" {
		return errResult("HVAULT_TOKEN is not configured; run 'hvault login' or set HVAULT_TOKEN")
	}

	switch name {
	case "hvault_list":
		projects, err := s.api.ListProjects(ctx)
		if err != nil {
			return errResult(err.Error())
		}
		b, _ := json.MarshalIndent(map[string]any{"projects": projects}, "", "  ")
		return okResult(string(b))

	case "hvault_create":
		var args struct {
			Project string `json:"project"`
			Agent   string `json:"agent"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		agent := firstNonEmpty(args.Agent, s.defaultAgent)
		res, err := s.api.CreateProject(ctx, args.Project, agent)
		if err != nil {
			return errResult(err.Error())
		}
		if s.workDir != "" {
			_, _ = client.WriteLocalHandoff(s.workDir, args.Project, res.Markdown)
		}
		return okResult(fmt.Sprintf("Created project %q (v%d).\n\n%s", res.Name, res.LatestVersion, res.Markdown))

	case "hvault_push":
		var args struct {
			Project  string `json:"project"`
			Markdown string `json:"markdown"`
			Agent    string `json:"agent"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		if strings.TrimSpace(args.Markdown) == "" {
			return errResult("markdown cannot be empty")
		}
		agent := firstNonEmpty(args.Agent, s.defaultAgent)
		res, err := s.api.Push(ctx, args.Project, args.Markdown, agent)
		if err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				// Auto-create project on first push, then upload the provided markdown as v1.
				if _, createErr := s.api.CreateProject(ctx, args.Project, agent); createErr != nil {
					return errResult("auto-create failed: " + createErr.Error())
				}
				res, err = s.api.Push(ctx, args.Project, args.Markdown, agent)
			}
		}
		if err != nil {
			return errResult(err.Error())
		}
		if s.workDir != "" {
			_, _ = client.WriteLocalHandoff(s.workDir, args.Project, args.Markdown)
		}
		return okResult(fmt.Sprintf("Pushed %s -> v%d (%s)", args.Project, res.Version, res.CreatedAt.UTC().Format(time.RFC3339)))

	case "hvault_pop":
		var args struct {
			Project  string `json:"project"`
			Version  *int   `json:"version"`
			Previous bool   `json:"previous"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		if args.Previous && args.Version != nil {
			return errResult("cannot specify both previous=true and version")
		}
		var (
			res client.PopResult
			err error
		)
		if args.Previous {
			res, err = s.api.PopPrevious(ctx, args.Project)
		} else {
			res, err = s.api.Pop(ctx, args.Project, args.Version)
		}
		if err != nil {
			return errResult(err.Error())
		}
		if s.workDir != "" {
			_, _ = client.WriteLocalHandoff(s.workDir, args.Project, res.Markdown)
		}
		return okResult(res.Markdown)

	case "hvault_whoami":
		me, err := s.api.Me(ctx)
		if err != nil {
			return errResult(err.Error())
		}
		b, _ := json.MarshalIndent(me, "", "  ")
		return okResult(string(b))

	case "hvault_upload_file":
		var args struct {
			Project    string `json:"project"`
			LocalPath  string `json:"local_path"`
			RemotePath string `json:"remote_path"`
			Content    string `json:"content"`
			Encoding   string `json:"encoding"`
			Category   string `json:"category"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}

		var data []byte
		category := strings.ToLower(strings.TrimSpace(args.Category))
		remotePath := strings.TrimSpace(args.RemotePath)

		if lp := strings.TrimSpace(args.LocalPath); lp != "" {
			absLP, err := filepath.Abs(lp)
			if err != nil {
				return errResult("invalid local_path: " + err.Error())
			}
			b, err := os.ReadFile(absLP)
			if err != nil {
				return errResult("failed to read local_path: " + err.Error())
			}
			data = b
			if category == "" {
				if s.workDir != "" {
					absWork, _ := filepath.Abs(s.workDir)
					rel, relErr := filepath.Rel(absWork, absLP)
					if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
						category = store.FileCategoryExternal
					} else {
						category = store.FileCategoryScratch
					}
				} else {
					category = store.FileCategoryExternal
				}
			}
			if remotePath == "" {
				remotePath = category + "/" + filepath.Base(absLP)
			}
		} else {
			if remotePath == "" {
				return errResult("remote_path is required when uploading inline content")
			}
			if strings.EqualFold(strings.TrimSpace(args.Encoding), "base64") {
				b, err := base64.StdEncoding.DecodeString(args.Content)
				if err != nil {
					return errResult("invalid base64 content: " + err.Error())
				}
				data = b
			} else {
				data = []byte(args.Content)
			}
			if category == "" {
				if strings.HasPrefix(strings.ToLower(remotePath), "external/") {
					category = store.FileCategoryExternal
				} else {
					category = store.FileCategoryScratch
				}
			}
		}

		normRemote, err := handoff.ValidateFilePath(remotePath)
		if err != nil {
			return errResult(err.Error())
		}
		ct := http.DetectContentType(data)
		saved, err := s.api.UploadFile(ctx, args.Project, normRemote, category, ct, data)
		if err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				if _, createErr := s.api.CreateProject(ctx, args.Project, s.defaultAgent); createErr != nil {
					return errResult("auto-create failed: " + createErr.Error())
				}
				saved, err = s.api.UploadFile(ctx, args.Project, normRemote, category, ct, data)
			}
		}
		if err != nil {
			return errResult(err.Error())
		}
		b, _ := json.MarshalIndent(saved, "", "  ")
		return okResult(fmt.Sprintf("Uploaded %s/%s (%s, %s)\n%s", args.Project, saved.Path, saved.Category, store.FormatBytes(saved.SizeBytes), string(b)))

	case "hvault_list_files":
		var args struct {
			Project string `json:"project"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		res, err := s.api.ListFiles(ctx, args.Project)
		if err != nil {
			return errResult(err.Error())
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return okResult(string(b))

	case "hvault_download_file":
		var args struct {
			Project    string `json:"project"`
			RemotePath string `json:"remote_path"`
			LocalPath  string `json:"local_path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		normRemote, err := handoff.ValidateFilePath(args.RemotePath)
		if err != nil {
			return errResult(err.Error())
		}
		meta, data, err := s.api.DownloadFile(ctx, args.Project, normRemote)
		if err != nil {
			return errResult(err.Error())
		}
		dest := strings.TrimSpace(args.LocalPath)
		if dest == "" && s.workDir != "" {
			dest = client.LocalFilePath(s.workDir, args.Project, normRemote)
		}
		if dest != "" {
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return errResult("failed to create local directory: " + err.Error())
			}
			if err := os.WriteFile(dest, data, 0o644); err != nil {
				return errResult("failed to write file: " + err.Error())
			}
		}
		summary := fmt.Sprintf("Downloaded %s/%s (%s, %s)", args.Project, normRemote, meta.Category, store.FormatBytes(meta.SizeBytes))
		if dest != "" {
			summary += fmt.Sprintf(" -> %s", dest)
		}
		if len(data) <= 64*1024 && utf8.Valid(data) {
			summary += "\n\n" + string(data)
		}
		return okResult(summary)

	case "hvault_delete_file":
		var args struct {
			Project    string `json:"project"`
			RemotePath string `json:"remote_path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return errResult("invalid arguments: " + err.Error())
		}
		if err := handoff.ValidateProjectName(args.Project); err != nil {
			return errResult(err.Error())
		}
		normRemote, err := handoff.ValidateFilePath(args.RemotePath)
		if err != nil {
			return errResult(err.Error())
		}
		if err := s.api.DeleteFile(ctx, args.Project, normRemote); err != nil {
			return errResult(err.Error())
		}
		return okResult(fmt.Sprintf("Deleted %s/%s", args.Project, normRemote))

	default:
		return errResult("unknown tool: " + name)
	}
}

func okResult(text string) toolResult {
	return toolResult{
		Content: []toolContent{{Type: "text", Text: text}},
	}
}

func errResult(msg string) toolResult {
	return toolResult{
		Content: []toolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
