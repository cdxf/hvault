package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// APIError represents a non-2xx HTTP response from the hvault API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("hvault API error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("hvault API error (%d)", e.StatusCode)
}

// Client is an HTTP client for the hvault v1 API.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// New creates a new Client.
func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}
}

type CreateProjectResult struct {
	Name          string    `json:"name"`
	LatestVersion int       `json:"latest_version"`
	Status        string    `json:"status"`
	LastAgent     string    `json:"last_agent"`
	UpdatedAt     time.Time `json:"updated_at"`
	Markdown      string    `json:"markdown"`
}

type PushResult struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
}

type PopResult struct {
	Version   int
	UpdatedAt string
	LastAgent string
	Markdown  string
}

type ProjectSummary struct {
	Name          string    `json:"name"`
	LatestVersion int       `json:"latest_version"`
	Status        string    `json:"status"`
	LastAgent     string    `json:"last_agent"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type AuthSessionResult struct {
	SessionID  string    `json:"session_id"`
	PollSecret string    `json:"poll_secret"`
	LoginURL   string    `json:"login_url"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type UserSummary struct {
	ID               string `json:"id"`
	Email            string `json:"email"`
	Name             string `json:"name"`
	MembershipTier   string `json:"membership_tier"`
	MembershipStatus string `json:"membership_status"`
}

type PollAuthResult struct {
	Status string       `json:"status"`
	Token  string       `json:"token,omitempty"`
	User   *UserSummary `json:"user,omitempty"`
}

type MeResult struct {
	OwnerID             string     `json:"owner_id"`
	Email               string     `json:"email,omitempty"`
	Name                string     `json:"name,omitempty"`
	MembershipTier      string     `json:"membership_tier"`
	MembershipStatus    string     `json:"membership_status"`
	MembershipExpiresAt *time.Time `json:"membership_expires_at,omitempty"`
	ProjectCount        int        `json:"project_count"`
	ProjectLimit        int        `json:"project_limit"`
	StorageUsedBytes    int64      `json:"storage_used_bytes"`
	StorageLimitBytes   int64      `json:"storage_limit_bytes"`
	RetentionDays       int        `json:"retention_days"`
	RetentionPolicy     string     `json:"retention_policy"`
}

type ProjectFile struct {
	Path        string    `json:"path"`
	Category    string    `json:"category"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ListFilesResult struct {
	Files      []ProjectFile `json:"files"`
	TotalBytes int64         `json:"total_bytes"`
}

func (c *Client) CreateAuthSession(ctx context.Context) (AuthSessionResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/auth/sessions", nil)
	if err != nil {
		return AuthSessionResult{}, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return AuthSessionResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return AuthSessionResult{}, decodeAPIError(resp)
	}
	var out AuthSessionResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return AuthSessionResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) PollAuthSession(ctx context.Context, sessionID, pollSecret string) (PollAuthResult, error) {
	endpoint := fmt.Sprintf("%s/v1/auth/sessions/%s", c.BaseURL, url.PathEscape(sessionID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PollAuthResult{}, err
	}
	req.Header.Set("X-Hvault-Poll-Secret", pollSecret)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return PollAuthResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return PollAuthResult{}, decodeAPIError(resp)
	}
	var out PollAuthResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PollAuthResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) Me(ctx context.Context) (MeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/me", nil)
	if err != nil {
		return MeResult{}, err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return MeResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return MeResult{}, decodeAPIError(resp)
	}
	var out MeResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return MeResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) CreateProject(ctx context.Context, name, agent string) (CreateProjectResult, error) {
	payload := map[string]string{"name": name}
	if strings.TrimSpace(agent) != "" {
		payload["agent"] = strings.TrimSpace(agent)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return CreateProjectResult{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/projects", bytes.NewReader(body))
	if err != nil {
		return CreateProjectResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return CreateProjectResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return CreateProjectResult{}, decodeAPIError(resp)
	}

	var out CreateProjectResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return CreateProjectResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) Push(ctx context.Context, name, markdown, agent string) (PushResult, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/push", c.BaseURL, url.PathEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(markdown))
	if err != nil {
		return PushResult{}, err
	}
	req.Header.Set("Content-Type", "text/markdown; charset=utf-8")
	if strings.TrimSpace(agent) != "" {
		req.Header.Set("X-Hvault-Agent", strings.TrimSpace(agent))
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return PushResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return PushResult{}, decodeAPIError(resp)
	}

	var out PushResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return PushResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) Pop(ctx context.Context, name string, version *int) (PopResult, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/latest", c.BaseURL, url.PathEscape(name))
	if version != nil {
		endpoint += "?version=" + strconv.Itoa(*version)
	}
	return c.fetchSnapshot(ctx, endpoint)
}

// PopPrevious fetches the snapshot immediately preceding the latest version (latest - 1).
func (c *Client) PopPrevious(ctx context.Context, name string) (PopResult, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/latest?version=prev", c.BaseURL, url.PathEscape(name))
	return c.fetchSnapshot(ctx, endpoint)
}

func (c *Client) fetchSnapshot(ctx context.Context, endpoint string) (PopResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PopResult{}, err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return PopResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return PopResult{}, decodeAPIError(resp)
	}

	mdBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return PopResult{}, fmt.Errorf("read response: %w", err)
	}

	ver, _ := strconv.Atoi(resp.Header.Get("X-Hvault-Version"))
	return PopResult{
		Version:   ver,
		UpdatedAt: resp.Header.Get("X-Hvault-Updated-At"),
		LastAgent: resp.Header.Get("X-Hvault-Last-Agent"),
		Markdown:  string(mdBytes),
	}, nil
}

func (c *Client) ListProjects(ctx context.Context) ([]ProjectSummary, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/projects", nil)
	if err != nil {
		return nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, decodeAPIError(resp)
	}

	var wrapper struct {
		Projects []ProjectSummary `json:"projects"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&wrapper); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return wrapper.Projects, nil
}

func escapeFilePath(relPath string) string {
	segs := strings.Split(strings.ReplaceAll(relPath, "\\", "/"), "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func (c *Client) UploadFile(ctx context.Context, project, remotePath, category, contentType string, data []byte) (ProjectFile, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/files/%s", c.BaseURL, url.PathEscape(project), escapeFilePath(remotePath))
	if strings.TrimSpace(category) != "" {
		endpoint += "?category=" + url.QueryEscape(strings.TrimSpace(category))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(data))
	if err != nil {
		return ProjectFile{}, err
	}
	if strings.TrimSpace(contentType) == "" {
		contentType = http.DetectContentType(data)
	}
	req.Header.Set("Content-Type", contentType)
	if strings.TrimSpace(category) != "" {
		req.Header.Set("X-Hvault-Category", strings.TrimSpace(category))
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return ProjectFile{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return ProjectFile{}, decodeAPIError(resp)
	}

	var out ProjectFile
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ProjectFile{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) ListFiles(ctx context.Context, project string) (ListFilesResult, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/files", c.BaseURL, url.PathEscape(project))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ListFilesResult{}, err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return ListFilesResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ListFilesResult{}, decodeAPIError(resp)
	}

	var out ListFilesResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ListFilesResult{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (c *Client) DownloadFile(ctx context.Context, project, remotePath string) (ProjectFile, []byte, error) {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/files/%s", c.BaseURL, url.PathEscape(project), escapeFilePath(remotePath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ProjectFile{}, nil, err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return ProjectFile{}, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ProjectFile{}, nil, decodeAPIError(resp)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return ProjectFile{}, nil, fmt.Errorf("read file response: %w", err)
	}
	updatedAt, _ := time.Parse(time.RFC3339, resp.Header.Get("X-Hvault-Updated-At"))
	meta := ProjectFile{
		Path:        remotePath,
		Category:    resp.Header.Get("X-Hvault-Category"),
		ContentType: resp.Header.Get("Content-Type"),
		SizeBytes:   int64(len(data)),
		SHA256:      resp.Header.Get("X-Hvault-SHA256"),
		UpdatedAt:   updatedAt,
	}
	return meta, data, nil
}

func (c *Client) DeleteFile(ctx context.Context, project, remotePath string) error {
	endpoint := fmt.Sprintf("%s/v1/projects/%s/files/%s", c.BaseURL, url.PathEscape(project), escapeFilePath(remotePath))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	c.setAuth(req)

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return decodeAPIError(resp)
	}
	return nil
}

// LocalFilePath returns .hvault/<project>/files/<remotePath> under workDir.
func LocalFilePath(workDir, project, remotePath string) string {
	return filepath.Join(workDir, ".hvault", project, "files", filepath.FromSlash(remotePath))
}

func (c *Client) setAuth(req *http.Request) {
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return http.DefaultClient
}

func decodeAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var errResp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil && errResp.Error != "" {
		return &APIError{StatusCode: resp.StatusCode, Message: errResp.Error}
	}
	return &APIError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(body))}
}

// LocalHandoffPath returns .hvault/<project>/handoff.md under workDir.
func LocalHandoffPath(workDir, project string) string {
	return filepath.Join(workDir, ".hvault", project, "handoff.md")
}

// WriteLocalHandoff saves handoff.md into the local .hvault/<project>/ directory.
func WriteLocalHandoff(workDir, project, markdown string) (string, error) {
	p := LocalHandoffPath(workDir, project)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", fmt.Errorf("create local dir: %w", err)
	}
	if err := os.WriteFile(p, []byte(markdown), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", p, err)
	}
	return p, nil
}

// ReadLocalHandoff reads .hvault/<project>/handoff.md from workDir.
func ReadLocalHandoff(workDir, project string) (string, error) {
	p := LocalHandoffPath(workDir, project)
	data, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("local handoff not found at %s (run 'hvault create %s' or 'hvault pop %s' first)", p, project, project)
		}
		return "", err
	}
	return string(data), nil
}
