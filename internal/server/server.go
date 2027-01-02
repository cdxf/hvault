package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hvault/hvault/internal/handoff"
	"github.com/hvault/hvault/internal/polar"
	"github.com/hvault/hvault/internal/store"
)

const (
	maxBodyBytes       = 2 << 20   // 2 MiB limit for handoff.md payloads
	maxFileUploadBytes = 256 << 20 // 256 MiB per-file upload cap (overall user storage quota still enforced)
)

type contextKey string

const (
	ownerIDKey  contextKey = "owner_id"
	authUserKey contextKey = "auth_user"
)

// Options configures the hvault HTTP server.
type Options struct {
	Tokens             map[string]string // optional static bearer tokens (token -> ownerID)
	PublicURL          string            // external base URL (e.g. https://hvault.example.com)
	SessionSecret      string            // HMAC secret for web member session cookies (random if empty)
	GoogleClientID     string
	GoogleClientSecret string
	DevAuth            bool // enables local simulated Google login form for development
	GoogleAuthURL      string
	GoogleTokenURL     string
	GoogleUserInfoURL  string
	PolarAccessToken      string
	PolarWebhookSecret    string
	PolarAPIBase          string // optional override (default: https://api.polar.sh)
	PolarPass30ProductID  string
	PolarPass90ProductID  string
	PolarPass180ProductID        string
	PolarPass365ProductID        string
	PolarPack100GProductID       string
	PolarPack300GProductID       string
	PolarPack1TBProductID        string
	PolarSandboxAccessToken      string
	PolarSandboxWebhookSecret    string
	PolarSandboxAPIBase          string // optional override (default: https://sandbox-api.polar.sh)
	PolarSandboxPass30ProductID  string
	PolarSandboxPass90ProductID  string
	PolarSandboxPass180ProductID string
	PolarSandboxPass365ProductID string
	PolarSandboxPack100GProductID string
	PolarSandboxPack300GProductID string
	PolarSandboxPack1TBProductID  string
	InternalAPISecret            string   // shared secret protecting /v1/internal/*
	ExternalReturnOrigins []string // allowlisted origins for external checkout return_url
	PartnerSyncURL        string   // outbound webhook URL on partner (go_server) for plan activation sync
	PartnerSyncSecret     string   // HMAC signing secret for outbound partner sync webhooks
	BinDir                string   // optional directory containing prebuilt hvault-<os>-<arch> binaries
	HTTPClient            *http.Client
}

// Server serves the hvault HTTP API v1 and Google OAuth login pages.
type Server struct {
	store                 store.Store
	tokens                map[string]string
	publicURL             string
	sessionSecret         []byte
	googleClientID        string
	googleClientSec       string
	devAuth               bool
	googleAuthURL         string
	googleTokenURL        string
	googleUserInfoURL     string
	polarClient           *polar.Client
	polarWebhookSecret    string
	polarPass30ProductID  string
	polarPass90ProductID  string
	polarPass180ProductID        string
	polarPass365ProductID        string
	polarPack100GProductID       string
	polarPack300GProductID       string
	polarPack1TBProductID        string
	polarSandboxClient           *polar.Client
	polarSandboxWebhookSecret    string
	polarSandboxPass30ProductID  string
	polarSandboxPass90ProductID  string
	polarSandboxPass180ProductID string
	polarSandboxPass365ProductID string
	polarSandboxPack100GProductID string
	polarSandboxPack300GProductID string
	polarSandboxPack1TBProductID  string
	healthMu                     sync.Mutex
	healthCache                  paymentHealthResponse
	healthCacheAt                time.Time
	checkoutCacheMu              sync.Mutex
	checkoutCache                map[checkoutCacheKey]cachedPolarCheckout
	internalAPISecret            string
	externalReturnOrigins []string
	partnerSyncURL        string
	partnerSyncSecret     string
	binDir                string
	buildMu               sync.Mutex
	httpClient            *http.Client
	now                   func() time.Time
	mux                   *http.ServeMux
}

// New creates a new hvault API Server with static tokens.
func New(st store.Store, tokens map[string]string) *Server {
	return NewWithOptions(st, Options{Tokens: tokens})
}

// NewWithOptions creates a new hvault API Server with full auth and membership configuration.
func NewWithOptions(st store.Store, opts Options) *Server {
	tokCopy := make(map[string]string, len(opts.Tokens))
	for k, v := range opts.Tokens {
		tokCopy[k] = v
	}
	googleAuthURL := opts.GoogleAuthURL
	if googleAuthURL == "" {
		googleAuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
	}
	googleTokenURL := opts.GoogleTokenURL
	if googleTokenURL == "" {
		googleTokenURL = "https://oauth2.googleapis.com/token"
	}
	googleUserInfoURL := opts.GoogleUserInfoURL
	if googleUserInfoURL == "" {
		googleUserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	}
	httpCli := opts.HTTPClient
	if httpCli == nil {
		httpCli = &http.Client{Timeout: 10 * time.Second}
	}

	secret := []byte(strings.TrimSpace(opts.SessionSecret))
	if len(secret) == 0 {
		if randHex, err := randomHex(32); err == nil {
			secret = []byte(randHex)
		} else {
			secret = []byte("hvault-ephemeral-session-key")
		}
	}

	var polarCli *polar.Client
	if strings.TrimSpace(opts.PolarAccessToken) != "" {
		polarCli = polar.New(opts.PolarAccessToken, opts.PolarAPIBase)
		polarCli.HTTPClient = httpCli
	}
	var polarSandboxCli *polar.Client
	if strings.TrimSpace(opts.PolarSandboxAccessToken) != "" {
		sbBase := strings.TrimSpace(opts.PolarSandboxAPIBase)
		if sbBase == "" {
			sbBase = polar.SandboxAPIBase
		}
		polarSandboxCli = polar.New(opts.PolarSandboxAccessToken, sbBase)
		polarSandboxCli.HTTPClient = httpCli
	}

	s := &Server{
		store:                 st,
		tokens:                tokCopy,
		publicURL:             strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/"),
		sessionSecret:         secret,
		googleClientID:        strings.TrimSpace(opts.GoogleClientID),
		googleClientSec:       strings.TrimSpace(opts.GoogleClientSecret),
		devAuth:               opts.DevAuth,
		googleAuthURL:         googleAuthURL,
		googleTokenURL:        googleTokenURL,
		googleUserInfoURL:     googleUserInfoURL,
		polarClient:           polarCli,
		polarWebhookSecret:    strings.TrimSpace(opts.PolarWebhookSecret),
		polarPass30ProductID:  strings.TrimSpace(opts.PolarPass30ProductID),
		polarPass90ProductID:  strings.TrimSpace(opts.PolarPass90ProductID),
		polarPass180ProductID:        strings.TrimSpace(opts.PolarPass180ProductID),
		polarPass365ProductID:        strings.TrimSpace(opts.PolarPass365ProductID),
		polarPack100GProductID:       strings.TrimSpace(opts.PolarPack100GProductID),
		polarPack300GProductID:       strings.TrimSpace(opts.PolarPack300GProductID),
		polarPack1TBProductID:        strings.TrimSpace(opts.PolarPack1TBProductID),
		polarSandboxClient:           polarSandboxCli,
		polarSandboxWebhookSecret:    strings.TrimSpace(opts.PolarSandboxWebhookSecret),
		polarSandboxPass30ProductID:  strings.TrimSpace(opts.PolarSandboxPass30ProductID),
		polarSandboxPass90ProductID:  strings.TrimSpace(opts.PolarSandboxPass90ProductID),
		polarSandboxPass180ProductID: strings.TrimSpace(opts.PolarSandboxPass180ProductID),
		polarSandboxPass365ProductID: strings.TrimSpace(opts.PolarSandboxPass365ProductID),
		polarSandboxPack100GProductID: strings.TrimSpace(opts.PolarSandboxPack100GProductID),
		polarSandboxPack300GProductID: strings.TrimSpace(opts.PolarSandboxPack300GProductID),
		polarSandboxPack1TBProductID:  strings.TrimSpace(opts.PolarSandboxPack1TBProductID),
		internalAPISecret:            strings.TrimSpace(opts.InternalAPISecret),
		externalReturnOrigins: parseAllowedOrigins(opts.ExternalReturnOrigins),
		partnerSyncURL:        strings.TrimSpace(opts.PartnerSyncURL),
		partnerSyncSecret:     strings.TrimSpace(opts.PartnerSyncSecret),
		binDir:                strings.TrimSpace(opts.BinDir),
		httpClient:            httpCli,
		now:                   func() time.Time { return time.Now().UTC() },
		mux:                   http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /{$}", s.handleLandingPage)
	s.mux.HandleFunc("GET /pricing", s.handlePricingPage)
	s.mux.HandleFunc("GET /pay", s.handleExternalPayPage)
	s.mux.HandleFunc("GET /assets/polar-embed.js", s.handlePolarEmbedJS)
	s.mux.HandleFunc("GET /assets/styles.css", s.handlePartnerStylesCSS)
	s.mux.HandleFunc("GET /assets/app.js", s.handlePartnerAppJS)
	s.mux.HandleFunc("GET /terms", s.handleTermsPage)
	s.mux.HandleFunc("GET /privacy", s.handlePrivacyPage)
	s.mux.HandleFunc("GET /dmca", s.handleDMCAPage)
	s.mux.HandleFunc("GET /partials/install", s.handlePartialInstall)
	s.mux.HandleFunc("GET /partials/workflow", s.handlePartialWorkflow)
	s.mux.HandleFunc("GET /partials/quickstart", s.handlePartialQuickstart)
	s.mux.HandleFunc("GET /login.sh", s.handleLoginScript)
	s.mux.HandleFunc("GET /install.sh", s.handleLoginScript)
	s.mux.HandleFunc("GET /login.ps1", s.handleInstallPS1)
	s.mux.HandleFunc("GET /install.ps1", s.handleInstallPS1)
	s.mux.HandleFunc("GET /downloads/hvault/{goos}/{goarch}", s.handleDownloadCLI)
	s.mux.HandleFunc("GET /v1/cli/version", s.handleCLIVersion)
	s.mux.HandleFunc("GET /member", s.handleMemberPage)
	s.mux.HandleFunc("GET /member/projects/{name}", s.handleMemberProjectView)
	s.mux.HandleFunc("GET /member/projects/{name}/files/{path...}", s.handleMemberDownloadFile)
	s.mux.HandleFunc("POST /member/tokens", s.handleMemberCreateToken)
	s.mux.HandleFunc("POST /member/checkout", s.handleMemberCheckout)
	s.mux.HandleFunc("GET /member/billing", s.handleMemberBillingPage)
	s.mux.HandleFunc("GET /member/billing/orders/{id}/invoice", s.handleMemberDownloadInvoice)
	s.mux.HandleFunc("POST /member/billing-portal", s.handleMemberBillingPortal)
	s.mux.HandleFunc("POST /v1/webhooks/polar", s.handlePolarWebhook)

	// Internal partner API (protected by HVAULT_INTERNAL_API_SECRET).
	s.mux.Handle("GET /v1/internal/health/payment", s.requireInternalAuth(http.HandlerFunc(s.handleInternalPaymentHealth)))
	s.mux.Handle("POST /v1/internal/pay-sessions", s.requireInternalAuth(http.HandlerFunc(s.handleInternalCreatePaySession)))
	s.mux.Handle("POST /v1/internal/links", s.requireInternalAuth(http.HandlerFunc(s.handleInternalUpsertLink)))
	s.mux.Handle("GET /v1/internal/links", s.requireInternalAuth(http.HandlerFunc(s.handleInternalGetLink)))
	s.mux.Handle("DELETE /v1/internal/links", s.requireInternalAuth(http.HandlerFunc(s.handleInternalDeleteLink)))
	s.mux.Handle("GET /v1/internal/sync-events", s.requireInternalAuth(http.HandlerFunc(s.handleInternalListSyncEvents)))
	s.mux.Handle("POST /v1/internal/sync-events/{event_id}/retry", s.requireInternalAuth(http.HandlerFunc(s.handleInternalRetrySyncEvent)))
	s.mux.Handle("POST /v1/internal/visitors/sync", s.requireInternalAuth(http.HandlerFunc(s.handleInternalSyncVisitors)))
	s.mux.Handle("GET /v1/internal/visitors", s.requireInternalAuth(http.HandlerFunc(s.handleInternalListVisitors)))
	s.mux.HandleFunc("GET /auth/web/login", s.handleWebLoginStart)
	s.mux.HandleFunc("POST /auth/logout", s.handleWebLogout)
	s.mux.HandleFunc("GET /healthz", s.handleHealth)

	// Browser/CLI login & Google OAuth routes.
	s.mux.HandleFunc("POST /v1/auth/sessions", s.handleCreateAuthSession)
	s.mux.HandleFunc("GET /v1/auth/sessions/{id}", s.handlePollAuthSession)
	s.mux.HandleFunc("GET /auth/login", s.handleLoginPage)
	s.mux.HandleFunc("GET /auth/google/start", s.handleGoogleStart)
	s.mux.HandleFunc("GET /auth/google/callback", s.handleGoogleCallback)
	if s.devAuth {
		s.mux.HandleFunc("POST /auth/dev/login", s.handleDevLogin)
	}

	// Authenticated API v1 routes.
	s.mux.Handle("GET /v1/me", s.requireAuth(http.HandlerFunc(s.handleMe)))
	s.mux.Handle("POST /v1/projects", s.requireAuth(http.HandlerFunc(s.handleCreateProject)))
	s.mux.Handle("GET /v1/projects", s.requireAuth(http.HandlerFunc(s.handleListProjects)))
	s.mux.Handle("POST /v1/projects/{name}/push", s.requireAuth(http.HandlerFunc(s.handlePush)))
	s.mux.Handle("GET /v1/projects/{name}/latest", s.requireAuth(http.HandlerFunc(s.handleLatest)))
	s.mux.Handle("GET /v1/projects/{name}/files", s.requireAuth(http.HandlerFunc(s.handleListFiles)))
	s.mux.Handle("PUT /v1/projects/{name}/files/{path...}", s.requireAuth(http.HandlerFunc(s.handleUploadFile)))
	s.mux.Handle("GET /v1/projects/{name}/files/{path...}", s.requireAuth(http.HandlerFunc(s.handleDownloadFile)))
	s.mux.Handle("DELETE /v1/projects/{name}/files/{path...}", s.requireAuth(http.HandlerFunc(s.handleDeleteFile)))
}

// PurgeExpiredData runs a retention cleanup pass using the server clock.
func (s *Server) PurgeExpiredData(ctx context.Context) (store.PurgeResult, error) {
	return s.store.PurgeExpiredData(ctx, s.now())
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeError(w, http.StatusUnauthorized, "missing or invalid Authorization header")
			return
		}
		presented := strings.TrimSpace(auth[len(prefix):])
		if presented == "" {
			writeError(w, http.StatusUnauthorized, "empty bearer token")
			return
		}

		// 1. Check static workspace tokens (dev/CI).
		var matchedOwner string
		found := false
		for tok, owner := range s.tokens {
			if subtle.ConstantTimeCompare([]byte(presented), []byte(tok)) == 1 {
				matchedOwner = owner
				found = true
			}
		}
		if found {
			ctx := context.WithValue(r.Context(), ownerIDKey, matchedOwner)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// 2. Check member API tokens stored in SQLite (hashed with SHA-256).
		tokenHash := hashToken(presented)
		user, err := s.store.LookupUserByTokenHash(r.Context(), tokenHash, s.now())
		if errors.Is(err, store.ErrTokenNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "authentication lookup failed")
			return
		}
		if user.MembershipStatus != "active" {
			writeError(w, http.StatusForbidden, "membership is not active")
			return
		}

		ctx := context.WithValue(r.Context(), ownerIDKey, user.ID)
		ctx = context.WithValue(ctx, authUserKey, &user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func ownerFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ownerIDKey).(string)
	return v
}

func userFromContext(ctx context.Context) *store.User {
	u, _ := ctx.Value(authUserKey).(*store.User)
	return u
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

type meResponse struct {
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
	ExtraStorageBytes   int64      `json:"extra_storage_bytes,omitempty"`
	RetentionDays       int        `json:"retention_days"`
	RetentionPolicy     string     `json:"retention_policy"`
}

func (s *Server) storageLimitForRequest(r *http.Request) (int64, string) {
	if u := userFromContext(r.Context()); u != nil {
		tier := u.EffectiveTier(s.now())
		return store.StorageLimitForTier(tier) + u.ExtraStorageBytes, tier
	}
	return store.StorageLimitProBytes, "workspace-token"
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	ownerID := ownerFromContext(r.Context())
	count, err := s.store.CountProjects(r.Context(), ownerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load account summary")
		return
	}
	usedBytes, err := s.store.TotalStorageBytes(r.Context(), ownerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load storage usage")
		return
	}
	if u := userFromContext(r.Context()); u != nil {
		now := s.now()
		tier := u.EffectiveTier(now)
		var exp *time.Time
		retentionPolicy := fmt.Sprintf("%d days", store.RetentionDays)
		if u.IsPassActive(now) {
			exp = u.MembershipExpiresAt
			retentionPolicy = fmt.Sprintf("%d days after pass ends", store.RetentionDays)
		}
		writeJSON(w, http.StatusOK, meResponse{
			OwnerID:             u.ID,
			Email:               u.Email,
			Name:                u.Name,
			MembershipTier:      tier,
			MembershipStatus:    u.MembershipStatus,
			MembershipExpiresAt: exp,
			ProjectCount:        count,
			ProjectLimit:        store.ProjectLimitForTier(tier),
			StorageUsedBytes:    usedBytes,
			StorageLimitBytes:   store.StorageLimitForTier(tier) + u.ExtraStorageBytes,
			ExtraStorageBytes:   u.ExtraStorageBytes,
			RetentionDays:       store.RetentionDays,
			RetentionPolicy:     retentionPolicy,
		})
		return
	}
	writeJSON(w, http.StatusOK, meResponse{
		OwnerID:           ownerID,
		MembershipTier:    "workspace-token",
		MembershipStatus:  "active",
		ProjectCount:      count,
		ProjectLimit:      -1,
		StorageUsedBytes:  usedBytes,
		StorageLimitBytes: store.StorageLimitProBytes,
		RetentionDays:     store.RetentionDays,
		RetentionPolicy:   fmt.Sprintf("%d days", store.RetentionDays),
	})
}

type createProjectRequest struct {
	Name  string `json:"name"`
	Agent string `json:"agent,omitempty"`
}

type createProjectResponse struct {
	Name          string    `json:"name"`
	LatestVersion int       `json:"latest_version"`
	Status        string    `json:"status"`
	LastAgent     string    `json:"last_agent"`
	UpdatedAt     time.Time `json:"updated_at"`
	Markdown      string    `json:"markdown"`
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	var req createProjectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if err := handoff.ValidateProjectName(req.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ownerID := ownerFromContext(r.Context())
	if u := userFromContext(r.Context()); u != nil {
		tier := u.EffectiveTier(s.now())
		limit := store.ProjectLimitForTier(tier)
		if limit >= 0 {
			count, err := s.store.CountProjects(r.Context(), ownerID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to check membership quota")
				return
			}
			if count >= limit {
				writeError(w, http.StatusPaymentRequired, fmt.Sprintf("project limit reached for %s tier (%d projects); purchase a 30/90/180/365-day pass to unlock unlimited projects", tier, limit))
				return
			}
		}
	}

	agent := strings.TrimSpace(req.Agent)
	if agent == "" {
		agent = strings.TrimSpace(r.Header.Get("X-Hvault-Agent"))
	}
	if agent == "" {
		agent = "hvault-cli"
	}

	now := s.now()
	initialMD := handoff.DefaultTemplate(req.Name, agent, now)
	meta := handoff.ParseMetadata(initialMD)

	proj, snap, err := s.store.CreateProject(r.Context(), ownerID, req.Name, initialMD, agent, meta.Status, now)
	if errors.Is(err, store.ErrProjectExists) {
		writeError(w, http.StatusConflict, "project already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create project")
		return
	}

	writeJSON(w, http.StatusCreated, createProjectResponse{
		Name:          proj.Name,
		LatestVersion: proj.LatestVersion,
		Status:        proj.Status,
		LastAgent:     proj.LastAgent,
		UpdatedAt:     proj.UpdatedAt,
		Markdown:      snap.MarkdownBody,
	})
}

type pushJSONRequest struct {
	Markdown string `json:"markdown"`
	Agent    string `json:"agent,omitempty"`
}

type pushResponse struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	var markdown string
	var agent string

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/json") {
		var req pushJSONRequest
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		markdown = req.Markdown
		agent = strings.TrimSpace(req.Agent)
	} else {
		markdown = string(bodyBytes)
		agent = strings.TrimSpace(r.Header.Get("X-Hvault-Agent"))
	}

	if strings.TrimSpace(markdown) == "" {
		writeError(w, http.StatusBadRequest, "markdown content cannot be empty")
		return
	}

	ownerID := ownerFromContext(r.Context())
	storageLimit, tier := s.storageLimitForRequest(r)
	usedBytes, err := s.store.TotalStorageBytes(r.Context(), ownerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check storage quota")
		return
	}
	if usedBytes+int64(len(markdown)) > storageLimit {
		writeError(w, http.StatusPaymentRequired, fmt.Sprintf("storage quota exceeded for %s tier (%s / %s used); delete unused files or purchase a pass for %s storage",
			tier, store.FormatBytes(usedBytes), store.FormatBytes(storageLimit), store.FormatBytes(store.StorageLimitProBytes)))
		return
	}

	meta := handoff.ParseMetadata(markdown)
	if agent == "" {
		agent = meta.LastAgent
	}

	snap, err := s.store.PushSnapshot(r.Context(), ownerID, name, markdown, agent, meta.Status, s.now())
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save snapshot")
		return
	}

	writeJSON(w, http.StatusCreated, pushResponse{
		Version:   snap.Version,
		CreatedAt: snap.CreatedAt,
	})
}

func (s *Server) handleLatest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var versionPtr *int
	vStr := strings.TrimSpace(r.URL.Query().Get("version"))
	prevStr := strings.TrimSpace(r.URL.Query().Get("prev"))
	if strings.EqualFold(vStr, "prev") || strings.EqualFold(vStr, "previous") || strings.EqualFold(prevStr, "true") || prevStr == "1" {
		proj, err := s.store.GetProject(r.Context(), ownerFromContext(r.Context()), name)
		if errors.Is(err, store.ErrProjectNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load project")
			return
		}
		if proj.LatestVersion <= 0 {
			writeError(w, http.StatusNotFound, "no previous snapshot version exists")
			return
		}
		prevVer := proj.LatestVersion - 1
		versionPtr = &prevVer
	} else if vStr != "" {
		v, err := strconv.Atoi(vStr)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid version query parameter")
			return
		}
		versionPtr = &v
	}

	snap, err := s.store.GetSnapshot(r.Context(), ownerFromContext(r.Context()), name, versionPtr)
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if errors.Is(err, store.ErrSnapshotNotFound) {
		writeError(w, http.StatusNotFound, "snapshot version not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to fetch snapshot")
		return
	}

	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Hvault-Version", strconv.Itoa(snap.Version))
	w.Header().Set("X-Hvault-Updated-At", snap.CreatedAt.UTC().Format(time.RFC3339))
	if snap.LastAgent != "" {
		w.Header().Set("X-Hvault-Last-Agent", snap.LastAgent)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, snap.MarkdownBody)
}

type listProjectsResponse struct {
	Projects []store.Project `json:"projects"`
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	projects, err := s.store.ListProjects(r.Context(), ownerFromContext(r.Context()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list projects")
		return
	}
	writeJSON(w, http.StatusOK, listProjectsResponse{Projects: projects})
}

type listFilesResponse struct {
	Files      []store.ProjectFile `json:"files"`
	TotalBytes int64               `json:"total_bytes"`
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	files, err := s.store.ListProjectFiles(r.Context(), ownerFromContext(r.Context()), name)
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list project files")
		return
	}
	var total int64
	for _, f := range files {
		total += f.SizeBytes
	}
	writeJSON(w, http.StatusOK, listFilesResponse{Files: files, TotalBytes: total})
}

func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	relPath, err := handoff.ValidateFilePath(r.PathValue("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ownerID := ownerFromContext(r.Context())
	if _, err := s.store.GetProject(r.Context(), ownerID, name); errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load project")
		return
	}

	storageLimit, tier := s.storageLimitForRequest(r)
	usedBytes, err := s.store.TotalStorageBytes(r.Context(), ownerID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check storage quota")
		return
	}
	var existingSize int64
	if existing, err := s.store.GetProjectFileMeta(r.Context(), ownerID, name, relPath); err == nil {
		existingSize = existing.SizeBytes
	}

	remaining := storageLimit - (usedBytes - existingSize)
	if remaining < 0 {
		remaining = 0
	}
	readLimit := int64(maxFileUploadBytes)
	if remaining < readLimit {
		readLimit = remaining
	}

	// Read up to readLimit+1 so we can distinguish quota overflow vs read errors cleanly.
	data, err := io.ReadAll(io.LimitReader(r.Body, readLimit+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read file payload")
		return
	}
	if int64(len(data)) > remaining {
		writeError(w, http.StatusPaymentRequired, fmt.Sprintf("storage quota exceeded for %s tier (%s / %s used); delete unused files or purchase a pass for %s storage",
			tier, store.FormatBytes(usedBytes), store.FormatBytes(storageLimit), store.FormatBytes(store.StorageLimitProBytes)))
		return
	}
	if int64(len(data)) > maxFileUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("single file exceeds maximum upload size (%s)", store.FormatBytes(maxFileUploadBytes)))
		return
	}

	category := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if category == "" {
		category = strings.ToLower(strings.TrimSpace(r.Header.Get("X-Hvault-Category")))
	}
	if category != store.FileCategoryExternal && category != store.FileCategoryScratch {
		if strings.HasPrefix(strings.ToLower(relPath), "external/") {
			category = store.FileCategoryExternal
		} else {
			category = store.FileCategoryScratch
		}
	}

	contentType := strings.TrimSpace(r.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}

	saved, err := s.store.PutProjectFile(r.Context(), ownerID, name, relPath, category, contentType, data, s.now())
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save file")
		return
	}

	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	relPath, err := handoff.ValidateFilePath(r.PathValue("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	meta, data, err := s.store.GetProjectFile(r.Context(), ownerFromContext(r.Context()), name, relPath)
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if errors.Is(err, store.ErrFileNotFound) {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load file")
		return
	}

	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.SizeBytes, 10))
	w.Header().Set("X-Hvault-Category", meta.Category)
	w.Header().Set("X-Hvault-SHA256", meta.SHA256)
	w.Header().Set("X-Hvault-Updated-At", meta.UpdatedAt.UTC().Format(time.RFC3339))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := handoff.ValidateProjectName(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	relPath, err := handoff.ValidateFilePath(r.PathValue("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	err = s.store.DeleteProjectFile(r.Context(), ownerFromContext(r.Context()), name, relPath)
	if errors.Is(err, store.ErrProjectNotFound) {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if errors.Is(err, store.ErrFileNotFound) {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete file")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "path": relPath})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
