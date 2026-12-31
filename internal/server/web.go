package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/handoff"
	"github.com/hvault/hvault/internal/store"
)

//go:embed templates/*.html
var webTemplatesFS embed.FS

//go:embed assets/polar-embed.js
var polarEmbedJS []byte

var webTemplates = template.Must(template.ParseFS(webTemplatesFS, "templates/*.html"))

const (
	webSessionCookieName      = "hvault_session"
	checkoutSessionCookieName = "hvault_checkout_session"
	webSessionPrefix          = "web_"
	webSessionTTL             = 7 * 24 * time.Hour
	checkoutSessionTTL        = 2 * time.Hour
)

type installPanelData struct {
	OS        string
	PublicURL string
}

type workflowStepOption struct {
	Key   string
	Label string
}

type workflowPreviewData struct {
	ActiveStep string
	Badge      string
	Summary    string
	Snippet    string
	Steps      []workflowStepOption
}

func buildWorkflowPreview(step string) workflowPreviewData {
	steps := []workflowStepOption{
		{Key: "create", Label: "hvault create"},
		{Key: "push", Label: "hvault push"},
		{Key: "upload", Label: "hvault upload"},
		{Key: "pop", Label: "hvault pop"},
		{Key: "list", Label: "hvault list"},
	}
	switch step {
	case "upload":
		return workflowPreviewData{
			ActiveStep: "upload",
			Badge:      "Scratch & External Files",
			Summary:    "Upload scratch notes or external files outside your repo (diagrams, logs, PDFs) — 100 MB Free or 10 GB Paid — and download them on any machine.",
			Snippet: `$ hvault upload checkout-refactor .hvault/checkout-refactor/scratch/notes.txt
Uploaded .hvault/checkout-refactor/scratch/notes.txt -> checkout-refactor/scratch/notes.txt (scratch, 2.4 KB)

$ hvault upload checkout-refactor ~/Downloads/payment-flow.png
Uploaded /Users/dev/Downloads/payment-flow.png -> checkout-refactor/external/payment-flow.png (external, 184.2 KB)

$ hvault download checkout-refactor
Downloaded checkout-refactor/external/payment-flow.png -> .hvault/checkout-refactor/files/external/payment-flow.png`,
			Steps: steps,
		}
	case "push":
		return workflowPreviewData{
			ActiveStep: "push",
			Badge:      "Immutable Snapshot",
			Summary:    "Push saves your local handoff.md as the next immutable version so you can always inspect or roll back to prior agent reasoning.",
			Snippet: `$ hvault push checkout-refactor
Uploaded .hvault/checkout-refactor/handoff.md
Saved snapshot v2 (agent: claude-code, 2026-12-30T08:12:04Z)`,
			Steps: steps,
		}
	case "pop":
		return workflowPreviewData{
			ActiveStep: "pop",
			Badge:      "Instant Context",
			Summary:    "Pop streams the latest (or --version N) snapshot directly to stdout so any AI agent can resume work in under 5 seconds.",
			Snippet: `$ hvault pop checkout-refactor
# Handoff: checkout-refactor
- Status: in-progress
- Last Agent: claude-code

## Goal
Migrate billing flow to one-time Polar.sh passes without breaking existing webhooks.

## Remaining
- [ ] Add retry backoff for transient 502 responses`,
			Steps: steps,
		}
	case "list":
		return workflowPreviewData{
			ActiveStep: "list",
			Badge:      "Workspace Index",
			Summary:    "List shows every handoff project in your vault with its latest version, status, and last contributing agent.",
			Snippet: `$ hvault list
PROJECT            VER  STATUS       LAST AGENT    UPDATED
checkout-refactor  v2   in-progress  claude-code   2m ago
mobile-oauth       v5   ready        antigravity   1h ago
mcp-stdio-fix      v1   done         cursor        2d ago`,
			Steps: steps,
		}
	default:
		return workflowPreviewData{
			ActiveStep: "create",
			Badge:      "Initializes v0",
			Summary:    "Create registers a new project in your cloud vault and scaffolds a clean handoff.md template locally.",
			Snippet: `$ hvault create checkout-refactor
Created project "checkout-refactor" (v0)
Wrote template -> .hvault/checkout-refactor/handoff.md`,
			Steps: steps,
		}
	}
}

func (s *Server) signWebSession(userID string, exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s|%d", userID, exp.Unix())))
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (s *Server) verifyWebSession(cookieVal string, now time.Time) (string, bool) {
	parts := strings.SplitN(cookieVal, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	payload, sig := parts[0], parts[1]
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", false
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", false
	}
	fields := strings.SplitN(string(raw), "|", 2)
	if len(fields) != 2 {
		return "", false
	}
	expUnix, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return "", false
	}
	return fields[0], true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, userID string) {
	exp := s.now().Add(webSessionTTL)
	val := s.signWebSession(userID, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     webSessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		Expires:  exp,
		MaxAge:   int(webSessionTTL.Seconds()),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     webSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		MaxAge:   -1,
	})
}

func (s *Server) currentWebUser(r *http.Request) (*store.User, bool) {
	c, err := r.Cookie(webSessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	userID, ok := s.verifyWebSession(c.Value, s.now())
	if !ok {
		return nil, false
	}
	u, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil {
		return nil, false
	}
	return &u, true
}

func (s *Server) signCheckoutSession(userID, paySessionToken string, exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s|%s|%d", userID, paySessionToken, exp.Unix())))
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte("checkout:"))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (s *Server) verifyCheckoutSession(cookieVal string, now time.Time) (string, string, bool) {
	parts := strings.SplitN(cookieVal, ".", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	payload, sig := parts[0], parts[1]
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte("checkout:"))
	mac.Write([]byte(payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return "", "", false
	}

	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", "", false
	}
	fields := strings.SplitN(string(raw), "|", 3)
	if len(fields) != 3 || fields[0] == "" {
		return "", "", false
	}
	expUnix, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return "", "", false
	}
	return fields[0], fields[1], true
}

func (s *Server) setCheckoutSessionCookie(w http.ResponseWriter, r *http.Request, userID, paySessionToken string) {
	exp := s.now().Add(checkoutSessionTTL)
	val := s.signCheckoutSession(userID, paySessionToken, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     checkoutSessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		Expires:  exp,
		MaxAge:   int(checkoutSessionTTL.Seconds()),
	})
}

func (s *Server) clearCheckoutSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     checkoutSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		MaxAge:   -1,
	})
}

// currentCheckoutUser resolves the user for checkout-only routes:
// prefers the checkout-scoped cookie (when arriving via /pay?session=...) and falls back to the full web session.
func (s *Server) currentCheckoutUser(r *http.Request) (*store.User, string, bool) {
	if c, err := r.Cookie(checkoutSessionCookieName); err == nil && c.Value != "" {
		if userID, payToken, ok := s.verifyCheckoutSession(c.Value, s.now()); ok {
			if u, err := s.store.GetUserByID(r.Context(), userID); err == nil {
				return &u, payToken, true
			}
		}
	}
	if u, ok := s.currentWebUser(r); ok {
		return u, "", true
	}
	return nil, "", false
}

func (s *Server) handlePolarEmbedJS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(polarEmbedJS)
}

func (s *Server) handleLandingPage(w http.ResponseWriter, r *http.Request) {
	// Resolve visitor attribution (cookie/IP) and prevent Cloudflare edge caching of personalized HTML.
	visitor := s.resolveVisitor(w, r)
	r = r.WithContext(context.WithValue(r.Context(), visitorInfoKey, visitor))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Cookie")

	if visitor.IsFromPartner() {
		s.servePartnerSitePage(w, "partner_site/index.html")
		return
	}

	publicURL := s.resolvePublicURL(r)
	user, signedIn := s.currentWebUser(r)

	data := struct {
		PublicURL string
		SignedIn  bool
		User      *store.User
		ActiveNav string
		Install   installPanelData
		Workflow  workflowPreviewData
	}{
		PublicURL: publicURL,
		SignedIn:  signedIn,
		User:      user,
		ActiveNav: "home",
		Install: installPanelData{
			OS:        "win",
			PublicURL: publicURL,
		},
		Workflow: buildWorkflowPreview("create"),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "landing", data)
}

func (s *Server) handlePricingPage(w http.ResponseWriter, r *http.Request) {
	publicURL := s.resolvePublicURL(r)
	user, signedIn := s.currentWebUser(r)

	data := struct {
		PublicURL string
		SignedIn  bool
		User      *store.User
		ActiveNav string
	}{
		PublicURL: publicURL,
		SignedIn:  signedIn,
		User:      user,
		ActiveNav: "pricing",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "pricing", data)
}

func (s *Server) handleTermsPage(w http.ResponseWriter, r *http.Request) {
	visitor := s.resolveVisitor(w, r)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Cookie")
	if visitor.IsFromPartner() {
		s.servePartnerSitePage(w, "partner_site/terms/index.html")
		return
	}

	user, signedIn := s.currentWebUser(r)

	data := struct {
		SignedIn  bool
		User      *store.User
		ActiveNav string
	}{
		SignedIn:  signedIn,
		User:      user,
		ActiveNav: "terms",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "terms", data)
}

func (s *Server) handlePrivacyPage(w http.ResponseWriter, r *http.Request) {
	visitor := s.resolveVisitor(w, r)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Cookie")
	if visitor.IsFromPartner() {
		s.servePartnerSitePage(w, "partner_site/privacy/index.html")
		return
	}

	user, signedIn := s.currentWebUser(r)

	data := struct {
		SignedIn  bool
		User      *store.User
		ActiveNav string
	}{
		SignedIn:  signedIn,
		User:      user,
		ActiveNav: "privacy",
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "privacy", data)
}

func (s *Server) handlePartialInstall(w http.ResponseWriter, r *http.Request) {
	osParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("os")))
	if osParam != "unix" {
		osParam = "win"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "install_panel", installPanelData{
		OS:        osParam,
		PublicURL: s.resolvePublicURL(r),
	})
}

func (s *Server) handlePartialWorkflow(w http.ResponseWriter, r *http.Request) {
	step := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("step")))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "workflow_preview", buildWorkflowPreview(step))
}

func (s *Server) handlePartialQuickstart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "quickstart_modal", nil)
}

func (s *Server) handleLoginScript(w http.ResponseWriter, r *http.Request) {
	publicURL := s.resolvePublicURL(r)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="hvault-install.sh"`)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, hostedLoginScriptTemplate, publicURL)
}

func (s *Server) handleInstallPS1(w http.ResponseWriter, r *http.Request) {
	publicURL := s.resolvePublicURL(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="hvault-install.ps1"`)
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, hostedInstallPS1Template, publicURL)
}

func (s *Server) handleWebLoginStart(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentWebUser(r); ok {
		http.Redirect(w, r, "/member", http.StatusFound)
		return
	}
	randID, err := randomHex(16)
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to start login session.")
		return
	}
	pollSecret, err := randomHex(24)
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to start login session.")
		return
	}
	sessionID := webSessionPrefix + randID
	now := s.now()
	if _, err := s.store.CreateAuthSession(r.Context(), sessionID, pollSecret, now.Add(authSessionTTL), now); err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to create login session.")
		return
	}
	http.Redirect(w, r, "/auth/login?session="+url.QueryEscape(sessionID), http.StatusFound)
}

func (s *Server) handleWebLogout(w http.ResponseWriter, r *http.Request) {
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleMemberPage(w http.ResponseWriter, r *http.Request) {
	// If returning from Polar checkout for an external pay session, bounce back to the partner return_url.
	if r.URL.Query().Get("checkout") == "success" {
		if c, err := r.Cookie(checkoutSessionCookieName); err == nil && c.Value != "" {
			if userID, payToken, ok := s.verifyCheckoutSession(c.Value, s.now()); ok && payToken != "" {
				returnURL, _ := s.store.ConsumeExternalPaySessionReturnURL(r.Context(), payToken, userID, s.now())
				s.clearCheckoutSessionCookie(w, r)
				if validated, err := s.validateExternalReturnURL(returnURL); err == nil && validated != "" {
					http.Redirect(w, r, validated, http.StatusFound)
					return
				}
			}
		}
	}
	s.renderMemberPage(w, r, "")
}

func (s *Server) handleMemberProjectView(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}

	name := strings.TrimSpace(r.PathValue("name"))
	if err := handoff.ValidateProjectName(name); err != nil {
		renderErrorHTML(w, http.StatusBadRequest, err.Error())
		return
	}

	proj, err := s.store.GetProject(r.Context(), user.ID, name)
	if errors.Is(err, store.ErrProjectNotFound) {
		renderErrorHTML(w, http.StatusNotFound, "Project not found in your workspace.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to load project.")
		return
	}

	var versionPtr *int
	if vStr := strings.TrimSpace(r.URL.Query().Get("version")); vStr != "" {
		v, err := strconv.Atoi(vStr)
		if err != nil || v < 0 {
			renderErrorHTML(w, http.StatusBadRequest, "Invalid version parameter.")
			return
		}
		versionPtr = &v
	}

	snap, err := s.store.GetSnapshot(r.Context(), user.ID, name, versionPtr)
	if errors.Is(err, store.ErrSnapshotNotFound) {
		renderErrorHTML(w, http.StatusNotFound, "Snapshot version not found.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to load snapshot.")
		return
	}

	versions := make([]int, 0, proj.LatestVersion+1)
	for v := proj.LatestVersion; v >= 0; v-- {
		versions = append(versions, v)
	}

	popCmd := "hvault pop " + proj.Name
	if snap.Version != proj.LatestVersion {
		popCmd = fmt.Sprintf("hvault pop --version %d %s", snap.Version, proj.Name)
	}

	rawFiles, _ := s.store.ListProjectFiles(r.Context(), user.ID, name)
	type fileView struct {
		Path      string
		Category  string
		SizeText  string
		UpdatedAt time.Time
	}
	files := make([]fileView, 0, len(rawFiles))
	for _, f := range rawFiles {
		files = append(files, fileView{
			Path:      f.Path,
			Category:  f.Category,
			SizeText:  store.FormatBytes(f.SizeBytes),
			UpdatedAt: f.UpdatedAt,
		})
	}

	data := struct {
		User         *store.User
		Project      store.Project
		Snapshot     store.Snapshot
		Versions     []int
		RenderedHTML template.HTML
		PopCommand   string
		Files        []fileView
	}{
		User:         user,
		Project:      proj,
		Snapshot:     snap,
		Versions:     versions,
		RenderedHTML: template.HTML(handoff.RenderHTML(snap.MarkdownBody)),
		PopCommand:   popCmd,
		Files:        files,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "project_view", data)
}

func (s *Server) handleMemberDownloadFile(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if err := handoff.ValidateProjectName(name); err != nil {
		renderErrorHTML(w, http.StatusBadRequest, err.Error())
		return
	}
	relPath, err := handoff.ValidateFilePath(r.PathValue("path"))
	if err != nil {
		renderErrorHTML(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, data, err := s.store.GetProjectFile(r.Context(), user.ID, name, relPath)
	if errors.Is(err, store.ErrProjectNotFound) || errors.Is(err, store.ErrFileNotFound) {
		renderErrorHTML(w, http.StatusNotFound, "File not found.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to load file.")
		return
	}
	w.Header().Set("Content-Type", meta.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.SizeBytes, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, relPath[strings.LastIndex(relPath, "/")+1:]))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleMemberCreateToken(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}
	tokHex, err := randomHex(32)
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to generate token.")
		return
	}
	rawToken := "hv_" + tokHex
	if err := s.store.CreateAPIToken(r.Context(), user.ID, hashToken(rawToken), "member-portal", s.now()); err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to save API token.")
		return
	}
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = webTemplates.ExecuteTemplate(w, "token_banner", struct {
			NewToken  string
			PublicURL string
		}{
			NewToken:  rawToken,
			PublicURL: s.resolvePublicURL(r),
		})
		return
	}
	s.renderMemberPage(w, r, rawToken)
}

func (s *Server) renderMemberPage(w http.ResponseWriter, r *http.Request, newToken string) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}

	projects, err := s.store.ListProjects(r.Context(), user.ID)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to load projects.")
		return
	}

	now := s.now()
	effectiveTier := user.EffectiveTier(now)
	limit := store.ProjectLimitForTier(effectiveTier)
	limitText := "Unlimited"
	if limit >= 0 {
		limitText = strconv.Itoa(limit)
	}
	var expiresText string
	var daysRemaining int
	retentionText := fmt.Sprintf("%d days", store.RetentionDays)
	if user.IsPassActive(now) && user.MembershipExpiresAt != nil {
		expiresText = user.MembershipExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
		daysRemaining = int(user.MembershipExpiresAt.UTC().Sub(now.UTC()).Hours()/24) + 1
		retentionText = fmt.Sprintf("%d days after pass ends", store.RetentionDays)
	}

	storageUsed, _ := s.store.TotalStorageBytes(r.Context(), user.ID)
	storageLimit := store.StorageLimitForTier(effectiveTier) + user.ExtraStorageBytes
	extraStorageText := ""
	if user.ExtraStorageBytes > 0 {
		extraStorageText = store.FormatBytes(user.ExtraStorageBytes)
	}

	data := struct {
		PublicURL        string
		User             *store.User
		EffectiveTier    string
		ExpiresText      string
		DaysRemaining    int
		Projects         []store.Project
		ProjectCount     int
		ProjectLimit     string
		StorageUsedText  string
		StorageLimitText string
		ExtraStorageText string
		RetentionText    string
		NewToken         string
		BillingEnabled   bool
		CheckoutSuccess  bool
	}{
		PublicURL:        s.resolvePublicURL(r),
		User:             user,
		EffectiveTier:    effectiveTier,
		ExpiresText:      expiresText,
		DaysRemaining:    daysRemaining,
		Projects:         projects,
		ProjectCount:     len(projects),
		ProjectLimit:     limitText,
		StorageUsedText:  store.FormatBytes(storageUsed),
		StorageLimitText: store.FormatBytes(storageLimit),
		ExtraStorageText: extraStorageText,
		RetentionText:    retentionText,
		NewToken:         newToken,
		BillingEnabled:   s.polarClient != nil,
		CheckoutSuccess:  r.URL.Query().Get("checkout") == "success",
	}

	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "member", data)
}

const hostedLoginScriptTemplate = `#!/usr/bin/env bash
set -euo pipefail

API_URL="${HVAULT_API_URL:-%s}"
API_URL="${API_URL%%/}"
INSTALL_DIR="${HVAULT_INSTALL_DIR:-${HOME}/.hvault/bin}"

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required" >&2
  exit 1
fi

detect_os() {
  case "$(uname -s)" in
    Linux*)               echo "linux" ;;
    Darwin*)              echo "darwin" ;;
    MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
    *)
      echo "error: unsupported OS: $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)
      echo "error: unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
EXT=""
if [ "$OS" = "windows" ]; then
  EXT=".exe"
fi

BIN_NAME="hvault${EXT}"
BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"
DOWNLOAD_URL="${API_URL}/downloads/hvault/${OS}/${ARCH}"

echo "Installing hvault (${OS}/${ARCH}) from ${DOWNLOAD_URL}..."
mkdir -p "${INSTALL_DIR}"
TMP_BIN="${BIN_PATH}.tmp.$$"
curl -fsSL "${DOWNLOAD_URL}" -o "${TMP_BIN}"
chmod +x "${TMP_BIN}"
mv -f "${TMP_BIN}" "${BIN_PATH}"
echo "Installed hvault -> ${BIN_PATH}"

# Ensure INSTALL_DIR is on PATH for future shells.
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    PATH_LINE='export PATH="$HOME/.hvault/bin:$PATH"'
    for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
      if [ -f "$rc" ] && ! grep -Fq '.hvault/bin' "$rc"; then
        printf '\n# hvault CLI\n%%s\n' "$PATH_LINE" >> "$rc"
      fi
    done
    export PATH="${INSTALL_DIR}:${PATH}"
    echo "Added ${INSTALL_DIR} to your shell profile (restart your terminal or run: ${PATH_LINE})"
    ;;
esac

echo ""
"${BIN_PATH}" install-skill
echo ""
"${BIN_PATH}" login --no-skill --api-url "${API_URL}"
`

const hostedInstallPS1Template = `$ErrorActionPreference = "Stop"

$ApiUrl = if ($env:HVAULT_API_URL) { $env:HVAULT_API_URL.TrimEnd("/") } else { "%s" }
$InstallDir = if ($env:HVAULT_INSTALL_DIR) { $env:HVAULT_INSTALL_DIR } else { Join-Path $HOME ".hvault\bin" }

$archRaw = $env:PROCESSOR_ARCHITECTURE
$arch = switch -Regex ($archRaw) {
    "ARM64" { "arm64" }
    default { "amd64" }
}

$BinPath = Join-Path $InstallDir "hvault.exe"
$DownloadUrl = "$ApiUrl/downloads/hvault/windows/$arch"

Write-Host "Installing hvault (windows/$arch) from $DownloadUrl ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TmpBin = "$BinPath.tmp"
Invoke-WebRequest -UseBasicParsing -Uri $DownloadUrl -OutFile $TmpBin
Move-Item -Force $TmpBin $BinPath
Write-Host "Installed hvault -> $BinPath" -ForegroundColor Green

# Ensure InstallDir is on current and persistent User PATH.
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$segments = $userPath -split ";" | Where-Object { $_ -ne "" }
if ($segments -notcontains $InstallDir) {
    $newUserPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    Write-Host "Added $InstallDir to your User PATH (new terminals will have 'hvault' available)." -ForegroundColor Yellow
}
if (($env:Path -split ";") -notcontains $InstallDir) {
    $env:Path = "$InstallDir;$env:Path"
}

Write-Host ""
& $BinPath install-skill
Write-Host ""
& $BinPath login --no-skill --api-url $ApiUrl
`
