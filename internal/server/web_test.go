package server_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func TestLandingScriptAndMemberPortal(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	srv := server.NewWithOptions(st, server.Options{
		SessionSecret: "test-session-secret",
		DevAuth:       true,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Landing page renders intro, PowerShell & bash install snippets, supported agents, and /pricing link (no #membership nav link).
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	landing := string(body)
	for _, want := range []string{"git stash", ts.URL + "/install.ps1", ts.URL + "/install.sh", "Supported AI Coding Agents", "Antigravity", "Claude Code", "Cursor", "Codex", "/pricing", "/auth/web/login", "scratch", "external files", "10 GB", "hvault upload"} {
		if !strings.Contains(landing, want) {
			t.Errorf("landing page missing %q", want)
		}
	}
	if strings.Contains(landing, `href="#membership"`) {
		t.Errorf("landing page should not have #membership nav link")
	}

	// 1b. Dedicated /pricing page renders Free tier and 30/90/180-day passes.
	pricingResp, err := http.Get(ts.URL + "/pricing")
	if err != nil {
		t.Fatalf("GET /pricing: %v", err)
	}
	pricingBody, _ := io.ReadAll(pricingResp.Body)
	pricingResp.Body.Close()
	if pricingResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /pricing status = %d, want 200", pricingResp.StatusCode)
	}
	pricing := string(pricingBody)
	for _, want := range []string{"Free", "$0", "30 Days", "$15", "90 Days", "$40", "180 Days", "$75"} {
		if !strings.Contains(pricing, want) {
			t.Errorf("pricing page missing %q", want)
		}
	}

	// 2. Hosted install.ps1 and login.sh serve install + login scripts pointing at this server.
	ps1Resp, err := http.Get(ts.URL + "/install.ps1")
	if err != nil {
		t.Fatalf("GET /install.ps1: %v", err)
	}
	ps1Body, _ := io.ReadAll(ps1Resp.Body)
	ps1Resp.Body.Close()
	if ps1Resp.StatusCode != http.StatusOK || !strings.Contains(string(ps1Body), ts.URL) || !strings.Contains(string(ps1Body), "/downloads/hvault/windows/") || !strings.Contains(string(ps1Body), "install-skill") || !strings.Contains(string(ps1Body), "--api-url") {
		t.Fatalf("unexpected /install.ps1 response (status %d)", ps1Resp.StatusCode)
	}

	scriptResp, err := http.Get(ts.URL + "/login.sh")
	if err != nil {
		t.Fatalf("GET /login.sh: %v", err)
	}
	scriptBody, _ := io.ReadAll(scriptResp.Body)
	scriptResp.Body.Close()
	if scriptResp.StatusCode != http.StatusOK || !strings.Contains(string(scriptBody), ts.URL) || !strings.Contains(string(scriptBody), "/downloads/hvault/") || !strings.Contains(string(scriptBody), "install-skill") || !strings.Contains(string(scriptBody), "--api-url") {
		t.Fatalf("unexpected /login.sh response (status %d)", scriptResp.StatusCode)
	}

	// 3. Unauthenticated /member redirects to /auth/web/login.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	unauthMember, err := noRedirect.Get(ts.URL + "/member")
	if err != nil {
		t.Fatalf("GET /member unauth: %v", err)
	}
	unauthMember.Body.Close()
	if unauthMember.StatusCode != http.StatusFound || unauthMember.Header.Get("Location") != "/auth/web/login" {
		t.Fatalf("expected redirect to /auth/web/login, got %d %q", unauthMember.StatusCode, unauthMember.Header.Get("Location"))
	}

	// 4. Browser sign-in flow using cookie jar -> lands on /member.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}

	loginPageResp, err := browser.Get(ts.URL + "/auth/web/login")
	if err != nil {
		t.Fatalf("GET /auth/web/login: %v", err)
	}
	loginPageResp.Body.Close()
	sessionID := loginPageResp.Request.URL.Query().Get("session")
	if !strings.HasPrefix(sessionID, "web_") {
		t.Fatalf("expected web_ session id in redirect URL, got %q", sessionID)
	}

	postResp, err := browser.PostForm(ts.URL+"/auth/dev/login", url.Values{
		"session": {sessionID},
		"email":   {"member@example.com"},
		"name":    {"Test Member"},
	})
	if err != nil {
		t.Fatalf("POST /auth/dev/login: %v", err)
	}
	memberBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK || postResp.Request.URL.Path != "/member" {
		t.Fatalf("expected redirect to /member (200), got %d %s", postResp.StatusCode, postResp.Request.URL.Path)
	}
	if !strings.Contains(string(memberBody), "member@example.com") || !strings.Contains(string(memberBody), "0 / 5") {
		t.Fatalf("member page missing expected account/quota info")
	}

	// 5. Generate manual API token from member page.
	tokResp, err := browser.Post(ts.URL+"/member/tokens", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /member/tokens: %v", err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || !strings.Contains(string(tokBody), "hv_") {
		t.Fatalf("expected new hv_ token in member portal response (status %d)", tokResp.StatusCode)
	}

	// 5b. Create a project and view its rendered Markdown handoff doc in /member/projects/{name}.
	tokStr := string(tokBody)
	idx := strings.Index(tokStr, "hv_")
	end := strings.Index(tokStr[idx:], `"`)
	rawToken := tokStr[idx : idx+end]

	createReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/projects", strings.NewReader(`{"name":"demo-proj","agent":"antigravity"}`))
	createReq.Header.Set("Authorization", "Bearer "+rawToken)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := http.DefaultClient.Do(createReq)
	if err != nil {
		t.Fatalf("POST /v1/projects: %v", err)
	}
	createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /v1/projects status = %d, want 201", createResp.StatusCode)
	}

	viewResp, err := browser.Get(ts.URL + "/member/projects/demo-proj")
	if err != nil {
		t.Fatalf("GET /member/projects/demo-proj: %v", err)
	}
	viewBody, _ := io.ReadAll(viewResp.Body)
	viewResp.Body.Close()
	if viewResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /member/projects/demo-proj status = %d, want 200", viewResp.StatusCode)
	}
	viewHTML := string(viewBody)
	for _, want := range []string{"demo-proj", "<h2>Goal</h2>", "md-task", "Raw Markdown", "hvault pop demo-proj"} {
		if !strings.Contains(viewHTML, want) {
			t.Errorf("project view missing %q", want)
		}
	}

	// 6. Sign out clears session cookie.
	logoutResp, err := browser.Post(ts.URL+"/auth/logout", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /auth/logout: %v", err)
	}
	logoutResp.Body.Close()
	if logoutResp.Request.URL.Path != "/" {
		t.Fatalf("expected logout redirect to /, got %s", logoutResp.Request.URL.Path)
	}
}

func TestLegalPagesAndHTMXPartials(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	srv := server.NewWithOptions(st, server.Options{
		SessionSecret: "test-session-secret",
		DevAuth:       true,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// Landing page includes HTMX, Tailwind, and footer links to /terms and /privacy.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	landingBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	landing := string(landingBytes)
	for _, want := range []string{"htmx.org", "cdn.tailwindcss.com", `hx-boost="true"`, `href="/terms"`, `href="/privacy"`} {
		if !strings.Contains(landing, want) {
			t.Errorf("landing page missing %q", want)
		}
	}

	// Terms of Service page.
	termsResp, err := http.Get(ts.URL + "/terms")
	if err != nil {
		t.Fatalf("GET /terms: %v", err)
	}
	termsBytes, _ := io.ReadAll(termsResp.Body)
	termsResp.Body.Close()
	if termsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /terms status = %d, want 200", termsResp.StatusCode)
	}
	terms := string(termsBytes)
	for _, want := range []string{"Terms of Service", "Last Updated:", "Back to Home", `hx-boost="true"`, `href="/privacy"`} {
		if !strings.Contains(terms, want) {
			t.Errorf("/terms missing %q", want)
		}
	}

	// Privacy Policy page.
	privacyResp, err := http.Get(ts.URL + "/privacy")
	if err != nil {
		t.Fatalf("GET /privacy: %v", err)
	}
	privacyBytes, _ := io.ReadAll(privacyResp.Body)
	privacyResp.Body.Close()
	if privacyResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /privacy status = %d, want 200", privacyResp.StatusCode)
	}
	privacy := string(privacyBytes)
	for _, want := range []string{"Privacy Policy", "Last Updated:", "Back to Home", `hx-boost="true"`, `href="/terms"`} {
		if !strings.Contains(privacy, want) {
			t.Errorf("/privacy missing %q", want)
		}
	}

	// HTMX partials: install switcher, workflow preview, quickstart modal.
	unixResp, err := http.Get(ts.URL + "/partials/install?os=unix")
	if err != nil {
		t.Fatalf("GET /partials/install?os=unix: %v", err)
	}
	unixBytes, _ := io.ReadAll(unixResp.Body)
	unixResp.Body.Close()
	if unixResp.StatusCode != http.StatusOK || !strings.Contains(string(unixBytes), ts.URL+"/install.sh") {
		t.Fatalf("unexpected /partials/install?os=unix response (status %d)", unixResp.StatusCode)
	}

	wfResp, err := http.Get(ts.URL + "/partials/workflow?step=pop")
	if err != nil {
		t.Fatalf("GET /partials/workflow?step=pop: %v", err)
	}
	wfBytes, _ := io.ReadAll(wfResp.Body)
	wfResp.Body.Close()
	if wfResp.StatusCode != http.StatusOK || !strings.Contains(string(wfBytes), "hvault pop checkout-refactor") {
		t.Fatalf("unexpected /partials/workflow?step=pop response (status %d)", wfResp.StatusCode)
	}

	wfUploadResp, err := http.Get(ts.URL + "/partials/workflow?step=upload")
	if err != nil {
		t.Fatalf("GET /partials/workflow?step=upload: %v", err)
	}
	wfUploadBytes, _ := io.ReadAll(wfUploadResp.Body)
	wfUploadResp.Body.Close()
	if wfUploadResp.StatusCode != http.StatusOK || !strings.Contains(string(wfUploadBytes), "hvault upload checkout-refactor") {
		t.Fatalf("unexpected /partials/workflow?step=upload response (status %d)", wfUploadResp.StatusCode)
	}

	qsResp, err := http.Get(ts.URL + "/partials/quickstart")
	if err != nil {
		t.Fatalf("GET /partials/quickstart: %v", err)
	}
	qsBytes, _ := io.ReadAll(qsResp.Body)
	qsResp.Body.Close()
	if qsResp.StatusCode != http.StatusOK || !strings.Contains(string(qsBytes), "60-Second Setup") {
		t.Fatalf("unexpected /partials/quickstart response (status %d)", qsResp.StatusCode)
	}

	// HTMX inline token generation returns partial fragment without full HTML document.
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	loginResp, err := browser.Get(ts.URL + "/auth/web/login")
	if err != nil {
		t.Fatalf("GET /auth/web/login: %v", err)
	}
	loginResp.Body.Close()
	sessionID := loginResp.Request.URL.Query().Get("session")
	postResp, err := browser.PostForm(ts.URL+"/auth/dev/login", url.Values{
		"session": {sessionID},
		"email":   {"htmx@example.com"},
	})
	if err != nil {
		t.Fatalf("POST /auth/dev/login: %v", err)
	}
	postResp.Body.Close()

	htmxReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/member/tokens", nil)
	htmxReq.Header.Set("HX-Request", "true")
	htmxTokResp, err := browser.Do(htmxReq)
	if err != nil {
		t.Fatalf("HTMX POST /member/tokens: %v", err)
	}
	htmxTokBytes, _ := io.ReadAll(htmxTokResp.Body)
	htmxTokResp.Body.Close()
	htmxTokHTML := string(htmxTokBytes)
	if htmxTokResp.StatusCode != http.StatusOK || !strings.Contains(htmxTokHTML, "hv_") || strings.Contains(htmxTokHTML, "<!doctype html>") {
		t.Fatalf("expected HTMX token partial with hv_ token (status %d)", htmxTokResp.StatusCode)
	}
}
