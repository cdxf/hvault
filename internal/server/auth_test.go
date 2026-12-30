package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hvault/hvault/internal/client"
	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func TestGoogleOAuthLoginAndMembershipQuota(t *testing.T) {
	// Mock Google OAuth token & OIDC userinfo endpoints.
	mockGoogle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.FormValue("code") != "google-auth-code-123" {
				http.Error(w, "invalid code", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "google-access-token-xyz",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer google-access-token-xyz" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":     "google-sub-001",
				"email":   "alice@gmail.com",
				"name":    "Alice Dev",
				"picture": "https://example.com/avatar.png",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGoogle.Close()

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	var ts *httptest.Server
	srv := server.NewWithOptions(st, server.Options{
		GoogleClientID:     "test-client-id",
		GoogleClientSecret: "test-client-secret",
		GoogleAuthURL:      mockGoogle.URL + "/authorize",
		GoogleTokenURL:     mockGoogle.URL + "/token",
		GoogleUserInfoURL:  mockGoogle.URL + "/userinfo",
		DevAuth:            true,
	})
	ts = httptest.NewServer(srv)
	defer ts.Close()

	ctx := context.Background()
	anon := client.New(ts.URL, "")

	// 1. CLI / script starts a login session.
	sess, err := anon.CreateAuthSession(ctx)
	if err != nil {
		t.Fatalf("CreateAuthSession: %v", err)
	}
	if sess.SessionID == "" || sess.PollSecret == "" || !strings.Contains(sess.LoginURL, sess.SessionID) {
		t.Fatalf("unexpected auth session: %+v", sess)
	}

	// 2. Polling before browser login returns pending.
	poll1, err := anon.PollAuthSession(ctx, sess.SessionID, sess.PollSecret)
	if err != nil {
		t.Fatalf("PollAuthSession pending: %v", err)
	}
	if poll1.Status != "pending" || poll1.Token != "" {
		t.Fatalf("expected pending status, got %+v", poll1)
	}

	// 3. Polling with wrong secret is rejected (403).
	if _, err := anon.PollAuthSession(ctx, sess.SessionID, "wrong-secret"); err == nil {
		t.Fatal("expected error for wrong poll secret")
	}

	// 4. User opens LoginURL in browser.
	resp, err := http.Get(sess.LoginURL)
	if err != nil {
		t.Fatalf("GET login URL: %v", err)
	}
	pageBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(pageBytes), "Continue with Google") {
		t.Fatalf("unexpected login page (status %d)", resp.StatusCode)
	}

	// 5. Clicking "Continue with Google" redirects to Google OAuth consent URL.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	startResp, err := noRedirect.Get(ts.URL + "/auth/google/start?session=" + url.QueryEscape(sess.SessionID))
	if err != nil {
		t.Fatalf("GET google start: %v", err)
	}
	startResp.Body.Close()
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("google start status = %d, want 302", startResp.StatusCode)
	}
	loc := startResp.Header.Get("Location")
	if !strings.HasPrefix(loc, mockGoogle.URL+"/authorize?") || !strings.Contains(loc, "state="+sess.SessionID) {
		t.Fatalf("unexpected google redirect location: %s", loc)
	}

	// 6. Google redirects back to /auth/google/callback with code & state.
	cbResp, err := http.Get(ts.URL + "/auth/google/callback?state=" + url.QueryEscape(sess.SessionID) + "&code=google-auth-code-123")
	if err != nil {
		t.Fatalf("GET google callback: %v", err)
	}
	cbBody, _ := io.ReadAll(cbResp.Body)
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK || !strings.Contains(string(cbBody), "alice@gmail.com") {
		t.Fatalf("unexpected callback response (status %d): %s", cbResp.StatusCode, string(cbBody))
	}

	// 7. CLI polls again and receives the one-time API token + membership info.
	poll2, err := anon.PollAuthSession(ctx, sess.SessionID, sess.PollSecret)
	if err != nil {
		t.Fatalf("PollAuthSession completed: %v", err)
	}
	if poll2.Status != "completed" || !strings.HasPrefix(poll2.Token, "hv_") || poll2.User == nil || poll2.User.Email != "alice@gmail.com" || poll2.User.MembershipTier != store.TierFree {
		t.Fatalf("unexpected completed poll: %+v", poll2)
	}

	// 8. Re-polling the same session fails (token is one-time only).
	if _, err := anon.PollAuthSession(ctx, sess.SessionID, sess.PollSecret); err == nil {
		t.Fatal("expected error when re-polling consumed session")
	}

	// 9. Issued token authenticates /v1/me and enforces free tier project limit (5 projects).
	memberClient := client.New(ts.URL, poll2.Token)
	me, err := memberClient.Me(ctx)
	if err != nil {
		t.Fatalf("Me: %v", err)
	}
	if me.Email != "alice@gmail.com" || me.MembershipTier != store.TierFree || me.ProjectLimit != 5 || me.ProjectCount != 0 {
		t.Fatalf("unexpected /v1/me: %+v", me)
	}

	for i := 1; i <= 5; i++ {
		if _, err := memberClient.CreateProject(ctx, fmt.Sprintf("proj-%d", i), "agent-a"); err != nil {
			t.Fatalf("CreateProject %d: %v", i, err)
		}
	}

	// 6th project hits free membership quota (402 Payment Required).
	_, err = memberClient.CreateProject(ctx, "proj-6", "agent-a")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 Payment Required on 6th project, got %v", err)
	}
}
