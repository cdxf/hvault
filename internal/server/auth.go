package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/store"
)

const authSessionTTL = 10 * time.Minute

type createAuthSessionResponse struct {
	SessionID  string    `json:"session_id"`
	PollSecret string    `json:"poll_secret"`
	LoginURL   string    `json:"login_url"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type pollAuthSessionResponse struct {
	Status string      `json:"status"`
	Token  string      `json:"token,omitempty"`
	User   *store.User `json:"user,omitempty"`
}

func (s *Server) handleCreateAuthSession(w http.ResponseWriter, r *http.Request) {
	sessionID, err := randomHex(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session id")
		return
	}
	pollSecret, err := randomHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate poll secret")
		return
	}

	now := s.now()
	expiresAt := now.Add(authSessionTTL)
	if _, err := s.store.CreateAuthSession(r.Context(), sessionID, pollSecret, expiresAt, now); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create auth session")
		return
	}

	baseURL := s.resolvePublicURL(r)
	loginURL := fmt.Sprintf("%s/auth/login?session=%s", baseURL, url.QueryEscape(sessionID))

	writeJSON(w, http.StatusCreated, createAuthSessionResponse{
		SessionID:  sessionID,
		PollSecret: pollSecret,
		LoginURL:   loginURL,
		ExpiresAt:  expiresAt,
	})
}

func (s *Server) handlePollAuthSession(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	pollSecret := strings.TrimSpace(r.Header.Get("X-Hvault-Poll-Secret"))
	if sessionID == "" || pollSecret == "" {
		writeError(w, http.StatusBadRequest, "missing session id or X-Hvault-Poll-Secret header")
		return
	}

	sess, user, err := s.store.ConsumeAuthSessionToken(r.Context(), sessionID, pollSecret, s.now())
	if errors.Is(err, store.ErrAuthSessionNotFound) {
		writeError(w, http.StatusNotFound, "auth session not found")
		return
	}
	if errors.Is(err, store.ErrAuthSessionInvalid) {
		writeError(w, http.StatusForbidden, "invalid poll secret")
		return
	}
	if errors.Is(err, store.ErrAuthSessionExpired) {
		writeError(w, http.StatusGone, "auth session expired or already consumed")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check auth session")
		return
	}

	if sess.Status == "pending" {
		writeJSON(w, http.StatusAccepted, pollAuthSessionResponse{Status: "pending"})
		return
	}

	writeJSON(w, http.StatusOK, pollAuthSessionResponse{
		Status: "completed",
		Token:  sess.IssuedToken,
		User:   &user,
	})
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionID == "" {
		renderErrorHTML(w, http.StatusBadRequest, "Missing login session. Please run the hvault login script again.")
		return
	}

	sess, err := s.store.GetAuthSession(r.Context(), sessionID)
	if errors.Is(err, store.ErrAuthSessionNotFound) {
		renderErrorHTML(w, http.StatusNotFound, "Login session not found. Please run the hvault login script again.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to load login session.")
		return
	}
	if s.now().After(sess.ExpiresAt) || sess.Status != "pending" {
		renderErrorHTML(w, http.StatusGone, "This login link has expired or was already used. Please run the login script again.")
		return
	}

	data := struct {
		SessionID     string
		GoogleEnabled bool
		DevAuth       bool
	}{
		SessionID:     sessionID,
		GoogleEnabled: s.googleClientID != "" && s.googleClientSec != "",
		DevAuth:       s.devAuth,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "auth_login", data)
}

func (s *Server) handleGoogleStart(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionID == "" {
		renderErrorHTML(w, http.StatusBadRequest, "Missing login session.")
		return
	}
	if s.googleClientID == "" || s.googleClientSec == "" {
		renderErrorHTML(w, http.StatusServiceUnavailable, "Google OAuth is not configured on this server (missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).")
		return
	}

	sess, err := s.store.GetAuthSession(r.Context(), sessionID)
	if err != nil || s.now().After(sess.ExpiresAt) || sess.Status != "pending" {
		renderErrorHTML(w, http.StatusGone, "Login session expired or invalid. Please re-run the login script.")
		return
	}

	redirectURI := s.resolvePublicURL(r) + "/auth/google/callback"
	params := url.Values{
		"client_id":     {s.googleClientID},
		"redirect_uri":  {redirectURI},
		"response_type": {"code"},
		"scope":         {"openid email profile"},
		"state":         {sessionID},
		"prompt":        {"select_account"},
	}
	http.Redirect(w, r, s.googleAuthURL+"?"+params.Encode(), http.StatusFound)
}

func (s *Server) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		renderErrorHTML(w, http.StatusBadRequest, "Google sign-in was cancelled or denied: "+errParam)
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("state"))
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if sessionID == "" || code == "" {
		renderErrorHTML(w, http.StatusBadRequest, "Missing OAuth code or session state.")
		return
	}

	if s.googleClientID == "" || s.googleClientSec == "" {
		renderErrorHTML(w, http.StatusServiceUnavailable, "Google OAuth is not configured on this server.")
		return
	}

	redirectURI := s.resolvePublicURL(r) + "/auth/google/callback"
	accessToken, err := s.exchangeGoogleCode(r.Context(), code, redirectURI)
	if err != nil {
		renderErrorHTML(w, http.StatusBadGateway, "Failed to verify Google authorization code.")
		return
	}

	info, err := s.fetchGoogleUserInfo(r.Context(), accessToken)
	if err != nil || info.Sub == "" || info.Email == "" {
		renderErrorHTML(w, http.StatusBadGateway, "Failed to retrieve Google account profile.")
		return
	}

	user, isNew, err := s.completeUserLogin(r.Context(), sessionID, info.Sub, info.Email, info.Name, info.Picture)
	if errors.Is(err, store.ErrAuthSessionNotFound) || errors.Is(err, store.ErrAuthSessionExpired) {
		renderErrorHTML(w, http.StatusGone, "Login session expired or already completed. Please re-run the login script.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to complete sign-in.")
		return
	}

	s.setSessionCookie(w, r, user.ID)
	if strings.HasPrefix(sessionID, webSessionPrefix) {
		http.Redirect(w, r, "/member", http.StatusFound)
		return
	}
	renderSuccessHTML(w, user, isNew)
}

func (s *Server) handleDevLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderErrorHTML(w, http.StatusBadRequest, "Invalid form submission.")
		return
	}
	sessionID := strings.TrimSpace(r.FormValue("session"))
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	name := strings.TrimSpace(r.FormValue("name"))
	if sessionID == "" || email == "" || !strings.Contains(email, "@") {
		renderErrorHTML(w, http.StatusBadRequest, "Please provide a valid email address.")
		return
	}
	if name == "" {
		name = strings.SplitN(email, "@", 2)[0]
	}

	user, isNew, err := s.completeUserLogin(r.Context(), sessionID, "dev:"+email, email, name, "")
	if errors.Is(err, store.ErrAuthSessionNotFound) || errors.Is(err, store.ErrAuthSessionExpired) {
		renderErrorHTML(w, http.StatusGone, "Login session expired or already completed.")
		return
	}
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Failed to complete dev sign-in.")
		return
	}

	s.setSessionCookie(w, r, user.ID)
	if strings.HasPrefix(sessionID, webSessionPrefix) {
		http.Redirect(w, r, "/member", http.StatusFound)
		return
	}
	renderSuccessHTML(w, user, isNew)
}

func (s *Server) completeUserLogin(ctx context.Context, sessionID, googleSub, email, name, avatarURL string) (store.User, bool, error) {
	now := s.now()
	newUserHex, err := randomHex(12)
	if err != nil {
		return store.User{}, false, err
	}
	userID := "usr_" + newUserHex

	user, isNew, err := s.store.UpsertGoogleUser(ctx, userID, googleSub, email, name, avatarURL, now)
	if err != nil {
		return store.User{}, false, err
	}

	tokHex, err := randomHex(32)
	if err != nil {
		return store.User{}, false, err
	}
	rawToken := "hv_" + tokHex
	if err := s.store.CreateAPIToken(ctx, user.ID, hashToken(rawToken), "cli-google-login", now); err != nil {
		return store.User{}, false, err
	}

	if err := s.store.CompleteAuthSession(ctx, sessionID, user.ID, rawToken, now); err != nil {
		return store.User{}, false, err
	}
	return user, isNew, nil
}

type googleUserInfo struct {
	Sub     string `json:"sub"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	Picture string `json:"picture"`
}

func (s *Server) exchangeGoogleCode(ctx context.Context, code, redirectURI string) (string, error) {
	form := url.Values{
		"code":          {code},
		"client_id":     {s.googleClientID},
		"client_secret": {s.googleClientSec},
		"redirect_uri":  {redirectURI},
		"grant_type":    {"authorization_code"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.googleTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("google token endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return "", err
	}
	if tokenResp.AccessToken == "" {
		return "", errors.New("empty access_token from google")
	}
	return tokenResp.AccessToken, nil
}

func (s *Server) fetchGoogleUserInfo(ctx context.Context, accessToken string) (googleUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.googleUserInfoURL, nil)
	if err != nil {
		return googleUserInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return googleUserInfo{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return googleUserInfo{}, fmt.Errorf("google userinfo returned %d", resp.StatusCode)
	}
	var info googleUserInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return googleUserInfo{}, err
	}
	return info, nil
}

func (s *Server) resolvePublicURL(r *http.Request) string {
	if s.publicURL != "" {
		return s.publicURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func renderErrorHTML(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = webTemplates.ExecuteTemplate(w, "auth_message", struct {
		Title   string
		Heading string
		Body    string
		IsError bool
	}{
		Title:   "hvault — Error",
		Heading: "Request could not be completed",
		Body:    msg,
		IsError: true,
	})
}

func renderSuccessHTML(w http.ResponseWriter, user store.User, isNew bool) {
	action := "Signed in"
	if isNew {
		action = "Account created and signed in"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "auth_message", struct {
		Title   string
		Heading string
		Body    string
		IsError bool
	}{
		Title:   "hvault — Signed In",
		Heading: "You're connected to hvault!",
		Body:    fmt.Sprintf("%s as %s (%s membership). Your credentials have been sent to your terminal — you can close this tab.", action, user.Email, user.MembershipTier),
		IsError: false,
	})
}
