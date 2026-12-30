package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hvault/hvault/internal/store"
)

func signPolarWebhook(rawBody []byte, whID, whTS, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(whID + "." + whTS + "." + string(rawBody)))
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestExternalPayFlowZeroFrictionAndZeroLeakage(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Mock Polar API server to inspect the exact checkout request payload.
	var (
		polarMu         sync.Mutex
		polarCheckoutIn map[string]any
	)
	mockPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkouts/" {
			body, _ := io.ReadAll(r.Body)
			polarMu.Lock()
			_ = json.Unmarshal(body, &polarCheckoutIn)
			polarMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chk_123","url":"https://buy.polar.sh/chk_123","status":"open"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockPolar.Close()

	// Mock go_server sync receiver to verify HMAC signature and payload.
	var (
		syncMu       sync.Mutex
		syncPayloads []partnerSyncPayload
		syncDone     = make(chan struct{}, 2)
	)
	const syncSecret = "go_server_sync_secret_xyz"
	mockGoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-Hvault-Timestamp")
		sig := r.Header.Get("X-Hvault-Signature")
		if !VerifyPartnerSyncSignature(raw, ts, sig, syncSecret, time.Now()) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var p partnerSyncPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		syncMu.Lock()
		syncPayloads = append(syncPayloads, p)
		syncMu.Unlock()
		syncDone <- struct{}{}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockGoServer.Close()

	const (
		internalSecret = "internal_secret_abc"
		webhookSecret  = "polar_whs_test_secret"
	)

	srv := NewWithOptions(st, Options{
		PublicURL:             "https://hvault.example.com",
		SessionSecret:         "session_secret_test",
		PolarAccessToken:      "polar_pat_test",
		PolarAPIBase:          mockPolar.URL,
		PolarWebhookSecret:    webhookSecret,
		PolarPass90ProductID:  "prod_90d",
		InternalAPISecret:     internalSecret,
		ExternalReturnOrigins: []string{"https://javquick.com"},
		PartnerSyncURL:        mockGoServer.URL + "/internal/hvault/plan-sync",
		PartnerSyncSecret:     syncSecret,
	})

	// 1. Disallowed return_url origin is rejected.
	badReq := httptest.NewRequest(http.MethodPost, "/v1/internal/pay-sessions", strings.NewReader(`{
		"external_user_id": "42",
		"external_email": "alice@example.com",
		"plan": "90d",
		"return_url": "https://evil.example/steal"
	}`))
	badReq.Header.Set("X-Internal-Secret", internalSecret)
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed return_url, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 2. Create pay session via internal API.
	psReq := httptest.NewRequest(http.MethodPost, "/v1/internal/pay-sessions", strings.NewReader(`{
		"partner": "go_server",
		"external_user_id": "42",
		"external_email": "alice@example.com",
		"external_name": "Alice",
		"plan": "90d",
		"return_url": "https://javquick.com/premium?hvault=success"
	}`))
	psReq.Header.Set("X-Internal-Secret", internalSecret)
	psRec := httptest.NewRecorder()
	srv.ServeHTTP(psRec, psReq)
	if psRec.Code != http.StatusCreated {
		t.Fatalf("create pay session: status=%d body=%s", psRec.Code, psRec.Body.String())
	}
	var psResp createPaySessionResponse
	if err := json.Unmarshal(psRec.Body.Bytes(), &psResp); err != nil {
		t.Fatalf("decode pay session response: %v", err)
	}
	if psResp.Token == "" || !strings.HasPrefix(psResp.PayURL, "https://hvault.example.com/pay?session=") {
		t.Fatalf("unexpected pay session response: %+v", psResp)
	}

	// 3. Browser lands on GET /pay?session=<token> (no Google login required!).
	payReq := httptest.NewRequest(http.MethodGet, "/pay?session="+url.QueryEscape(psResp.Token), nil)
	payRec := httptest.NewRecorder()
	srv.ServeHTTP(payRec, payReq)
	if payRec.Code != http.StatusOK {
		t.Fatalf("GET /pay: status=%d body=%s", payRec.Code, payRec.Body.String())
	}
	if got := payRec.Header().Get("Referrer-Policy"); got != "origin" {
		t.Fatalf("GET /pay Referrer-Policy = %q, want origin", got)
	}
	payBody := payRec.Body.String()
	if !strings.Contains(payBody, `action="/member/checkout"`) {
		t.Fatalf("GET /pay missing form action=/member/checkout")
	}
	if !strings.Contains(payBody, "JavQuick / JavMovi") || !strings.Contains(payBody, "90 Days") || !strings.Contains(payBody, "listed under <strong class=\"text-white\">hvault</strong>") {
		t.Fatalf("GET /pay missing JavQuick/JavMovi chosen plan summary or hvault billing notice")
	}

	var checkoutCookie *http.Cookie
	for _, c := range payRec.Result().Cookies() {
		if c.Name == checkoutSessionCookieName {
			checkoutCookie = c
		}
		if c.Name == webSessionCookieName {
			t.Fatalf("GET /pay must not issue full hvault_session cookie")
		}
	}
	if checkoutCookie == nil {
		t.Fatalf("GET /pay did not set %s cookie", checkoutSessionCookieName)
	}

	// 4. Security check: checkout-scoped cookie must NOT grant access to /member portal.
	memberReq := httptest.NewRequest(http.MethodGet, "/member", nil)
	memberReq.AddCookie(checkoutCookie)
	memberRec := httptest.NewRecorder()
	srv.ServeHTTP(memberRec, memberReq)
	if memberRec.Code != http.StatusFound || memberRec.Header().Get("Location") != "/auth/web/login" {
		t.Fatalf("GET /member with checkout-only cookie: status=%d loc=%q, want 302 -> /auth/web/login", memberRec.Code, memberRec.Header().Get("Location"))
	}

	// 5. Submit POST /member/checkout using the checkout-scoped cookie.
	form := url.Values{"plan": {"90d"}}
	chkReq := httptest.NewRequest(http.MethodPost, "/member/checkout", strings.NewReader(form.Encode()))
	chkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	chkReq.AddCookie(checkoutCookie)
	chkRec := httptest.NewRecorder()
	srv.ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusSeeOther || chkRec.Header().Get("Location") != "https://buy.polar.sh/chk_123" {
		t.Fatalf("POST /member/checkout: status=%d loc=%q body=%s", chkRec.Code, chkRec.Header().Get("Location"), chkRec.Body.String())
	}
	if got := chkRec.Header().Get("Referrer-Policy"); got != "origin" {
		t.Fatalf("POST /member/checkout Referrer-Policy = %q, want origin", got)
	}

	// Verify Polar payload sets embed_origin to hvault origin and contains ZERO mention of go_server / javquick / partner.
	polarMu.Lock()
	polarJSONBytes, _ := json.Marshal(polarCheckoutIn)
	polarSuccessURL, _ := polarCheckoutIn["success_url"].(string)
	polarEmbedOrigin, _ := polarCheckoutIn["embed_origin"].(string)
	polarExtCustID, _ := polarCheckoutIn["external_customer_id"].(string)
	polarMu.Unlock()
	if polarSuccessURL != "https://hvault.example.com/member?checkout=success" {
		t.Fatalf("Polar success_url = %q, want standard hvault /member?checkout=success", polarSuccessURL)
	}
	if polarEmbedOrigin != "https://hvault.example.com" {
		t.Fatalf("Polar embed_origin = %q, want https://hvault.example.com", polarEmbedOrigin)
	}

	// Also verify AJAX JSON mode (used by PolarEmbedCheckout) returns 200 JSON { id, url }.
	ajaxReq := httptest.NewRequest(http.MethodPost, "/member/checkout", strings.NewReader(form.Encode()))
	ajaxReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ajaxReq.Header.Set("Accept", "application/json")
	ajaxReq.AddCookie(checkoutCookie)
	ajaxRec := httptest.NewRecorder()
	srv.ServeHTTP(ajaxRec, ajaxReq)
	if ajaxRec.Code != http.StatusOK || !strings.Contains(ajaxRec.Body.String(), `"url":"https://buy.polar.sh/chk_123"`) {
		t.Fatalf("AJAX POST /member/checkout: status=%d body=%s", ajaxRec.Code, ajaxRec.Body.String())
	}
	lowerPolar := strings.ToLower(string(polarJSONBytes))
	if strings.Contains(lowerPolar, "go_server") || strings.Contains(lowerPolar, "javquick") || strings.Contains(lowerPolar, "partner") || strings.Contains(lowerPolar, "return_url") {
		t.Fatalf("Polar checkout payload leaked partner info: %s", string(polarJSONBytes))
	}
	if !strings.HasPrefix(polarExtCustID, "usr_") {
		t.Fatalf("expected hvault user ID in Polar external_customer_id, got %q", polarExtCustID)
	}

	// 6. Polar sends order.paid webhook -> hvault extends pass AND syncs to go_server.
	whBody := []byte(`{
		"type": "order.paid",
		"data": {
			"id": "ord_999",
			"customer_id": "cus_polar_1",
			"product_id": "prod_90d",
			"metadata": {"referenceId": "` + polarExtCustID + `", "plan": "90d", "days": "90"}
		}
	}`)
	whID := "wh_evt_1001"
	whTS := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	whReq := httptest.NewRequest(http.MethodPost, "/v1/webhooks/polar", bytes.NewReader(whBody))
	whReq.Header.Set("webhook-id", whID)
	whReq.Header.Set("webhook-timestamp", whTS)
	whReq.Header.Set("webhook-signature", signPolarWebhook(whBody, whID, whTS, webhookSecret))
	whRec := httptest.NewRecorder()
	srv.ServeHTTP(whRec, whReq)
	if whRec.Code != http.StatusOK {
		t.Fatalf("Polar webhook: status=%d body=%s", whRec.Code, whRec.Body.String())
	}

	select {
	case <-syncDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for go_server plan sync webhook")
	}

	syncMu.Lock()
	if len(syncPayloads) != 1 {
		t.Fatalf("expected 1 sync payload, got %d", len(syncPayloads))
	}
	gotSync := syncPayloads[0]
	syncMu.Unlock()
	if gotSync.Action != store.SyncActionActivate || gotSync.ExternalUserID != "42" || gotSync.Plan != "90d" || gotSync.Days != 90 || gotSync.HvaultUserID != polarExtCustID {
		t.Fatalf("unexpected sync payload: %+v", gotSync)
	}

	// 7. Browser returns from Polar -> hvault /member?checkout=success -> 302 to go_server!
	retReq := httptest.NewRequest(http.MethodGet, "/member?checkout=success", nil)
	retReq.AddCookie(checkoutCookie)
	retRec := httptest.NewRecorder()
	srv.ServeHTTP(retRec, retReq)
	if retRec.Code != http.StatusFound || retRec.Header().Get("Location") != "https://javquick.com/premium?hvault=success" {
		t.Fatalf("GET /member?checkout=success bounce: status=%d loc=%q", retRec.Code, retRec.Header().Get("Location"))
	}

	// Second hit with the same cookie must NOT redirect again (session consumed).
	retReq2 := httptest.NewRequest(http.MethodGet, "/member?checkout=success", nil)
	retReq2.AddCookie(checkoutCookie)
	retRec2 := httptest.NewRecorder()
	srv.ServeHTTP(retRec2, retReq2)
	if retRec2.Header().Get("Location") == "https://javquick.com/premium?hvault=success" {
		t.Fatalf("expected pay session return_url to be one-time only")
	}

	// 8. Later Google OAuth login with alice@example.com claims the temporary user & preserves pass + link.
	claimed, isNew, err := st.UpsertGoogleUser(context.Background(), "usr_ignored_new", "google_sub_real_123", "alice@example.com", "Alice Real", "https://pic/a.png", time.Now())
	if err != nil {
		t.Fatalf("UpsertGoogleUser claim: %v", err)
	}
	if isNew {
		t.Fatalf("expected claimed temporary user to have isNew=false")
	}
	if claimed.ID != polarExtCustID {
		t.Fatalf("claimed user ID = %q, want original temporary ID %q", claimed.ID, polarExtCustID)
	}
	if !claimed.IsPassActive(time.Now()) {
		t.Fatalf("expected claimed user to keep active 90d pass")
	}
	link, err := st.GetExternalUserLinkByHvaultUserID(context.Background(), "go_server", claimed.ID)
	if err != nil || link.ExternalUserID != "42" {
		t.Fatalf("expected link preserved after Google claim, got link=%+v err=%v", link, err)
	}
}

func TestInternalLinksAndSyncRetry(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Fail the first sync attempt with 500, succeed on retry.
	var (
		mu       sync.Mutex
		attempts int
	)
	mockGoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		cur := attempts
		mu.Unlock()
		if cur == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mockGoServer.Close()

	const internalSecret = "sec_123"
	srv := NewWithOptions(st, Options{
		InternalAPISecret: internalSecret,
		PartnerSyncURL:    mockGoServer.URL + "/sync",
		PartnerSyncSecret: "sync_sec",
	})

	// Unauthorized internal call fails.
	unauthReq := httptest.NewRequest(http.MethodGet, "/v1/internal/links?external_user_id=99", nil)
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without secret, got %d", unauthRec.Code)
	}

	// Auto-provision + link via POST /v1/internal/links.
	linkReq := httptest.NewRequest(http.MethodPost, "/v1/internal/links", strings.NewReader(`{
		"external_user_id": "99",
		"external_email": "bob@example.com",
		"auto_provision": true
	}`))
	linkReq.Header.Set("Authorization", "Bearer "+internalSecret)
	linkRec := httptest.NewRecorder()
	srv.ServeHTTP(linkRec, linkReq)
	if linkRec.Code != http.StatusOK {
		t.Fatalf("POST /v1/internal/links: status=%d body=%s", linkRec.Code, linkRec.Body.String())
	}
	var linkResp struct {
		Link store.ExternalUserLink `json:"link"`
		User store.User             `json:"user"`
	}
	_ = json.Unmarshal(linkRec.Body.Bytes(), &linkResp)
	if linkResp.Link.ExternalUserID != "99" || linkResp.User.Email != "bob@example.com" {
		t.Fatalf("unexpected link response: %+v", linkResp)
	}

	// GET /v1/internal/links returns the link.
	getReq := httptest.NewRequest(http.MethodGet, "/v1/internal/links?external_user_id=99", nil)
	getReq.Header.Set("X-Internal-Secret", internalSecret)
	getRec := httptest.NewRecorder()
	srv.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/internal/links: status=%d body=%s", getRec.Code, getRec.Body.String())
	}

	// Enqueue a sync event and verify first attempt fails, then manual retry succeeds.
	evt, inserted, err := st.EnqueuePartnerSyncEvent(context.Background(), store.PartnerSyncEvent{
		EventID:        "evt_retry_1",
		Partner:        "go_server",
		HvaultUserID:   linkResp.User.ID,
		ExternalUserID: "99",
		Action:         store.SyncActionActivate,
		PlanKey:        "30d",
		Days:           30,
	}, time.Now())
	if err != nil || !inserted {
		t.Fatalf("EnqueuePartnerSyncEvent: inserted=%v err=%v", inserted, err)
	}
	if srv.deliverPartnerSyncEvent(context.Background(), evt) {
		t.Fatalf("expected first sync attempt to fail with 500")
	}

	retryReq := httptest.NewRequest(http.MethodPost, "/v1/internal/sync-events/evt_retry_1/retry", nil)
	retryReq.Header.Set("X-Internal-Secret", internalSecret)
	retryRec := httptest.NewRecorder()
	srv.ServeHTTP(retryRec, retryReq)
	if retryRec.Code != http.StatusOK || !strings.Contains(retryRec.Body.String(), `"delivered":true`) {
		t.Fatalf("POST retry: status=%d body=%s", retryRec.Code, retryRec.Body.String())
	}

	// DELETE /v1/internal/links removes the link.
	delReq := httptest.NewRequest(http.MethodDelete, "/v1/internal/links?external_user_id=99", nil)
	delReq.Header.Set("X-Internal-Secret", internalSecret)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/internal/links: status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}

func TestPaymentHealthAndSandboxCheckout(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = st.Close() }()

	liveHealthy := true
	mockLivePolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/products/") {
			if !liveHealthy {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLivePolar.Close()

	var sandboxCheckoutCalled bool
	mockSandboxPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/products/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkouts/" {
			sandboxCheckoutCalled = true
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"sb_chk_1","url":"https://sandbox.polar.sh/checkout/sb_chk_1","status":"open"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockSandboxPolar.Close()

	const internalSecret = "int_sec"
	srv := NewWithOptions(st, Options{
		PublicURL:                   "https://hvault.example.com",
		SessionSecret:               "sess_sec",
		PolarAccessToken:            "live_tok",
		PolarAPIBase:                mockLivePolar.URL,
		PolarPass30ProductID:        "live_30d",
		PolarSandboxAccessToken:     "sb_tok",
		PolarSandboxAPIBase:         mockSandboxPolar.URL,
		PolarSandboxWebhookSecret:   "sb_whs",
		PolarSandboxPass30ProductID: "sb_30d",
		InternalAPISecret:           internalSecret,
		ExternalReturnOrigins:       []string{"https://javquick.com"},
	})

	// 1. Live health check -> 200 OK.
	hReq := httptest.NewRequest(http.MethodGet, "/v1/internal/health/payment?fresh=1", nil)
	hReq.Header.Set("X-Internal-Secret", internalSecret)
	hRec := httptest.NewRecorder()
	srv.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK || !strings.Contains(hRec.Body.String(), `"polar_ok":true`) {
		t.Fatalf("healthy check: status=%d body=%s", hRec.Code, hRec.Body.String())
	}

	// 2. When Polar fails, fresh health check -> 503 Unavailable.
	liveHealthy = false
	hReq2 := httptest.NewRequest(http.MethodGet, "/v1/internal/health/payment?fresh=1", nil)
	hReq2.Header.Set("X-Internal-Secret", internalSecret)
	hRec2 := httptest.NewRecorder()
	srv.ServeHTTP(hRec2, hReq2)
	if hRec2.Code != http.StatusServiceUnavailable || !strings.Contains(hRec2.Body.String(), `"polar_ok":false`) {
		t.Fatalf("unhealthy check: status=%d body=%s", hRec2.Code, hRec2.Body.String())
	}

	// 3. Sandbox pay session routes POST /member/checkout to Polar Sandbox API!
	psReq := httptest.NewRequest(http.MethodPost, "/v1/internal/pay-sessions", strings.NewReader(`{
		"external_user_id": "77",
		"external_email": "tester@example.com",
		"plan": "30d",
		"return_url": "https://javquick.com/premium?hvault=success",
		"sandbox": true
	}`))
	psReq.Header.Set("X-Internal-Secret", internalSecret)
	psRec := httptest.NewRecorder()
	srv.ServeHTTP(psRec, psReq)
	if psRec.Code != http.StatusCreated {
		t.Fatalf("sandbox pay session: status=%d body=%s", psRec.Code, psRec.Body.String())
	}
	var psResp createPaySessionResponse
	_ = json.Unmarshal(psRec.Body.Bytes(), &psResp)

	payReq := httptest.NewRequest(http.MethodGet, "/pay?session="+url.QueryEscape(psResp.Token), nil)
	payRec := httptest.NewRecorder()
	srv.ServeHTTP(payRec, payReq)
	if payRec.Code != http.StatusOK {
		t.Fatalf("GET /pay sandbox: status=%d", payRec.Code)
	}
	var ck *http.Cookie
	for _, c := range payRec.Result().Cookies() {
		if c.Name == checkoutSessionCookieName {
			ck = c
		}
	}
	if ck == nil {
		t.Fatalf("missing checkout cookie on sandbox /pay")
	}

	chkReq := httptest.NewRequest(http.MethodPost, "/member/checkout", strings.NewReader("plan=30d"))
	chkReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	chkReq.AddCookie(ck)
	chkRec := httptest.NewRecorder()
	srv.ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusSeeOther || chkRec.Header().Get("Location") != "https://sandbox.polar.sh/checkout/sb_chk_1" {
		t.Fatalf("sandbox checkout redirect: status=%d loc=%q body=%s", chkRec.Code, chkRec.Header().Get("Location"), chkRec.Body.String())
	}
	if !sandboxCheckoutCalled {
		t.Fatalf("expected sandbox Polar checkout API to be called")
	}
}
