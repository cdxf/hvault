package server_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func signCreemWebhook(payload []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestCreemOneTimePassesCheckoutAndWebhooks(t *testing.T) {
	var capturedCheckout map[string]any
	mockCreem := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "creem_test_unit" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/checkouts":
			_ = json.NewDecoder(r.Body).Decode(&capturedCheckout)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id":           "chk_test_123",
				"checkout_url": "https://creem.io/test/checkout/chk_test_123",
				"status":       "pending",
			})
		case "/v1/customers/billing":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"customer_portal_link": "https://creem.io/test/portal/cust_123",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCreem.Close()

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	const webhookSecret = "whsec_test_secret"
	srv := server.NewWithOptions(st, server.Options{
		SessionSecret:      "test-session-secret",
		DevAuth:            true,
		CreemAPIKey:        "creem_test_unit",
		CreemAPIBase:       mockCreem.URL,
		CreemWebhookSecret: webhookSecret,
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Sign in as a member via dev auth.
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
		"email":   {"payer@example.com"},
		"name":    {"Payer"},
	})
	if err != nil {
		t.Fatalf("POST /auth/dev/login: %v", err)
	}
	postResp.Body.Close()

	// 2. Click "30 Days — $15" -> redirects to Creem checkout URL with hvault-pass-30d & referenceId.
	noRedirectBrowser := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	chkResp, err := noRedirectBrowser.PostForm(ts.URL+"/member/checkout", url.Values{"plan": {"30d"}})
	if err != nil {
		t.Fatalf("POST /member/checkout: %v", err)
	}
	chkResp.Body.Close()
	if chkResp.StatusCode != http.StatusSeeOther || chkResp.Header.Get("Location") != "https://creem.io/test/checkout/chk_test_123" {
		t.Fatalf("unexpected checkout redirect: %d %q", chkResp.StatusCode, chkResp.Header.Get("Location"))
	}
	if capturedCheckout["product_external_id"] != "hvault-pass-30d" {
		t.Fatalf("product_external_id = %v, want hvault-pass-30d", capturedCheckout["product_external_id"])
	}
	if successURL, _ := capturedCheckout["success_url"].(string); !strings.HasPrefix(successURL, "http://localhost:") {
		t.Fatalf("success_url = %q, expected localhost host for Creem URL validation", successURL)
	}
	meta, _ := capturedCheckout["metadata"].(map[string]any)
	userID, _ := meta["referenceId"].(string)
	if userID == "" || meta["days"] != "30" {
		t.Fatalf("unexpected checkout metadata: %+v", meta)
	}

	// 3. Invalid webhook signature is rejected (401).
	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/webhooks/creem", strings.NewReader(`{}`))
	badReq.Header.Set("creem-signature", "deadbeef")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad webhook req: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", badResp.StatusCode)
	}

	sendWebhook := func(payload []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/webhooks/creem", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("creem-signature", signCreemWebhook(payload, webhookSecret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("webhook request: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("webhook status = %d, want 200", resp.StatusCode)
		}
	}

	// 4. checkout.completed for 30d pass activates pro membership for 30 days.
	evt30, _ := json.Marshal(map[string]any{
		"id":        "evt_30d_1",
		"eventType": "checkout.completed",
		"object": map[string]any{
			"id":       "chk_test_123",
			"object":   "checkout",
			"customer": map[string]any{"id": "cust_test_42"},
			"metadata": map[string]any{"referenceId": userID, "plan": "30d", "days": "30"},
		},
	})
	sendWebhook(evt30)

	u1, err := st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !u1.IsPassActive(time.Now().UTC()) || u1.CreemCustomerID != "cust_test_42" || u1.MembershipExpiresAt == nil {
		t.Fatalf("expected active 30d pass, got %+v", u1)
	}
	firstExpiry := *u1.MembershipExpiresAt

	// 5. Duplicate delivery of evt_30d_1 is idempotent (expiry does NOT change).
	sendWebhook(evt30)
	uDup, _ := st.GetUserByID(context.Background(), userID)
	if uDup.MembershipExpiresAt == nil || !uDup.MembershipExpiresAt.Equal(firstExpiry) {
		t.Fatalf("duplicate webhook modified expiry: got %v, want %v", uDup.MembershipExpiresAt, firstExpiry)
	}

	// 6. Buying a 90d pass stacks +90 days onto the existing expiry.
	evt90, _ := json.Marshal(map[string]any{
		"id":        "evt_90d_2",
		"eventType": "checkout.completed",
		"object": map[string]any{
			"id":       "chk_test_456",
			"object":   "checkout",
			"customer": "cust_test_42",
			"metadata": map[string]any{"referenceId": userID, "plan": "90d", "days": "90"},
		},
	})
	sendWebhook(evt90)

	u2, _ := st.GetUserByID(context.Background(), userID)
	wantStacked := firstExpiry.Add(90 * 24 * time.Hour)
	if u2.MembershipExpiresAt == nil || !u2.MembershipExpiresAt.Equal(wantStacked) {
		t.Fatalf("stacked expiry = %v, want %v", u2.MembershipExpiresAt, wantStacked)
	}

	// 6b. Checkout and webhook for the 365-day ($145) pass stacks +365 days.
	chk365Resp, err := noRedirectBrowser.PostForm(ts.URL+"/member/checkout", url.Values{"plan": {"365d"}})
	if err != nil {
		t.Fatalf("POST /member/checkout 365d: %v", err)
	}
	chk365Resp.Body.Close()
	if chk365Resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect for 365d checkout, got %d", chk365Resp.StatusCode)
	}
	if capturedCheckout["product_external_id"] != "hvault-pass-365d" {
		t.Fatalf("product_external_id = %v, want hvault-pass-365d", capturedCheckout["product_external_id"])
	}
	meta365, _ := capturedCheckout["metadata"].(map[string]any)
	if meta365["days"] != "365" || meta365["plan"] != "365d" {
		t.Fatalf("unexpected 365d checkout metadata: %+v", meta365)
	}

	evt365, _ := json.Marshal(map[string]any{
		"id":        "evt_365d_3",
		"eventType": "checkout.completed",
		"object": map[string]any{
			"id":       "chk_test_789",
			"object":   "checkout",
			"customer": "cust_test_42",
			"metadata": map[string]any{"referenceId": userID, "plan": "365d", "days": "365"},
		},
	})
	sendWebhook(evt365)

	u3, _ := st.GetUserByID(context.Background(), userID)
	wantStacked365 := wantStacked.Add(365 * 24 * time.Hour)
	if u3.MembershipExpiresAt == nil || !u3.MembershipExpiresAt.Equal(wantStacked365) {
		t.Fatalf("stacked 365d expiry = %v, want %v", u3.MembershipExpiresAt, wantStacked365)
	}

	// 7. Member page shows active pass, storage quota, and Unlimited projects.
	memberResp, err := browser.Get(ts.URL + "/member")
	if err != nil {
		t.Fatalf("GET /member: %v", err)
	}
	memberHTML, _ := io.ReadAll(memberResp.Body)
	memberResp.Body.Close()
	if !strings.Contains(string(memberHTML), "Unlimited") || !strings.Contains(string(memberHTML), "days left") || !strings.Contains(string(memberHTML), "365 Days") || !strings.Contains(string(memberHTML), "10 GB") {
		t.Fatalf("member page missing active pass / 365d / 10 GB info")
	}

	// 8. Member billing portal redirects to Creem portal link.
	portalResp, err := noRedirectBrowser.Post(ts.URL+"/member/billing-portal", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /member/billing-portal: %v", err)
	}
	portalResp.Body.Close()
	if portalResp.StatusCode != http.StatusSeeOther || portalResp.Header.Get("Location") != "https://creem.io/test/portal/cust_123" {
		t.Fatalf("unexpected portal redirect: %d %q", portalResp.StatusCode, portalResp.Header.Get("Location"))
	}

	// 9. refund.created revokes pass back to free.
	evtRefund, _ := json.Marshal(map[string]any{
		"id":        "evt_refund_3",
		"eventType": "refund.created",
		"object": map[string]any{
			"id":       "ref_1",
			"metadata": map[string]any{"referenceId": userID},
		},
	})
	sendWebhook(evtRefund)

	uAfter, _ := st.GetUserByID(context.Background(), userID)
	if uAfter.EffectiveTier(time.Now().UTC()) != store.TierFree || uAfter.MembershipExpiresAt != nil {
		t.Fatalf("expected revoked pass -> free, got %+v", uAfter)
	}
}
