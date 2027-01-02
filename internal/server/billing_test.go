package server_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func signPolarWebhook(payload []byte, webhookID, timestamp, secret string) string {
	signed := webhookID + "." + timestamp + "." + string(payload)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signed))
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestPolarOneTimePassesCheckoutAndWebhooks(t *testing.T) {
	var capturedCheckout map[string]any
	mockPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer polar_oat_test_unit" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/checkouts/":
			_ = json.NewDecoder(r.Body).Decode(&capturedCheckout)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id":     "chk_polar_123",
				"url":    "https://buy.polar.sh/polar_cl_test_123",
				"status": "open",
			})
		case "/v1/customer-sessions/":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"customer_portal_url": "https://polar.sh/hvault/portal/session_123",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockPolar.Close()

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	const webhookSecret = "polar_whs_test_secret_value"
	srv := server.NewWithOptions(st, server.Options{
		SessionSecret:         "test-session-secret",
		DevAuth:               true,
		PolarAccessToken:      "polar_oat_test_unit",
		PolarAPIBase:          mockPolar.URL,
		PolarWebhookSecret:    webhookSecret,
		PolarPass30ProductID:  "prod_polar_30d",
		PolarPass90ProductID:  "prod_polar_90d",
		PolarPass180ProductID: "prod_polar_180d",
		PolarPass365ProductID: "prod_polar_365d",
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

	// 2. Click "30 Days — $15" -> redirects to Polar checkout URL with prod_polar_30d & referenceId.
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
	if chkResp.StatusCode != http.StatusSeeOther || chkResp.Header.Get("Location") != "https://buy.polar.sh/polar_cl_test_123" {
		t.Fatalf("unexpected checkout redirect: %d %q", chkResp.StatusCode, chkResp.Header.Get("Location"))
	}
	products, _ := capturedCheckout["products"].([]any)
	if len(products) != 1 || products[0] != "prod_polar_30d" {
		t.Fatalf("products = %v, want [prod_polar_30d]", products)
	}
	if successURL, _ := capturedCheckout["success_url"].(string); !strings.HasPrefix(successURL, "http://localhost:") {
		t.Fatalf("success_url = %q, expected localhost host", successURL)
	}
	meta, _ := capturedCheckout["metadata"].(map[string]any)
	userID, _ := meta["referenceId"].(string)
	if userID == "" || meta["days"] != "30" {
		t.Fatalf("unexpected checkout metadata: %+v", meta)
	}

	// 3. Invalid webhook signature is rejected (401).
	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/webhooks/polar", strings.NewReader(`{}`))
	badReq.Header.Set("webhook-id", "msg_bad")
	badReq.Header.Set("webhook-timestamp", strconv.FormatInt(time.Now().UTC().Unix(), 10))
	badReq.Header.Set("webhook-signature", "v1,deadbeef")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad webhook req: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", badResp.StatusCode)
	}

	sendWebhook := func(msgID string, payload []byte) {
		t.Helper()
		tsHeader := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/webhooks/polar", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("webhook-id", msgID)
		req.Header.Set("webhook-timestamp", tsHeader)
		req.Header.Set("webhook-signature", signPolarWebhook(payload, msgID, tsHeader, webhookSecret))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("webhook request: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("webhook status = %d, want 200", resp.StatusCode)
		}
	}

	// 4. order.paid for 30d pass activates pro membership for 30 days.
	evt30, _ := json.Marshal(map[string]any{
		"type": "order.paid",
		"data": map[string]any{
			"id":          "ord_30d_1",
			"customer_id": "cust_polar_42",
			"product_id":  "prod_polar_30d",
			"metadata":    map[string]any{"referenceId": userID, "plan": "30d", "days": "30"},
		},
	})
	sendWebhook("wh_msg_30d_1", evt30)

	u1, err := st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !u1.IsPassActive(time.Now().UTC()) || u1.BillingCustomerID != "cust_polar_42" || u1.MembershipExpiresAt == nil {
		t.Fatalf("expected active 30d pass, got %+v", u1)
	}
	firstExpiry := *u1.MembershipExpiresAt

	// 5. Duplicate delivery of wh_msg_30d_1 is idempotent (expiry does NOT change).
	sendWebhook("wh_msg_30d_1", evt30)
	uDup, _ := st.GetUserByID(context.Background(), userID)
	if uDup.MembershipExpiresAt == nil || !uDup.MembershipExpiresAt.Equal(firstExpiry) {
		t.Fatalf("duplicate webhook modified expiry: got %v, want %v", uDup.MembershipExpiresAt, firstExpiry)
	}

	// 6. Buying a 90d pass stacks +90 days onto the existing expiry.
	evt90, _ := json.Marshal(map[string]any{
		"type": "order.paid",
		"data": map[string]any{
			"id":          "ord_90d_2",
			"customer_id": "cust_polar_42",
			"product_id":  "prod_polar_90d",
			"metadata":    map[string]any{"referenceId": userID, "plan": "90d", "days": "90"},
		},
	})
	sendWebhook("wh_msg_90d_2", evt90)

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
	prods365, _ := capturedCheckout["products"].([]any)
	if len(prods365) != 1 || prods365[0] != "prod_polar_365d" {
		t.Fatalf("products = %v, want [prod_polar_365d]", prods365)
	}

	evt365, _ := json.Marshal(map[string]any{
		"type": "order.paid",
		"data": map[string]any{
			"id":          "ord_365d_3",
			"customer_id": "cust_polar_42",
			"product_id":  "prod_polar_365d",
			"metadata":    map[string]any{"referenceId": userID, "plan": "365d", "days": "365"},
		},
	})
	sendWebhook("wh_msg_365d_3", evt365)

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

	// 8. Member billing portal redirects to hvault's native /member/billing page.
	portalResp, err := noRedirectBrowser.Post(ts.URL+"/member/billing-portal", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatalf("POST /member/billing-portal: %v", err)
	}
	portalResp.Body.Close()
	if portalResp.StatusCode != http.StatusSeeOther || portalResp.Header.Get("Location") != "/member/billing" {
		t.Fatalf("unexpected portal redirect: %d %q", portalResp.StatusCode, portalResp.Header.Get("Location"))
	}
	billingResp, err := browser.Get(ts.URL + "/member/billing")
	if err != nil {
		t.Fatalf("GET /member/billing: %v", err)
	}
	billingHTML, _ := io.ReadAll(billingResp.Body)
	billingResp.Body.Close()
	if billingResp.StatusCode != http.StatusOK || !strings.Contains(string(billingHTML), "Billing &amp; Receipts") {
		t.Fatalf("unexpected GET /member/billing response: %d", billingResp.StatusCode)
	}

	// 9. order.refunded revokes pass back to free.
	evtRefund, _ := json.Marshal(map[string]any{
		"type": "order.refunded",
		"data": map[string]any{
			"id":       "ord_365d_3",
			"metadata": map[string]any{"referenceId": userID},
		},
	})
	sendWebhook("wh_msg_refund_4", evtRefund)

	uAfter, _ := st.GetUserByID(context.Background(), userID)
	if uAfter.EffectiveTier(time.Now().UTC()) != store.TierFree || uAfter.MembershipExpiresAt != nil {
		t.Fatalf("expected revoked pass -> free, got %+v", uAfter)
	}
}

func TestPolarCheckoutReuseAndInvalidation(t *testing.T) {
	var (
		mu             sync.Mutex
		createCalls    int
		getCalls       int
		checkoutStatus = map[string]string{}
		checkoutURLs   = map[string]string{}
		lastRefID      string
	)
	mockPolar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkouts/" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createCalls++
			id := "chk_" + strconv.Itoa(createCalls)
			u := "https://buy.polar.sh/" + id
			checkoutStatus[id] = "open"
			checkoutURLs[id] = u
			if meta, ok := body["metadata"].(map[string]any); ok {
				if ref, ok := meta["referenceId"].(string); ok {
					lastRefID = ref
				}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id":     id,
				"url":    u,
				"status": "open",
			})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/checkouts/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/checkouts/")
			mu.Lock()
			getCalls++
			st := checkoutStatus[id]
			u := checkoutURLs[id]
			mu.Unlock()
			if st == "" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"id":     id,
				"url":    u,
				"status": st,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockPolar.Close()

	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	const webhookSecret = "polar_whs_reuse_test"
	srv := server.NewWithOptions(st, server.Options{
		SessionSecret:        "test-session-secret",
		DevAuth:              true,
		PolarAccessToken:     "polar_oat_reuse",
		PolarAPIBase:         mockPolar.URL,
		PolarWebhookSecret:   webhookSecret,
		PolarPass30ProductID: "prod_30d",
		PolarPass90ProductID: "prod_90d",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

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
		"email":   {"reuse@example.com"},
		"name":    {"Reuse User"},
	})
	if err != nil {
		t.Fatalf("POST /auth/dev/login: %v", err)
	}
	postResp.Body.Close()

	requestCheckoutJSON := func(plan string) (string, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/member/checkout", strings.NewReader(url.Values{"plan": {plan}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatalf("POST /member/checkout (%s): %v", plan, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /member/checkout (%s) status=%d body=%s", plan, resp.StatusCode, string(body))
		}
		var out struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode checkout json: %v", err)
		}
		return out.ID, out.URL
	}

	// 1. First 30d checkout creates chk_1.
	id1, url1 := requestCheckoutJSON("30d")
	if id1 != "chk_1" || url1 != "https://buy.polar.sh/chk_1" {
		t.Fatalf("first checkout = (%q, %q), want chk_1", id1, url1)
	}

	// 2. Second 30d checkout reuses chk_1 while Polar reports status=open (no new CreateCheckout).
	id2, url2 := requestCheckoutJSON("30d")
	if id2 != "chk_1" || url2 != "https://buy.polar.sh/chk_1" {
		t.Fatalf("reused checkout = (%q, %q), want chk_1", id2, url2)
	}
	mu.Lock()
	if createCalls != 1 || getCalls != 1 {
		mu.Unlock()
		t.Fatalf("createCalls=%d getCalls=%d, want 1 and 1", createCalls, getCalls)
	}
	mu.Unlock()

	// 3. Different plan (90d) creates a separate checkout (chk_2).
	id90, _ := requestCheckoutJSON("90d")
	if id90 != "chk_2" {
		t.Fatalf("90d checkout = %q, want chk_2", id90)
	}

	// 4. Once Polar marks chk_1 as expired, requesting 30d creates a fresh checkout (chk_3).
	mu.Lock()
	checkoutStatus["chk_1"] = "expired"
	mu.Unlock()
	id3, _ := requestCheckoutJSON("30d")
	if id3 != "chk_3" {
		t.Fatalf("after expired, 30d checkout = %q, want chk_3", id3)
	}

	// 5. Once order.paid webhook arrives for this user, cached checkouts are invalidated immediately.
	mu.Lock()
	refID := lastRefID
	mu.Unlock()
	paidPayload, _ := json.Marshal(map[string]any{
		"type": "order.paid",
		"data": map[string]any{
			"id":          "ord_reuse_1",
			"customer_id": "cust_reuse_1",
			"product_id":  "prod_30d",
			"metadata":    map[string]any{"referenceId": refID, "plan": "30d", "days": "30"},
		},
	})
	tsHeader := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	whReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/webhooks/polar", bytes.NewReader(paidPayload))
	whReq.Header.Set("Content-Type", "application/json")
	whReq.Header.Set("webhook-id", "wh_reuse_paid_1")
	whReq.Header.Set("webhook-timestamp", tsHeader)
	whReq.Header.Set("webhook-signature", signPolarWebhook(paidPayload, "wh_reuse_paid_1", tsHeader, webhookSecret))
	whResp, err := http.DefaultClient.Do(whReq)
	if err != nil {
		t.Fatalf("webhook req: %v", err)
	}
	whResp.Body.Close()
	if whResp.StatusCode != http.StatusOK {
		t.Fatalf("webhook status = %d, want 200", whResp.StatusCode)
	}

	id4, _ := requestCheckoutJSON("30d")
	if id4 != "chk_4" {
		t.Fatalf("after order.paid, 30d checkout = %q, want chk_4", id4)
	}
}
