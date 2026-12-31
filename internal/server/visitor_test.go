package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hvault/hvault/internal/store"
)

func TestNormalizeVisitorIP(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"203.0.113.5", "203.0.113.5", true},
		{"203.0.113.5:54321", "203.0.113.5", true},
		{"203.0.113.5, 10.0.0.1", "203.0.113.5", true},
		{"::ffff:203.0.113.5", "203.0.113.5", true},
		{"2001:db8:abcd:1234:1111:2222:3333:4444", "2001:db8:abcd:1234::/64", true},
		{"2001:db8:abcd:1234:ffff:eeee:dddd:cccc", "2001:db8:abcd:1234::/64", true},
		{"[2001:db8:abcd:1234::9]:443", "2001:db8:abcd:1234::/64", true},
		{"2001:db8:abcd:1234::/64", "2001:db8:abcd:1234::/64", true},
		{"0.0.0.0", "", false},
		{"::", "", false},
		{"not-an-ip", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeVisitorIP(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeVisitorIP(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestVisitorTracking_PayCookieIPAndBrowserIPSwitches(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	srv := NewWithOptions(st, Options{
		SessionSecret:     "test-session-secret",
		InternalAPISecret: "test-internal-secret",
		PublicURL:         "https://hvault.top",
	})
	srv.now = func() time.Time { return now }

	// 1. Create a /pay session from go_server.
	payBody := `{"partner":"go_server","external_user_id":"42","external_email":"u42@example.com","plan":"30d"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/internal/pay-sessions", bytes.NewBufferString(payBody))
	req.Header.Set("X-Internal-Secret", "test-internal-secret")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create pay session: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payResp createPaySessionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &payResp); err != nil {
		t.Fatalf("decode pay session: %v", err)
	}

	// 2. Browser 1 visits /pay?session=... behind Cloudflare (CF-Connecting-IP = 198.51.100.10).
	req = httptest.NewRequest(http.MethodGet, "/pay?session="+payResp.Token, nil)
	req.Header.Set("CF-Connecting-IP", "198.51.100.10")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pay status=%d body=%s", rec.Code, rec.Body.String())
	}
	var hvSrcCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == visitorSourceCookieName {
			hvSrcCookie = c
		}
	}
	if hvSrcCookie == nil {
		t.Fatalf("expected %s cookie to be planted on /pay", visitorSourceCookieName)
	}

	// 3. Browser 2 (NO cookie) on same IP visits 3 days later -> matched via 7d IP TTL & plants hv_src.
	now = now.Add(3 * 24 * time.Hour)
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("CF-Connecting-IP", "198.51.100.10")
	rec2 := httptest.NewRecorder()
	info := srv.resolveVisitor(rec2, req2)
	if info.Source != store.VisitorSourceGoServer || info.Tier != store.VisitorTierNormal || info.ExternalUserID != "42" || info.MatchedBy != "ip" {
		t.Fatalf("browser 2 same IP: got %+v", info)
	}
	var plantedInBrowser2 bool
	for _, c := range rec2.Result().Cookies() {
		if c.Name == visitorSourceCookieName && c.Value != "" {
			plantedInBrowser2 = true
		}
	}
	if !plantedInBrowser2 {
		t.Fatalf("expected hv_src cookie to be planted in browser 2")
	}

	// 4. Browser 1 changes IP to IPv6 (2001:db8:aaaa:bbbb::1234) -> matched via hv_src cookie AND backfills /64 prefix.
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.AddCookie(hvSrcCookie)
	req3.Header.Set("CF-Connecting-IP", "2001:db8:aaaa:bbbb::1234")
	rec3 := httptest.NewRecorder()
	info3 := srv.resolveVisitor(rec3, req3)
	if info3.Source != store.VisitorSourceGoServer || info3.MatchedBy != "cookie" {
		t.Fatalf("browser 1 new IP: got %+v", info3)
	}

	// 5. Browser 3 (NO cookie) on rotated IPv6 address in same /64 -> matched via backfilled /64 IP!
	req4 := httptest.NewRequest(http.MethodGet, "/", nil)
	req4.Header.Set("CF-Connecting-IP", "2001:db8:aaaa:bbbb:9999:8888:7777:6666")
	rec4 := httptest.NewRecorder()
	info4 := srv.resolveVisitor(rec4, req4)
	if info4.Source != store.VisitorSourceGoServer || info4.MatchedBy != "ip" || info4.ExternalUserID != "42" {
		t.Fatalf("browser 3 rotated IPv6 /64: got %+v", info4)
	}

	// 6. Check GET /v1/internal/visitors?external_user_id=42 returns both tracked IPs.
	listReq := httptest.NewRequest(http.MethodGet, "/v1/internal/visitors?external_user_id=42", nil)
	listReq.Header.Set("X-Internal-Secret", "test-internal-secret")
	listRec := httptest.NewRecorder()
	srv.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/internal/visitors status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Count    int                      `json:"count"`
		Visitors []store.PartnerVisitorIP `json:"visitors"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode visitors list: %v", err)
	}
	if listResp.Count != 2 {
		t.Fatalf("expected 2 tracked IPs for user 42, got %d (%+v)", listResp.Count, listResp.Visitors)
	}
}

func TestVisitorTracking_PremiumSyncPrecedenceAndExpiry(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	srv := NewWithOptions(st, Options{
		SessionSecret:     "test-session-secret",
		InternalAPISecret: "test-internal-secret",
		PublicURL:         "https://hvault.top",
	})
	srv.now = func() time.Time { return now }

	// Sync a premium user IP via POST /v1/internal/visitors/sync.
	premUntil := now.Add(10 * 24 * time.Hour).Format(time.RFC3339)
	syncBody := `{"partner":"go_server","visitors":[{"ip":"198.51.100.77","tier":"premium","external_user_id":"99","premium_until":"` + premUntil + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/internal/visitors/sync", bytes.NewBufferString(syncBody))
	req.Header.Set("X-Internal-Secret", "test-internal-secret")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync visitors: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 1. Native hvault user logged in via hvault_session on the SAME IP -> native wins over IP match!
	nativeUser, _, err := st.UpsertGoogleUser(context.Background(), "usr_native", "sub_native", "native@hvault.top", "Native", "", now)
	if err != nil {
		t.Fatalf("create native user: %v", err)
	}
	nativeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	nativeReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	nativeReq.AddCookie(&http.Cookie{
		Name:  webSessionCookieName,
		Value: srv.signWebSession(nativeUser.ID, now.Add(24*time.Hour)),
	})
	nativeRec := httptest.NewRecorder()
	nativeInfo := srv.resolveVisitor(nativeRec, nativeReq)
	if nativeInfo.Source != store.VisitorSourceNative || nativeInfo.MatchedBy != "hvault_session" {
		t.Fatalf("expected native hvault_session to beat IP match, got %+v", nativeInfo)
	}

	// 2. Non-native visitor on that IP -> matched as premium go_server user.
	premReq := httptest.NewRequest(http.MethodGet, "/", nil)
	premReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	premRec := httptest.NewRecorder()
	premInfo := srv.resolveVisitor(premRec, premReq)
	if premInfo.Source != store.VisitorSourceGoServer || premInfo.Tier != store.VisitorTierPremium || premInfo.ExternalUserID != "99" {
		t.Fatalf("expected premium go_server visitor, got %+v", premInfo)
	}

	// 3. Normal sync from same IP must NOT downgrade active premium row.
	normalSync := `{"partner":"go_server","visitors":[{"ip":"198.51.100.77","tier":"normal"}]}`
	reqN := httptest.NewRequest(http.MethodPost, "/v1/internal/visitors/sync", bytes.NewBufferString(normalSync))
	reqN.Header.Set("X-Internal-Secret", "test-internal-secret")
	recN := httptest.NewRecorder()
	srv.ServeHTTP(recN, reqN)
	if recN.Code != http.StatusOK {
		t.Fatalf("normal sync status=%d", recN.Code)
	}
	stored, found, err := st.GetPartnerVisitorIP(context.Background(), "198.51.100.77", now)
	if err != nil || !found || stored.Tier != store.VisitorTierPremium || stored.ExternalUserID != "99" {
		t.Fatalf("active premium row should not be downgraded: found=%v rec=%+v err=%v", found, stored, err)
	}

	// 4. After premium_until passes (day 15, still within 30d IP TTL), visitor auto-downgrades to normal.
	now = now.Add(15 * 24 * time.Hour)
	expReq := httptest.NewRequest(http.MethodGet, "/", nil)
	expReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	expRec := httptest.NewRecorder()
	expInfo := srv.resolveVisitor(expRec, expReq)
	if expInfo.Source != store.VisitorSourceGoServer || expInfo.Tier != store.VisitorTierNormal {
		t.Fatalf("expected expired premium to downgrade to normal go_server, got %+v", expInfo)
	}

	// 5. GET / sets Cache-Control: private, no-store to prevent Cloudflare edge caching.
	landReq := httptest.NewRequest(http.MethodGet, "/", nil)
	landReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	landRec := httptest.NewRecorder()
	srv.ServeHTTP(landRec, landReq)
	if cc := landRec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("expected Cache-Control private, no-store on /, got %q", cc)
	}

	// 6. After 31 days total, PurgeExpiredData removes expired visitor IPs.
	now = now.Add(20 * 24 * time.Hour)
	purgeRes, err := srv.PurgeExpiredData(context.Background())
	if err != nil {
		t.Fatalf("PurgeExpiredData: %v", err)
	}
	if purgeRes.DeletedVisitorIPs != 1 {
		t.Fatalf("expected 1 purged visitor IP, got %d", purgeRes.DeletedVisitorIPs)
	}
}

func TestPartnerMainPageRouting(t *testing.T) {
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	srv := NewWithOptions(st, Options{
		SessionSecret:     "test-session-secret",
		InternalAPISecret: "test-internal-secret",
		PublicURL:         "https://hvault.top",
	})
	srv.now = func() time.Time { return now }

	// 1. Native visitor gets standard hvault AI handoff landing page.
	nativeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	nativeReq.Header.Set("CF-Connecting-IP", "198.51.100.200")
	nativeRec := httptest.NewRecorder()
	srv.ServeHTTP(nativeRec, nativeReq)
	if nativeRec.Code != http.StatusOK {
		t.Fatalf("native GET / status=%d", nativeRec.Code)
	}
	if strings.Contains(nativeRec.Body.String(), "Dedicated Media Vaults for Production Teams") {
		t.Fatalf("native visitor should NOT see media_storage page")
	}

	// 2. Sync a go_server visitor IP -> GET /, /terms, /privacy, /dmca serve media_storage pages.
	syncBody := `{"partner":"go_server","visitors":[{"ip":"198.51.100.201","tier":"premium","external_user_id":"55"}]}`
	syncReq := httptest.NewRequest(http.MethodPost, "/v1/internal/visitors/sync", bytes.NewBufferString(syncBody))
	syncReq.Header.Set("X-Internal-Secret", "test-internal-secret")
	syncRec := httptest.NewRecorder()
	srv.ServeHTTP(syncRec, syncReq)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("sync status=%d", syncRec.Code)
	}

	partnerReq := httptest.NewRequest(http.MethodGet, "/", nil)
	partnerReq.Header.Set("CF-Connecting-IP", "198.51.100.201")
	partnerRec := httptest.NewRecorder()
	srv.ServeHTTP(partnerRec, partnerReq)
	if partnerRec.Code != http.StatusOK {
		t.Fatalf("partner GET / status=%d", partnerRec.Code)
	}
	if !strings.Contains(partnerRec.Body.String(), "Dedicated Media Vaults for Production Teams") {
		t.Fatalf("expected go_server visitor to see media_storage landing page")
	}
	if cc := partnerRec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Fatalf("expected Cache-Control private, no-store, got %q", cc)
	}

	// Verify /terms, /privacy, /dmca, and /assets/* for partner visitor.
	for _, tc := range []struct {
		path    string
		snippet string
		ct      string
	}{
		{"/terms", "Enterprise Media Solutions", "text/html"},
		{"/privacy", "Enterprise Media Solutions", "text/html"},
		{"/dmca", "DMCA Policy", "text/html"},
		{"/assets/styles.css", "glass-nav", "text/css"},
		{"/assets/app.js", "data-copy-email", "application/javascript"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.Header.Set("CF-Connecting-IP", "198.51.100.201")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, w.Code)
		}
		if !strings.Contains(w.Header().Get("Content-Type"), tc.ct) {
			t.Fatalf("GET %s Content-Type=%q want %q", tc.path, w.Header().Get("Content-Type"), tc.ct)
		}
		if !strings.Contains(w.Body.String(), tc.snippet) {
			t.Fatalf("GET %s missing expected snippet %q", tc.path, tc.snippet)
		}
	}
}
