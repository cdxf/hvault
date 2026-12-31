package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/store"
)

const (
	externalPaySessionTTL = 2 * time.Hour
	maxPartnerSyncRetries = 20
	paymentHealthCacheTTL = 30 * time.Second
)

type paymentHealthResponse struct {
	Status    string    `json:"status"` // ok | unavailable
	HvaultOK  bool      `json:"hvault_ok"`
	PolarOK   bool      `json:"polar_ok"`
	SandboxOK bool      `json:"sandbox_ok"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

func (s *Server) handleInternalPaymentHealth(w http.ResponseWriter, r *http.Request) {
	fresh := r.URL.Query().Get("fresh") == "1" || strings.EqualFold(r.URL.Query().Get("fresh"), "true")
	checkSandbox := r.URL.Query().Get("sandbox") == "1" || strings.EqualFold(r.URL.Query().Get("sandbox"), "true")
	now := s.now()

	if !fresh && !checkSandbox {
		s.healthMu.Lock()
		cached := s.healthCache
		cachedAt := s.healthCacheAt
		s.healthMu.Unlock()
		if !cachedAt.IsZero() && now.Sub(cachedAt) < paymentHealthCacheTTL {
			statusCode := http.StatusOK
			if !cached.HvaultOK || !cached.PolarOK {
				statusCode = http.StatusServiceUnavailable
			}
			writeJSON(w, statusCode, cached)
			return
		}
	}

	res := paymentHealthResponse{
		Status:    "ok",
		HvaultOK:  true,
		CheckedAt: now,
	}

	var errs []string
	if err := s.store.Ping(r.Context()); err != nil {
		res.HvaultOK = false
		errs = append(errs, "store: "+err.Error())
	}

	if s.polarClient == nil {
		res.PolarOK = false
		errs = append(errs, "polar live client not configured")
	} else if err := s.polarClient.Ping(r.Context()); err != nil {
		res.PolarOK = false
		errs = append(errs, "polar live: "+err.Error())
	} else {
		res.PolarOK = true
	}

	if s.polarSandboxClient != nil {
		if checkSandbox {
			if err := s.polarSandboxClient.Ping(r.Context()); err != nil {
				res.SandboxOK = false
				errs = append(errs, "polar sandbox: "+err.Error())
			} else {
				res.SandboxOK = true
			}
		} else {
			res.SandboxOK = true
		}
	}

	healthy := res.HvaultOK && res.PolarOK
	if checkSandbox {
		healthy = res.HvaultOK && res.SandboxOK
	}
	if !healthy {
		res.Status = "unavailable"
	}
	if len(errs) > 0 {
		res.Error = strings.Join(errs, "; ")
	}

	if !checkSandbox {
		s.healthMu.Lock()
		s.healthCache = res
		s.healthCacheAt = now
		s.healthMu.Unlock()
	}

	statusCode := http.StatusOK
	if !healthy {
		statusCode = http.StatusServiceUnavailable
	}
	writeJSON(w, statusCode, res)
}

var partnerSyncBackoffs = []time.Duration{
	10 * time.Second,
	30 * time.Second,
	2 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
	1 * time.Hour,
}

func (s *Server) requireInternalAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.internalAPISecret == "" {
			writeError(w, http.StatusServiceUnavailable, "internal API is not configured (missing HVAULT_INTERNAL_API_SECRET)")
			return
		}
		presented := strings.TrimSpace(r.Header.Get("X-Internal-Secret"))
		if presented == "" {
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Bearer ") {
				presented = strings.TrimSpace(auth[len("Bearer "):])
			}
		}
		if presented == "" || subtle.ConstantTimeCompare([]byte(presented), []byte(s.internalAPISecret)) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid internal API secret")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func normalizePartnerName(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return store.DefaultPartnerGoServer
	}
	return p
}

func (s *Server) validateExternalReturnURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("return_url must be a valid http or https URL")
	}
	if len(s.externalReturnOrigins) == 0 {
		return "", errors.New("external return_url is not allowed (HVAULT_EXTERNAL_RETURN_ORIGINS not configured)")
	}
	origin := strings.ToLower(u.Scheme + "://" + u.Host)
	for _, allowed := range s.externalReturnOrigins {
		if origin == allowed {
			return u.String(), nil
		}
	}
	return "", fmt.Errorf("return_url origin %q is not in HVAULT_EXTERNAL_RETURN_ORIGINS", origin)
}

func parseAllowedOrigins(raw []string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			u, err := url.Parse(part)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				continue
			}
			origin := strings.ToLower(u.Scheme + "://" + u.Host)
			if _, ok := seen[origin]; !ok {
				seen[origin] = struct{}{}
				out = append(out, origin)
			}
		}
	}
	return out
}

type createPaySessionRequest struct {
	Partner        string `json:"partner,omitempty"`
	ExternalUserID string `json:"external_user_id"`
	ExternalEmail  string `json:"external_email,omitempty"`
	ExternalName   string `json:"external_name,omitempty"`
	Plan           string `json:"plan,omitempty"`
	ReturnURL      string `json:"return_url,omitempty"`
	Sandbox        bool   `json:"sandbox,omitempty"`
}

type createPaySessionResponse struct {
	Token     string    `json:"token"`
	PayURL    string    `json:"pay_url"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) handleInternalCreatePaySession(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req createPaySessionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	partner := normalizePartnerName(req.Partner)
	extUserID := strings.TrimSpace(req.ExternalUserID)
	if extUserID == "" {
		writeError(w, http.StatusBadRequest, "external_user_id is required")
		return
	}
	planKey := strings.ToLower(strings.TrimSpace(req.Plan))
	if planKey != "" {
		if !isValidCheckoutPlan(planKey) {
			writeError(w, http.StatusBadRequest, "unsupported plan (expected 30d, 90d, 180d, 365d, data_100g, data_300g, or data_1tb)")
			return
		}
	}
	returnURL, err := s.validateExternalReturnURL(req.ReturnURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Sandbox && s.polarSandboxClient == nil {
		writeError(w, http.StatusServiceUnavailable, "polar sandbox is not configured on hvault (missing POLAR_SANDBOX_ACCESS_TOKEN)")
		return
	}

	tok, err := randomHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate session token")
		return
	}
	now := s.now()
	exp := now.Add(externalPaySessionTTL)
	sess, err := s.store.CreateExternalPaySession(r.Context(), store.ExternalPaySession{
		Token:          tok,
		Partner:        partner,
		ExternalUserID: extUserID,
		ExternalEmail:  strings.ToLower(strings.TrimSpace(req.ExternalEmail)),
		ExternalName:   strings.TrimSpace(req.ExternalName),
		PlanKey:        planKey,
		ReturnURL:      returnURL,
		Sandbox:        req.Sandbox,
		Status:         "pending",
		ExpiresAt:      exp,
		CreatedAt:      now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create pay session")
		return
	}

	payURL := fmt.Sprintf("%s/pay?session=%s", s.resolvePublicURL(r), url.QueryEscape(sess.Token))
	writeJSON(w, http.StatusCreated, createPaySessionResponse{
		Token:     sess.Token,
		PayURL:    payURL,
		ExpiresAt: sess.ExpiresAt,
	})
}

type upsertLinkRequest struct {
	Partner        string `json:"partner,omitempty"`
	ExternalUserID string `json:"external_user_id"`
	ExternalEmail  string `json:"external_email,omitempty"`
	ExternalName   string `json:"external_name,omitempty"`
	HvaultUserID   string `json:"hvault_user_id,omitempty"`
	HvaultEmail    string `json:"hvault_email,omitempty"`
	AutoProvision  bool   `json:"auto_provision,omitempty"`
}

func (s *Server) handleInternalUpsertLink(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req upsertLinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	partner := normalizePartnerName(req.Partner)
	extUserID := strings.TrimSpace(req.ExternalUserID)
	if extUserID == "" {
		writeError(w, http.StatusBadRequest, "external_user_id is required")
		return
	}

	now := s.now()
	hvaultUserID := strings.TrimSpace(req.HvaultUserID)
	hvaultEmail := strings.ToLower(strings.TrimSpace(req.HvaultEmail))

	if hvaultUserID == "" && hvaultEmail != "" {
		u, err := s.store.GetUserByEmail(r.Context(), hvaultEmail)
		if err == nil {
			hvaultUserID = u.ID
		} else if !errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusInternalServerError, "failed to lookup hvault user")
			return
		}
	}

	if hvaultUserID == "" {
		if !req.AutoProvision {
			writeError(w, http.StatusNotFound, "hvault user not found (pass hvault_user_id, existing hvault_email, or set auto_provision=true)")
			return
		}
		newUserHex, err := randomHex(12)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to allocate user id")
			return
		}
		email := strings.ToLower(strings.TrimSpace(req.ExternalEmail))
		if email == "" {
			email = hvaultEmail
		}
		u, link, err := s.store.ProvisionExternalUser(r.Context(), "usr_"+newUserHex, partner, extUserID, email, req.ExternalName, now)
		if errors.Is(err, store.ErrLinkConflict) {
			writeError(w, http.StatusConflict, "external user or hvault account is already linked to another account")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to provision and link user")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"link": link, "user": u})
		return
	}

	link, err := s.store.UpsertExternalUserLink(r.Context(), hvaultUserID, partner, extUserID, req.ExternalEmail, now)
	if errors.Is(err, store.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "hvault user not found")
		return
	}
	if errors.Is(err, store.ErrLinkConflict) {
		writeError(w, http.StatusConflict, "external user or hvault account is already linked to another account")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save user link")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), link.HvaultUserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load linked user")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"link": link, "user": u})
}

func (s *Server) handleInternalGetLink(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	partner := normalizePartnerName(q.Get("partner"))
	extUserID := strings.TrimSpace(q.Get("external_user_id"))
	hvaultUserID := strings.TrimSpace(q.Get("hvault_user_id"))
	hvaultEmail := strings.TrimSpace(q.Get("hvault_email"))

	if hvaultUserID == "" && hvaultEmail != "" {
		u, err := s.store.GetUserByEmail(r.Context(), hvaultEmail)
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "link not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to lookup user")
			return
		}
		hvaultUserID = u.ID
	}

	var (
		link store.ExternalUserLink
		err  error
	)
	switch {
	case extUserID != "":
		link, err = s.store.GetExternalUserLinkByExternalID(r.Context(), partner, extUserID)
	case hvaultUserID != "":
		link, err = s.store.GetExternalUserLinkByHvaultUserID(r.Context(), partner, hvaultUserID)
	default:
		writeError(w, http.StatusBadRequest, "provide external_user_id, hvault_user_id, or hvault_email")
		return
	}
	if errors.Is(err, store.ErrLinkNotFound) {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to lookup link")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), link.HvaultUserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load linked user")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"link": link, "user": u})
}

func (s *Server) handleInternalDeleteLink(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	partner := normalizePartnerName(q.Get("partner"))
	extUserID := strings.TrimSpace(q.Get("external_user_id"))
	hvaultUserID := strings.TrimSpace(q.Get("hvault_user_id"))
	if extUserID == "" && hvaultUserID == "" {
		writeError(w, http.StatusBadRequest, "provide external_user_id or hvault_user_id")
		return
	}
	err := s.store.DeleteExternalUserLink(r.Context(), partner, hvaultUserID, extUserID)
	if errors.Is(err, store.ErrLinkNotFound) {
		writeError(w, http.StatusNotFound, "link not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleInternalListSyncEvents(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 50
	if lStr := strings.TrimSpace(r.URL.Query().Get("limit")); lStr != "" {
		if n, err := strconv.Atoi(lStr); err == nil && n > 0 {
			limit = n
		}
	}
	events, err := s.store.ListPartnerSyncEvents(r.Context(), status, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list sync events")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleInternalRetrySyncEvent(w http.ResponseWriter, r *http.Request) {
	eventID := strings.TrimSpace(r.PathValue("event_id"))
	if eventID == "" {
		writeError(w, http.StatusBadRequest, "missing event_id")
		return
	}
	evt, err := s.store.ResetPartnerSyncEventForRetry(r.Context(), eventID, s.now())
	if errors.Is(err, store.ErrSyncEventNotFound) {
		writeError(w, http.StatusNotFound, "sync event not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reset sync event")
		return
	}
	delivered := false
	if s.partnerSyncURL != "" {
		delivered = s.deliverPartnerSyncEvent(r.Context(), evt)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"event_id":  evt.EventID,
		"delivered": delivered,
	})
}

type payPlanCard struct {
	Key         string
	Tag         string
	Badge       string
	Title       string
	PriceUSD    int
	Description string
	Selected    bool
	IsPack      bool
}

func buildPayPlanCards(selectedPlan string, isPartner bool) []payPlanCard {
	selectedPlan = strings.ToLower(strings.TrimSpace(selectedPlan))
	if _, isPack := vaultPacks[selectedPlan]; isPack {
		if isPartner {
			return []payPlanCard{
				{
					Key:         "data_100g",
					Tag:         "Top-Up",
					Badge:       "+100 GB",
					Title:       "+100 GB Bandwidth",
					PriceUSD:    10,
					Description: "100 GB extra download bandwidth — stacks with your 50 GB/day allowance and never expires.",
					Selected:    selectedPlan == "data_100g",
					IsPack:      true,
				},
				{
					Key:         "data_300g",
					Tag:         "Popular",
					Badge:       "Save 10%",
					Title:       "+300 GB Bandwidth",
					PriceUSD:    27,
					Description: "300 GB extra download bandwidth — stacks with your 50 GB/day allowance and never expires.",
					Selected:    selectedPlan == "data_300g",
					IsPack:      true,
				},
				{
					Key:         "data_1tb",
					Tag:         "Power Pack",
					Badge:       "Save 20%",
					Title:       "+1 TB Bandwidth",
					PriceUSD:    80,
					Description: "1,000 GB extra download bandwidth — stacks with your 50 GB/day allowance and never expires.",
					Selected:    selectedPlan == "data_1tb",
					IsPack:      true,
				},
			}
		}
		return []payPlanCard{
			{
				Key:         "data_100g",
				Tag:         "Starter Pack",
				Badge:       "+25 GB Storage",
				Title:       "Vault Pack — Starter",
				PriceUSD:    10,
				Description: "+25 GB permanent storage & +100 GB sync transfer — stacks and never expires.",
				Selected:    selectedPlan == "data_100g",
				IsPack:      true,
			},
			{
				Key:         "data_300g",
				Tag:         "Popular",
				Badge:       "+100 GB Storage",
				Title:       "Vault Pack — Pro",
				PriceUSD:    27,
				Description: "+100 GB permanent storage & +300 GB sync transfer — stacks and never expires.",
				Selected:    selectedPlan == "data_300g",
				IsPack:      true,
			},
			{
				Key:         "data_1tb",
				Tag:         "Power Pack",
				Badge:       "+350 GB Storage",
				Title:       "Vault Pack — Team",
				PriceUSD:    80,
				Description: "+350 GB permanent storage & +1 TB sync transfer — stacks and never expires.",
				Selected:    selectedPlan == "data_1tb",
				IsPack:      true,
			},
		}
	}

	if _, ok := passPlans[selectedPlan]; !ok {
		selectedPlan = "90d"
	}
	return []payPlanCard{
		{
			Key:         "30d",
			Tag:         "Pass",
			Badge:       "1 Month",
			Title:       "30 Days",
			PriceUSD:    15,
			Description: "30 days of full access — one-time payment, no auto-renewal.",
			Selected:    selectedPlan == "30d",
		},
		{
			Key:         "90d",
			Tag:         "Popular",
			Badge:       "Save $5",
			Title:       "90 Days",
			PriceUSD:    40,
			Description: "90 days of full access — save $5 vs 30-day passes.",
			Selected:    selectedPlan == "90d",
		},
		{
			Key:         "180d",
			Tag:         "Pass",
			Badge:       "6 Months",
			Title:       "180 Days",
			PriceUSD:    75,
			Description: "180 days of full access ($12.50/mo equivalent).",
			Selected:    selectedPlan == "180d",
		},
		{
			Key:         "365d",
			Tag:         "Best Value",
			Badge:       "1 Year",
			Title:       "365 Days",
			PriceUSD:    145,
			Description: "Full year of access (~$12/mo) — stacks onto existing time.",
			Selected:    selectedPlan == "365d",
		},
	}
}

func (s *Server) handleExternalPayPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Cache-Control", "no-store")

	sessionToken := strings.TrimSpace(r.URL.Query().Get("session"))
	selectedPlan := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("plan")))
	var accountEmail string
	billingEnabled := s.polarClient != nil

	if sessionToken != "" {
		sess, err := s.store.GetExternalPaySession(r.Context(), sessionToken)
		if errors.Is(err, store.ErrPaySessionNotFound) {
			renderErrorHTML(w, http.StatusNotFound, "Payment session not found. Please start checkout again.")
			return
		}
		if err != nil {
			renderErrorHTML(w, http.StatusInternalServerError, "Failed to load payment session.")
			return
		}
		if sess.Status != "pending" || s.now().After(sess.ExpiresAt) {
			renderErrorHTML(w, http.StatusGone, "This payment session has expired. Please start checkout again.")
			return
		}

		newUserHex, err := randomHex(12)
		if err != nil {
			renderErrorHTML(w, http.StatusInternalServerError, "Failed to prepare checkout session.")
			return
		}
		user, _, err := s.store.ProvisionExternalUser(
			r.Context(),
			"usr_"+newUserHex,
			sess.Partner,
			sess.ExternalUserID,
			sess.ExternalEmail,
			sess.ExternalName,
			s.now(),
		)
		if errors.Is(err, store.ErrLinkConflict) {
			renderErrorHTML(w, http.StatusConflict, "This email is already linked to a different account. Please contact support.")
			return
		}
		if err != nil {
			renderErrorHTML(w, http.StatusInternalServerError, "Failed to prepare checkout account.")
			return
		}

		if err := s.store.BindExternalPaySessionUser(r.Context(), sess.Token, user.ID); err != nil {
			renderErrorHTML(w, http.StatusInternalServerError, "Failed to bind checkout session.")
			return
		}
		s.setCheckoutSessionCookie(w, r, user.ID, sess.Token)

		// Stage 1 visitor tracking: plant hv_src cookie + record client IP for /pay visitors.
		now := s.now()
		visitorTier := store.VisitorTierNormal
		var premUntil *time.Time
		if user.IsPassActive(now) {
			visitorTier = store.VisitorTierPremium
			premUntil = user.MembershipExpiresAt
		}
		s.setVisitorCookie(w, r, sess.Partner, visitorTier, sess.ExternalUserID, premUntil)
		if clientIP := extractClientIP(r); clientIP != "" {
			s.recordPartnerVisitorIP(r.Context(), clientIP, sess.Partner, visitorTier, sess.ExternalUserID, premUntil, now)
		}

		if selectedPlan == "" {
			selectedPlan = sess.PlanKey
		}
		accountEmail = sess.ExternalEmail
		if accountEmail == "" {
			accountEmail = user.Email
		}
		if sess.Sandbox {
			billingEnabled = s.polarSandboxClient != nil
		}
	} else {
		u, _, ok := s.currentCheckoutUser(r)
		if !ok {
			http.Redirect(w, r, "/auth/web/login", http.StatusFound)
			return
		}
		accountEmail = u.Email
	}

	plans := buildPayPlanCards(selectedPlan, sessionToken != "")
	selectedCard := plans[0]
	for _, p := range plans {
		if p.Selected {
			selectedCard = p
			break
		}
	}

	data := struct {
		BillingEnabled bool
		IsPartner      bool
		Selected       payPlanCard
		Plans          []payPlanCard
		AccountEmail   string
	}{
		BillingEnabled: billingEnabled,
		IsPartner:      sessionToken != "",
		Selected:       selectedCard,
		Plans:          plans,
		AccountEmail:   accountEmail,
	}
	tmplName := "pay_member"
	if sessionToken != "" {
		tmplName = "pay"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, tmplName, data)
}

type partnerSyncPayload struct {
	EventID        string `json:"event_id"`
	Action         string `json:"action"`
	Partner        string `json:"partner"`
	HvaultUserID   string `json:"hvault_user_id"`
	ExternalUserID string `json:"external_user_id"`
	Plan           string `json:"plan"`
	Days           int    `json:"days"`
	PolarOrderID   string `json:"polar_order_id,omitempty"`
	OccurredAt     string `json:"occurred_at"`
}

// SignPartnerSyncPayload computes "v1,<hmac_sha256_hex>" over "<timestamp>.<rawBody>".
func SignPartnerSyncPayload(rawBody []byte, timestamp, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return "v1," + hex.EncodeToString(mac.Sum(nil))
}

// VerifyPartnerSyncSignature verifies an HMAC signature produced by SignPartnerSyncPayload.
func VerifyPartnerSyncSignature(rawBody []byte, timestamp, signature, secret string, now time.Time) bool {
	timestamp = strings.TrimSpace(timestamp)
	signature = strings.TrimSpace(signature)
	secret = strings.TrimSpace(secret)
	if timestamp == "" || signature == "" || secret == "" {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if !now.IsZero() {
		diff := now.UTC().Unix() - ts
		if diff < -300 || diff > 300 {
			return false
		}
	}
	expected := SignPartnerSyncPayload(rawBody, timestamp, secret)
	return subtle.ConstantTimeCompare([]byte(signature), []byte(expected)) == 1
}

func (s *Server) enqueuePartnerSyncForUser(ctx context.Context, eventID, hvaultUserID, action, planKey string, days int, polarOrderID string, now time.Time) {
	if s.partnerSyncURL == "" || hvaultUserID == "" || eventID == "" {
		return
	}
	links, err := s.store.ListExternalUserLinksByHvaultUserID(ctx, hvaultUserID)
	if err != nil || len(links) == 0 {
		return
	}
	for _, link := range links {
		evtID := eventID
		if len(links) > 1 {
			evtID = eventID + ":" + link.Partner
		}
		evt, inserted, err := s.store.EnqueuePartnerSyncEvent(ctx, store.PartnerSyncEvent{
			EventID:        evtID,
			Partner:        link.Partner,
			HvaultUserID:   hvaultUserID,
			ExternalUserID: link.ExternalUserID,
			Action:         action,
			PlanKey:        planKey,
			Days:           days,
			PolarOrderID:   polarOrderID,
		}, now)
		if err != nil {
			log.Printf("partner sync enqueue error (event=%s user=%s): %v", evtID, hvaultUserID, err)
			continue
		}
		if inserted {
			go func(e store.PartnerSyncEvent) {
				deliverCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_ = s.deliverPartnerSyncEvent(deliverCtx, e)
			}(evt)
		}
	}
}

// ProcessPartnerSyncQueue delivers all due pending partner sync events.
func (s *Server) ProcessPartnerSyncQueue(ctx context.Context) (int, error) {
	if s.partnerSyncURL == "" {
		return 0, nil
	}
	due, err := s.store.ListDuePartnerSyncEvents(ctx, s.now(), 25)
	if err != nil {
		return 0, err
	}
	delivered := 0
	for _, evt := range due {
		if s.deliverPartnerSyncEvent(ctx, evt) {
			delivered++
		}
	}
	return delivered, nil
}

func (s *Server) deliverPartnerSyncEvent(ctx context.Context, evt store.PartnerSyncEvent) bool {
	if s.partnerSyncURL == "" {
		return false
	}
	now := s.now()
	payload := partnerSyncPayload{
		EventID:        evt.EventID,
		Action:         evt.Action,
		Partner:        evt.Partner,
		HvaultUserID:   evt.HvaultUserID,
		ExternalUserID: evt.ExternalUserID,
		Plan:           evt.PlanKey,
		Days:           evt.Days,
		PolarOrderID:   evt.PolarOrderID,
		OccurredAt:     evt.CreatedAt.UTC().Format(time.RFC3339),
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		s.recordSyncFailure(ctx, evt, "marshal payload: "+err.Error(), now)
		return false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.partnerSyncURL, bytes.NewReader(rawBody))
	if err != nil {
		s.recordSyncFailure(ctx, evt, "build request: "+err.Error(), now)
		return false
	}
	tsStr := strconv.FormatInt(now.UTC().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hvault-Event-Id", evt.EventID)
	req.Header.Set("X-Hvault-Timestamp", tsStr)
	if s.partnerSyncSecret != "" {
		req.Header.Set("X-Hvault-Signature", SignPartnerSyncPayload(rawBody, tsStr, s.partnerSyncSecret))
		req.Header.Set("X-Internal-Secret", s.partnerSyncSecret)
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.recordSyncFailure(ctx, evt, err.Error(), now)
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := s.store.MarkPartnerSyncDelivered(ctx, evt.EventID, now); err != nil {
			log.Printf("mark partner sync delivered failed (event=%s): %v", evt.EventID, err)
		}
		return true
	}

	errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	s.recordSyncFailure(ctx, evt, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody))), now)
	return false
}

func (s *Server) recordSyncFailure(ctx context.Context, evt store.PartnerSyncEvent, errMsg string, now time.Time) {
	nextAttempt := evt.Attempts + 1
	failed := nextAttempt >= maxPartnerSyncRetries
	idx := evt.Attempts
	if idx < 0 {
		idx = 0
	}
	if idx >= len(partnerSyncBackoffs) {
		idx = len(partnerSyncBackoffs) - 1
	}
	nextRetryAt := now.UTC().Add(partnerSyncBackoffs[idx])
	if err := s.store.MarkPartnerSyncRetry(ctx, evt.EventID, errMsg, nextRetryAt, failed, now); err != nil {
		log.Printf("mark partner sync retry failed (event=%s): %v", evt.EventID, err)
	}
}
