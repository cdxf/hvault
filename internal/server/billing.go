package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hvault/hvault/internal/creem"
)

const (
	defaultPass30ExternalID  = "hvault-pass-30d"
	defaultPass90ExternalID  = "hvault-pass-90d"
	defaultPass180ExternalID = "hvault-pass-180d"
	defaultPass365ExternalID = "hvault-pass-365d"
)

type passPlan struct {
	Key        string
	Days       int
	PriceUSD   int
	ExternalID string
}

var passPlans = map[string]passPlan{
	"30d":  {Key: "30d", Days: 30, PriceUSD: 15, ExternalID: defaultPass30ExternalID},
	"90d":  {Key: "90d", Days: 90, PriceUSD: 40, ExternalID: defaultPass90ExternalID},
	"180d": {Key: "180d", Days: 180, PriceUSD: 75, ExternalID: defaultPass180ExternalID},
	"365d": {Key: "365d", Days: 365, PriceUSD: 145, ExternalID: defaultPass365ExternalID},
}

func (s *Server) handleMemberCheckout(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}
	if s.creemClient == nil {
		renderErrorHTML(w, http.StatusServiceUnavailable, "Billing is not configured on this server (missing CREEM_API_KEY).")
		return
	}
	if err := r.ParseForm(); err != nil {
		renderErrorHTML(w, http.StatusBadRequest, "Invalid checkout request.")
		return
	}

	planKey := strings.ToLower(strings.TrimSpace(r.FormValue("plan")))
	plan, exists := passPlans[planKey]
	if !exists {
		renderErrorHTML(w, http.StatusBadRequest, "Unsupported pass plan requested (expected 30d, 90d, 180d, or 365d).")
		return
	}

	req := creem.CheckoutRequestInput{
		CustomerEmail: user.Email,
		SuccessURL:    normalizeCheckoutBaseURL(s.resolvePublicURL(r)) + "/member?checkout=success",
		Metadata: map[string]string{
			"referenceId": user.ID,
			"plan":        plan.Key,
			"days":        strconv.Itoa(plan.Days),
		},
	}

	if prodID := s.productIDOverride(plan.Key); prodID != "" {
		req.ProductID = prodID
	} else {
		req.ProductExternalID = plan.ExternalID
	}

	checkout, err := s.creemClient.CreateCheckout(r.Context(), req)
	if err != nil {
		renderErrorHTML(w, http.StatusBadGateway, "Could not start Creem checkout session: "+err.Error())
		return
	}
	http.Redirect(w, r, checkout.CheckoutURL, http.StatusSeeOther)
}

func normalizeCheckoutBaseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := u.Hostname()
	if host == "127.0.0.1" || host == "::1" {
		if port := u.Port(); port != "" {
			u.Host = "localhost:" + port
		} else {
			u.Host = "localhost"
		}
	}
	return strings.TrimRight(u.String(), "/")
}

func (s *Server) productIDOverride(planKey string) string {
	switch planKey {
	case "30d":
		return s.creemPass30ProductID
	case "90d":
		return s.creemPass90ProductID
	case "180d":
		return s.creemPass180ProductID
	case "365d":
		return s.creemPass365ProductID
	default:
		return ""
	}
}

func (s *Server) handleMemberBillingPortal(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}
	if s.creemClient == nil {
		renderErrorHTML(w, http.StatusServiceUnavailable, "Billing is not configured on this server.")
		return
	}
	if user.CreemCustomerID == "" {
		renderErrorHTML(w, http.StatusBadRequest, "No Creem billing profile is linked to this account yet.")
		return
	}

	portal, err := s.creemClient.CreateBillingPortal(r.Context(), user.CreemCustomerID, "")
	if err != nil {
		renderErrorHTML(w, http.StatusBadGateway, "Could not open Creem billing portal.")
		return
	}
	http.Redirect(w, r, portal.CustomerPortalLink, http.StatusSeeOther)
}

type creemWebhookEvent struct {
	ID        string          `json:"id"`
	EventType string          `json:"eventType"`
	Object    json.RawMessage `json:"object"`
}

type creemWebhookObject struct {
	ID       string          `json:"id"`
	Object   string          `json:"object"`
	Metadata map[string]any  `json:"metadata"`
	Customer json.RawMessage `json:"customer"`
	Product  json.RawMessage `json:"product"`
}

func (s *Server) handleCreemWebhook(w http.ResponseWriter, r *http.Request) {
	if s.creemWebhookSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "creem webhook secret not configured")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read webhook body")
		return
	}

	sig := r.Header.Get("creem-signature")
	if !creem.VerifyWebhookSignature(rawBody, sig, s.creemWebhookSecret) {
		writeError(w, http.StatusUnauthorized, "invalid creem-signature")
		return
	}

	var evt creemWebhookEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook JSON")
		return
	}

	var obj creemWebhookObject
	if len(evt.Object) > 0 {
		_ = json.Unmarshal(evt.Object, &obj)
	}

	refID := stringFromMetadata(obj.Metadata, "referenceId")
	customerID := extractEntityID(obj.Customer)
	days := s.resolvePassDays(obj.Metadata, obj.Product)

	now := s.now()
	switch evt.EventType {
	case "checkout.completed":
		if refID != "" && days > 0 {
			_, _, _ = s.store.ExtendUserPass(r.Context(), evt.ID, refID, days, customerID, now)
		}
	case "refund.created":
		if refID != "" {
			_ = s.store.RevokeUserPass(r.Context(), refID, now)
		}
	}

	writeJSON(w, http.StatusOK, map[string]bool{"received": true})
}

func (s *Server) resolvePassDays(meta map[string]any, productRaw json.RawMessage) int {
	if dStr := stringFromMetadata(meta, "days"); dStr != "" {
		if d, err := strconv.Atoi(dStr); err == nil && d > 0 {
			return d
		}
	}
	if planKey := strings.ToLower(stringFromMetadata(meta, "plan")); planKey != "" {
		if p, ok := passPlans[planKey]; ok {
			return p.Days
		}
	}
	if len(productRaw) == 0 {
		return 0
	}
	var prod struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
		Name       string `json:"name"`
	}
	if err := json.Unmarshal(productRaw, &prod); err != nil {
		return 0
	}
	switch {
	case prod.ExternalID == defaultPass365ExternalID || (s.creemPass365ProductID != "" && prod.ID == s.creemPass365ProductID):
		return 365
	case prod.ExternalID == defaultPass180ExternalID || (s.creemPass180ProductID != "" && prod.ID == s.creemPass180ProductID):
		return 180
	case prod.ExternalID == defaultPass90ExternalID || (s.creemPass90ProductID != "" && prod.ID == s.creemPass90ProductID):
		return 90
	case prod.ExternalID == defaultPass30ExternalID || (s.creemPass30ProductID != "" && prod.ID == s.creemPass30ProductID):
		return 30
	case strings.Contains(prod.Name, "365"):
		return 365
	case strings.Contains(prod.Name, "180"):
		return 180
	case strings.Contains(prod.Name, "90"):
		return 90
	case strings.Contains(prod.Name, "30"):
		return 30
	default:
		return 0
	}
}

func stringFromMetadata(meta map[string]any, key string) string {
	if meta == nil {
		return ""
	}
	v, ok := meta[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// extractEntityID handles Creem webhook fields that may be either a string ID ("cust_...") or an object ({"id": "cust_..."}).
func extractEntityID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		return strings.TrimSpace(asStr)
	}
	var asObj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &asObj); err == nil {
		return strings.TrimSpace(asObj.ID)
	}
	return ""
}
