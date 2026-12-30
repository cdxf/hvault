package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hvault/hvault/internal/polar"
	"github.com/hvault/hvault/internal/store"
)

type passPlan struct {
	Key      string
	Days     int
	PriceUSD int
}

var passPlans = map[string]passPlan{
	"30d":  {Key: "30d", Days: 30, PriceUSD: 15},
	"90d":  {Key: "90d", Days: 90, PriceUSD: 40},
	"180d": {Key: "180d", Days: 180, PriceUSD: 75},
	"365d": {Key: "365d", Days: 365, PriceUSD: 145},
}

func (s *Server) handleMemberCheckout(w http.ResponseWriter, r *http.Request) {
	wantsJSON := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") ||
		strings.EqualFold(r.Header.Get("X-Requested-With"), "fetch")
	fail := func(status int, msg string) {
		if wantsJSON {
			writeError(w, status, msg)
			return
		}
		renderErrorHTML(w, status, msg)
	}

	user, payToken, ok := s.currentCheckoutUser(r)
	if !ok {
		if wantsJSON {
			writeError(w, http.StatusUnauthorized, "Please sign in to continue.")
			return
		}
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}

	useSandbox := false
	if payToken != "" {
		if sess, err := s.store.GetExternalPaySession(r.Context(), payToken); err == nil && sess.Sandbox {
			useSandbox = true
		}
	}

	polarCli := s.polarClient
	if useSandbox {
		polarCli = s.polarSandboxClient
	}
	if polarCli == nil {
		if useSandbox {
			fail(http.StatusServiceUnavailable, "Sandbox billing is not configured on this server (missing POLAR_SANDBOX_ACCESS_TOKEN).")
		} else {
			fail(http.StatusServiceUnavailable, "Billing is not configured on this server (missing POLAR_ACCESS_TOKEN).")
		}
		return
	}
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "Invalid checkout request.")
		return
	}

	planKey := strings.ToLower(strings.TrimSpace(r.FormValue("plan")))
	plan, exists := passPlans[planKey]
	if !exists {
		fail(http.StatusBadRequest, "Unsupported pass plan requested (expected 30d, 90d, 180d, or 365d).")
		return
	}

	var prodID string
	if useSandbox {
		prodID = s.sandboxProductIDForPlan(plan.Key)
	} else {
		prodID = s.productIDForPlan(plan.Key)
	}
	if prodID == "" {
		fail(http.StatusServiceUnavailable, "This pass plan is not configured yet on this server (missing Polar product ID).")
		return
	}

	baseURL := normalizeCheckoutBaseURL(s.resolvePublicURL(r))
	req := polar.CheckoutRequestInput{
		ProductID:          prodID,
		CustomerEmail:      user.Email,
		ExternalCustomerID: user.ID,
		SuccessURL:         baseURL + "/member?checkout=success",
		EmbedOrigin:        baseURL,
		Metadata: map[string]string{
			"referenceId": user.ID,
			"plan":        plan.Key,
			"days":        strconv.Itoa(plan.Days),
		},
	}

	checkout, err := polarCli.CreateCheckout(r.Context(), req)
	if err != nil {
		fail(http.StatusBadGateway, "Could not start Polar checkout session: "+err.Error())
		return
	}
	w.Header().Set("Referrer-Policy", "origin")
	if wantsJSON {
		writeJSON(w, http.StatusOK, map[string]string{
			"id":  checkout.ID,
			"url": checkout.URL,
		})
		return
	}
	http.Redirect(w, r, checkout.URL, http.StatusSeeOther)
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

func (s *Server) productIDForPlan(planKey string) string {
	switch planKey {
	case "30d":
		return s.polarPass30ProductID
	case "90d":
		return s.polarPass90ProductID
	case "180d":
		return s.polarPass180ProductID
	case "365d":
		return s.polarPass365ProductID
	default:
		return ""
	}
}

func (s *Server) sandboxProductIDForPlan(planKey string) string {
	switch planKey {
	case "30d":
		return s.polarSandboxPass30ProductID
	case "90d":
		return s.polarSandboxPass90ProductID
	case "180d":
		return s.polarSandboxPass180ProductID
	case "365d":
		return s.polarSandboxPass365ProductID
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
	if s.polarClient == nil && s.polarSandboxClient == nil {
		renderErrorHTML(w, http.StatusServiceUnavailable, "Billing is not configured on this server.")
		return
	}
	if user.BillingCustomerID == "" {
		renderErrorHTML(w, http.StatusBadRequest, "No Polar billing profile is linked to this account yet.")
		return
	}

	var (
		portal polar.CustomerSessionResponse
		err    error
	)
	if s.polarClient != nil {
		portal, err = s.polarClient.CreateCustomerPortal(r.Context(), user.BillingCustomerID, user.ID)
	}
	if (s.polarClient == nil || err != nil) && s.polarSandboxClient != nil {
		if sbPortal, sbErr := s.polarSandboxClient.CreateCustomerPortal(r.Context(), user.BillingCustomerID, user.ID); sbErr == nil {
			portal = sbPortal
			err = nil
		}
	}
	if err != nil {
		log.Printf("billing portal error (user=%s customer=%s): %v", user.ID, user.BillingCustomerID, err)
		renderErrorHTML(w, http.StatusBadGateway, "Could not open Polar customer portal.")
		return
	}
	http.Redirect(w, r, portal.CustomerPortalURL, http.StatusSeeOther)
}

type polarWebhookEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type polarOrderData struct {
	ID         string         `json:"id"`
	CustomerID string         `json:"customer_id"`
	ProductID  string         `json:"product_id"`
	Metadata   map[string]any `json:"metadata"`
	Customer   *struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
	} `json:"customer"`
	Product *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"product"`
}

func (s *Server) handlePolarWebhook(w http.ResponseWriter, r *http.Request) {
	if s.polarWebhookSecret == "" && s.polarSandboxWebhookSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "polar webhook secret not configured")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read webhook body")
		return
	}

	whID := r.Header.Get("webhook-id")
	whTS := r.Header.Get("webhook-timestamp")
	whSig := r.Header.Get("webhook-signature")
	now := s.now()
	verified := false
	if s.polarWebhookSecret != "" && polar.VerifyWebhookSignature(rawBody, whID, whTS, whSig, s.polarWebhookSecret, now) {
		verified = true
	} else if s.polarSandboxWebhookSecret != "" && polar.VerifyWebhookSignature(rawBody, whID, whTS, whSig, s.polarSandboxWebhookSecret, now) {
		verified = true
	}
	if !verified {
		writeError(w, http.StatusUnauthorized, "invalid polar webhook signature")
		return
	}

	var evt polarWebhookEvent
	if err := json.Unmarshal(rawBody, &evt); err != nil {
		writeError(w, http.StatusBadRequest, "invalid webhook JSON")
		return
	}

	var order polarOrderData
	if len(evt.Data) > 0 {
		_ = json.Unmarshal(evt.Data, &order)
	}

	refID := stringFromMetadata(order.Metadata, "referenceId")
	if refID == "" && order.Customer != nil {
		refID = strings.TrimSpace(order.Customer.ExternalID)
	}
	customerID := strings.TrimSpace(order.CustomerID)
	if customerID == "" && order.Customer != nil {
		customerID = strings.TrimSpace(order.Customer.ID)
	}
	eventID := strings.TrimSpace(whID)
	if eventID == "" {
		eventID = strings.TrimSpace(order.ID)
	}
	days := s.resolvePassDays(order)
	planKey := s.resolvePassPlan(order, days)

	switch evt.Type {
	case "order.paid":
		if refID != "" && days > 0 {
			_, applied, err := s.store.ExtendUserPass(r.Context(), eventID, refID, days, customerID, now)
			if err == nil && applied {
				s.enqueuePartnerSyncForUser(r.Context(), eventID, refID, store.SyncActionActivate, planKey, days, strings.TrimSpace(order.ID), now)
			}
		}
	case "order.refunded":
		if refID != "" {
			if err := s.store.RevokeUserPass(r.Context(), refID, now); err == nil {
				revokeEventID := eventID
				if revokeEventID != "" {
					revokeEventID = revokeEventID + ":refund"
				}
				s.enqueuePartnerSyncForUser(r.Context(), revokeEventID, refID, store.SyncActionRevoke, planKey, days, strings.TrimSpace(order.ID), now)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]bool{"received": true})
}

func (s *Server) resolvePassPlan(order polarOrderData, days int) string {
	if planKey := strings.ToLower(stringFromMetadata(order.Metadata, "plan")); planKey != "" {
		if _, ok := passPlans[planKey]; ok {
			return planKey
		}
	}
	switch days {
	case 30:
		return "30d"
	case 90:
		return "90d"
	case 180:
		return "180d"
	case 365:
		return "365d"
	default:
		if days > 0 {
			return strconv.Itoa(days) + "d"
		}
		return ""
	}
}

func (s *Server) resolvePassDays(order polarOrderData) int {
	if dStr := stringFromMetadata(order.Metadata, "days"); dStr != "" {
		if d, err := strconv.Atoi(dStr); err == nil && d > 0 {
			return d
		}
	}
	if planKey := strings.ToLower(stringFromMetadata(order.Metadata, "plan")); planKey != "" {
		if p, ok := passPlans[planKey]; ok {
			return p.Days
		}
	}
	prodID := strings.TrimSpace(order.ProductID)
	prodName := ""
	if order.Product != nil {
		if prodID == "" {
			prodID = strings.TrimSpace(order.Product.ID)
		}
		prodName = order.Product.Name
	}
	switch {
	case (s.polarPass365ProductID != "" && prodID == s.polarPass365ProductID) || (s.polarSandboxPass365ProductID != "" && prodID == s.polarSandboxPass365ProductID):
		return 365
	case (s.polarPass180ProductID != "" && prodID == s.polarPass180ProductID) || (s.polarSandboxPass180ProductID != "" && prodID == s.polarSandboxPass180ProductID):
		return 180
	case (s.polarPass90ProductID != "" && prodID == s.polarPass90ProductID) || (s.polarSandboxPass90ProductID != "" && prodID == s.polarSandboxPass90ProductID):
		return 90
	case (s.polarPass30ProductID != "" && prodID == s.polarPass30ProductID) || (s.polarSandboxPass30ProductID != "" && prodID == s.polarSandboxPass30ProductID):
		return 30
	case strings.Contains(prodName, "365"):
		return 365
	case strings.Contains(prodName, "180"):
		return 180
	case strings.Contains(prodName, "90"):
		return 90
	case strings.Contains(prodName, "30"):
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
