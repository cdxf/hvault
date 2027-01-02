package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/polar"
	"github.com/hvault/hvault/internal/store"
)

const polarCheckoutReuseTTL = 30 * time.Minute

type checkoutCacheKey struct {
	UserID  string
	PlanKey string
	Sandbox bool
}

type cachedPolarCheckout struct {
	ID        string
	URL       string
	ExpiresAt time.Time
}

func (s *Server) getCachedCheckout(key checkoutCacheKey, now time.Time) (cachedPolarCheckout, bool) {
	s.checkoutCacheMu.Lock()
	defer s.checkoutCacheMu.Unlock()
	if s.checkoutCache == nil {
		return cachedPolarCheckout{}, false
	}
	entry, ok := s.checkoutCache[key]
	if !ok {
		return cachedPolarCheckout{}, false
	}
	if !now.Before(entry.ExpiresAt) {
		delete(s.checkoutCache, key)
		return cachedPolarCheckout{}, false
	}
	return entry, true
}

func (s *Server) putCachedCheckout(key checkoutCacheKey, id, checkoutURL string, now time.Time) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(checkoutURL) == "" {
		return
	}
	s.checkoutCacheMu.Lock()
	defer s.checkoutCacheMu.Unlock()
	if s.checkoutCache == nil {
		s.checkoutCache = make(map[checkoutCacheKey]cachedPolarCheckout)
	}
	if len(s.checkoutCache) > 256 {
		for k, v := range s.checkoutCache {
			if !now.Before(v.ExpiresAt) {
				delete(s.checkoutCache, k)
			}
		}
	}
	s.checkoutCache[key] = cachedPolarCheckout{
		ID:        strings.TrimSpace(id),
		URL:       strings.TrimSpace(checkoutURL),
		ExpiresAt: now.Add(polarCheckoutReuseTTL),
	}
}

func (s *Server) evictCachedCheckout(key checkoutCacheKey) {
	s.checkoutCacheMu.Lock()
	defer s.checkoutCacheMu.Unlock()
	delete(s.checkoutCache, key)
}

func (s *Server) evictUserCheckouts(userID string) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return
	}
	s.checkoutCacheMu.Lock()
	defer s.checkoutCacheMu.Unlock()
	for k := range s.checkoutCache {
		if k.UserID == userID {
			delete(s.checkoutCache, k)
		}
	}
}

type passPlan struct {
	Key      string
	Days     int
	PriceUSD int
}

type vaultPack struct {
	Key          string
	StorageBytes int64
	TransferGB   int
	PriceUSD     int
}

var passPlans = map[string]passPlan{
	"30d":  {Key: "30d", Days: 30, PriceUSD: 15},
	"90d":  {Key: "90d", Days: 90, PriceUSD: 40},
	"180d": {Key: "180d", Days: 180, PriceUSD: 75},
	"365d": {Key: "365d", Days: 365, PriceUSD: 145},
}

var vaultPacks = map[string]vaultPack{
	"data_100g": {Key: "data_100g", StorageBytes: 25 << 30, TransferGB: 100, PriceUSD: 10},
	"data_300g": {Key: "data_300g", StorageBytes: 100 << 30, TransferGB: 300, PriceUSD: 27},
	"data_1tb":  {Key: "data_1tb", StorageBytes: 350 << 30, TransferGB: 1000, PriceUSD: 80},
}

func isValidCheckoutPlan(planKey string) bool {
	if _, ok := passPlans[planKey]; ok {
		return true
	}
	_, ok := vaultPacks[planKey]
	return ok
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
	plan, isPass := passPlans[planKey]
	pack, isPack := vaultPacks[planKey]
	if !isPass && !isPack {
		fail(http.StatusBadRequest, "Unsupported plan requested (expected 30d, 90d, 180d, 365d, data_100g, data_300g, or data_1tb).")
		return
	}

	var prodID string
	if useSandbox {
		prodID = s.sandboxProductIDForPlan(planKey)
	} else {
		prodID = s.productIDForPlan(planKey)
	}
	if prodID == "" {
		fail(http.StatusServiceUnavailable, "This plan is not configured yet on this server (missing Polar product ID).")
		return
	}

	meta := map[string]string{
		"referenceId": user.ID,
		"plan":        planKey,
	}
	if isPass {
		meta["days"] = strconv.Itoa(plan.Days)
	} else {
		meta["kind"] = "pack"
		meta["storage_bytes"] = strconv.FormatInt(pack.StorageBytes, 10)
		meta["transfer_gb"] = strconv.Itoa(pack.TransferGB)
	}

	cacheKey := checkoutCacheKey{
		UserID:  user.ID,
		PlanKey: planKey,
		Sandbox: useSandbox,
	}
	now := s.now()
	if cached, ok := s.getCachedCheckout(cacheKey, now); ok {
		if live, err := polarCli.GetCheckout(r.Context(), cached.ID); err == nil && strings.EqualFold(strings.TrimSpace(live.Status), "open") {
			reuseURL := strings.TrimSpace(live.URL)
			if reuseURL == "" {
				reuseURL = cached.URL
			}
			w.Header().Set("Referrer-Policy", "origin")
			if wantsJSON {
				writeJSON(w, http.StatusOK, map[string]string{
					"id":  cached.ID,
					"url": reuseURL,
				})
				return
			}
			http.Redirect(w, r, reuseURL, http.StatusSeeOther)
			return
		}
		s.evictCachedCheckout(cacheKey)
	}

	baseURL := normalizeCheckoutBaseURL(s.resolvePublicURL(r))
	req := polar.CheckoutRequestInput{
		ProductID:          prodID,
		CustomerEmail:      user.Email,
		ExternalCustomerID: user.ID,
		SuccessURL:         baseURL + "/member?checkout=success",
		EmbedOrigin:        baseURL,
		Metadata:           meta,
	}

	checkout, err := polarCli.CreateCheckout(r.Context(), req)
	if err != nil {
		fail(http.StatusBadGateway, "Could not start Polar checkout session: "+err.Error())
		return
	}
	s.putCachedCheckout(cacheKey, checkout.ID, checkout.URL, now)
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
	case "data_100g":
		return s.polarPack100GProductID
	case "data_300g":
		return s.polarPack300GProductID
	case "data_1tb":
		return s.polarPack1TBProductID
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
	case "data_100g":
		return s.polarSandboxPack100GProductID
	case "data_300g":
		return s.polarSandboxPack300GProductID
	case "data_1tb":
		return s.polarSandboxPack1TBProductID
	default:
		return ""
	}
}

func (s *Server) handleMemberBillingPortal(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/member/billing", http.StatusSeeOther)
}

type billingOrderView struct {
	ID                 string
	DateText           string
	InvoiceNumber      string
	Description        string
	AmountText         string
	Status             string
	IsInvoiceGenerated bool
}

func formatPolarAmount(cents int, currency string) string {
	cur := strings.ToUpper(strings.TrimSpace(currency))
	if cur == "" || cur == "USD" {
		return fmt.Sprintf("$%.2f", float64(cents)/100.0)
	}
	return fmt.Sprintf("%.2f %s", float64(cents)/100.0, cur)
}

func (s *Server) handleMemberBillingPage(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}

	now := s.now()
	effectiveTier := user.EffectiveTier(now)
	var expiresText string
	var daysRemaining int
	if user.IsPassActive(now) && user.MembershipExpiresAt != nil {
		expiresText = user.MembershipExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
		daysRemaining = int(user.MembershipExpiresAt.UTC().Sub(now.UTC()).Hours()/24) + 1
	}

	var (
		rawOrders []polar.Order
		loadErr   string
	)
	if user.BillingCustomerID != "" {
		if s.polarClient != nil {
			if orders, err := s.polarClient.ListCustomerOrders(r.Context(), user.BillingCustomerID, 50); err == nil && len(orders) > 0 {
				rawOrders = orders
			} else if err != nil && s.polarSandboxClient == nil {
				log.Printf("list live polar orders failed (user=%s): %v", user.ID, err)
				loadErr = "Could not load order history right now. Please try again shortly."
			}
		}
		if len(rawOrders) == 0 && s.polarSandboxClient != nil {
			if sbOrders, err := s.polarSandboxClient.ListCustomerOrders(r.Context(), user.BillingCustomerID, 50); err == nil {
				rawOrders = sbOrders
				loadErr = ""
			} else if loadErr == "" {
				log.Printf("list sandbox polar orders failed (user=%s): %v", user.ID, err)
				loadErr = "Could not load order history right now. Please try again shortly."
			}
		}
	}

	orders := make([]billingOrderView, 0, len(rawOrders))
	for _, o := range rawOrders {
		desc := strings.TrimSpace(o.Description)
		if desc == "" {
			desc = "hvault Pass"
		}
		invNum := strings.TrimSpace(o.InvoiceNumber)
		if invNum == "" {
			invNum = o.ID
		}
		status := strings.ToLower(strings.TrimSpace(o.Status))
		if o.RefundedAmount > 0 && o.RefundedAmount >= o.TotalAmount {
			status = "refunded"
		}
		orders = append(orders, billingOrderView{
			ID:                 o.ID,
			DateText:           o.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"),
			InvoiceNumber:      invNum,
			Description:        desc,
			AmountText:         formatPolarAmount(o.TotalAmount, o.Currency),
			Status:             status,
			IsInvoiceGenerated: o.IsInvoiceGenerated,
		})
	}

	data := struct {
		User           *store.User
		EffectiveTier  string
		ExpiresText    string
		DaysRemaining  int
		BillingEnabled bool
		Orders         []billingOrderView
		LoadError      string
	}{
		User:           user,
		EffectiveTier:  effectiveTier,
		ExpiresText:    expiresText,
		DaysRemaining:  daysRemaining,
		BillingEnabled: s.polarClient != nil || s.polarSandboxClient != nil,
		Orders:         orders,
		LoadError:      loadErr,
	}

	w.Header().Set("Referrer-Policy", "origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = webTemplates.ExecuteTemplate(w, "billing", data)
}

func (s *Server) handleMemberDownloadInvoice(w http.ResponseWriter, r *http.Request) {
	user, ok := s.currentWebUser(r)
	if !ok {
		http.Redirect(w, r, "/auth/web/login", http.StatusFound)
		return
	}
	orderID := strings.TrimSpace(r.PathValue("id"))
	if orderID == "" {
		renderErrorHTML(w, http.StatusBadRequest, "Missing order ID.")
		return
	}

	// Resolve order ownership on live Polar first, falling back to sandbox Polar.
	var (
		matchedClient *polar.Client
		matchedOrder  polar.Order
	)
	for _, cli := range []*polar.Client{s.polarClient, s.polarSandboxClient} {
		if cli == nil {
			continue
		}
		o, err := cli.GetOrder(r.Context(), orderID)
		if err != nil {
			continue
		}
		owns := (user.BillingCustomerID != "" && o.CustomerID == user.BillingCustomerID) ||
			(o.Customer != nil && o.Customer.ExternalID == user.ID)
		if owns {
			matchedClient = cli
			matchedOrder = o
			break
		}
	}
	if matchedClient == nil {
		renderErrorHTML(w, http.StatusNotFound, "Invoice not found for your account.")
		return
	}

	invoiceURL, err := matchedClient.GetOrderInvoiceURL(r.Context(), matchedOrder.ID)
	if err != nil {
		log.Printf("get polar invoice url failed (user=%s order=%s): %v", user.ID, matchedOrder.ID, err)
		renderErrorHTML(w, http.StatusBadGateway, "Invoice is not ready yet. Please try again in a moment.")
		return
	}

	pdfReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, invoiceURL, nil)
	if err != nil {
		renderErrorHTML(w, http.StatusInternalServerError, "Could not prepare invoice download.")
		return
	}
	pdfResp, err := s.httpClient.Do(pdfReq)
	if err != nil {
		log.Printf("fetch polar invoice pdf failed (order=%s): %v", matchedOrder.ID, err)
		renderErrorHTML(w, http.StatusBadGateway, "Could not download invoice PDF.")
		return
	}
	defer pdfResp.Body.Close()

	if pdfResp.StatusCode < 200 || pdfResp.StatusCode >= 300 {
		renderErrorHTML(w, http.StatusBadGateway, "Could not download invoice PDF.")
		return
	}

	filename := "hvault-invoice.pdf"
	if inv := strings.TrimSpace(matchedOrder.InvoiceNumber); inv != "" {
		safe := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				return r
			}
			return '-'
		}, inv)
		filename = "Invoice-" + safe + ".pdf"
	}

	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, io.LimitReader(pdfResp.Body, 25<<20))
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
	if pack, isPack := s.resolveVaultPack(order); isPack {
		switch evt.Type {
		case "order.paid":
			if refID != "" {
				s.evictUserCheckouts(refID)
				_, applied, err := s.store.AddUserExtraStorage(r.Context(), eventID, refID, pack.StorageBytes, customerID, now)
				if err == nil && applied {
					s.enqueuePartnerSyncForUser(r.Context(), eventID, refID, store.SyncActionActivate, pack.Key, 0, strings.TrimSpace(order.ID), now)
				}
			}
		case "order.refunded":
			if refID != "" {
				revokeEventID := eventID
				if revokeEventID != "" {
					revokeEventID = revokeEventID + ":refund"
				}
				_, applied, err := s.store.AddUserExtraStorage(r.Context(), revokeEventID, refID, -pack.StorageBytes, customerID, now)
				if err == nil && applied {
					s.enqueuePartnerSyncForUser(r.Context(), revokeEventID, refID, store.SyncActionRevoke, pack.Key, 0, strings.TrimSpace(order.ID), now)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]bool{"received": true})
		return
	}

	days := s.resolvePassDays(order)
	planKey := s.resolvePassPlan(order, days)

	switch evt.Type {
	case "order.paid":
		if refID != "" && days > 0 {
			s.evictUserCheckouts(refID)
			expiresAt, applied, err := s.store.ExtendUserPass(r.Context(), eventID, refID, days, customerID, now)
			if err == nil && applied {
				s.enqueuePartnerSyncForUser(r.Context(), eventID, refID, store.SyncActionActivate, planKey, days, strings.TrimSpace(order.ID), now)
				s.upgradePartnerVisitorsForUser(r.Context(), refID, expiresAt, now)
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

func (s *Server) resolveVaultPack(order polarOrderData) (vaultPack, bool) {
	if planKey := strings.ToLower(stringFromMetadata(order.Metadata, "plan")); planKey != "" {
		if pack, ok := vaultPacks[planKey]; ok {
			return pack, true
		}
	}
	prodID := strings.TrimSpace(order.ProductID)
	prodName := ""
	if order.Product != nil {
		if prodID == "" {
			prodID = strings.TrimSpace(order.Product.ID)
		}
		prodName = strings.ToLower(order.Product.Name)
	}
	switch {
	case (s.polarPack1TBProductID != "" && prodID == s.polarPack1TBProductID) || (s.polarSandboxPack1TBProductID != "" && prodID == s.polarSandboxPack1TBProductID):
		return vaultPacks["data_1tb"], true
	case (s.polarPack300GProductID != "" && prodID == s.polarPack300GProductID) || (s.polarSandboxPack300GProductID != "" && prodID == s.polarSandboxPack300GProductID):
		return vaultPacks["data_300g"], true
	case (s.polarPack100GProductID != "" && prodID == s.polarPack100GProductID) || (s.polarSandboxPack100GProductID != "" && prodID == s.polarSandboxPack100GProductID):
		return vaultPacks["data_100g"], true
	case strings.Contains(prodName, "vault pack") && (strings.Contains(prodName, "team") || strings.Contains(prodName, "350")):
		return vaultPacks["data_1tb"], true
	case strings.Contains(prodName, "vault pack") && (strings.Contains(prodName, "pro") || strings.Contains(prodName, "100")):
		return vaultPacks["data_300g"], true
	case strings.Contains(prodName, "vault pack") && (strings.Contains(prodName, "starter") || strings.Contains(prodName, "25")):
		return vaultPacks["data_100g"], true
	default:
		return vaultPack{}, false
	}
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
