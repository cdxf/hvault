package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/hvault/hvault/internal/store"
)

const (
	visitorSourceCookieName = "hv_src"

	visitorNormalIPTTL      = 7 * 24 * time.Hour
	visitorPremiumIPTTL     = 30 * 24 * time.Hour
	visitorMaxIPTTL         = 90 * 24 * time.Hour
	visitorNormalCookieTTL  = 30 * 24 * time.Hour
	visitorPremiumCookieTTL = 90 * 24 * time.Hour

	maxVisitorSyncBatch = 500
)

const visitorInfoKey contextKey = "visitor_info"

// VisitorInfo describes the resolved origin and tier of a web visitor on hvault.
type VisitorInfo struct {
	Source         string     `json:"source"`                    // "native" | "go_server"
	Tier           string     `json:"tier,omitempty"`            // "normal" | "premium" (when from partner)
	ExternalUserID string     `json:"external_user_id,omitempty"`
	PremiumUntil   *time.Time `json:"premium_until,omitempty"`
	MatchedBy      string     `json:"matched_by"` // "cookie" | "cookie+ip_upgrade" | "ip" | "hvault_session" | "default"
	ClientIP       string     `json:"client_ip,omitempty"`
}

// IsFromPartner reports whether the visitor was attributed to a partner (e.g. go_server).
func (v VisitorInfo) IsFromPartner() bool {
	return v.Source != "" && v.Source != store.VisitorSourceNative
}

// VisitorFromContext returns the VisitorInfo attached to ctx, defaulting to native.
func VisitorFromContext(ctx context.Context) VisitorInfo {
	if ctx != nil {
		if v, ok := ctx.Value(visitorInfoKey).(VisitorInfo); ok && v.Source != "" {
			return v
		}
	}
	return VisitorInfo{Source: store.VisitorSourceNative, MatchedBy: "default"}
}

// NormalizeVisitorIP normalizes an IP string into a canonical key:
//   - IPv4 (and IPv4-mapped IPv6): exact IPv4 address (e.g. "203.0.113.5")
//   - IPv6: masked /64 prefix (e.g. "2001:db8:1:2::/64") to survive RFC 4941 privacy rotations
func NormalizeVisitorIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Handle comma-separated X-Forwarded-For chains (take left-most client IP).
	if idx := strings.IndexByte(s, ','); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	// Already a CIDR prefix (e.g. IPv6 /64 from partner sync)?
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		addr := p.Addr().Unmap()
		if addr.IsUnspecified() {
			return "", false
		}
		if addr.Is4() {
			return addr.String(), true
		}
		p64, err := addr.Prefix(64)
		if err != nil {
			return "", false
		}
		return p64.Masked().String(), true
	}
	// Strip optional port (e.g. "1.2.3.4:5678" or "[2001:db8::1]:5678").
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return "", false
	}
	if addr.Is4() {
		return addr.String(), true
	}
	p64, err := addr.Prefix(64)
	if err != nil {
		return "", false
	}
	return p64.Masked().String(), true
}

// extractClientIP extracts and normalizes the real visitor IP behind Cloudflare.
// Priority: CF-Connecting-IP -> first X-Forwarded-For -> RemoteAddr.
func extractClientIP(r *http.Request) string {
	for _, candidate := range []string{
		r.Header.Get("CF-Connecting-IP"),
		r.Header.Get("X-Forwarded-For"),
		r.RemoteAddr,
	} {
		if norm, ok := NormalizeVisitorIP(candidate); ok {
			return norm
		}
	}
	return ""
}

func effectiveVisitorTier(tier string, premiumUntil *time.Time, now time.Time) string {
	if strings.EqualFold(strings.TrimSpace(tier), store.VisitorTierPremium) {
		if premiumUntil == nil || now.UTC().Before(premiumUntil.UTC()) {
			return store.VisitorTierPremium
		}
	}
	return store.VisitorTierNormal
}

func (s *Server) signVisitorCookie(partner, tier, externalUserID string, premiumUntil *time.Time, exp time.Time) string {
	var premUnix int64
	if premiumUntil != nil && !premiumUntil.IsZero() {
		premUnix = premiumUntil.UTC().Unix()
	}
	raw := fmt.Sprintf("%s|%s|%s|%d|%d", partner, tier, externalUserID, premUnix, exp.UTC().Unix())
	payload := base64.RawURLEncoding.EncodeToString([]byte(raw))
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte("hv_src:" + payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig
}

func (s *Server) verifyVisitorCookie(cookieVal string, now time.Time) (VisitorInfo, bool) {
	parts := strings.SplitN(strings.TrimSpace(cookieVal), ".", 2)
	if len(parts) != 2 {
		return VisitorInfo{}, false
	}
	payload, sig := parts[0], parts[1]
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte("hv_src:" + payload))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return VisitorInfo{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return VisitorInfo{}, false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 5 {
		return VisitorInfo{}, false
	}
	partner := normalizePartnerName(fields[0])
	tier := strings.ToLower(strings.TrimSpace(fields[1]))
	extUserID := strings.TrimSpace(fields[2])
	premUnix, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil {
		return VisitorInfo{}, false
	}
	expUnix, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil || now.UTC().Unix() > expUnix {
		return VisitorInfo{}, false
	}
	var premUntil *time.Time
	if premUnix > 0 {
		t := time.Unix(premUnix, 0).UTC()
		premUntil = &t
	}
	effTier := effectiveVisitorTier(tier, premUntil, now)
	return VisitorInfo{
		Source:         partner,
		Tier:           effTier,
		ExternalUserID: extUserID,
		PremiumUntil:   premUntil,
		MatchedBy:      "cookie",
	}, true
}

func (s *Server) setVisitorCookie(w http.ResponseWriter, r *http.Request, partner, tier, externalUserID string, premiumUntil *time.Time) {
	now := s.now()
	partner = normalizePartnerName(partner)
	effTier := effectiveVisitorTier(tier, premiumUntil, now)
	ttl := visitorNormalCookieTTL
	if effTier == store.VisitorTierPremium {
		ttl = visitorPremiumCookieTTL
	}
	exp := now.Add(ttl)
	val := s.signVisitorCookie(partner, effTier, externalUserID, premiumUntil, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     visitorSourceCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		Expires:  exp,
		MaxAge:   int(ttl.Seconds()),
	})
}

func (s *Server) recordPartnerVisitorIP(ctx context.Context, ip, partner, tier, externalUserID string, premiumUntil *time.Time, now time.Time) {
	normIP, ok := NormalizeVisitorIP(ip)
	if !ok {
		return
	}
	partner = normalizePartnerName(partner)
	effTier := effectiveVisitorTier(tier, premiumUntil, now)
	ttl := visitorNormalIPTTL
	if effTier == store.VisitorTierPremium {
		ttl = visitorPremiumIPTTL
	}
	_, _ = s.store.UpsertPartnerVisitorIPs(ctx, []store.PartnerVisitorIP{
		{
			IP:             normIP,
			Partner:        partner,
			Tier:           effTier,
			ExternalUserID: strings.TrimSpace(externalUserID),
			PremiumUntil:   premiumUntil,
			ExpiresAt:      now.UTC().Add(ttl),
			UpdatedAt:      now.UTC(),
		},
	}, now)
}

// resolveVisitor determines whether the request is from a native hvault visitor or a partner (go_server).
// Precedence:
//  1. Valid hv_src cookie (auto-upgrades if IP table has an active premium entry; backfills new IP).
//  2. Active native hvault_session cookie (wins over IP match to protect native users on shared IPs).
//  3. Active partner_visitor_ips match for client IP (plants hv_src cookie).
//  4. Default: native hvault.
func (s *Server) resolveVisitor(w http.ResponseWriter, r *http.Request) VisitorInfo {
	now := s.now()
	clientIP := extractClientIP(r)

	// 1. Check signed hv_src first-party cookie.
	if c, err := r.Cookie(visitorSourceCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		if info, ok := s.verifyVisitorCookie(c.Value, now); ok {
			info.ClientIP = clientIP

			// If cookie says normal, check if IP table has an active premium upgrade.
			if info.Tier == store.VisitorTierNormal && clientIP != "" {
				if rec, found, err := s.store.GetPartnerVisitorIP(r.Context(), clientIP, now); err == nil && found {
					if effectiveVisitorTier(rec.Tier, rec.PremiumUntil, now) == store.VisitorTierPremium {
						info.Tier = store.VisitorTierPremium
						info.PremiumUntil = rec.PremiumUntil
						if rec.ExternalUserID != "" {
							info.ExternalUserID = rec.ExternalUserID
						}
						info.MatchedBy = "cookie+ip_upgrade"
						s.setVisitorCookie(w, r, info.Source, info.Tier, info.ExternalUserID, info.PremiumUntil)
					}
				}
			}

			// Backfill/refresh current client IP so switching browsers on a new IP still tracks.
			if clientIP != "" {
				s.recordPartnerVisitorIP(r.Context(), clientIP, info.Source, info.Tier, info.ExternalUserID, info.PremiumUntil, now)
			}
			return info
		}
	}

	// 2. Native hvault_session wins over IP match.
	if _, signedIn := s.currentWebUser(r); signedIn {
		return VisitorInfo{
			Source:    store.VisitorSourceNative,
			MatchedBy: "hvault_session",
			ClientIP:  clientIP,
		}
	}

	// 3. Check synced partner IP registry.
	if clientIP != "" {
		if rec, found, err := s.store.GetPartnerVisitorIP(r.Context(), clientIP, now); err == nil && found {
			effTier := effectiveVisitorTier(rec.Tier, rec.PremiumUntil, now)
			info := VisitorInfo{
				Source:         normalizePartnerName(rec.Partner),
				Tier:           effTier,
				ExternalUserID: rec.ExternalUserID,
				PremiumUntil:   rec.PremiumUntil,
				MatchedBy:      "ip",
				ClientIP:       clientIP,
			}
			s.setVisitorCookie(w, r, info.Source, info.Tier, info.ExternalUserID, info.PremiumUntil)
			return info
		}
	}

	return VisitorInfo{
		Source:    store.VisitorSourceNative,
		MatchedBy: "default",
		ClientIP:  clientIP,
	}
}

func (s *Server) upgradePartnerVisitorsForUser(ctx context.Context, hvaultUserID string, premiumUntil, now time.Time) {
	if hvaultUserID == "" {
		return
	}
	links, err := s.store.ListExternalUserLinksByHvaultUserID(ctx, hvaultUserID)
	if err != nil || len(links) == 0 {
		return
	}
	exp := now.UTC().Add(visitorPremiumIPTTL)
	for _, link := range links {
		_ = s.store.UpgradePartnerVisitorIPsToPremium(ctx, link.Partner, link.ExternalUserID, premiumUntil, exp, now)
	}
}

type syncVisitorItem struct {
	IP             string `json:"ip"`
	Tier           string `json:"tier,omitempty"`
	ExternalUserID string `json:"external_user_id,omitempty"`
	PremiumUntil   string `json:"premium_until,omitempty"` // RFC3339
	TTLSeconds     int64  `json:"ttl_seconds,omitempty"`
}

type syncVisitorsRequest struct {
	Partner  string            `json:"partner,omitempty"`
	Visitors []syncVisitorItem `json:"visitors"`
}

func (s *Server) handleInternalSyncVisitors(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req syncVisitorsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Visitors) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"synced": 0})
		return
	}
	if len(req.Visitors) > maxVisitorSyncBatch {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many visitors in one batch (max %d)", maxVisitorSyncBatch))
		return
	}

	partner := normalizePartnerName(req.Partner)
	now := s.now()
	entries := make([]store.PartnerVisitorIP, 0, len(req.Visitors))
	for _, item := range req.Visitors {
		normIP, ok := NormalizeVisitorIP(item.IP)
		if !ok {
			continue
		}
		var premUntil *time.Time
		if raw := strings.TrimSpace(item.PremiumUntil); raw != "" {
			if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
				tu := t.UTC()
				premUntil = &tu
			} else if t, err := time.Parse(time.RFC3339, raw); err == nil {
				tu := t.UTC()
				premUntil = &tu
			}
		}
		effTier := effectiveVisitorTier(item.Tier, premUntil, now)
		ttl := visitorNormalIPTTL
		if effTier == store.VisitorTierPremium {
			ttl = visitorPremiumIPTTL
		}
		if item.TTLSeconds > 0 {
			custom := time.Duration(item.TTLSeconds) * time.Second
			if custom > visitorMaxIPTTL {
				custom = visitorMaxIPTTL
			}
			ttl = custom
		}
		entries = append(entries, store.PartnerVisitorIP{
			IP:             normIP,
			Partner:        partner,
			Tier:           effTier,
			ExternalUserID: strings.TrimSpace(item.ExternalUserID),
			PremiumUntil:   premUntil,
			ExpiresAt:      now.UTC().Add(ttl),
			UpdatedAt:      now.UTC(),
		})
	}

	synced, err := s.store.UpsertPartnerVisitorIPs(r.Context(), entries, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sync visitor IPs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"synced": synced})
}

// handleInternalListVisitors queries tracked IPs for a partner user (?external_user_id=...&partner=go_server)
// or looks up a specific IP (?ip=...).
func (s *Server) handleInternalListVisitors(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	partner := normalizePartnerName(q.Get("partner"))
	extUserID := strings.TrimSpace(q.Get("external_user_id"))
	rawIP := strings.TrimSpace(q.Get("ip"))
	includeExpired := q.Get("include_expired") == "1" || strings.EqualFold(q.Get("include_expired"), "true")
	now := s.now()

	if extUserID == "" && rawIP == "" {
		writeError(w, http.StatusBadRequest, "provide external_user_id or ip")
		return
	}

	if extUserID != "" {
		rows, err := s.store.ListPartnerVisitorIPsByUser(r.Context(), partner, extUserID, now, includeExpired)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list tracked visitor IPs")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"partner":          partner,
			"external_user_id": extUserID,
			"count":            len(rows),
			"visitors":         rows,
		})
		return
	}

	normIP, ok := NormalizeVisitorIP(rawIP)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid ip")
		return
	}
	rec, found, err := s.store.GetPartnerVisitorIP(r.Context(), normIP, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to lookup visitor IP")
		return
	}
	visitors := make([]store.PartnerVisitorIP, 0, 1)
	if found {
		visitors = append(visitors, rec)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":       normIP,
		"found":    found,
		"count":    len(visitors),
		"visitors": visitors,
	})
}
