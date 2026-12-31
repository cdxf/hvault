package server

import (
	"embed"
	"net/http"
)

//go:embed partner_site/index.html partner_site/assets/styles.css partner_site/assets/app.js partner_site/dmca/index.html partner_site/privacy/index.html partner_site/terms/index.html
var partnerSiteFS embed.FS

func (s *Server) servePartnerSitePage(w http.ResponseWriter, filePath string) {
	body, err := partnerSiteFS.ReadFile(filePath)
	if err != nil {
		renderErrorHTML(w, http.StatusNotFound, "Page not found.")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Add("Vary", "Cookie")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handlePartnerStylesCSS(w http.ResponseWriter, _ *http.Request) {
	body, err := partnerSiteFS.ReadFile("partner_site/assets/styles.css")
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handlePartnerAppJS(w http.ResponseWriter, _ *http.Request) {
	body, err := partnerSiteFS.ReadFile("partner_site/assets/app.js")
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleDMCAPage(w http.ResponseWriter, r *http.Request) {
	_ = s.resolveVisitor(w, r)
	s.servePartnerSitePage(w, "partner_site/dmca/index.html")
}
