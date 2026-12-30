package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hvault/hvault/internal/server"
	"github.com/hvault/hvault/internal/store"
)

func main() {
	defaultAddr := envOrDefault("HVAULT_ADDR", ":8080")
	defaultDB := envOrDefault("HVAULT_DB", "hvault.db")
	defaultDataDir := os.Getenv("HVAULT_DATA_DIR")
	defaultPublicURL := os.Getenv("HVAULT_PUBLIC_URL")
	defaultSessionSecret := os.Getenv("HVAULT_SESSION_SECRET")
	defaultGoogleID := os.Getenv("GOOGLE_CLIENT_ID")
	defaultGoogleSecret := os.Getenv("GOOGLE_CLIENT_SECRET")
	defaultPolarAccessToken := os.Getenv("POLAR_ACCESS_TOKEN")
	defaultPolarWebhookSecret := os.Getenv("POLAR_WEBHOOK_SECRET")
	defaultPolarAPIBase := os.Getenv("POLAR_API_BASE")
	defaultPolarPass30ID := os.Getenv("POLAR_PASS_30D_PRODUCT_ID")
	defaultPolarPass90ID := os.Getenv("POLAR_PASS_90D_PRODUCT_ID")
	defaultPolarPass180ID := os.Getenv("POLAR_PASS_180D_PRODUCT_ID")
	defaultPolarPass365ID := os.Getenv("POLAR_PASS_365D_PRODUCT_ID")
	defaultPolarPack100GID := os.Getenv("POLAR_PACK_100G_PRODUCT_ID")
	defaultPolarPack300GID := os.Getenv("POLAR_PACK_300G_PRODUCT_ID")
	defaultPolarPack1TBID := os.Getenv("POLAR_PACK_1TB_PRODUCT_ID")
	defaultPolarSandboxAccessToken := os.Getenv("POLAR_SANDBOX_ACCESS_TOKEN")
	defaultPolarSandboxWebhookSecret := os.Getenv("POLAR_SANDBOX_WEBHOOK_SECRET")
	defaultPolarSandboxAPIBase := os.Getenv("POLAR_SANDBOX_API_BASE")
	defaultPolarSandboxPass30ID := os.Getenv("POLAR_SANDBOX_PASS_30D_PRODUCT_ID")
	defaultPolarSandboxPass90ID := os.Getenv("POLAR_SANDBOX_PASS_90D_PRODUCT_ID")
	defaultPolarSandboxPass180ID := os.Getenv("POLAR_SANDBOX_PASS_180D_PRODUCT_ID")
	defaultPolarSandboxPass365ID := os.Getenv("POLAR_SANDBOX_PASS_365D_PRODUCT_ID")
	defaultPolarSandboxPack100GID := os.Getenv("POLAR_SANDBOX_PACK_100G_PRODUCT_ID")
	defaultPolarSandboxPack300GID := os.Getenv("POLAR_SANDBOX_PACK_300G_PRODUCT_ID")
	defaultPolarSandboxPack1TBID := os.Getenv("POLAR_SANDBOX_PACK_1TB_PRODUCT_ID")
	defaultInternalAPISecret := os.Getenv("HVAULT_INTERNAL_API_SECRET")
	defaultExternalReturnOrigins := os.Getenv("HVAULT_EXTERNAL_RETURN_ORIGINS")
	defaultPartnerSyncURL := os.Getenv("GO_SERVER_SYNC_URL")
	defaultPartnerSyncSecret := os.Getenv("GO_SERVER_SYNC_SECRET")
	defaultPartnerSyncInterval := envDurationOrDefault("HVAULT_PARTNER_SYNC_INTERVAL", 15*time.Second)
	defaultBinDir := os.Getenv("HVAULT_BIN_DIR")
	defaultRetentionInterval := envDurationOrDefault("HVAULT_RETENTION_INTERVAL", time.Hour)
	defaultDevAuth := strings.EqualFold(os.Getenv("HVAULT_DEV_AUTH"), "true") || os.Getenv("HVAULT_DEV_AUTH") == "1"
	defaultTokens := os.Getenv("HVAULT_TOKENS")
	if defaultTokens == "" {
		defaultTokens = os.Getenv("HVAULT_TOKEN")
	}

	addr := flag.String("addr", defaultAddr, "HTTP listen address (env: HVAULT_ADDR)")
	dbPath := flag.String("db", defaultDB, "SQLite database path (env: HVAULT_DB)")
	dataDir := flag.String("data-dir", defaultDataDir, "Directory for stored scratch/external file blobs (env: HVAULT_DATA_DIR, default: <db_dir>/hvault_files)")
	publicURL := flag.String("public-url", defaultPublicURL, "Public base URL for OAuth callbacks (env: HVAULT_PUBLIC_URL)")
	sessionSecret := flag.String("session-secret", defaultSessionSecret, "HMAC secret for web session cookies (env: HVAULT_SESSION_SECRET)")
	googleClientID := flag.String("google-client-id", defaultGoogleID, "Google OAuth Client ID (env: GOOGLE_CLIENT_ID)")
	googleClientSecret := flag.String("google-client-secret", defaultGoogleSecret, "Google OAuth Client Secret (env: GOOGLE_CLIENT_SECRET)")
	polarAccessToken := flag.String("polar-access-token", defaultPolarAccessToken, "Polar.sh API access token for membership billing (env: POLAR_ACCESS_TOKEN)")
	polarWebhookSecret := flag.String("polar-webhook-secret", defaultPolarWebhookSecret, "Polar.sh webhook signing secret (env: POLAR_WEBHOOK_SECRET)")
	polarAPIBase := flag.String("polar-api-base", defaultPolarAPIBase, "Optional Polar.sh API base URL override (env: POLAR_API_BASE)")
	polarPass30ID := flag.String("polar-pass-30d-id", defaultPolarPass30ID, "Polar.sh 30-day pass product ID (env: POLAR_PASS_30D_PRODUCT_ID)")
	polarPass90ID := flag.String("polar-pass-90d-id", defaultPolarPass90ID, "Polar.sh 90-day pass product ID (env: POLAR_PASS_90D_PRODUCT_ID)")
	polarPass180ID := flag.String("polar-pass-180d-id", defaultPolarPass180ID, "Polar.sh 180-day pass product ID (env: POLAR_PASS_180D_PRODUCT_ID)")
	polarPass365ID := flag.String("polar-pass-365d-id", defaultPolarPass365ID, "Polar.sh 365-day pass product ID (env: POLAR_PASS_365D_PRODUCT_ID)")
	polarPack100GID := flag.String("polar-pack-100g-id", defaultPolarPack100GID, "Polar.sh Starter Vault Pack product ID (env: POLAR_PACK_100G_PRODUCT_ID)")
	polarPack300GID := flag.String("polar-pack-300g-id", defaultPolarPack300GID, "Polar.sh Pro Vault Pack product ID (env: POLAR_PACK_300G_PRODUCT_ID)")
	polarPack1TBID := flag.String("polar-pack-1tb-id", defaultPolarPack1TBID, "Polar.sh Team Vault Pack product ID (env: POLAR_PACK_1TB_PRODUCT_ID)")
	polarSandboxAccessToken := flag.String("polar-sandbox-access-token", defaultPolarSandboxAccessToken, "Polar.sh sandbox API access token for test checkouts (env: POLAR_SANDBOX_ACCESS_TOKEN)")
	polarSandboxWebhookSecret := flag.String("polar-sandbox-webhook-secret", defaultPolarSandboxWebhookSecret, "Polar.sh sandbox webhook signing secret (env: POLAR_SANDBOX_WEBHOOK_SECRET)")
	polarSandboxAPIBase := flag.String("polar-sandbox-api-base", defaultPolarSandboxAPIBase, "Polar.sh sandbox API base URL (env: POLAR_SANDBOX_API_BASE)")
	polarSandboxPass30ID := flag.String("polar-sandbox-pass-30d-id", defaultPolarSandboxPass30ID, "Polar.sh sandbox 30-day pass product ID (env: POLAR_SANDBOX_PASS_30D_PRODUCT_ID)")
	polarSandboxPass90ID := flag.String("polar-sandbox-pass-90d-id", defaultPolarSandboxPass90ID, "Polar.sh sandbox 90-day pass product ID (env: POLAR_SANDBOX_PASS_90D_PRODUCT_ID)")
	polarSandboxPass180ID := flag.String("polar-sandbox-pass-180d-id", defaultPolarSandboxPass180ID, "Polar.sh sandbox 180-day pass product ID (env: POLAR_SANDBOX_PASS_180D_PRODUCT_ID)")
	polarSandboxPass365ID := flag.String("polar-sandbox-pass-365d-id", defaultPolarSandboxPass365ID, "Polar.sh sandbox 365-day pass product ID (env: POLAR_SANDBOX_PASS_365D_PRODUCT_ID)")
	polarSandboxPack100GID := flag.String("polar-sandbox-pack-100g-id", defaultPolarSandboxPack100GID, "Polar.sh sandbox Starter Vault Pack product ID (env: POLAR_SANDBOX_PACK_100G_PRODUCT_ID)")
	polarSandboxPack300GID := flag.String("polar-sandbox-pack-300g-id", defaultPolarSandboxPack300GID, "Polar.sh sandbox Pro Vault Pack product ID (env: POLAR_SANDBOX_PACK_300G_PRODUCT_ID)")
	polarSandboxPack1TBID := flag.String("polar-sandbox-pack-1tb-id", defaultPolarSandboxPack1TBID, "Polar.sh sandbox Team Vault Pack product ID (env: POLAR_SANDBOX_PACK_1TB_PRODUCT_ID)")
	internalAPISecret := flag.String("internal-api-secret", defaultInternalAPISecret, "Shared secret protecting /v1/internal/* (env: HVAULT_INTERNAL_API_SECRET)")
	externalReturnOrigins := flag.String("external-return-origins", defaultExternalReturnOrigins, "Comma-separated allowlist of origins for external checkout return_url (env: HVAULT_EXTERNAL_RETURN_ORIGINS)")
	partnerSyncURL := flag.String("go-server-sync-url", defaultPartnerSyncURL, "Partner webhook URL on go_server for plan activation sync (env: GO_SERVER_SYNC_URL)")
	partnerSyncSecret := flag.String("go-server-sync-secret", defaultPartnerSyncSecret, "HMAC signing secret for outbound plan sync webhooks (env: GO_SERVER_SYNC_SECRET)")
	partnerSyncInterval := flag.Duration("partner-sync-interval", defaultPartnerSyncInterval, "Retry interval for pending partner plan sync events (env: HVAULT_PARTNER_SYNC_INTERVAL, 0 disables)")
	binDir := flag.String("bin-dir", defaultBinDir, "Optional directory with prebuilt hvault-<os>-<arch> binaries (env: HVAULT_BIN_DIR)")
	retentionInterval := flag.Duration("retention-interval", defaultRetentionInterval, "How often to purge expired projects/files (env: HVAULT_RETENTION_INTERVAL, 0 disables)")
	devAuth := flag.Bool("dev-auth", defaultDevAuth, "Enable local dev sign-in form without Google OAuth credentials (env: HVAULT_DEV_AUTH)")
	tokensRaw := flag.String("tokens", defaultTokens, "Optional comma-separated static API tokens as 'token:owner' or 'token' (env: HVAULT_TOKENS or HVAULT_TOKEN)")
	flag.Parse()

	tokens := parseTokens(*tokensRaw)
	googleConfigured := *googleClientID != "" && *googleClientSecret != ""
	if len(tokens) == 0 && !googleConfigured && !*devAuth {
		fmt.Fprintln(os.Stderr, "error: configure Google OAuth (GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET), --dev-auth, or static tokens (HVAULT_TOKEN)")
		os.Exit(1)
	}

	var (
		st  *store.SQLiteStore
		err error
	)
	if strings.TrimSpace(*dataDir) != "" {
		st, err = store.OpenSQLiteWithDataDir(*dbPath, *dataDir)
	} else {
		st, err = store.OpenSQLite(*dbPath)
	}
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	api := server.NewWithOptions(st, server.Options{
		Tokens:                tokens,
		PublicURL:             *publicURL,
		SessionSecret:         *sessionSecret,
		GoogleClientID:        *googleClientID,
		GoogleClientSecret:    *googleClientSecret,
		PolarAccessToken:      *polarAccessToken,
		PolarWebhookSecret:    *polarWebhookSecret,
		PolarAPIBase:          *polarAPIBase,
		PolarPass30ProductID:  *polarPass30ID,
		PolarPass90ProductID:  *polarPass90ID,
		PolarPass180ProductID:         *polarPass180ID,
		PolarPass365ProductID:         *polarPass365ID,
		PolarPack100GProductID:        *polarPack100GID,
		PolarPack300GProductID:        *polarPack300GID,
		PolarPack1TBProductID:         *polarPack1TBID,
		PolarSandboxAccessToken:       *polarSandboxAccessToken,
		PolarSandboxWebhookSecret:     *polarSandboxWebhookSecret,
		PolarSandboxAPIBase:           *polarSandboxAPIBase,
		PolarSandboxPass30ProductID:   *polarSandboxPass30ID,
		PolarSandboxPass90ProductID:   *polarSandboxPass90ID,
		PolarSandboxPass180ProductID:  *polarSandboxPass180ID,
		PolarSandboxPass365ProductID:  *polarSandboxPass365ID,
		PolarSandboxPack100GProductID: *polarSandboxPack100GID,
		PolarSandboxPack300GProductID: *polarSandboxPack300GID,
		PolarSandboxPack1TBProductID:  *polarSandboxPack1TBID,
		InternalAPISecret:            *internalAPISecret,
		ExternalReturnOrigins: []string{*externalReturnOrigins},
		PartnerSyncURL:        *partnerSyncURL,
		PartnerSyncSecret:     *partnerSyncSecret,
		BinDir:                *binDir,
		DevAuth:               *devAuth,
	})
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           api,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *retentionInterval > 0 {
		go runRetentionLoop(ctx, api, *retentionInterval)
	}
	if *partnerSyncInterval > 0 && strings.TrimSpace(*partnerSyncURL) != "" {
		go runPartnerSyncLoop(ctx, api, *partnerSyncInterval)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("hvaultd listening on %s (db=%s, google_oauth=%v, dev_auth=%v, static_tokens=%d)",
			*addr, *dbPath, googleConfigured, *devAuth, len(tokens))
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	case <-ctx.Done():
		log.Println("shutting down hvaultd...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
	}
}

func runPartnerSyncLoop(ctx context.Context, api *server.Server, interval time.Duration) {
	runOnce := func() {
		syncCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		delivered, err := api.ProcessPartnerSyncQueue(syncCtx)
		if err != nil {
			log.Printf("partner sync loop error: %v", err)
			return
		}
		if delivered > 0 {
			log.Printf("partner sync: delivered %d queued plan event(s)", delivered)
		}
	}

	runOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func runRetentionLoop(ctx context.Context, api *server.Server, interval time.Duration) {
	runOnce := func() {
		purgeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		res, err := api.PurgeExpiredData(purgeCtx)
		if err != nil {
			log.Printf("retention purge error: %v", err)
			return
		}
		if res.DeletedProjects > 0 || res.DeletedFiles > 0 {
			log.Printf("retention purge: deleted %d projects, %d files, freed %s",
				res.DeletedProjects, res.DeletedFiles, store.FormatBytes(res.FreedBytes))
		}
	}

	runOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// parseTokens parses "tok1:alice,tok2:bob" or "single-tok" into map[token]owner.
func parseTokens(raw string) map[string]string {
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if idx := strings.Index(entry, ":"); idx != -1 {
			tok := strings.TrimSpace(entry[:idx])
			owner := strings.TrimSpace(entry[idx+1:])
			if tok != "" {
				if owner == "" {
					owner = "default"
				}
				out[tok] = owner
			}
		} else {
			out[entry] = "default"
		}
	}
	return out
}
