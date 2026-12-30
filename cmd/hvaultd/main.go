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
	defaultCreemAPIKey := os.Getenv("CREEM_API_KEY")
	defaultCreemWebhookSecret := os.Getenv("CREEM_WEBHOOK_SECRET")
	defaultCreemPass30ID := os.Getenv("CREEM_PASS_30D_PRODUCT_ID")
	defaultCreemPass90ID := os.Getenv("CREEM_PASS_90D_PRODUCT_ID")
	defaultCreemPass180ID := os.Getenv("CREEM_PASS_180D_PRODUCT_ID")
	defaultCreemPass365ID := os.Getenv("CREEM_PASS_365D_PRODUCT_ID")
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
	creemAPIKey := flag.String("creem-api-key", defaultCreemAPIKey, "Creem API key for membership billing (env: CREEM_API_KEY)")
	creemWebhookSecret := flag.String("creem-webhook-secret", defaultCreemWebhookSecret, "Creem webhook signing secret (env: CREEM_WEBHOOK_SECRET)")
	creemPass30ID := flag.String("creem-pass-30d-id", defaultCreemPass30ID, "Optional Creem 30-day pass product ID override (env: CREEM_PASS_30D_PRODUCT_ID)")
	creemPass90ID := flag.String("creem-pass-90d-id", defaultCreemPass90ID, "Optional Creem 90-day pass product ID override (env: CREEM_PASS_90D_PRODUCT_ID)")
	creemPass180ID := flag.String("creem-pass-180d-id", defaultCreemPass180ID, "Optional Creem 180-day pass product ID override (env: CREEM_PASS_180D_PRODUCT_ID)")
	creemPass365ID := flag.String("creem-pass-365d-id", defaultCreemPass365ID, "Optional Creem 365-day pass product ID override (env: CREEM_PASS_365D_PRODUCT_ID)")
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
		CreemAPIKey:           *creemAPIKey,
		CreemWebhookSecret:    *creemWebhookSecret,
		CreemPass30ProductID:  *creemPass30ID,
		CreemPass90ProductID:  *creemPass90ID,
		CreemPass180ProductID: *creemPass180ID,
		CreemPass365ProductID: *creemPass365ID,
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
