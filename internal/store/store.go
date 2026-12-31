package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var (
	ErrProjectExists       = errors.New("project already exists")
	ErrProjectNotFound     = errors.New("project not found")
	ErrSnapshotNotFound    = errors.New("snapshot version not found")
	ErrFileNotFound        = errors.New("file not found")
	ErrUserNotFound        = errors.New("user not found")
	ErrTokenNotFound       = errors.New("token not found")
	ErrAuthSessionNotFound = errors.New("auth session not found")
	ErrAuthSessionExpired  = errors.New("auth session expired")
	ErrAuthSessionInvalid  = errors.New("invalid auth session secret")
	ErrLinkNotFound        = errors.New("external user link not found")
	ErrLinkConflict        = errors.New("external user link conflict")
	ErrPaySessionNotFound  = errors.New("external pay session not found")
	ErrPaySessionExpired   = errors.New("external pay session expired")
	ErrSyncEventNotFound   = errors.New("partner sync event not found")
)

// Partner integration constants.
const (
	PendingGoogleSubPrefix = "pending:"
	DefaultPartnerGoServer = "go_server"

	SyncActionActivate = "activate"
	SyncActionRevoke   = "revoke"

	SyncStatusPending   = "pending"
	SyncStatusDelivered = "delivered"
	SyncStatusFailed    = "failed"

	VisitorSourceNative   = "native"
	VisitorSourceGoServer = "go_server"
	VisitorTierNormal     = "normal"
	VisitorTierPremium    = "premium"
)

// Membership tiers supported by hvault.
const (
	TierFree = "free"
	TierPro  = "pro"
)

// Storage quotas and retention constants.
const (
	StorageLimitFreeBytes int64 = 100 << 20 // 100 MB (MiB)
	StorageLimitProBytes  int64 = 10 << 30  // 10 GB (GiB)
	RetentionDays         int   = 30

	FileCategoryScratch  = "scratch"
	FileCategoryExternal = "external"
)

// ProjectLimitForTier returns the maximum project count for a membership tier (-1 means unlimited).
func ProjectLimitForTier(tier string) int {
	switch tier {
	case TierPro:
		return -1
	default:
		return 5
	}
}

// StorageLimitForTier returns the maximum total stored bytes (snapshots + attached files) for a membership tier.
func StorageLimitForTier(tier string) int64 {
	switch tier {
	case TierPro:
		return StorageLimitProBytes
	default:
		return StorageLimitFreeBytes
	}
}

// FormatBytes formats a byte count into a human-readable string (e.g., "12.5 MB", "10 GB").
func FormatBytes(b int64) string {
	const (
		kb = 1 << 10
		mb = 1 << 20
		gb = 1 << 30
	)
	switch {
	case b >= gb:
		if b%gb == 0 {
			return fmt.Sprintf("%d GB", b/gb)
		}
		return fmt.Sprintf("%.2f GB", float64(b)/float64(gb))
	case b >= mb:
		if b%mb == 0 {
			return fmt.Sprintf("%d MB", b/mb)
		}
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mb))
	case b >= kb:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kb))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// User represents a registered hvault member authenticated via Google.
type User struct {
	ID                  string     `json:"id"`
	GoogleSub           string     `json:"-"`
	Email               string     `json:"email"`
	Name                string     `json:"name"`
	AvatarURL           string     `json:"avatar_url,omitempty"`
	MembershipTier      string     `json:"membership_tier"`
	MembershipStatus    string     `json:"membership_status"`
	MembershipExpiresAt *time.Time `json:"membership_expires_at,omitempty"`
	BillingCustomerID   string     `json:"billing_customer_id,omitempty"`
	CreemSubscriptionID string     `json:"-"`
	ExtraStorageBytes   int64      `json:"extra_storage_bytes,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// IsPassActive reports whether the user has an unexpired paid pass at now.
func (u User) IsPassActive(now time.Time) bool {
	return u.MembershipTier == TierPro && u.MembershipExpiresAt != nil && now.UTC().Before(u.MembershipExpiresAt.UTC())
}

// EffectiveTier returns TierPro if the user has an active unexpired pass, otherwise TierFree.
func (u User) EffectiveTier(now time.Time) string {
	if u.IsPassActive(now) {
		return TierPro
	}
	return TierFree
}

// RetentionDeadline returns the UTC timestamp when a project updated at projectUpdatedAt
// expires for this user, or nil if the user currently has an active paid pass.
// Policy:
// - Free: 30 days from last project update.
// - Paid: retained while pass is active, plus 30 days after the pass ends.
func (u User) RetentionDeadline(projectUpdatedAt, now time.Time) *time.Time {
	if u.IsPassActive(now) {
		return nil
	}
	retentionWindow := time.Duration(RetentionDays) * 24 * time.Hour
	deadline := projectUpdatedAt.UTC().Add(retentionWindow)
	if u.MembershipExpiresAt != nil {
		passGrace := u.MembershipExpiresAt.UTC().Add(retentionWindow)
		if passGrace.After(deadline) {
			deadline = passGrace
		}
	}
	return &deadline
}

// AuthSession represents a browser-based CLI/script login handshake.
type AuthSession struct {
	ID          string    `json:"session_id"`
	PollSecret  string    `json:"-"`
	Status      string    `json:"status"` // pending, completed, consumed, expired
	UserID      string    `json:"-"`
	IssuedToken string    `json:"-"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// Project represents a tracked handoff vault project scoped to an owner.
type Project struct {
	ID            int64     `json:"id"`
	OwnerID       string    `json:"-"`
	Name          string    `json:"name"`
	LatestVersion int       `json:"latest_version"`
	Status        string    `json:"status"`
	LastAgent     string    `json:"last_agent"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Snapshot represents an immutable versioned handoff.md document.
type Snapshot struct {
	ID           int64     `json:"id"`
	ProjectID    int64     `json:"project_id"`
	Version      int       `json:"version"`
	MarkdownBody string    `json:"markdown_body"`
	LastAgent    string    `json:"last_agent"`
	CreatedAt    time.Time `json:"created_at"`
}

// ProjectFile represents a scratch or external file attached to a project.
type ProjectFile struct {
	ID          int64     `json:"id"`
	ProjectID   int64     `json:"project_id"`
	Path        string    `json:"path"`
	Category    string    `json:"category"` // "scratch" or "external"
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	StorageKey  string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// PurgeResult summarizes what was removed during a retention cleanup pass.
type PurgeResult struct {
	DeletedProjects   int
	DeletedFiles      int
	DeletedVisitorIPs int
	FreedBytes        int64
}

// PartnerVisitorIP tracks a normalized client IP associated with a partner visitor (e.g. go_server).
type PartnerVisitorIP struct {
	IP             string     `json:"ip"`
	Partner        string     `json:"partner"`
	Tier           string     `json:"tier"` // normal | premium
	ExternalUserID string     `json:"external_user_id,omitempty"`
	PremiumUntil   *time.Time `json:"premium_until,omitempty"`
	ExpiresAt      time.Time  `json:"expires_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// ExternalUserLink maps an hvault user to an account on a partner service (e.g. go_server).
type ExternalUserLink struct {
	ID             int64     `json:"id"`
	HvaultUserID   string    `json:"hvault_user_id"`
	Partner        string    `json:"partner"`
	ExternalUserID string    `json:"external_user_id"`
	ExternalEmail  string    `json:"external_email,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ExternalPaySession tracks a short-lived server-created checkout handoff from a partner site.
type ExternalPaySession struct {
	Token          string    `json:"token"`
	Partner        string    `json:"partner"`
	ExternalUserID string    `json:"external_user_id"`
	ExternalEmail  string    `json:"external_email,omitempty"`
	ExternalName   string    `json:"external_name,omitempty"`
	PlanKey        string    `json:"plan_key,omitempty"`
	ReturnURL      string    `json:"return_url,omitempty"`
	Sandbox        bool      `json:"sandbox,omitempty"`
	HvaultUserID   string    `json:"hvault_user_id,omitempty"`
	Status         string    `json:"status"` // pending, completed
	ExpiresAt      time.Time `json:"expires_at"`
	CreatedAt      time.Time `json:"created_at"`
}

// PartnerSyncEvent is an outbox record for activating/revoking a pass on a partner service.
type PartnerSyncEvent struct {
	ID             int64      `json:"id"`
	EventID        string     `json:"event_id"`
	Partner        string     `json:"partner"`
	HvaultUserID   string     `json:"hvault_user_id"`
	ExternalUserID string     `json:"external_user_id"`
	Action         string     `json:"action"` // activate | revoke
	PlanKey        string     `json:"plan_key"`
	Days           int        `json:"days"`
	PolarOrderID   string     `json:"polar_order_id,omitempty"`
	Status         string     `json:"status"` // pending | delivered | failed
	Attempts       int        `json:"attempts"`
	LastError      string     `json:"last_error,omitempty"`
	NextRetryAt    time.Time  `json:"next_retry_at"`
	DeliveredAt    *time.Time `json:"delivered_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Store defines the persistence contract for hvaultd.
type Store interface {
	CreateProject(ctx context.Context, ownerID, name, initialMarkdown, agent, status string, now time.Time) (Project, Snapshot, error)
	PushSnapshot(ctx context.Context, ownerID, name, markdown, agent, status string, now time.Time) (Snapshot, error)
	GetSnapshot(ctx context.Context, ownerID, name string, version *int) (Snapshot, error)
	GetProject(ctx context.Context, ownerID, name string) (Project, error)
	ListProjects(ctx context.Context, ownerID string) ([]Project, error)
	CountProjects(ctx context.Context, ownerID string) (int, error)

	PutProjectFile(ctx context.Context, ownerID, projectName, relPath, category, contentType string, data []byte, now time.Time) (ProjectFile, error)
	GetProjectFile(ctx context.Context, ownerID, projectName, relPath string) (ProjectFile, []byte, error)
	GetProjectFileMeta(ctx context.Context, ownerID, projectName, relPath string) (ProjectFile, error)
	ListProjectFiles(ctx context.Context, ownerID, projectName string) ([]ProjectFile, error)
	DeleteProjectFile(ctx context.Context, ownerID, projectName, relPath string) error
	TotalStorageBytes(ctx context.Context, ownerID string) (int64, error)
	PurgeExpiredData(ctx context.Context, now time.Time) (PurgeResult, error)

	UpsertGoogleUser(ctx context.Context, userID, googleSub, email, name, avatarURL string, now time.Time) (User, bool, error)
	GetUserByID(ctx context.Context, userID string) (User, error)
	GetUserByEmail(ctx context.Context, email string) (User, error)
	ProvisionExternalUser(ctx context.Context, newUserID, partner, externalUserID, email, name string, now time.Time) (User, ExternalUserLink, error)
	ExtendUserPass(ctx context.Context, eventID, userID string, days int, creemCustomerID string, now time.Time) (time.Time, bool, error)
	RevokeUserPass(ctx context.Context, userID string, now time.Time) error
	AddUserExtraStorage(ctx context.Context, eventID, userID string, deltaBytes int64, creemCustomerID string, now time.Time) (int64, bool, error)
	CreateAPIToken(ctx context.Context, userID, tokenHash, label string, now time.Time) error
	LookupUserByTokenHash(ctx context.Context, tokenHash string, now time.Time) (User, error)

	UpsertExternalUserLink(ctx context.Context, hvaultUserID, partner, externalUserID, externalEmail string, now time.Time) (ExternalUserLink, error)
	GetExternalUserLinkByExternalID(ctx context.Context, partner, externalUserID string) (ExternalUserLink, error)
	GetExternalUserLinkByHvaultUserID(ctx context.Context, partner, hvaultUserID string) (ExternalUserLink, error)
	ListExternalUserLinksByHvaultUserID(ctx context.Context, hvaultUserID string) ([]ExternalUserLink, error)
	DeleteExternalUserLink(ctx context.Context, partner, hvaultUserID, externalUserID string) error

	CreateExternalPaySession(ctx context.Context, sess ExternalPaySession) (ExternalPaySession, error)
	GetExternalPaySession(ctx context.Context, token string) (ExternalPaySession, error)
	BindExternalPaySessionUser(ctx context.Context, token, hvaultUserID string) error
	ConsumeExternalPaySessionReturnURL(ctx context.Context, token, hvaultUserID string, now time.Time) (string, error)

	EnqueuePartnerSyncEvent(ctx context.Context, evt PartnerSyncEvent, now time.Time) (PartnerSyncEvent, bool, error)
	ListDuePartnerSyncEvents(ctx context.Context, now time.Time, limit int) ([]PartnerSyncEvent, error)
	MarkPartnerSyncDelivered(ctx context.Context, eventID string, now time.Time) error
	MarkPartnerSyncRetry(ctx context.Context, eventID, lastErr string, nextRetryAt time.Time, failed bool, now time.Time) error
	ListPartnerSyncEvents(ctx context.Context, status string, limit int) ([]PartnerSyncEvent, error)
	ResetPartnerSyncEventForRetry(ctx context.Context, eventID string, now time.Time) (PartnerSyncEvent, error)

	UpsertPartnerVisitorIPs(ctx context.Context, entries []PartnerVisitorIP, now time.Time) (int, error)
	GetPartnerVisitorIP(ctx context.Context, ip string, now time.Time) (PartnerVisitorIP, bool, error)
	ListPartnerVisitorIPsByUser(ctx context.Context, partner, externalUserID string, now time.Time, includeExpired bool) ([]PartnerVisitorIP, error)
	UpgradePartnerVisitorIPsToPremium(ctx context.Context, partner, externalUserID string, premiumUntil, expiresAt, now time.Time) error
	PurgeExpiredPartnerVisitorIPs(ctx context.Context, now time.Time) (int64, error)

	CreateAuthSession(ctx context.Context, id, pollSecret string, expiresAt, now time.Time) (AuthSession, error)
	GetAuthSession(ctx context.Context, id string) (AuthSession, error)
	CompleteAuthSession(ctx context.Context, id, userID, issuedToken string, now time.Time) error
	ConsumeAuthSessionToken(ctx context.Context, id, pollSecret string, now time.Time) (AuthSession, User, error)

	Ping(ctx context.Context) error
	Close() error
}
