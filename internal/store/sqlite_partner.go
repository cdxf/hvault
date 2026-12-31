package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *SQLiteStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return User{}, ErrUserNotFound
	}
	var u User
	var expiresStr, createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
		 FROM users WHERE lower(email) = lower(?)`,
		email,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL,
		&u.MembershipTier, &u.MembershipStatus, &expiresStr, &u.BillingCustomerID, &u.CreemSubscriptionID, &u.ExtraStorageBytes, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("get user by email: %w", err)
	}
	u.MembershipExpiresAt = parseOptionalTime(expiresStr)
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return u, nil
}

// ProvisionExternalUser resolves an hvault user for (partner, externalUserID):
//  1. If already linked in external_user_links, returns that hvault user and link.
//  2. If email matches an existing hvault user not linked to another externalUserID for this partner, links and returns them.
//  3. Otherwise creates a temporary hvault user (google_sub = "pending:<partner>:<externalUserID>") and links them.
func (s *SQLiteStore) ProvisionExternalUser(ctx context.Context, newUserID, partner, externalUserID, email, name string, now time.Time) (User, ExternalUserLink, error) {
	partner = strings.ToLower(strings.TrimSpace(partner))
	externalUserID = strings.TrimSpace(externalUserID)
	email = strings.ToLower(strings.TrimSpace(email))
	name = strings.TrimSpace(name)
	ts := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, ExternalUserLink{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 1. Existing link for (partner, external_user_id)?
	var link ExternalUserLink
	var linkCreated, linkUpdated string
	err = tx.QueryRowContext(ctx,
		`SELECT id, hvault_user_id, partner, external_user_id, external_email, created_at, updated_at
		 FROM external_user_links WHERE partner = ? AND external_user_id = ?`,
		partner, externalUserID,
	).Scan(&link.ID, &link.HvaultUserID, &link.Partner, &link.ExternalUserID, &link.ExternalEmail, &linkCreated, &linkUpdated)
	if err == nil {
		if email != "" && email != link.ExternalEmail {
			_, _ = tx.ExecContext(ctx,
				`UPDATE external_user_links SET external_email = ?, updated_at = ? WHERE id = ?`,
				email, ts, link.ID,
			)
			link.ExternalEmail = email
			linkUpdated = ts
		}
		u, err := scanUserRowTx(ctx, tx, link.HvaultUserID)
		if err != nil {
			return User{}, ExternalUserLink{}, err
		}
		if err := tx.Commit(); err != nil {
			return User{}, ExternalUserLink{}, fmt.Errorf("commit tx: %w", err)
		}
		link.CreatedAt, _ = time.Parse(time.RFC3339Nano, linkCreated)
		link.UpdatedAt, _ = time.Parse(time.RFC3339Nano, linkUpdated)
		return u, link, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return User{}, ExternalUserLink{}, fmt.Errorf("lookup external link: %w", err)
	}

	// 2. Existing hvault user with matching email?
	var targetUser User
	foundUser := false
	if email != "" {
		var expiresStr, createdStr, updatedStr string
		err = tx.QueryRowContext(ctx,
			`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
			 FROM users WHERE lower(email) = lower(?)`,
			email,
		).Scan(&targetUser.ID, &targetUser.GoogleSub, &targetUser.Email, &targetUser.Name, &targetUser.AvatarURL,
			&targetUser.MembershipTier, &targetUser.MembershipStatus, &expiresStr, &targetUser.BillingCustomerID, &targetUser.CreemSubscriptionID, &targetUser.ExtraStorageBytes, &createdStr, &updatedStr)
		if err == nil {
			targetUser.MembershipExpiresAt = parseOptionalTime(expiresStr)
			targetUser.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
			targetUser.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
			foundUser = true

			// Check if this hvault user is already linked to a different external_user_id for this partner.
			var otherExtID string
			chkErr := tx.QueryRowContext(ctx,
				`SELECT external_user_id FROM external_user_links WHERE partner = ? AND hvault_user_id = ?`,
				partner, targetUser.ID,
			).Scan(&otherExtID)
			if chkErr == nil && otherExtID != externalUserID {
				return User{}, ExternalUserLink{}, ErrLinkConflict
			}
			if chkErr != nil && !errors.Is(chkErr, sql.ErrNoRows) {
				return User{}, ExternalUserLink{}, fmt.Errorf("check existing partner link: %w", chkErr)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return User{}, ExternalUserLink{}, fmt.Errorf("lookup user by email: %w", err)
		}
	}

	// 3. Auto-provision a temporary hvault user.
	if !foundUser {
		resolvedEmail := email
		if resolvedEmail == "" {
			resolvedEmail = fmt.Sprintf("ext_%s_%s@users.hvault.local", partner, externalUserID)
		}
		resolvedName := name
		if resolvedName == "" {
			if idx := strings.Index(resolvedEmail, "@"); idx > 0 {
				resolvedName = resolvedEmail[:idx]
			} else {
				resolvedName = externalUserID
			}
		}
		pendingSub := PendingGoogleSubPrefix + partner + ":" + externalUserID
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users (id, google_sub, email, name, avatar_url, membership_tier, membership_status, created_at, updated_at)
			 VALUES (?, ?, ?, ?, '', ?, 'active', ?, ?)`,
			newUserID, pendingSub, resolvedEmail, resolvedName, TierFree, ts, ts,
		); err != nil {
			return User{}, ExternalUserLink{}, fmt.Errorf("insert temporary user: %w", err)
		}
		parsedTime, _ := time.Parse(time.RFC3339Nano, ts)
		targetUser = User{
			ID:               newUserID,
			GoogleSub:        pendingSub,
			Email:            resolvedEmail,
			Name:             resolvedName,
			MembershipTier:   TierFree,
			MembershipStatus: "active",
			CreatedAt:        parsedTime,
			UpdatedAt:        parsedTime,
		}
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO external_user_links (hvault_user_id, partner, external_user_id, external_email, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		targetUser.ID, partner, externalUserID, email, ts, ts,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return User{}, ExternalUserLink{}, ErrLinkConflict
		}
		return User{}, ExternalUserLink{}, fmt.Errorf("insert external link: %w", err)
	}
	linkID, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return User{}, ExternalUserLink{}, fmt.Errorf("commit tx: %w", err)
	}

	parsedTime, _ := time.Parse(time.RFC3339Nano, ts)
	link = ExternalUserLink{
		ID:             linkID,
		HvaultUserID:   targetUser.ID,
		Partner:        partner,
		ExternalUserID: externalUserID,
		ExternalEmail:  email,
		CreatedAt:      parsedTime,
		UpdatedAt:      parsedTime,
	}
	return targetUser, link, nil
}

func scanUserRowTx(ctx context.Context, tx *sql.Tx, userID string) (User, error) {
	var u User
	var expiresStr, createdStr, updatedStr string
	err := tx.QueryRowContext(ctx,
		`SELECT id, google_sub, email, name, avatar_url, membership_tier, membership_status, membership_expires_at, creem_customer_id, creem_subscription_id, extra_storage_bytes, created_at, updated_at
		 FROM users WHERE id = ?`,
		userID,
	).Scan(&u.ID, &u.GoogleSub, &u.Email, &u.Name, &u.AvatarURL,
		&u.MembershipTier, &u.MembershipStatus, &expiresStr, &u.BillingCustomerID, &u.CreemSubscriptionID, &u.ExtraStorageBytes, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("load user: %w", err)
	}
	u.MembershipExpiresAt = parseOptionalTime(expiresStr)
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return u, nil
}

func (s *SQLiteStore) UpsertExternalUserLink(ctx context.Context, hvaultUserID, partner, externalUserID, externalEmail string, now time.Time) (ExternalUserLink, error) {
	hvaultUserID = strings.TrimSpace(hvaultUserID)
	partner = strings.ToLower(strings.TrimSpace(partner))
	externalUserID = strings.TrimSpace(externalUserID)
	externalEmail = strings.ToLower(strings.TrimSpace(externalEmail))
	ts := now.UTC().Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ExternalUserLink{}, fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := scanUserRowTx(ctx, tx, hvaultUserID); err != nil {
		return ExternalUserLink{}, err
	}

	// Check if (partner, external_user_id) already exists.
	var existing ExternalUserLink
	var createdStr, updatedStr string
	err = tx.QueryRowContext(ctx,
		`SELECT id, hvault_user_id, partner, external_user_id, external_email, created_at, updated_at
		 FROM external_user_links WHERE partner = ? AND external_user_id = ?`,
		partner, externalUserID,
	).Scan(&existing.ID, &existing.HvaultUserID, &existing.Partner, &existing.ExternalUserID, &existing.ExternalEmail, &createdStr, &updatedStr)
	if err == nil {
		if existing.HvaultUserID != hvaultUserID {
			return ExternalUserLink{}, ErrLinkConflict
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE external_user_links SET external_email = CASE WHEN ? != '' THEN ? ELSE external_email END, updated_at = ? WHERE id = ?`,
			externalEmail, externalEmail, ts, existing.ID,
		); err != nil {
			return ExternalUserLink{}, fmt.Errorf("update external link: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return ExternalUserLink{}, fmt.Errorf("commit tx: %w", err)
		}
		if externalEmail != "" {
			existing.ExternalEmail = externalEmail
		}
		existing.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		existing.UpdatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ExternalUserLink{}, fmt.Errorf("lookup external link: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`INSERT INTO external_user_links (hvault_user_id, partner, external_user_id, external_email, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		hvaultUserID, partner, externalUserID, externalEmail, ts, ts,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ExternalUserLink{}, ErrLinkConflict
		}
		return ExternalUserLink{}, fmt.Errorf("insert external link: %w", err)
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return ExternalUserLink{}, fmt.Errorf("commit tx: %w", err)
	}
	parsed, _ := time.Parse(time.RFC3339Nano, ts)
	return ExternalUserLink{
		ID:             id,
		HvaultUserID:   hvaultUserID,
		Partner:        partner,
		ExternalUserID: externalUserID,
		ExternalEmail:  externalEmail,
		CreatedAt:      parsed,
		UpdatedAt:      parsed,
	}, nil
}

func (s *SQLiteStore) GetExternalUserLinkByExternalID(ctx context.Context, partner, externalUserID string) (ExternalUserLink, error) {
	var link ExternalUserLink
	var createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, hvault_user_id, partner, external_user_id, external_email, created_at, updated_at
		 FROM external_user_links WHERE partner = ? AND external_user_id = ?`,
		strings.ToLower(strings.TrimSpace(partner)), strings.TrimSpace(externalUserID),
	).Scan(&link.ID, &link.HvaultUserID, &link.Partner, &link.ExternalUserID, &link.ExternalEmail, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ExternalUserLink{}, ErrLinkNotFound
	}
	if err != nil {
		return ExternalUserLink{}, fmt.Errorf("get external link: %w", err)
	}
	link.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	link.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return link, nil
}

func (s *SQLiteStore) GetExternalUserLinkByHvaultUserID(ctx context.Context, partner, hvaultUserID string) (ExternalUserLink, error) {
	var link ExternalUserLink
	var createdStr, updatedStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, hvault_user_id, partner, external_user_id, external_email, created_at, updated_at
		 FROM external_user_links WHERE partner = ? AND hvault_user_id = ?`,
		strings.ToLower(strings.TrimSpace(partner)), strings.TrimSpace(hvaultUserID),
	).Scan(&link.ID, &link.HvaultUserID, &link.Partner, &link.ExternalUserID, &link.ExternalEmail, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ExternalUserLink{}, ErrLinkNotFound
	}
	if err != nil {
		return ExternalUserLink{}, fmt.Errorf("get external link by hvault user: %w", err)
	}
	link.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	link.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return link, nil
}

func (s *SQLiteStore) ListExternalUserLinksByHvaultUserID(ctx context.Context, hvaultUserID string) ([]ExternalUserLink, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, hvault_user_id, partner, external_user_id, external_email, created_at, updated_at
		 FROM external_user_links WHERE hvault_user_id = ? ORDER BY id ASC`,
		strings.TrimSpace(hvaultUserID),
	)
	if err != nil {
		return nil, fmt.Errorf("list external links: %w", err)
	}
	defer rows.Close()

	var out []ExternalUserLink
	for rows.Next() {
		var link ExternalUserLink
		var createdStr, updatedStr string
		if err := rows.Scan(&link.ID, &link.HvaultUserID, &link.Partner, &link.ExternalUserID, &link.ExternalEmail, &createdStr, &updatedStr); err != nil {
			return nil, fmt.Errorf("scan external link: %w", err)
		}
		link.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		link.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteExternalUserLink(ctx context.Context, partner, hvaultUserID, externalUserID string) error {
	partner = strings.ToLower(strings.TrimSpace(partner))
	hvaultUserID = strings.TrimSpace(hvaultUserID)
	externalUserID = strings.TrimSpace(externalUserID)

	var (
		res sql.Result
		err error
	)
	switch {
	case externalUserID != "":
		res, err = s.db.ExecContext(ctx, `DELETE FROM external_user_links WHERE partner = ? AND external_user_id = ?`, partner, externalUserID)
	case hvaultUserID != "":
		res, err = s.db.ExecContext(ctx, `DELETE FROM external_user_links WHERE partner = ? AND hvault_user_id = ?`, partner, hvaultUserID)
	default:
		return ErrLinkNotFound
	}
	if err != nil {
		return fmt.Errorf("delete external link: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLinkNotFound
	}
	return nil
}

func (s *SQLiteStore) CreateExternalPaySession(ctx context.Context, sess ExternalPaySession) (ExternalPaySession, error) {
	sess.Partner = strings.ToLower(strings.TrimSpace(sess.Partner))
	sess.ExternalUserID = strings.TrimSpace(sess.ExternalUserID)
	sess.ExternalEmail = strings.ToLower(strings.TrimSpace(sess.ExternalEmail))
	sess.ExternalName = strings.TrimSpace(sess.ExternalName)
	sess.PlanKey = strings.ToLower(strings.TrimSpace(sess.PlanKey))
	sess.ReturnURL = strings.TrimSpace(sess.ReturnURL)
	if sess.Status == "" {
		sess.Status = "pending"
	}
	expStr := sess.ExpiresAt.UTC().Format(time.RFC3339Nano)
	createdStr := sess.CreatedAt.UTC().Format(time.RFC3339Nano)

	sandboxInt := 0
	if sess.Sandbox {
		sandboxInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO external_pay_sessions (token, partner, external_user_id, external_email, external_name, plan_key, return_url, sandbox, hvault_user_id, status, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.Token, sess.Partner, sess.ExternalUserID, sess.ExternalEmail, sess.ExternalName,
		sess.PlanKey, sess.ReturnURL, sandboxInt, sess.HvaultUserID, sess.Status, expStr, createdStr,
	)
	if err != nil {
		return ExternalPaySession{}, fmt.Errorf("insert external pay session: %w", err)
	}
	return sess, nil
}

func (s *SQLiteStore) GetExternalPaySession(ctx context.Context, token string) (ExternalPaySession, error) {
	var sess ExternalPaySession
	var sandboxInt int
	var expStr, createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT token, partner, external_user_id, external_email, external_name, plan_key, return_url, sandbox, hvault_user_id, status, expires_at, created_at
		 FROM external_pay_sessions WHERE token = ?`,
		strings.TrimSpace(token),
	).Scan(&sess.Token, &sess.Partner, &sess.ExternalUserID, &sess.ExternalEmail, &sess.ExternalName,
		&sess.PlanKey, &sess.ReturnURL, &sandboxInt, &sess.HvaultUserID, &sess.Status, &expStr, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return ExternalPaySession{}, ErrPaySessionNotFound
	}
	if err != nil {
		return ExternalPaySession{}, fmt.Errorf("get external pay session: %w", err)
	}
	sess.Sandbox = sandboxInt != 0
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	return sess, nil
}

func (s *SQLiteStore) BindExternalPaySessionUser(ctx context.Context, token, hvaultUserID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE external_pay_sessions SET hvault_user_id = ? WHERE token = ?`,
		strings.TrimSpace(hvaultUserID), strings.TrimSpace(token),
	)
	if err != nil {
		return fmt.Errorf("bind external pay session user: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrPaySessionNotFound
	}
	return nil
}

// ConsumeExternalPaySessionReturnURL atomically marks an unexpired pending pay session as completed
// and returns its return_url (if any).
func (s *SQLiteStore) ConsumeExternalPaySessionReturnURL(ctx context.Context, token, hvaultUserID string, now time.Time) (string, error) {
	token = strings.TrimSpace(token)
	hvaultUserID = strings.TrimSpace(hvaultUserID)
	if token == "" || hvaultUserID == "" {
		return "", nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var returnURL, boundUserID, status, expStr string
	err = tx.QueryRowContext(ctx,
		`SELECT return_url, hvault_user_id, status, expires_at FROM external_pay_sessions WHERE token = ?`,
		token,
	).Scan(&returnURL, &boundUserID, &status, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("lookup external pay session: %w", err)
	}
	if boundUserID != hvaultUserID || status != "pending" {
		return "", nil
	}
	exp, _ := time.Parse(time.RFC3339Nano, expStr)
	if now.UTC().After(exp) {
		return "", nil
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE external_pay_sessions SET status = 'completed' WHERE token = ?`,
		token,
	); err != nil {
		return "", fmt.Errorf("complete external pay session: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit tx: %w", err)
	}
	return strings.TrimSpace(returnURL), nil
}

func (s *SQLiteStore) EnqueuePartnerSyncEvent(ctx context.Context, evt PartnerSyncEvent, now time.Time) (PartnerSyncEvent, bool, error) {
	nowUTC := now.UTC()
	ts := nowUTC.Format(time.RFC3339Nano)
	evt.Partner = strings.ToLower(strings.TrimSpace(evt.Partner))
	evt.EventID = strings.TrimSpace(evt.EventID)
	evt.Status = SyncStatusPending
	evt.NextRetryAt = nowUTC
	evt.CreatedAt = nowUTC
	evt.UpdatedAt = nowUTC

	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO partner_sync_events
		 (event_id, partner, hvault_user_id, external_user_id, action, plan_key, days, polar_order_id, status, attempts, last_error, next_retry_at, delivered_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?, '', ?, ?)`,
		evt.EventID, evt.Partner, evt.HvaultUserID, evt.ExternalUserID, evt.Action,
		evt.PlanKey, evt.Days, evt.PolarOrderID, evt.Status, ts, ts, ts,
	)
	if err != nil {
		return PartnerSyncEvent{}, false, fmt.Errorf("enqueue partner sync event: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return evt, false, nil
	}
	evt.ID, _ = res.LastInsertId()
	return evt, true, nil
}

func (s *SQLiteStore) ListDuePartnerSyncEvents(ctx context.Context, now time.Time, limit int) ([]PartnerSyncEvent, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, event_id, partner, hvault_user_id, external_user_id, action, plan_key, days, polar_order_id, status, attempts, last_error, next_retry_at, delivered_at, created_at, updated_at
		 FROM partner_sync_events
		 WHERE status = ? AND next_retry_at <= ?
		 ORDER BY next_retry_at ASC, id ASC
		 LIMIT ?`,
		SyncStatusPending, nowStr, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("list due partner sync events: %w", err)
	}
	defer rows.Close()
	return scanPartnerSyncEvents(rows)
}

func (s *SQLiteStore) MarkPartnerSyncDelivered(ctx context.Context, eventID string, now time.Time) error {
	ts := now.UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`UPDATE partner_sync_events
		 SET status = ?, attempts = attempts + 1, last_error = '', delivered_at = ?, updated_at = ?
		 WHERE event_id = ?`,
		SyncStatusDelivered, ts, ts, strings.TrimSpace(eventID),
	)
	if err != nil {
		return fmt.Errorf("mark partner sync delivered: %w", err)
	}
	return nil
}

func (s *SQLiteStore) MarkPartnerSyncRetry(ctx context.Context, eventID, lastErr string, nextRetryAt time.Time, failed bool, now time.Time) error {
	ts := now.UTC().Format(time.RFC3339Nano)
	nextStr := nextRetryAt.UTC().Format(time.RFC3339Nano)
	status := SyncStatusPending
	if failed {
		status = SyncStatusFailed
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE partner_sync_events
		 SET status = ?, attempts = attempts + 1, last_error = ?, next_retry_at = ?, updated_at = ?
		 WHERE event_id = ?`,
		status, lastErr, nextStr, ts, strings.TrimSpace(eventID),
	)
	if err != nil {
		return fmt.Errorf("mark partner sync retry: %w", err)
	}
	return nil
}

func (s *SQLiteStore) ListPartnerSyncEvents(ctx context.Context, status string, limit int) ([]PartnerSyncEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	status = strings.ToLower(strings.TrimSpace(status))
	var (
		rows *sql.Rows
		err  error
	)
	if status != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, event_id, partner, hvault_user_id, external_user_id, action, plan_key, days, polar_order_id, status, attempts, last_error, next_retry_at, delivered_at, created_at, updated_at
			 FROM partner_sync_events WHERE status = ? ORDER BY id DESC LIMIT ?`,
			status, limit,
		)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, event_id, partner, hvault_user_id, external_user_id, action, plan_key, days, polar_order_id, status, attempts, last_error, next_retry_at, delivered_at, created_at, updated_at
			 FROM partner_sync_events ORDER BY id DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("list partner sync events: %w", err)
	}
	defer rows.Close()
	return scanPartnerSyncEvents(rows)
}

func (s *SQLiteStore) ResetPartnerSyncEventForRetry(ctx context.Context, eventID string, now time.Time) (PartnerSyncEvent, error) {
	eventID = strings.TrimSpace(eventID)
	ts := now.UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE partner_sync_events
		 SET status = ?, next_retry_at = ?, updated_at = ?
		 WHERE event_id = ?`,
		SyncStatusPending, ts, ts, eventID,
	)
	if err != nil {
		return PartnerSyncEvent{}, fmt.Errorf("reset partner sync event: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return PartnerSyncEvent{}, ErrSyncEventNotFound
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, event_id, partner, hvault_user_id, external_user_id, action, plan_key, days, polar_order_id, status, attempts, last_error, next_retry_at, delivered_at, created_at, updated_at
		 FROM partner_sync_events WHERE event_id = ?`,
		eventID,
	)
	if err != nil {
		return PartnerSyncEvent{}, fmt.Errorf("reload partner sync event: %w", err)
	}
	defer rows.Close()
	evts, err := scanPartnerSyncEvents(rows)
	if err != nil || len(evts) == 0 {
		return PartnerSyncEvent{}, ErrSyncEventNotFound
	}
	return evts[0], nil
}

func scanPartnerSyncEvents(rows *sql.Rows) ([]PartnerSyncEvent, error) {
	var out []PartnerSyncEvent
	for rows.Next() {
		var e PartnerSyncEvent
		var nextStr, deliveredStr, createdStr, updatedStr string
		if err := rows.Scan(&e.ID, &e.EventID, &e.Partner, &e.HvaultUserID, &e.ExternalUserID,
			&e.Action, &e.PlanKey, &e.Days, &e.PolarOrderID, &e.Status, &e.Attempts, &e.LastError,
			&nextStr, &deliveredStr, &createdStr, &updatedStr); err != nil {
			return nil, fmt.Errorf("scan partner sync event: %w", err)
		}
		e.NextRetryAt, _ = time.Parse(time.RFC3339Nano, nextStr)
		e.DeliveredAt = parseOptionalTime(deliveredStr)
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertPartnerVisitorIPs upserts a batch of tracked partner visitor IPs.
// It never downgrades an active premium IP row to normal or shortens its expires_at.
func (s *SQLiteStore) UpsertPartnerVisitorIPs(ctx context.Context, entries []PartnerVisitorIP, now time.Time) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	nowUTC := now.UTC()
	ts := nowUTC.Format(time.RFC3339Nano)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin visitor ip upsert tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	upserted := 0
	for _, entry := range entries {
		ip := strings.TrimSpace(entry.IP)
		if ip == "" {
			continue
		}
		partner := strings.ToLower(strings.TrimSpace(entry.Partner))
		if partner == "" {
			partner = DefaultPartnerGoServer
		}
		tier := strings.ToLower(strings.TrimSpace(entry.Tier))
		if tier != VisitorTierPremium {
			tier = VisitorTierNormal
		}
		extUserID := strings.TrimSpace(entry.ExternalUserID)
		expUTC := entry.ExpiresAt.UTC()
		if !expUTC.After(nowUTC) {
			continue
		}
		var premUntil *time.Time
		if entry.PremiumUntil != nil && !entry.PremiumUntil.IsZero() {
			t := entry.PremiumUntil.UTC()
			premUntil = &t
		}

		// Merge with any existing active row so normal sightings never downgrade active premium rows.
		var cur PartnerVisitorIP
		var curPremStr, curExpStr, curUpdStr string
		err := tx.QueryRowContext(ctx,
			`SELECT ip, partner, tier, external_user_id, premium_until, expires_at, updated_at
			 FROM partner_visitor_ips WHERE ip = ?`,
			ip,
		).Scan(&cur.IP, &cur.Partner, &cur.Tier, &cur.ExternalUserID, &curPremStr, &curExpStr, &curUpdStr)
		if err == nil {
			cur.PremiumUntil = parseOptionalTime(curPremStr)
			cur.ExpiresAt, _ = time.Parse(time.RFC3339Nano, curExpStr)
			if cur.ExpiresAt.After(nowUTC) {
				curActivePremium := cur.Tier == VisitorTierPremium && (cur.PremiumUntil == nil || nowUTC.Before(cur.PremiumUntil.UTC()))
				if curActivePremium && tier != VisitorTierPremium {
					tier = VisitorTierPremium
					premUntil = cur.PremiumUntil
					if cur.ExternalUserID != "" {
						extUserID = cur.ExternalUserID
					}
					if cur.Partner != "" {
						partner = cur.Partner
					}
				} else {
					if extUserID == "" && cur.ExternalUserID != "" {
						extUserID = cur.ExternalUserID
					}
					if tier == VisitorTierPremium && cur.PremiumUntil != nil {
						if premUntil == nil || cur.PremiumUntil.After(*premUntil) {
							t := cur.PremiumUntil.UTC()
							premUntil = &t
						}
					}
				}
				if cur.ExpiresAt.After(expUTC) {
					expUTC = cur.ExpiresAt.UTC()
				}
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return upserted, fmt.Errorf("lookup visitor ip %s: %w", ip, err)
		}

		premStr := ""
		if premUntil != nil {
			premStr = premUntil.UTC().Format(time.RFC3339Nano)
		}
		expStr := expUTC.Format(time.RFC3339Nano)

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO partner_visitor_ips (ip, partner, tier, external_user_id, premium_until, expires_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(ip) DO UPDATE SET
			   partner = excluded.partner,
			   tier = excluded.tier,
			   external_user_id = excluded.external_user_id,
			   premium_until = excluded.premium_until,
			   expires_at = excluded.expires_at,
			   updated_at = excluded.updated_at`,
			ip, partner, tier, extUserID, premStr, expStr, ts,
		); err != nil {
			return upserted, fmt.Errorf("upsert visitor ip %s: %w", ip, err)
		}
		upserted++
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit visitor ip upsert: %w", err)
	}
	return upserted, nil
}

// GetPartnerVisitorIP returns an active (non-expired) tracked visitor record for ip.
func (s *SQLiteStore) GetPartnerVisitorIP(ctx context.Context, ip string, now time.Time) (PartnerVisitorIP, bool, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return PartnerVisitorIP{}, false, nil
	}
	var v PartnerVisitorIP
	var premStr, expStr, updStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT ip, partner, tier, external_user_id, premium_until, expires_at, updated_at
		 FROM partner_visitor_ips WHERE ip = ?`,
		ip,
	).Scan(&v.IP, &v.Partner, &v.Tier, &v.ExternalUserID, &premStr, &expStr, &updStr)
	if errors.Is(err, sql.ErrNoRows) {
		return PartnerVisitorIP{}, false, nil
	}
	if err != nil {
		return PartnerVisitorIP{}, false, fmt.Errorf("get partner visitor ip: %w", err)
	}
	v.PremiumUntil = parseOptionalTime(premStr)
	v.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	v.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updStr)
	if !v.ExpiresAt.After(now.UTC()) {
		return PartnerVisitorIP{}, false, nil
	}
	return v, true, nil
}

// ListPartnerVisitorIPsByUser returns tracked IPs associated with (partner, externalUserID),
// ordered by most recently updated first.
func (s *SQLiteStore) ListPartnerVisitorIPsByUser(ctx context.Context, partner, externalUserID string, now time.Time, includeExpired bool) ([]PartnerVisitorIP, error) {
	partner = strings.ToLower(strings.TrimSpace(partner))
	if partner == "" {
		partner = DefaultPartnerGoServer
	}
	externalUserID = strings.TrimSpace(externalUserID)
	if externalUserID == "" {
		return []PartnerVisitorIP{}, nil
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT ip, partner, tier, external_user_id, premium_until, expires_at, updated_at
		 FROM partner_visitor_ips
		 WHERE partner = ? AND external_user_id = ?
		 ORDER BY updated_at DESC`,
		partner, externalUserID,
	)
	if err != nil {
		return nil, fmt.Errorf("list partner visitor ips by user: %w", err)
	}
	defer rows.Close()

	nowUTC := now.UTC()
	out := make([]PartnerVisitorIP, 0)
	for rows.Next() {
		var v PartnerVisitorIP
		var premStr, expStr, updStr string
		if err := rows.Scan(&v.IP, &v.Partner, &v.Tier, &v.ExternalUserID, &premStr, &expStr, &updStr); err != nil {
			return nil, fmt.Errorf("scan partner visitor ip: %w", err)
		}
		v.PremiumUntil = parseOptionalTime(premStr)
		v.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
		v.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updStr)
		if !includeExpired && !v.ExpiresAt.After(nowUTC) {
			continue
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// UpgradePartnerVisitorIPsToPremium upgrades all existing tracked IPs for (partner, externalUserID)
// to premium tier and extends their expires_at and premium_until.
func (s *SQLiteStore) UpgradePartnerVisitorIPsToPremium(ctx context.Context, partner, externalUserID string, premiumUntil, expiresAt, now time.Time) error {
	partner = strings.ToLower(strings.TrimSpace(partner))
	if partner == "" {
		partner = DefaultPartnerGoServer
	}
	externalUserID = strings.TrimSpace(externalUserID)
	if externalUserID == "" {
		return nil
	}
	premStr := ""
	if !premiumUntil.IsZero() {
		premStr = premiumUntil.UTC().Format(time.RFC3339Nano)
	}
	expStr := expiresAt.UTC().Format(time.RFC3339Nano)
	ts := now.UTC().Format(time.RFC3339Nano)

	_, err := s.db.ExecContext(ctx,
		`UPDATE partner_visitor_ips
		 SET tier = ?,
		     premium_until = CASE WHEN ? != '' AND (premium_until = '' OR ? > premium_until) THEN ? ELSE premium_until END,
		     expires_at = CASE WHEN ? > expires_at THEN ? ELSE expires_at END,
		     updated_at = ?
		 WHERE partner = ? AND external_user_id = ?`,
		VisitorTierPremium, premStr, premStr, premStr, expStr, expStr, ts, partner, externalUserID,
	)
	if err != nil {
		return fmt.Errorf("upgrade partner visitor ips: %w", err)
	}
	return nil
}

// PurgeExpiredPartnerVisitorIPs deletes rows whose expires_at is at or before now.
func (s *SQLiteStore) PurgeExpiredPartnerVisitorIPs(ctx context.Context, now time.Time) (int64, error) {
	cutoff := now.UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM partner_visitor_ips WHERE expires_at <= ?`,
		cutoff,
	)
	if err != nil {
		return 0, fmt.Errorf("purge expired partner visitor ips: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
