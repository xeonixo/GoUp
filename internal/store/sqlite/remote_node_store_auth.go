package sqlite

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *ControlPlaneStore) AuthenticateRemoteNodeBootstrap(ctx context.Context, nodeID, bootstrapKey string) (RemoteNode, error) {
	nodeID = strings.TrimSpace(nodeID)
	bootstrapKey = strings.TrimSpace(bootstrapKey)
	if nodeID == "" || bootstrapKey == "" {
		return RemoteNode{}, errors.New("node id and bootstrap key are required")
	}

	var (
		item                    RemoteNode
		enabledRaw              int
		lastSeenAt              sql.NullTime
		lastAcceptedAt          sql.NullTime
		accessTokenExpiresAt    sql.NullTime
		agentVersionSeenAt       sql.NullTime
		bootstrapKeyCiphertext  string
		bootstrapKeyFingerprint string
	)
	err := s.db.QueryRowContext(ctx, `
SELECT id, tenant_id, node_id, name, enabled, heartbeat_timeout_seconds, last_seen_at, last_accepted_at, access_token_expires_at, created_at, updated_at, agent_version, agent_version_seen_at, bootstrap_key_ciphertext, bootstrap_key_fingerprint
FROM remote_nodes
WHERE node_id = ?
`, nodeID).Scan(
		&item.ID,
		&item.TenantID,
		&item.NodeID,
		&item.Name,
		&enabledRaw,
		&item.HeartbeatTimeoutSeconds,
		&lastSeenAt,
		&lastAcceptedAt,
		&accessTokenExpiresAt,
		&item.CreatedAt,
		&item.UpdatedAt,
		&item.AgentVersion,
		&agentVersionSeenAt,
		&bootstrapKeyCiphertext,
		&bootstrapKeyFingerprint,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return RemoteNode{}, sql.ErrNoRows
		}
		return RemoteNode{}, fmt.Errorf("load remote node for bootstrap: %w", err)
	}
	item.Enabled = enabledRaw == 1
	if !item.Enabled {
		return RemoteNode{}, sql.ErrNoRows
	}
	if lastSeenAt.Valid {
		value := lastSeenAt.Time.UTC()
		item.LastSeenAt = &value
	}
	if lastAcceptedAt.Valid {
		value := lastAcceptedAt.Time.UTC()
		item.LastAcceptedAt = &value
	}
	if agentVersionSeenAt.Valid {
		value := agentVersionSeenAt.Time.UTC()
		item.AgentVersionSeenAt = &value
	}
	if accessTokenExpiresAt.Valid {
		value := accessTokenExpiresAt.Time.UTC()
		item.AccessTokenExpiresAt = &value
	}

	providedFingerprint := remoteNodeTokenFingerprint(bootstrapKey)
	storedFingerprint := strings.TrimSpace(bootstrapKeyFingerprint)
	if storedFingerprint != "" {
		if subtle.ConstantTimeCompare([]byte(providedFingerprint), []byte(storedFingerprint)) != 1 {
			return RemoteNode{}, sql.ErrNoRows
		}
		return item, nil
	}

	// Legacy rows: authenticate by decrypting ciphertext until fingerprints are backfilled.
	plainBootstrap, err := s.decryptSecret(bootstrapKeyCiphertext)
	if err != nil {
		return RemoteNode{}, fmt.Errorf("decrypt bootstrap key: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(bootstrapKey), []byte(plainBootstrap)) != 1 {
		return RemoteNode{}, sql.ErrNoRows
	}
	return item, nil
}

const remoteNodePreviousTokenGrace = 90 * time.Second

func (s *ControlPlaneStore) IssueRemoteNodeAccessToken(ctx context.Context, nodeInternalID int64, ttl time.Duration) (string, time.Time, error) {
	if nodeInternalID <= 0 {
		return "", time.Time{}, errors.New("node id is required")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	token, err := generateTokenValue(remoteNodeAccessTokenRandomBytes)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("generate access token: %w", err)
	}
	fingerprint := remoteNodeTokenFingerprint(token)
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	previousGraceUntil := now.Add(remoteNodePreviousTokenGrace)

	// Single atomic statement: the previous-token slot is derived from the row
	// state at update time, so two concurrent polls can never both chain onto the
	// same stale current token and silently invalidate one of the issued tokens.
	result, err := s.db.ExecContext(ctx, `
UPDATE remote_nodes
SET access_token_ciphertext = '',
	access_token_fingerprint = ?,
	access_token_expires_at = ?,
	previous_access_token_ciphertext = '',
	previous_access_token_fingerprint = CASE WHEN TRIM(access_token_fingerprint) = '' THEN '' ELSE access_token_fingerprint END,
	previous_access_token_expires_at = CASE
		WHEN TRIM(access_token_fingerprint) = '' THEN NULL
		WHEN access_token_expires_at IS NULL THEN ?
		ELSE MIN(access_token_expires_at, ?)
	END,
	updated_at = ?
WHERE id = ?
`, fingerprint, expiresAt, previousGraceUntil, previousGraceUntil, now, nodeInternalID)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store access token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store access token rows affected: %w", err)
	}
	if affected == 0 {
		return "", time.Time{}, sql.ErrNoRows
	}
	return token, expiresAt, nil
}

func (s *ControlPlaneStore) AuthenticateRemoteNodeAccessToken(ctx context.Context, token string) (RemoteNode, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return RemoteNode{}, sql.ErrNoRows
	}
	now := time.Now().UTC()
	fingerprint := remoteNodeTokenFingerprint(token)
	if node, err := s.authenticateRemoteNodeAccessTokenByFingerprint(ctx, token, fingerprint, false, now); err == nil {
		return node, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return RemoteNode{}, err
	}
	return s.authenticateRemoteNodeAccessTokenByFingerprint(ctx, token, fingerprint, true, now)
}

func (s *ControlPlaneStore) authenticateRemoteNodeAccessTokenByFingerprint(ctx context.Context, token, fingerprint string, previous bool, now time.Time) (RemoteNode, error) {
	query := `
SELECT id, tenant_id, node_id, name, enabled, heartbeat_timeout_seconds, last_seen_at, last_accepted_at, access_token_expires_at, created_at, updated_at, agent_version, agent_version_seen_at, access_token_ciphertext, access_token_fingerprint
FROM remote_nodes
WHERE access_token_fingerprint = ?
	AND enabled = 1
	AND TRIM(access_token_fingerprint) <> ''
	AND access_token_expires_at IS NOT NULL
	AND access_token_expires_at >= ?
`
	if previous {
		query = `
SELECT id, tenant_id, node_id, name, enabled, heartbeat_timeout_seconds, last_seen_at, last_accepted_at, access_token_expires_at, created_at, updated_at, agent_version, agent_version_seen_at, previous_access_token_ciphertext, previous_access_token_fingerprint
FROM remote_nodes
WHERE previous_access_token_fingerprint = ?
	AND enabled = 1
	AND TRIM(previous_access_token_fingerprint) <> ''
	AND previous_access_token_expires_at IS NOT NULL
	AND previous_access_token_expires_at >= ?
`
	}
	rows, err := s.db.QueryContext(ctx, query, fingerprint, now)
	if err != nil {
		return RemoteNode{}, fmt.Errorf("query remote node access candidates: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			item                 RemoteNode
			enabledRaw           int
			lastSeenAt           sql.NullTime
			lastAcceptedAt       sql.NullTime
			accessTokenExpiresAt sql.NullTime
			agentVersionSeenAt   sql.NullTime
			ciphertext           string
			storedFingerprint    string
		)
		if err := rows.Scan(
			&item.ID,
			&item.TenantID,
			&item.NodeID,
			&item.Name,
			&enabledRaw,
			&item.HeartbeatTimeoutSeconds,
			&lastSeenAt,
			&lastAcceptedAt,
			&accessTokenExpiresAt,
			&item.CreatedAt,
			&item.UpdatedAt,
			&item.AgentVersion,
			&agentVersionSeenAt,
			&ciphertext,
			&storedFingerprint,
		); err != nil {
			return RemoteNode{}, fmt.Errorf("scan remote node access candidate: %w", err)
		}
		item.Enabled = enabledRaw == 1
		if lastSeenAt.Valid {
			value := lastSeenAt.Time.UTC()
			item.LastSeenAt = &value
		}
		if lastAcceptedAt.Valid {
			value := lastAcceptedAt.Time.UTC()
			item.LastAcceptedAt = &value
		}
		if agentVersionSeenAt.Valid {
			value := agentVersionSeenAt.Time.UTC()
			item.AgentVersionSeenAt = &value
		}
		if accessTokenExpiresAt.Valid {
			value := accessTokenExpiresAt.Time.UTC()
			item.AccessTokenExpiresAt = &value
		}

		// Prefer hash-only auth. Decrypt only for legacy rows that still store ciphertext.
		if strings.TrimSpace(ciphertext) == "" {
			if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(strings.TrimSpace(storedFingerprint))) == 1 {
				return item, nil
			}
			continue
		}
		plainToken, err := s.decryptSecret(ciphertext)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(plainToken)) == 1 {
			return item, nil
		}
	}
	if err := rows.Err(); err != nil {
		return RemoteNode{}, fmt.Errorf("iterate remote node access candidates: %w", err)
	}
	return RemoteNode{}, sql.ErrNoRows
}

func remoteNodeTokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func (s *ControlPlaneStore) TouchRemoteNodeLastSeen(ctx context.Context, nodeInternalID int64, seenAt time.Time) error {
	if nodeInternalID <= 0 {
		return errors.New("node id is required")
	}
	if seenAt.IsZero() {
		seenAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE remote_nodes
SET last_seen_at = ?, updated_at = ?
WHERE id = ?
`, seenAt.UTC(), time.Now().UTC(), nodeInternalID)
	if err != nil {
		return fmt.Errorf("update remote node last_seen_at: %w", err)
	}
	return nil
}

// TouchRemoteNodeLastAccepted records when a node last delivered a report with at
// least one accepted result. last_seen_at only proves reachability; this column
// distinguishes reachable nodes whose results are all being rejected.
func (s *ControlPlaneStore) TouchRemoteNodeLastAccepted(ctx context.Context, nodeInternalID int64, acceptedAt time.Time) error {
	if nodeInternalID <= 0 {
		return errors.New("node id is required")
	}
	if acceptedAt.IsZero() {
		acceptedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE remote_nodes
SET last_accepted_at = ?, updated_at = ?
WHERE id = ?
`, acceptedAt.UTC(), time.Now().UTC(), nodeInternalID)
	if err != nil {
		return fmt.Errorf("update remote node last_accepted_at: %w", err)
	}
	return nil
}
