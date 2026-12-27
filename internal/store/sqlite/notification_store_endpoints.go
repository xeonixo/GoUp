package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"goup/internal/notify/route"
)

type WebhookEndpoint struct {
	ID               int64
	Name             string
	Enabled          bool
	URL              string
	TimeoutSeconds   int
	SecretConfigured bool
	Route            route.Route
	ConfigJSON       string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

type webhookEndpointConfig struct {
	URL            string       `json:"url"`
	TimeoutSeconds int          `json:"timeout_seconds"`
	Route          *route.Route `json:"route,omitempty"`
}

func (s *Store) EnsureSystemNotificationEndpoint(ctx context.Context, kind, name, configJSON string, enabled bool) (int64, error) {
	kind = strings.TrimSpace(kind)
	name = strings.TrimSpace(name)
	if kind == "" || name == "" {
		return 0, fmt.Errorf("notification endpoint kind and name are required")
	}
	if configJSON == "" {
		configJSON = "{}"
	}

	now := time.Now().UTC()

	var (
		id            int64
		currentEnable int
	)
	err := s.db.QueryRowContext(ctx, `
SELECT id, enabled
FROM notification_endpoints
WHERE kind = ? AND name = ?
LIMIT 1
`, kind, name).Scan(&id, &currentEnable)
	if err != nil {
		if err != sql.ErrNoRows {
			return 0, fmt.Errorf("lookup notification endpoint: %w", err)
		}

		result, insertErr := s.db.ExecContext(ctx, `
INSERT INTO notification_endpoints (kind, name, enabled, config_json, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?)
`, kind, name, boolToInt(enabled), configJSON, now, now)
		if insertErr != nil {
			return 0, fmt.Errorf("create notification endpoint: %w", insertErr)
		}
		id, insertErr = result.LastInsertId()
		if insertErr != nil {
			return 0, fmt.Errorf("read notification endpoint id: %w", insertErr)
		}
		return id, nil
	}

	// Callers ensure these endpoints on every notifier build (e.g. each remote
	// node report). Preserve config_json so route settings survive ensure calls
	// that pass a placeholder "{}".
	if currentEnable == boolToInt(enabled) {
		return id, nil
	}

	_, err = s.db.ExecContext(ctx, `
UPDATE notification_endpoints
SET enabled = ?, updated_at = ?
WHERE id = ?
`, boolToInt(enabled), now, id)
	if err != nil {
		return 0, fmt.Errorf("update notification endpoint: %w", err)
	}

	return id, nil
}

// GetNotificationEndpointConfigJSON returns config_json for the first endpoint of kind.
// Missing endpoints yield "{}".
func (s *Store) GetNotificationEndpointConfigJSON(ctx context.Context, kind string) (string, error) {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return "", fmt.Errorf("notification endpoint kind is required")
	}
	var configJSON string
	err := s.db.QueryRowContext(ctx, `
SELECT config_json
FROM notification_endpoints
WHERE kind = ?
ORDER BY id ASC
LIMIT 1
`, kind).Scan(&configJSON)
	if err != nil {
		if err == sql.ErrNoRows {
			return "{}", nil
		}
		if isMalformedSQLiteError(err) {
			return "{}", nil
		}
		return "", fmt.Errorf("load notification endpoint config: %w", err)
	}
	configJSON = strings.TrimSpace(configJSON)
	if configJSON == "" {
		return "{}", nil
	}
	return configJSON, nil
}

func (s *Store) ListWebhookEndpoints(ctx context.Context) ([]WebhookEndpoint, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, name, enabled, config_json, created_at, updated_at
FROM notification_endpoints
WHERE kind = 'webhook'
ORDER BY name COLLATE NOCASE ASC, id ASC
`)
	if err != nil {
		if isMalformedSQLiteError(err) {
			return []WebhookEndpoint{}, nil
		}
		return nil, fmt.Errorf("list webhook endpoints: %w", err)
	}
	defer rows.Close()

	items := make([]WebhookEndpoint, 0)
	for rows.Next() {
		var (
			item       WebhookEndpoint
			enabled    int
			configJSON string
			cfg        webhookEndpointConfig
		)
		if err := rows.Scan(&item.ID, &item.Name, &enabled, &configJSON, &item.CreatedAt, &item.UpdatedAt); err != nil {
			if isMalformedSQLiteError(err) {
				return []WebhookEndpoint{}, nil
			}
			return nil, fmt.Errorf("scan webhook endpoint: %w", err)
		}
		item.ConfigJSON = strings.TrimSpace(configJSON)
		if err := json.Unmarshal([]byte(item.ConfigJSON), &cfg); err != nil {
			cfg = webhookEndpointConfig{}
		}
		item.Enabled = enabled == 1
		item.URL = strings.TrimSpace(cfg.URL)
		item.TimeoutSeconds = cfg.TimeoutSeconds
		if item.TimeoutSeconds <= 0 {
			item.TimeoutSeconds = 10
		}
		if parsed, err := route.Parse([]byte(item.ConfigJSON)); err == nil {
			item.Route = parsed
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		if isMalformedSQLiteError(err) {
			return []WebhookEndpoint{}, nil
		}
		return nil, fmt.Errorf("iterate webhook endpoints: %w", err)
	}
	return items, nil
}

func (s *Store) UpsertWebhookEndpoint(ctx context.Context, endpoint WebhookEndpoint) (int64, error) {
	endpoint.Name = strings.TrimSpace(endpoint.Name)
	endpoint.URL = strings.TrimSpace(endpoint.URL)
	if endpoint.Name == "" {
		return 0, fmt.Errorf("webhook endpoint name is required")
	}
	if endpoint.URL == "" {
		return 0, fmt.Errorf("webhook endpoint url is required")
	}
	if endpoint.TimeoutSeconds <= 0 {
		endpoint.TimeoutSeconds = 10
	}
	cfg := webhookEndpointConfig{
		URL:            endpoint.URL,
		TimeoutSeconds: endpoint.TimeoutSeconds,
	}
	routeCopy := endpoint.Route
	if routeCopy.MatchNone || len(routeCopy.Groups) > 0 || len(routeCopy.MonitorIDs) > 0 || len(routeCopy.Severities) > 0 || routeCopy.QuietHours != nil {
		cfg.Route = &routeCopy
	}
	configJSONBytes, err := json.Marshal(cfg)
	if err != nil {
		return 0, fmt.Errorf("marshal webhook endpoint config: %w", err)
	}

	now := time.Now().UTC()
	if endpoint.ID > 0 {
		result, err := s.db.ExecContext(ctx, `
UPDATE notification_endpoints
SET name = ?, enabled = ?, config_json = ?, updated_at = ?
WHERE id = ? AND kind = 'webhook'
`, endpoint.Name, boolToInt(endpoint.Enabled), string(configJSONBytes), now, endpoint.ID)
		if err != nil {
			return 0, fmt.Errorf("update webhook endpoint: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("update webhook endpoint rows affected: %w", err)
		}
		if affected == 0 {
			return 0, sql.ErrNoRows
		}
		return endpoint.ID, nil
	}

	result, err := s.db.ExecContext(ctx, `
INSERT INTO notification_endpoints (kind, name, enabled, config_json, created_at, updated_at)
VALUES ('webhook', ?, ?, ?, ?, ?)
`, endpoint.Name, boolToInt(endpoint.Enabled), string(configJSONBytes), now, now)
	if err != nil {
		return 0, fmt.Errorf("create webhook endpoint: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read webhook endpoint id: %w", err)
	}
	return id, nil
}

func (s *Store) DeleteWebhookEndpoint(ctx context.Context, endpointID int64) error {
	if endpointID <= 0 {
		return fmt.Errorf("endpoint id is required")
	}
	result, err := s.db.ExecContext(ctx, `
DELETE FROM notification_endpoints
WHERE id = ? AND kind = 'webhook'
`, endpointID)
	if err != nil {
		return fmt.Errorf("delete webhook endpoint: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete webhook endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// replaceRouteGroup renames a group in the routes of all endpoints, or removes it when newName is
// empty. Other keys of the config stay as they are.
func replaceRouteGroup(ctx context.Context, tx *sql.Tx, oldName, newName string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, config_json FROM notification_endpoints`)
	if err != nil {
		return fmt.Errorf("list notification routes: %w", err)
	}
	defer rows.Close()
	changed := map[int64]string{}
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return fmt.Errorf("scan notification route: %w", err)
		}
		if updated, ok := configWithRouteGroup(raw, oldName, newName); ok {
			changed[id] = updated
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate notification routes: %w", err)
	}
	rows.Close()
	for id, raw := range changed {
		if _, err := tx.ExecContext(ctx, `UPDATE notification_endpoints SET config_json = ?, updated_at = ? WHERE id = ?`, raw, time.Now().UTC(), id); err != nil {
			return fmt.Errorf("update notification route: %w", err)
		}
	}
	return nil
}

func configWithRouteGroup(raw, oldName, newName string) (string, bool) {
	var config, rt map[string]json.RawMessage
	var groups []string
	if json.Unmarshal([]byte(raw), &config) != nil || json.Unmarshal(config["route"], &rt) != nil || json.Unmarshal(rt["groups"], &groups) != nil {
		return "", false
	}
	kept := make([]string, 0, len(groups))
	found := false
	for _, group := range groups {
		if strings.TrimSpace(group) == oldName {
			found = true
			group = newName
		}
		if group != "" {
			kept = append(kept, group)
		}
	}
	if !found {
		return "", false
	}
	rt["groups"], _ = json.Marshal(kept)
	if len(kept) == 0 {
		delete(rt, "groups")
		var ids []int64
		if _ = json.Unmarshal(rt["monitor_ids"], &ids); len(ids) == 0 {
			// No filter at all would mean "all monitors".
			rt["match_none"] = json.RawMessage("true")
		}
	}
	config["route"], _ = json.Marshal(rt)
	out, err := json.Marshal(config)
	return string(out), err == nil
}
