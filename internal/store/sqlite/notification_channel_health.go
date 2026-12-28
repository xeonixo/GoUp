package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

const channelFaultsSetting = "notification_channel_faults"

// ChannelDelivery sums up what happened on an enabled channel since its last success.
type ChannelDelivery struct {
	EndpointID int64
	Kind       string
	Name       string
	// Failures counts undelivered notifications old enough to count toward channel health.
	Failures       int
	FirstFailureID int64
	Since          time.Time
	Error          string
	// LastOKID is the last event before which the channel is known to have worked.
	LastOKID int64
}

// ChannelFault is a channel that GoUp considers broken, with the state of its warning.
type ChannelFault struct {
	EndpointID     int64     `json:"endpoint_id"`
	Kind           string    `json:"kind"`
	Name           string    `json:"name"`
	Failures       int       `json:"failures"`
	FirstFailureID int64     `json:"first_failure_id"`
	Since          time.Time `json:"since"`
	Error          string    `json:"error"`
	// Announced is set once a warning got through; only then a recovery is announced.
	Announced   bool      `json:"announced"`
	NextWarning time.Time `json:"next_warning"`
}

// ListChannelDeliveries returns every enabled channel. Recent failures are left out during the
// retry grace; older ones still count while a current alert remains pending. Status page
// subscriptions are left out as well: one bad subscriber address says nothing about the channel.
func (s *Store) ListChannelDeliveries(ctx context.Context, retriesDoneBefore time.Time) ([]ChannelDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `
WITH ok AS (
    SELECT ne.id AS endpoint_id, MAX(
        COALESCE((SELECT CAST(value AS INTEGER) FROM app_settings WHERE key = 'notification_channel_ok:' || ne.id), 0),
        COALESCE(d.id, 0)) AS id
    FROM notification_endpoints ne
    LEFT JOIN (SELECT endpoint_id, MAX(id) AS id FROM notification_events WHERE delivered_at IS NOT NULL GROUP BY endpoint_id) d ON d.endpoint_id = ne.id
), failed AS (
    SELECT e.endpoint_id, COUNT(*) AS n, MIN(e.id) AS first_id, MAX(e.id) AS last_id
    FROM notification_events e JOIN ok ON ok.endpoint_id = e.endpoint_id
    WHERE e.delivered_at IS NULL AND e.suppressed = 0 AND e.id > ok.id AND e.created_at <= ?
    GROUP BY e.endpoint_id
)
SELECT ne.id, ne.kind, ne.name, ok.id, COALESCE(f.n, 0), COALESCE(f.first_id, 0), a.created_at, COALESCE(b.error_message, '')
FROM notification_endpoints ne
JOIN ok ON ok.endpoint_id = ne.id
LEFT JOIN failed f ON f.endpoint_id = ne.id
LEFT JOIN notification_events a ON a.id = f.first_id
LEFT JOIN notification_events b ON b.id = f.last_id
WHERE ne.enabled = 1 AND ne.kind <> 'status_page_email'
ORDER BY ne.id`, retriesDoneBefore.UTC())
	if err != nil {
		return nil, fmt.Errorf("list channel deliveries: %w", err)
	}
	defer rows.Close()
	var items []ChannelDelivery
	for rows.Next() {
		var item ChannelDelivery
		var since sql.NullTime
		if err := rows.Scan(&item.EndpointID, &item.Kind, &item.Name, &item.LastOKID, &item.Failures, &item.FirstFailureID, &since, &item.Error); err != nil {
			return nil, fmt.Errorf("scan channel delivery: %w", err)
		}
		item.Since = since.Time
		items = append(items, item)
	}
	return items, rows.Err()
}

// MarkNotificationChannelWorking forgets earlier failures after a successful test message.
// endpointID 0 means every channel of that kind.
func (s *Store) MarkNotificationChannelWorking(ctx context.Context, kind string, endpointID int64) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO app_settings (key, value, updated_at)
SELECT 'notification_channel_ok:' || ne.id, (SELECT COALESCE(MAX(id), 0) FROM notification_events), ?
FROM notification_endpoints ne WHERE ne.kind = ? AND (? = 0 OR ne.id = ?)
ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, time.Now().UTC(), kind, endpointID, endpointID)
	if err != nil {
		return fmt.Errorf("mark notification channel working: %w", err)
	}
	return nil
}

// ChannelFaults returns the channels currently considered broken.
func (s *Store) ChannelFaults(ctx context.Context) ([]ChannelFault, error) {
	raw, err := s.getSetting(ctx, channelFaultsSetting)
	if err != nil || raw == "" {
		return nil, err
	}
	var faults []ChannelFault
	if err := json.Unmarshal([]byte(raw), &faults); err != nil {
		return nil, fmt.Errorf("decode channel faults: %w", err)
	}
	return faults, nil
}

// SaveChannelFaults replaces the channels considered broken.
func (s *Store) SaveChannelFaults(ctx context.Context, faults []ChannelFault) error {
	raw, err := json.Marshal(faults)
	if err != nil {
		return err
	}
	return s.setSetting(ctx, channelFaultsSetting, string(raw))
}
