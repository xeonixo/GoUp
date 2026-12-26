-- Written by GoUp v0.8.0 through its own store API, exported with sqlite3 .dump.
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    oidc_subject TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'admin',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    last_login_at DATETIME
);
CREATE TABLE monitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
	group_name TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	executor_kind TEXT NOT NULL DEFAULT 'local',
	executor_ref TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_seconds INTEGER NOT NULL DEFAULT 10,
    enabled INTEGER NOT NULL DEFAULT 1,
    tls_mode TEXT NOT NULL DEFAULT 'none',
    expected_status_code INTEGER,
    expected_text TEXT,
    notify_on_recovery INTEGER NOT NULL DEFAULT 1,
    retry_count INTEGER NOT NULL DEFAULT 0,
    retry_interval_seconds INTEGER NOT NULL DEFAULT 0,
    muted_until DATETIME,
    cert_warning_days INTEGER NOT NULL DEFAULT 7,
    confirm_after INTEGER NOT NULL DEFAULT 1,
    mute_start_status TEXT NOT NULL DEFAULT '',
    remind_every_minutes INTEGER NOT NULL DEFAULT 0,
    last_alert_at DATETIME,
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
, last_result_id INTEGER, last_checked_at DATETIME, last_status TEXT NOT NULL DEFAULT '', last_latency_ms INTEGER NOT NULL DEFAULT 0, last_message TEXT NOT NULL DEFAULT '', last_http_status_code INTEGER, last_tls_valid INTEGER, last_tls_not_after DATETIME, last_tls_days_remaining INTEGER, heartbeat_token TEXT NOT NULL DEFAULT '', last_heartbeat_at DATETIME, last_heartbeat_ok INTEGER NOT NULL DEFAULT 1);
INSERT INTO monitors VALUES(1,'Website','Web',1,'local','','https','https://example.com',60,10,1,'tls',NULL,'',1,0,0,NULL,7,1,'',0,NULL,'{}','2026-12-26 21:45:39.910566 +0000 UTC','2026-12-26 21:45:39.910566 +0000 UTC',3,'2026-01-02 03:06:05 +0000 UTC','up',42,'fixture',NULL,NULL,NULL,NULL,'',NULL,1);
CREATE TABLE monitor_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL,
    checked_at DATETIME NOT NULL,
    status TEXT NOT NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    http_status_code INTEGER,
    tls_valid INTEGER,
    tls_not_after DATETIME,
    tls_days_remaining INTEGER,
    in_maintenance INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
INSERT INTO monitor_results VALUES(1,1,'2026-01-02 03:04:05 +0000 UTC','up',42,'fixture',NULL,NULL,NULL,NULL,0);
INSERT INTO monitor_results VALUES(2,1,'2026-01-02 03:05:05 +0000 UTC','down',42,'fixture',NULL,NULL,NULL,NULL,0);
INSERT INTO monitor_results VALUES(3,1,'2026-01-02 03:06:05 +0000 UTC','up',42,'fixture',NULL,NULL,NULL,NULL,0);
CREATE TABLE monitor_hourly_rollups (
	monitor_id INTEGER NOT NULL,
	hour_bucket DATETIME NOT NULL,
	total_checks INTEGER NOT NULL DEFAULT 0,
	up_checks INTEGER NOT NULL DEFAULT 0,
	down_checks INTEGER NOT NULL DEFAULT 0,
	degraded_checks INTEGER NOT NULL DEFAULT 0,
	unknown_checks INTEGER NOT NULL DEFAULT 0,
	maintenance_checks INTEGER NOT NULL DEFAULT 0,
	latency_sum_ms INTEGER NOT NULL DEFAULT 0,
	latency_min_ms INTEGER NOT NULL DEFAULT 0,
	latency_max_ms INTEGER NOT NULL DEFAULT 0,
	first_checked_at DATETIME NOT NULL,
	last_checked_at DATETIME NOT NULL,
	PRIMARY KEY (monitor_id, hour_bucket),
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
INSERT INTO monitor_hourly_rollups VALUES(1,'2026-01-02 03:00:00 +0000 UTC',3,2,1,0,0,0,84,42,42,'2026-01-02 03:04:05 +0000 UTC','2026-01-02 03:06:05 +0000 UTC');
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL,
    started_at DATETIME NOT NULL,
    resolved_at DATETIME,
    cause TEXT NOT NULL DEFAULT '',
    last_state TEXT NOT NULL DEFAULT 'down',
    FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE TABLE monitor_state_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	monitor_id INTEGER NOT NULL,
	checked_at DATETIME NOT NULL,
	from_status TEXT NOT NULL,
	to_status TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE TABLE notification_endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
CREATE TABLE notification_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id INTEGER NOT NULL,
    endpoint_id INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    delivered_at DATETIME,
    error_message TEXT NOT NULL DEFAULT '',
    suppressed INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE,
    FOREIGN KEY(endpoint_id) REFERENCES notification_endpoints(id) ON DELETE CASCADE
);
CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at DATETIME NOT NULL
);
INSERT INTO app_settings VALUES('monitor_last_result_backfill_v1_completed_at','2026-12-26T21:45:39.904365Z','2026-12-26 21:45:39.904366 +0000 UTC');
CREATE TABLE monitor_groups (
	name TEXT PRIMARY KEY,
	icon_slug TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
INSERT INTO monitor_groups VALUES('Web','',1,'2026-12-26 21:45:39.910566 +0000 UTC','2026-12-26 21:45:39.910566 +0000 UTC');
CREATE TABLE notification_retries (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    monitor_id       INTEGER NOT NULL,
    endpoint_id      INTEGER NOT NULL,
    event_type       TEXT NOT NULL,
    monitor_name     TEXT NOT NULL DEFAULT '',
    monitor_kind     TEXT NOT NULL DEFAULT '',
    monitor_target   TEXT NOT NULL DEFAULT '',
    monitor_group    TEXT NOT NULL DEFAULT '',
    previous_status  TEXT NOT NULL DEFAULT '',
    current_status   TEXT NOT NULL DEFAULT '',
    checked_at       DATETIME NOT NULL,
    result_detail    TEXT NOT NULL DEFAULT '',
    attempt_count    INTEGER NOT NULL DEFAULT 0,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    next_attempt_at  DATETIME NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending',
    error_message    TEXT NOT NULL DEFAULT '',
    created_at       DATETIME NOT NULL,
    updated_at       DATETIME NOT NULL, reminder INTEGER NOT NULL DEFAULT 0, outage_seconds INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(monitor_id)  REFERENCES monitors(id) ON DELETE CASCADE,
    FOREIGN KEY(endpoint_id) REFERENCES notification_endpoints(id) ON DELETE CASCADE
);
CREATE TABLE monitor_daily_rollups (
	monitor_id INTEGER NOT NULL,
	day_bucket DATETIME NOT NULL,
	total_checks INTEGER NOT NULL DEFAULT 0,
	up_checks INTEGER NOT NULL DEFAULT 0,
	down_checks INTEGER NOT NULL DEFAULT 0,
	degraded_checks INTEGER NOT NULL DEFAULT 0,
	unknown_checks INTEGER NOT NULL DEFAULT 0,
	maintenance_checks INTEGER NOT NULL DEFAULT 0,
	latency_sum_ms INTEGER NOT NULL DEFAULT 0,
	latency_min_ms INTEGER NOT NULL DEFAULT 0,
	latency_max_ms INTEGER NOT NULL DEFAULT 0,
	first_checked_at DATETIME NOT NULL,
	last_checked_at DATETIME NOT NULL,
	PRIMARY KEY (monitor_id, day_bucket),
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
INSERT INTO monitor_daily_rollups VALUES(1,'2026-01-02 00:00:00 +0000 UTC',3,2,1,0,0,0,84,42,42,'2026-01-02 03:04:05 +0000 UTC','2026-01-02 03:06:05 +0000 UTC');
CREATE TABLE status_page_settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	title TEXT NOT NULL DEFAULT '',
	description TEXT NOT NULL DEFAULT '',
	updated_at DATETIME NOT NULL
, logo_ref TEXT NOT NULL DEFAULT '', brand_color TEXT NOT NULL DEFAULT '', hide_goup_footer INTEGER NOT NULL DEFAULT 0, access_mode TEXT NOT NULL DEFAULT 'public', access_token_hash TEXT NOT NULL DEFAULT '', noindex INTEGER NOT NULL DEFAULT 0, announce_hours INTEGER NOT NULL DEFAULT 24, custom_css TEXT NOT NULL DEFAULT '', custom_domain TEXT NOT NULL DEFAULT '');
CREATE TABLE status_page_monitors (
	monitor_id INTEGER PRIMARY KEY,
	display_name TEXT NOT NULL DEFAULT '',
	sort_order INTEGER NOT NULL DEFAULT 0,
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE TABLE status_page_subscriptions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	email TEXT NOT NULL,
	email_normalized TEXT NOT NULL UNIQUE,
	language TEXT NOT NULL DEFAULT 'en',
	confirm_token_hash TEXT NOT NULL DEFAULT '',
	unsubscribe_token_hash TEXT NOT NULL DEFAULT '',
	confirmed_at DATETIME,
	confirm_sent_at DATETIME,
	created_at DATETIME NOT NULL
);
CREATE TABLE status_page_subscription_monitors (
	subscription_id INTEGER NOT NULL,
	monitor_id INTEGER NOT NULL,
	PRIMARY KEY (subscription_id, monitor_id),
	FOREIGN KEY(subscription_id) REFERENCES status_page_subscriptions(id) ON DELETE CASCADE,
	FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
);
CREATE TABLE maintenance_windows (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	starts_at DATETIME NOT NULL,
	ends_at DATETIME NOT NULL,
	timezone TEXT NOT NULL DEFAULT 'UTC',
	recurrence TEXT NOT NULL DEFAULT 'none',
	scope TEXT NOT NULL DEFAULT 'all',
	created_by INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL
);
CREATE TABLE maintenance_window_targets (
	window_id INTEGER NOT NULL,
	target_type TEXT NOT NULL,
	monitor_id INTEGER NOT NULL DEFAULT 0,
	group_name TEXT NOT NULL DEFAULT '',
	FOREIGN KEY(window_id) REFERENCES maintenance_windows(id) ON DELETE CASCADE
);
PRAGMA writable_schema=ON;
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('monitors',1);
INSERT INTO sqlite_sequence VALUES('monitor_results',3);
CREATE INDEX idx_monitor_results_checked_at
ON monitor_results(checked_at);
CREATE INDEX idx_monitor_hourly_rollups_hour_bucket
ON monitor_hourly_rollups(hour_bucket DESC);
CREATE INDEX idx_monitor_state_events_checked_at
ON monitor_state_events(checked_at DESC, id DESC);
CREATE INDEX idx_monitor_results_latest
ON monitor_results(monitor_id, checked_at DESC, id DESC);
CREATE INDEX idx_notification_retries_due
ON notification_retries(status, next_attempt_at)
WHERE status = 'pending';
CREATE INDEX idx_notification_events_monitor_created ON notification_events(monitor_id, created_at);
CREATE INDEX idx_notification_events_created ON notification_events(created_at);
CREATE INDEX idx_incidents_monitor ON incidents(monitor_id);
CREATE INDEX idx_incidents_open ON incidents(monitor_id) WHERE resolved_at IS NULL;
CREATE INDEX idx_monitor_daily_rollups_day_bucket
ON monitor_daily_rollups(day_bucket DESC);
CREATE UNIQUE INDEX idx_monitors_heartbeat_token
ON monitors(heartbeat_token) WHERE heartbeat_token <> '';
CREATE INDEX idx_status_page_subs_confirm
	ON status_page_subscriptions(confirm_token_hash) WHERE confirm_token_hash <> '';
CREATE INDEX idx_status_page_subs_unsub
	ON status_page_subscriptions(unsubscribe_token_hash) WHERE unsubscribe_token_hash <> '';
CREATE INDEX idx_maintenance_window_targets_window
ON maintenance_window_targets(window_id);
PRAGMA writable_schema=OFF;
COMMIT;
