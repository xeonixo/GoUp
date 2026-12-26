-- Written by GoUp v0.8.0 through its own store API, exported with sqlite3 .dump.
PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE tenants (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	slug TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	db_path TEXT NOT NULL,
	active INTEGER NOT NULL DEFAULT 1,
	state_event_retention_days INTEGER NOT NULL DEFAULT 365,
	notification_event_retention_days INTEGER NOT NULL DEFAULT 365,
	raw_result_retention_days INTEGER NOT NULL DEFAULT 30,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
INSERT INTO tenants VALUES(1,'acme','Acme','/data/acme.db',1,365,365,30,'2026-12-26 21:45:39.899961 +0000 UTC','2026-12-26 21:45:39.899961 +0000 UTC');
CREATE TABLE users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	email TEXT NOT NULL DEFAULT '',
	display_name TEXT NOT NULL DEFAULT '',
	preferred_language TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	last_login_at DATETIME
);
INSERT INTO users VALUES(1,'alice@example.com','Alice','','2026-12-26 21:45:39.908973 +0000 UTC','2026-12-26 21:45:39.908973 +0000 UTC','2026-12-26 21:45:39.908973 +0000 UTC');
CREATE TABLE user_identities (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	provider_key TEXT NOT NULL,
	provider_subject TEXT NOT NULL,
	email TEXT NOT NULL DEFAULT '',
	tenant_id INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	UNIQUE(tenant_id, provider_key, provider_subject),
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
INSERT INTO user_identities VALUES(1,1,'oidc-primary','sub-1','alice@example.com',1,'2026-12-26 21:45:39.908973 +0000 UTC','2026-12-26 21:45:39.908973 +0000 UTC');
CREATE TABLE tenant_memberships (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	user_id INTEGER NOT NULL,
	role TEXT NOT NULL DEFAULT 'viewer',
	session_version INTEGER NOT NULL DEFAULT 1,
	blocked INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL, notifications_email_enabled INTEGER NOT NULL DEFAULT 1,
	UNIQUE(tenant_id, user_id),
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
INSERT INTO tenant_memberships VALUES(1,1,1,'admin',1,0,'2026-12-26 21:45:39.908973 +0000 UTC','2026-12-26 21:45:39.908973 +0000 UTC',1);
CREATE TABLE auth_providers (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	provider_key TEXT NOT NULL,
	kind TEXT NOT NULL,
	display_name TEXT NOT NULL,
	issuer_url TEXT NOT NULL DEFAULT '',
	client_id TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	default_role TEXT NOT NULL DEFAULT 'viewer',
	allowed_email_domains TEXT NOT NULL DEFAULT '',
	allowed_groups TEXT NOT NULL DEFAULT '',
	require_email_verified INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	UNIQUE(tenant_id, provider_key),
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE local_credentials (
	user_id INTEGER PRIMARY KEY,
	tenant_id INTEGER NOT NULL DEFAULT 0,
	login_name TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	UNIQUE(login_name, tenant_id),
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE auth_provider_secrets (
	tenant_id INTEGER NOT NULL,
	provider_key TEXT NOT NULL,
	secret_ciphertext TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (tenant_id, provider_key),
	FOREIGN KEY(tenant_id, provider_key) REFERENCES auth_providers(tenant_id, provider_key) ON DELETE CASCADE
);
CREATE TABLE global_smtp_settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	host TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 587,
	username TEXT NOT NULL DEFAULT '',
	password_ciphertext TEXT NOT NULL DEFAULT '',
	from_email TEXT NOT NULL DEFAULT '',
	from_name TEXT NOT NULL DEFAULT '',
	tls_mode TEXT NOT NULL DEFAULT 'starttls',
	updated_at DATETIME NOT NULL
);
CREATE TABLE audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	target_type TEXT NOT NULL DEFAULT '',
	target_id INTEGER NOT NULL DEFAULT 0,
	details TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL
);
CREATE TABLE control_plane_admins (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	username TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	totp_secret_ciphertext TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	session_version INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE TABLE system_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE tenant_notification_endpoint_secrets (
	tenant_id INTEGER NOT NULL,
	endpoint_id INTEGER NOT NULL,
	kind TEXT NOT NULL,
	secret_ciphertext TEXT NOT NULL DEFAULT '',
	previous_secret_ciphertext TEXT NOT NULL DEFAULT '',
	previous_secret_expires_at DATETIME,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (tenant_id, endpoint_id, kind),
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE user_notification_channels (
	tenant_id INTEGER NOT NULL,
	user_id INTEGER NOT NULL,
	kind TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 0,
	config_json TEXT NOT NULL DEFAULT '{}',
	secret_ciphertext TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (tenant_id, user_id, kind),
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE push_subscriptions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	user_id INTEGER NOT NULL,
	endpoint TEXT NOT NULL UNIQUE,
	p256dh_ciphertext TEXT NOT NULL,
	auth_ciphertext TEXT NOT NULL,
	user_agent TEXT NOT NULL DEFAULT '',
	device_label TEXT NOT NULL DEFAULT '',
	notify_down INTEGER NOT NULL DEFAULT 1,
	notify_recovery INTEGER NOT NULL DEFAULT 1,
	notify_degraded INTEGER NOT NULL DEFAULT 1,
	notify_reminder INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL,
	last_success_at DATETIME,
	last_error TEXT NOT NULL DEFAULT '',
	last_error_at DATETIME,
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
	FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE remote_nodes (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	node_id TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	bootstrap_key_ciphertext TEXT NOT NULL DEFAULT '',
	bootstrap_key_fingerprint TEXT NOT NULL DEFAULT '',
	access_token_ciphertext TEXT NOT NULL DEFAULT '',
	access_token_fingerprint TEXT NOT NULL DEFAULT '',
	access_token_expires_at DATETIME,
	last_seen_at DATETIME,
	agent_version TEXT NOT NULL DEFAULT '',
	agent_version_seen_at DATETIME,
	heartbeat_timeout_seconds INTEGER NOT NULL DEFAULT 120,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL, previous_access_token_ciphertext TEXT NOT NULL DEFAULT '', previous_access_token_fingerprint TEXT NOT NULL DEFAULT '', previous_access_token_expires_at DATETIME,
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
INSERT INTO remote_nodes VALUES(1,1,'rn_Ux0gSwwvOtV5sdnfCfWGPdJkvw91rxNO','edge','','2d59589f914c4f35882b2f4816ec9ea0c0e0748666bc1842931ea46180f62941','','',NULL,NULL,'',NULL,120,1,'2026-12-26 21:45:39.909216 +0000 UTC','2026-12-26 21:45:39.909216 +0000 UTC','','',NULL);
CREATE TABLE remote_node_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	node_id TEXT NOT NULL,
	event_type TEXT NOT NULL,
	remote_ip TEXT NOT NULL,
	user_agent TEXT,
	details TEXT,
	created_at DATETIME NOT NULL,
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE api_tokens (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	scope TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	last_used_at DATETIME, expires_at DATETIME,
	FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);
CREATE TABLE rate_limit_attempts (
	key TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	failures INTEGER NOT NULL DEFAULT 0,
	window_start DATETIME,
	locked_until DATETIME
);
PRAGMA writable_schema=ON;
DELETE FROM sqlite_sequence;
INSERT INTO sqlite_sequence VALUES('tenants',1);
INSERT INTO sqlite_sequence VALUES('users',1);
INSERT INTO sqlite_sequence VALUES('user_identities',1);
INSERT INTO sqlite_sequence VALUES('tenant_memberships',1);
INSERT INTO sqlite_sequence VALUES('remote_nodes',1);
CREATE INDEX idx_push_subscriptions_user ON push_subscriptions(tenant_id, user_id);
CREATE INDEX idx_remote_nodes_tenant ON remote_nodes(tenant_id, enabled, node_id);
CREATE INDEX idx_remote_nodes_last_seen ON remote_nodes(last_seen_at);
CREATE INDEX idx_remote_nodes_access_token_fingerprint ON remote_nodes(access_token_fingerprint, enabled, access_token_expires_at);
CREATE INDEX idx_remote_nodes_previous_access_token_fingerprint ON remote_nodes(previous_access_token_fingerprint, enabled, previous_access_token_expires_at);
CREATE INDEX idx_remote_node_events_tenant_node_created ON remote_node_events(tenant_id, node_id, created_at DESC);
CREATE INDEX idx_remote_node_events_tenant_created ON remote_node_events(tenant_id, created_at DESC, id DESC);
CREATE INDEX idx_remote_node_events_created ON remote_node_events(created_at DESC);
CREATE INDEX idx_api_tokens_tenant ON api_tokens(tenant_id);
CREATE INDEX idx_rate_limit_attempts_kind ON rate_limit_attempts(kind)
;
PRAGMA writable_schema=OFF;
COMMIT;
