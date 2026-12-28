package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func newPushTestStore(t *testing.T) (*ControlPlaneStore, Tenant, LocalUser, LocalUser) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := OpenControlPlane(ctx, filepath.Join(dir, "cp.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	t.Cleanup(func() { cp.Close() })
	if err := cp.ConfigureSecretKey("test-secret-key-for-push-tests"); err != nil {
		t.Fatalf("configure secret key: %v", err)
	}
	tenant, err := cp.CreateTenant(ctx, "push", "Push", filepath.Join(dir, "push.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	admin, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "admin", "password-123456", "a@example.com", "Admin", "admin")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	viewer, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "viewer", "password-123456", "v@example.com", "Viewer", "viewer")
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	return cp, tenant, admin, viewer
}

func pushSub(tenantID, userID int64, endpoint string) PushSubscription {
	return PushSubscription{
		TenantID: tenantID, UserID: userID, Endpoint: endpoint, P256dh: "p256dh-value", Auth: "auth-value",
		DeviceLabel: "iPhone · Safari", NotifyDown: true, NotifyRecovery: true, NotifyDegraded: true, NotifyReminder: true,
	}
}

func TestPushSubscriptionCRUDAndReassign(t *testing.T) {
	ctx := context.Background()
	cp, tenant, admin, viewer := newPushTestStore(t)

	saved, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, "https://web.push.apple.com/a"))
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if saved.P256dh != "p256dh-value" || saved.Auth != "auth-value" || saved.ID == 0 {
		t.Fatalf("unexpected saved subscription: %#v", saved)
	}
	var cipher string
	if err := cp.db.QueryRowContext(ctx, `SELECT p256dh_ciphertext FROM push_subscriptions WHERE id = ?`, saved.ID).Scan(&cipher); err != nil || cipher == "p256dh-value" || cipher == "" {
		t.Fatalf("p256dh must be stored encrypted, got %q (%v)", cipher, err)
	}

	// Same endpoint, other user: reassigned, still one row.
	moved, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, viewer.UserID, "https://web.push.apple.com/a"))
	if err != nil {
		t.Fatalf("reassign: %v", err)
	}
	if moved.ID != saved.ID || moved.UserID != viewer.UserID {
		t.Fatalf("endpoint should move to the new user, got %#v", moved)
	}
	if list, _ := cp.ListUserPushSubscriptions(ctx, tenant.ID, admin.UserID); len(list) != 0 {
		t.Fatalf("old owner still has %d subscriptions", len(list))
	}

	// Ownership: admin cannot delete the viewer's device.
	if removed, err := cp.DeleteUserPushSubscriptionByEndpoint(ctx, tenant.ID, admin.UserID, "https://web.push.apple.com/a"); err != nil || removed {
		t.Fatalf("foreign delete removed=%v err=%v", removed, err)
	}
	if ok, err := cp.UpdatePushSubscriptionPrefs(ctx, tenant.ID, admin.UserID, moved.ID, PushPrefs{}); err != nil || ok {
		t.Fatalf("foreign prefs update ok=%v err=%v", ok, err)
	}
	if ok, err := cp.UpdatePushSubscriptionPrefs(ctx, tenant.ID, viewer.UserID, moved.ID, PushPrefs{Down: true}); err != nil || !ok {
		t.Fatalf("own prefs update ok=%v err=%v", ok, err)
	}
	list, _ := cp.ListUserPushSubscriptions(ctx, tenant.ID, viewer.UserID)
	if len(list) != 1 || !list[0].NotifyDown || list[0].NotifyRecovery || list[0].NotifyDegraded || list[0].NotifyReminder {
		t.Fatalf("prefs not stored: %#v", list)
	}

	if err := cp.RecordPushResult(ctx, moved.ID, false, "boom"); err != nil {
		t.Fatal(err)
	}
	list, _ = cp.ListUserPushSubscriptions(ctx, tenant.ID, viewer.UserID)
	if list[0].LastError != "boom" || list[0].LastErrorAt == nil {
		t.Fatalf("error not recorded: %#v", list[0])
	}
	if err := cp.RecordPushResult(ctx, moved.ID, true, ""); err != nil {
		t.Fatal(err)
	}
	list, _ = cp.ListUserPushSubscriptions(ctx, tenant.ID, viewer.UserID)
	if list[0].LastError != "" || list[0].LastSuccessAt == nil {
		t.Fatalf("success not recorded: %#v", list[0])
	}

	if removed, err := cp.DeleteUserPushSubscriptionByEndpoint(ctx, tenant.ID, viewer.UserID, "https://web.push.apple.com/a"); err != nil || !removed {
		t.Fatalf("own delete removed=%v err=%v", removed, err)
	}
}

func TestPushSubscriptionLimit(t *testing.T) {
	ctx := context.Background()
	cp, tenant, admin, _ := newPushTestStore(t)
	for i := 0; i < MaxPushSubscriptionsPerUser; i++ {
		if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, fmt.Sprintf("https://web.push.apple.com/%d", i))); err != nil {
			t.Fatalf("subscription %d: %v", i, err)
		}
	}
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, "https://web.push.apple.com/extra")); !errors.Is(err, ErrPushSubscriptionLimit) {
		t.Fatalf("expected limit error, got %v", err)
	}
	// Refreshing an existing endpoint is still allowed at the limit.
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, "https://web.push.apple.com/3")); err != nil {
		t.Fatalf("refresh at limit: %v", err)
	}
}

func TestPushTargetsSkipBlockedMembersAndFilterAdmins(t *testing.T) {
	ctx := context.Background()
	cp, tenant, admin, viewer := newPushTestStore(t)
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, "https://web.push.apple.com/admin")); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, viewer.UserID, "https://web.push.apple.com/viewer")); err != nil {
		t.Fatal(err)
	}

	all, err := cp.ListTenantPushTargets(ctx, tenant.ID, false)
	if err != nil || len(all) != 2 {
		t.Fatalf("all targets = %d (%v), want 2", len(all), err)
	}
	admins, err := cp.ListTenantPushTargets(ctx, tenant.ID, true)
	if err != nil || len(admins) != 1 || admins[0].UserID != admin.UserID {
		t.Fatalf("admin targets = %#v (%v)", admins, err)
	}

	if _, err := cp.db.ExecContext(ctx, `UPDATE tenant_memberships SET blocked = 1 WHERE tenant_id = ? AND user_id = ?`, tenant.ID, viewer.UserID); err != nil {
		t.Fatal(err)
	}
	all, _ = cp.ListTenantPushTargets(ctx, tenant.ID, false)
	if len(all) != 1 || all[0].UserID != admin.UserID {
		t.Fatalf("blocked member must not receive pushes, got %#v", all)
	}
}

func TestPushSubscriptionsAreIndependentAcrossTenants(t *testing.T) {
	ctx := context.Background()
	cp, tenantA, adminA, viewerA := newPushTestStore(t)
	dir := t.TempDir()
	tenantB, err := cp.CreateTenant(ctx, "push-b", "Push B", filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	userB, err := cp.CreateLocalUserForTenant(ctx, tenantB.ID, "user-b", "password-123456", "b@example.com", "User B", "viewer")
	if err != nil {
		t.Fatal(err)
	}

	endpoint := "https://web.push.apple.com/shared"
	first, err := cp.UpsertPushSubscription(ctx, pushSub(tenantA.ID, adminA.UserID, endpoint))
	if err != nil {
		t.Fatal(err)
	}
	second, err := cp.UpsertPushSubscription(ctx, pushSub(tenantB.ID, userB.UserID, endpoint))
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == second.ID {
		t.Fatalf("tenants share one row: %#v and %#v", first, second)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantA.ID, adminA.UserID); len(items) != 1 || items[0].ID != first.ID {
		t.Fatalf("tenant A lost its subscription: %#v", items)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantB.ID, userB.UserID); len(items) != 1 || items[0].ID != second.ID {
		t.Fatalf("tenant B subscription missing: %#v", items)
	}

	// A different user in the same tenant takes over only that tenant's row.
	moved, err := cp.UpsertPushSubscription(ctx, pushSub(tenantA.ID, viewerA.UserID, endpoint))
	if err != nil {
		t.Fatal(err)
	}
	if moved.ID != first.ID || moved.UserID != viewerA.UserID {
		t.Fatalf("same-tenant takeover did not preserve the row: %#v", moved)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantA.ID, adminA.UserID); len(items) != 0 {
		t.Fatalf("previous same-tenant user still has the device: %#v", items)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantB.ID, userB.UserID); len(items) != 1 || items[0].ID != second.ID {
		t.Fatalf("same-tenant takeover touched tenant B: %#v", items)
	}

	// Replacing an endpoint is scoped to the caller's tenant as well.
	replacement := pushSub(tenantA.ID, viewerA.UserID, "https://web.push.apple.com/replacement")
	replacement.ReplacesEndpoint = endpoint
	if _, err := cp.UpsertPushSubscription(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantB.ID, userB.UserID); len(items) != 1 || items[0].Endpoint != endpoint {
		t.Fatalf("replacement removed tenant B's old endpoint: %#v", items)
	}

	// A push service 404/410 makes the endpoint unusable for every tenant,
	// while the replacement endpoint remains registered.
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenantA.ID, viewerA.UserID, endpoint)); err != nil {
		t.Fatal(err)
	}
	if err := cp.DeletePushSubscriptionByID(ctx, second.ID); err != nil {
		t.Fatal(err)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantB.ID, userB.UserID); len(items) != 0 {
		t.Fatalf("gone endpoint remains in tenant B: %#v", items)
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, tenantA.ID, viewerA.UserID); len(items) != 1 || items[0].Endpoint != replacement.Endpoint {
		t.Fatalf("gone cleanup touched the replacement endpoint: %#v", items)
	}
}

func TestPushSubscriptionLegacySchemaMigration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "controlplane.db")
	legacy, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{
		controlPlaneSchema,
		`CREATE TABLE push_subscriptions (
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
)`,
		`INSERT INTO tenants (id, slug, name, db_path, created_at, updated_at) VALUES
	(1, 'one', 'One', 'one.db', datetime('now'), datetime('now')),
	(2, 'two', 'Two', 'two.db', datetime('now'), datetime('now'))`,
		`INSERT INTO users (id, email, display_name, created_at, updated_at) VALUES
	(1, 'one@example.com', 'One', datetime('now'), datetime('now')),
	(2, 'two@example.com', 'Two', datetime('now'), datetime('now'))`,
		`INSERT INTO push_subscriptions (id, tenant_id, user_id, endpoint, p256dh_ciphertext, auth_ciphertext, created_at) VALUES
	(7, 1, 1, 'https://web.push.apple.com/shared', 'old-p256', 'old-auth', datetime('now')),
	(8, 2, 2, 'https://web.push.apple.com/other', 'other-p256', 'other-auth', datetime('now'))`,
		`PRAGMA user_version = 2`,
	}
	for _, statement := range statements {
		if _, err := legacy.ExecContext(ctx, statement); err != nil {
			legacy.Close()
			t.Fatalf("legacy setup: %v", err)
		}
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	cp, err := OpenControlPlane(ctx, path)
	if err != nil {
		t.Fatalf("open legacy store: %v", err)
	}
	if err := cp.ConfigureSecretKey("test-secret-key-for-push-migration"); err != nil {
		cp.Close()
		t.Fatal(err)
	}
	var id, tenantID, userID int64
	var endpoint, deviceLabel string
	if err := cp.db.QueryRowContext(ctx, `SELECT id, tenant_id, user_id, endpoint, device_label FROM push_subscriptions WHERE id = 7`).Scan(&id, &tenantID, &userID, &endpoint, &deviceLabel); err != nil {
		cp.Close()
		t.Fatalf("preserved row: %v", err)
	}
	if id != 7 || tenantID != 1 || userID != 1 || endpoint != "https://web.push.apple.com/shared" || deviceLabel != "" {
		cp.Close()
		t.Fatalf("legacy row changed: id=%d tenant=%d user=%d endpoint=%q label=%q", id, tenantID, userID, endpoint, deviceLabel)
	}

	second, err := cp.UpsertPushSubscription(ctx, pushSub(2, 2, "https://web.push.apple.com/shared"))
	if err != nil {
		cp.Close()
		t.Fatalf("cross-tenant upsert after migration: %v", err)
	}
	if second.ID == 7 {
		cp.Close()
		t.Fatal("migration retained the global endpoint uniqueness constraint")
	}
	if items, _ := cp.ListUserPushSubscriptions(ctx, 1, 1); len(items) != 1 || items[0].ID != 7 {
		cp.Close()
		t.Fatalf("migration/upsert lost original row: %#v", items)
	}
	if err := cp.ensurePushTables(ctx); err != nil {
		cp.Close()
		t.Fatalf("repeat migration: %v", err)
	}
	if err := cp.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenControlPlane(ctx, path)
	if err != nil {
		t.Fatalf("reopen migrated store: %v", err)
	}
	defer reopened.Close()
	var count, distinctIDs int
	if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT id) FROM push_subscriptions`).Scan(&count, &distinctIDs); err != nil {
		t.Fatal(err)
	}
	if count != 3 || distinctIDs != 3 {
		t.Fatalf("rows after repeated migration = %d/%d, want 3/3", count, distinctIDs)
	}
	var preserved int
	if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM push_subscriptions WHERE id IN (7, 8)`).Scan(&preserved); err != nil {
		t.Fatal(err)
	}
	if preserved != 2 {
		t.Fatalf("legacy ids preserved = %d, want 2", preserved)
	}
}

func TestVAPIDKeysAreStableAndEncrypted(t *testing.T) {
	ctx := context.Background()
	cp, _, _, _ := newPushTestStore(t)
	priv1, pub1, err := cp.GetOrCreateVAPIDKeys(ctx)
	if err != nil || priv1 == "" || pub1 == "" {
		t.Fatalf("create keys: %v", err)
	}
	priv2, pub2, err := cp.GetOrCreateVAPIDKeys(ctx)
	if err != nil || priv1 != priv2 || pub1 != pub2 {
		t.Fatalf("keys changed between calls: %v", err)
	}
	var stored string
	if err := cp.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, vapidPrivateSettingKey).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored == priv1 {
		t.Fatal("private key must be stored encrypted")
	}
}

func TestRotateVAPIDKeysRegeneratesAndClearsSubscriptions(t *testing.T) {
	ctx := context.Background()
	cp, tenant, admin, viewer := newPushTestStore(t)

	priv1, pub1, err := cp.GetOrCreateVAPIDKeys(ctx)
	if err != nil {
		t.Fatalf("create keys: %v", err)
	}
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, admin.UserID, "https://web.push.apple.com/a")); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.UpsertPushSubscription(ctx, pushSub(tenant.ID, viewer.UserID, "https://web.push.apple.com/b")); err != nil {
		t.Fatal(err)
	}
	if notice, err := cp.VAPIDNeedsResubscribeNotice(ctx); err != nil || notice {
		t.Fatalf("notice before rotation = %v (%v)", notice, err)
	}

	pubRotated, cleared, err := cp.RotateVAPIDKeys(ctx)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if cleared != 2 {
		t.Fatalf("cleared = %d, want 2", cleared)
	}
	if pubRotated == "" || pubRotated == pub1 {
		t.Fatalf("public key was not regenerated: old=%q new=%q", pub1, pubRotated)
	}

	priv2, pub2, err := cp.GetOrCreateVAPIDKeys(ctx)
	if err != nil {
		t.Fatalf("reload after rotate: %v", err)
	}
	if pub2 != pubRotated || priv2 == priv1 || pub2 == pub1 {
		t.Fatalf("keys after rotate: priv changed=%v pub=%q (want %q)", priv2 != priv1, pub2, pubRotated)
	}
	var sealed string
	if err := cp.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, vapidPrivateSettingKey).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if sealed == priv2 {
		t.Fatal("rotated private key must be stored encrypted")
	}

	adminSubs, _ := cp.ListUserPushSubscriptions(ctx, tenant.ID, admin.UserID)
	viewerSubs, _ := cp.ListUserPushSubscriptions(ctx, tenant.ID, viewer.UserID)
	if len(adminSubs) != 0 || len(viewerSubs) != 0 {
		t.Fatalf("subscriptions not cleared: admin=%d viewer=%d", len(adminSubs), len(viewerSubs))
	}
	if notice, err := cp.VAPIDNeedsResubscribeNotice(ctx); err != nil || !notice {
		t.Fatalf("notice after rotation = %v (%v)", notice, err)
	}

	// A second rotation must change keys again and leave subscriptions empty.
	pub3, cleared3, err := cp.RotateVAPIDKeys(ctx)
	if err != nil || cleared3 != 0 || pub3 == pub2 {
		t.Fatalf("second rotate: pub=%q cleared=%d err=%v", pub3, cleared3, err)
	}
}
