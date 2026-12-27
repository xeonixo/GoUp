package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// The warning about tokens a removed member leaves behind must find their
// tokens, including ones created before the owner id was stored with them.
func TestCountAPITokensCreatedBy(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	alice, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "alice", "local-alice-password-123", "alice@example.com", "Alice", "viewer")
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "bob", "local-bob-password-123", "bob@example.com", "Bob", "viewer")
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}

	if _, _, err := cp.CreateAPIToken(ctx, tenant.ID, "ci", APITokenScopeMetrics, "alice@example.com", alice.UserID, 0); err != nil {
		t.Fatalf("create owned token: %v", err)
	}
	// Tokens from before the column existed only carry the creator's label.
	if _, _, err := cp.CreateAPIToken(ctx, tenant.ID, "legacy", APITokenScopeMetrics, "bob@example.com", 0, 0); err != nil {
		t.Fatalf("create legacy token: %v", err)
	}
	// An expired token no longer works and must not be announced.
	if _, _, err := cp.CreateAPIToken(ctx, tenant.ID, "old", APITokenScopeMetrics, "alice@example.com", alice.UserID, 1); err != nil {
		t.Fatalf("create short token: %v", err)
	}
	if _, err := cp.db.ExecContext(ctx, `UPDATE api_tokens SET expires_at = ? WHERE name = 'old'`, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	count, err := cp.CountAPITokensCreatedBy(ctx, tenant.ID, alice.UserID)
	if err != nil {
		t.Fatalf("count alice: %v", err)
	}
	if count != 1 {
		t.Fatalf("alice tokens = %d, want 1 (the expired one does not count)", count)
	}
	count, err = cp.CountAPITokensCreatedBy(ctx, tenant.ID, bob.UserID)
	if err != nil {
		t.Fatalf("count bob: %v", err)
	}
	if count != 1 {
		t.Fatalf("bob legacy tokens = %d, want 1", count)
	}

	// A label that fits several members names nobody.
	if _, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "bob2", "local-bob2-password-123", "bob@example.com", "Bob", "viewer"); err != nil {
		t.Fatalf("create namesake: %v", err)
	}
	if count, err = cp.CountAPITokensCreatedBy(ctx, tenant.ID, bob.UserID); err != nil || count != 0 {
		t.Fatalf("namesake tokens = %d, %v, want 0", count, err)
	}
}

// Creating a user must not silently turn a deleted local login back on, but
// creating one can only work if it is on.
func TestEnsureLocalAuthProvider(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))

	if _, err := cp.EnsureLocalAuthProvider(ctx, tenant.ID, false); err != nil {
		t.Fatalf("create local provider: %v", err)
	}
	if err := cp.DeleteAuthProvider(ctx, tenant.ID, "local-primary"); err != nil {
		t.Fatalf("delete local provider: %v", err)
	}
	provider, err := cp.GetAuthProvider(ctx, tenant.ID, "local-primary")
	if err != nil {
		t.Fatalf("read provider: %v", err)
	}
	if provider.Enabled {
		t.Fatal("deleted local provider is still enabled")
	}

	enabled, err := cp.EnsureLocalAuthProvider(ctx, tenant.ID, false)
	if err != nil {
		t.Fatalf("ensure without enabling: %v", err)
	}
	if enabled {
		t.Fatal("saving a user must not re-enable the deleted local login")
	}
	if provider, _ = cp.GetAuthProvider(ctx, tenant.ID, "local-primary"); provider.Enabled {
		t.Fatal("provider enabled without permission")
	}

	enabled, err = cp.EnsureLocalAuthProvider(ctx, tenant.ID, true)
	if err != nil {
		t.Fatalf("ensure with enabling: %v", err)
	}
	if !enabled {
		t.Fatal("creating a local user must report that it turned the login on")
	}
	if provider, _ = cp.GetAuthProvider(ctx, tenant.ID, "local-primary"); !provider.Enabled {
		t.Fatal("local provider must be enabled after creating a local user")
	}
	if enabled, err = cp.EnsureLocalAuthProvider(ctx, tenant.ID, true); err != nil || enabled {
		t.Fatalf("second enable = %v, %v, want false", enabled, err)
	}
}
