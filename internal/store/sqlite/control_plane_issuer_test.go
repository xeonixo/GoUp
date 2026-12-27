package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// An SSO identity belongs to the issuer it was created at. Re-creating a
// provider under the same key but a different issuer must not hand its accounts
// to whoever uses the same subject at the new issuer.
func TestOIDCIdentityIsBoundToItsIssuer(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}

	first, err := cp.UpsertOIDCUserIdentity(ctx, "sso", "https://old-idp.example", "user-1", "old@example.com", "Old", tenant.ID, "viewer")
	if err != nil {
		t.Fatalf("login at first issuer: %v", err)
	}
	if err := cp.UpdateTenantUserRole(ctx, tenant.ID, first.UserID, "admin"); err != nil {
		t.Fatalf("promote: %v", err)
	}

	second, err := cp.UpsertOIDCUserIdentity(ctx, "sso", "https://new-idp.example", "user-1", "new@example.com", "New", tenant.ID, "viewer")
	if err != nil {
		t.Fatalf("login at second issuer: %v", err)
	}
	if second.UserID == first.UserID {
		t.Fatal("same subject at a different issuer must not resolve to the existing account")
	}
	if second.Role != "viewer" {
		t.Fatalf("second issuer got role %q, want the default viewer", second.Role)
	}
}

// Removed users must not come back through a second provider of the same issuer.
func TestRemovedOIDCUserBlockedAcrossProvidersOfSameIssuer(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))

	user, err := cp.UpsertOIDCUserIdentity(ctx, "sso-a", testIssuer, "sub-1", "a@example.com", "A", tenant.ID, "viewer")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := cp.RemoveUserFromTenant(ctx, tenant.ID, user.UserID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := cp.UpsertOIDCUserIdentity(ctx, "sso-b", testIssuer, "sub-1", "a@example.com", "A", tenant.ID, "viewer"); !errors.Is(err, ErrMembershipBlocked) {
		t.Fatalf("second provider of the same issuer must keep the user blocked, got %v", err)
	}
}

func TestAuthProviderIssuerChangeDropsSecretAndSessions(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	if err := cp.ConfigureSecretKeys("secret-key-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if _, err := cp.UpsertAuthProvider(ctx, tenant.ID, "sso", "oidc", "SSO", testIssuer, "client"); err != nil {
		t.Fatalf("create provider: %v", err)
	}
	if err := cp.UpdateAuthProviderSecret(ctx, tenant.ID, "sso", "super-secret"); err != nil {
		t.Fatalf("store secret: %v", err)
	}
	user, err := cp.UpsertOIDCUserIdentity(ctx, "sso", testIssuer, "sub-1", "a@example.com", "A", tenant.ID, "viewer")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	version, err := cp.GetTenantMembershipSessionVersion(ctx, tenant.ID, user.UserID)
	if err != nil {
		t.Fatal(err)
	}

	// Saving the same issuer keeps the secret that was entered for it.
	if _, err := cp.UpsertAuthProvider(ctx, tenant.ID, "sso", "oidc", "SSO", testIssuer+"/", "client"); err != nil {
		t.Fatalf("resave: %v", err)
	}
	if secret, err := cp.GetAuthProviderSecret(ctx, tenant.ID, "sso"); err != nil || secret != "super-secret" {
		t.Fatalf("secret after resave = %q, %v", secret, err)
	}

	if _, err := cp.UpsertAuthProvider(ctx, tenant.ID, "sso", "oidc", "SSO", "https://other-idp.example", "client"); err != nil {
		t.Fatalf("change issuer: %v", err)
	}
	if secret, err := cp.GetAuthProviderSecret(ctx, tenant.ID, "sso"); err == nil && secret == "super-secret" {
		t.Fatal("client secret of the old issuer must not be kept")
	}
	if allowed, err := cp.OIDCSessionAllowed(ctx, tenant.ID, user.UserID, "sso"); err != nil || allowed {
		t.Fatalf("session at the old issuer must not stay allowed: allowed=%v err=%v", allowed, err)
	}

	// Deleting a provider signs out everyone who used it, for good.
	if _, err := cp.UpsertAuthProvider(ctx, tenant.ID, "sso", "oidc", "SSO", testIssuer, "client"); err != nil {
		t.Fatalf("restore issuer: %v", err)
	}
	if err := cp.DeleteAuthProvider(ctx, tenant.ID, "sso"); err != nil {
		t.Fatalf("delete provider: %v", err)
	}
	after, err := cp.GetTenantMembershipSessionVersion(ctx, tenant.ID, user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if after <= version {
		t.Fatalf("session version %d after provider delete, want above %d", after, version)
	}
	if allowed, err := cp.OIDCSessionAllowed(ctx, tenant.ID, user.UserID, "sso"); err != nil || allowed {
		t.Fatalf("session of a deleted provider must not stay allowed: allowed=%v err=%v", allowed, err)
	}
}
