package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

// A tenant without an admin cannot be managed and its broken-channel warning
// has no recipient, so the last admin must not be able to leave.
func TestLastTenantAdminIsKept(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))

	admin, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "admin", "local-admin-password-123", "admin@example.com", "Admin", "admin")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	viewer, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "viewer", "local-viewer-password-123", "viewer@example.com", "Viewer", "viewer")
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	if _, err := cp.UpdateLocalUserForTenant(ctx, tenant.ID, admin.UserID, "admin", "", "admin@example.com", "Admin", "viewer"); !errors.Is(err, ErrLastTenantAdmin) {
		t.Fatalf("demoting the last admin: err = %v, want ErrLastTenantAdmin", err)
	}
	if err := cp.UpdateTenantUserRole(ctx, tenant.ID, admin.UserID, "viewer"); !errors.Is(err, ErrLastTenantAdmin) {
		t.Fatalf("role update of the last admin: err = %v, want ErrLastTenantAdmin", err)
	}
	if err := cp.RemoveUserFromTenant(ctx, tenant.ID, admin.UserID); !errors.Is(err, ErrLastTenantAdmin) {
		t.Fatalf("removing the last admin: err = %v, want ErrLastTenantAdmin", err)
	}
	if err := cp.RemoveUserFromTenant(ctx, tenant.ID, viewer.UserID); err != nil {
		t.Fatalf("removing a viewer must stay possible: %v", err)
	}

	// With a second admin the old one may leave.
	other, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "other", "local-other-password-123", "other@example.com", "Other", "viewer")
	if err != nil {
		t.Fatalf("create other user: %v", err)
	}
	if err := cp.UpdateTenantUserRole(ctx, tenant.ID, other.UserID, "admin"); err != nil {
		t.Fatalf("promote other user: %v", err)
	}
	if err := cp.UpdateTenantUserRole(ctx, tenant.ID, admin.UserID, "viewer"); err != nil {
		t.Fatalf("demote admin with a second admin present: %v", err)
	}
}
