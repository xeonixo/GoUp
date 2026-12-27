package sqlite

import (
	"context"

	"path/filepath"
	"testing"
)

// Login hashes the password exactly as typed, so changing it must not silently
// strip spaces: a password with a trailing space would lock its user out.
func TestPasswordIsUsedExactlyAsEntered(t *testing.T) {
	ctx := context.Background()
	cp, dir := openTestControlPlane(t)
	tenant, _ := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	password := "a-long-password "
	user, err := cp.CreateLocalUserForTenant(ctx, tenant.ID, "alice", password, "alice@example.com", "Alice", "viewer")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if _, err := cp.AuthenticateLocalUser(ctx, tenant.ID, "alice", password); err != nil {
		t.Fatalf("login with the created password: %v", err)
	}

	next := "another-password  "
	if err := cp.ChangeOwnLocalPassword(ctx, tenant.ID, user.UserID, password, next); err != nil {
		t.Fatalf("change password: %v", err)
	}
	if _, err := cp.AuthenticateLocalUser(ctx, tenant.ID, "alice", next); err != nil {
		t.Fatalf("login after change: %v", err)
	}
	if _, err := cp.AuthenticateLocalUser(ctx, tenant.ID, "alice", "another-password"); err == nil {
		t.Fatal("the trimmed variant must not be the stored password")
	}
}
