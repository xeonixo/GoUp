package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Rotating the bootstrap key ends the access of all running agent instances:
// an access token that was already handed out no longer buys a new one.
func TestBootstrapKeyRotationRevokesAccessTokens(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cp, err := OpenControlPlane(ctx, filepath.Join(dir, "controlplane.db"))
	if err != nil {
		t.Fatalf("open control plane: %v", err)
	}
	defer cp.Close()
	tenant, err := cp.CreateTenant(ctx, "acme", "Acme", filepath.Join(dir, "acme.db"))
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	node, bootstrapKey, err := cp.CreateRemoteNode(ctx, tenant.ID, "edge", 120)
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	firstToken, _, err := cp.IssueRemoteNodeAccessToken(ctx, node.ID, 5*time.Minute)
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	// Polling rotates the token; the previous slot still accepts the last one.
	secondToken, _, err := cp.IssueRemoteNodeAccessToken(ctx, node.ID, 5*time.Minute)
	if err != nil {
		t.Fatalf("issue second token: %v", err)
	}
	if _, err := cp.AuthenticateRemoteNodeAccessToken(ctx, secondToken); err != nil {
		t.Fatalf("control: current token before rotation: %v", err)
	}

	newKey, err := cp.RotateRemoteNodeBootstrapKey(ctx, tenant.ID, node.NodeID)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	for name, token := range map[string]string{"current": secondToken, "previous": firstToken} {
		if _, err := cp.AuthenticateRemoteNodeAccessToken(ctx, token); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("%s access token after rotation: err = %v, want no rows", name, err)
		}
	}
	if _, err := cp.AuthenticateRemoteNodeBootstrap(ctx, node.NodeID, bootstrapKey); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old bootstrap key after rotation: err = %v, want no rows", err)
	}
	if _, err := cp.AuthenticateRemoteNodeBootstrap(ctx, node.NodeID, newKey); err != nil {
		t.Fatalf("new bootstrap key after rotation: %v", err)
	}
}
