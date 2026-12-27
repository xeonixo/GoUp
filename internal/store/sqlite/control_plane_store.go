package sqlite

import (
	"context"
	"database/sql"
	"fmt"
)

type ControlPlaneStore struct {
	db                 *sql.DB
	secretKey          []byte
	secretFallbackKeys [][]byte
}

func OpenControlPlane(ctx context.Context, path string) (*ControlPlaneStore, error) {
	if err := prepareUpgrade(ctx, path, controlPlaneSchemaVersion); err != nil {
		return nil, err
	}
	defer SecureDBFiles(path)
	db, err := openDB(path)
	if err != nil {
		return nil, describeDamage(path, fmt.Errorf("open control plane: %w", err))
	}
	store := &ControlPlaneStore{db: db}
	if err := store.initSchema(ctx); err != nil {
		db.Close()
		return nil, describeDamage(path, err)
	}
	return store, nil
}

func (s *ControlPlaneStore) Close() error {
	return s.db.Close()
}

func (s *ControlPlaneStore) Healthcheck(ctx context.Context) error {
	return s.db.PingContext(ctx)
}
