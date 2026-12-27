package app

import (
	"context"
	"fmt"

	store "goup/internal/store/sqlite"
)

// Ready returns failure reasons when the process is not ready to serve traffic.
// An empty slice means ready.
func (a *App) Ready(ctx context.Context) []string {
	reasons := make([]string, 0, 4)

	if a.controlStore == nil {
		reasons = append(reasons, "control_plane: unavailable")
	} else if err := a.controlStore.Healthcheck(ctx); err != nil {
		reasons = append(reasons, "control_plane: "+err.Error())
	}

	if level, free := a.diskLevel(); level == store.DiskFull {
		reasons = append(reasons, fmt.Sprintf("disk: almost full, %d MiB free in the data directory", free>>20))
	}

	tenantsChecked := 0
	if a.controlStore != nil && a.tenantStores != nil {
		tenants, err := a.controlStore.GetAllTenants(ctx)
		if err != nil {
			reasons = append(reasons, "tenants: "+err.Error())
		} else {
			for _, tenant := range tenants {
				if !tenant.Active {
					continue
				}
				if missing, _ := a.controlStore.TenantDBMissing(ctx, tenant); !missing && !tenantHasAppDatabase(tenant.DBPath) {
					continue // never opened so far
				}
				tenantsChecked++
				tenantStore, storeErr := a.tenantStores.StoreForTenant(ctx, tenant.ID)
				if storeErr != nil {
					// Public endpoint: the error names file paths, so it only goes to the log.
					a.logger.Error("tenant database cannot be opened", "tenant", tenant.Slug, "error", storeErr)
					reasons = append(reasons, fmt.Sprintf("tenant_store:%s: cannot be opened, see the server log", tenant.Slug))
					continue
				}
				if pingErr := tenantStore.Healthcheck(ctx); pingErr != nil {
					reasons = append(reasons, fmt.Sprintf("tenant_store:%s: %v", tenant.Slug, pingErr))
					continue
				}
				if runner := a.runnerForTenant(tenant.ID); runner == nil {
					reasons = append(reasons, fmt.Sprintf("runner:%s: missing", tenant.Slug))
				}
			}
		}
	}

	// When no active tenant databases exist yet, ping the default store if present.
	if tenantsChecked == 0 && a.store != nil {
		if err := a.store.Healthcheck(ctx); err != nil {
			reasons = append(reasons, "tenant_store:default: "+err.Error())
		}
	}

	return reasons
}
