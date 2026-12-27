package app

import (
	"context"
	"time"

	"goup/internal/notify"
)

// runChannelHealth looks for notification channels that stopped delivering.
func (a *App) runChannelHealth(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkChannelHealth(ctx)
		}
	}
}

func (a *App) checkChannelHealth(ctx context.Context) {
	tenants, err := a.controlStore.GetAllTenants(ctx)
	if err != nil {
		a.logger.Error("load tenants for channel check failed", "error", err)
		return
	}
	for _, tenant := range tenants {
		if !tenant.Active || !tenantHasAppDatabase(tenant.DBPath) {
			continue
		}
		tenantStore, err := a.tenantStores.StoreForTenant(ctx, tenant.ID)
		if err == nil {
			err = notify.CheckChannels(ctx, a.logger, a.controlStore, tenantStore, notify.Options{TenantID: tenant.ID, TenantSlug: tenant.Slug, BaseURL: a.config.BaseURL}, time.Now().UTC())
		}
		if err != nil {
			a.logger.Warn("notification channel check failed", "tenant", tenant.Slug, "error", err)
		}
	}
}
