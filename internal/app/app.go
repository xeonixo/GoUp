package app

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"goup/internal/auth"
	"goup/internal/config"
	"goup/internal/httpserver"
	monitorrunner "goup/internal/monitor"
	store "goup/internal/store/sqlite"
)

type App struct {
	config       config.Config
	logger       *slog.Logger
	store        *store.Store
	controlStore *store.ControlPlaneStore
	tenantStores *store.TenantStoreManager
	server       *httpserver.Server
	runnerMu     sync.Mutex
	runners      map[int64]*tenantRunner
	remoteNodeUp map[string]bool
	nodeUpAt     map[string]time.Time
	// remoteNodeHeartbeatSeeded is false until the first heartbeat sweep has
	// recorded the online/offline state of every node; that sweep must not
	// fire transitions or events (Fix: no offline re-alerts after a restart).
	remoteNodeHeartbeatSeeded bool
	remoteWatchStartedAt      time.Time
	// staleWatchStartedAt gates the stale monitor warning; see
	// runStaleMonitorWatch for the startup grace period.
	staleWatchStartedAt time.Time
}

// ServeStartupPage answers HTTP requests until New has opened, and if needed
// upgraded, all databases. Call the returned function before Run.
func ServeStartupPage() (stop func(), err error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	return httpserver.ServeStartup(cfg, newLogger(cfg.LogLevel, cfg.LogFormat), store.Upgrading)
}

func New(ctx context.Context) (*App, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	logger := newLogger(cfg.LogLevel, cfg.LogFormat)
	store.HardenDataDir(cfg.DataDir)
	store.SetUpgradeLogger(logger)
	monitorrunner.SetAllowPrivateTargets(cfg.MonitorAllowPrivate)

	controlStore, err := openControlPlane(ctx, logger, cfg)
	if err != nil {
		return nil, err
	}
	sessionKey := strings.TrimSpace(cfg.SessionKey)
	cfg.SessionKey = sessionKey

	secretKey := strings.TrimSpace(cfg.SSOSecretKey)
	var secretFallbacks []string
	if previous := strings.TrimSpace(cfg.SSOSecretKeyPrevious); previous != "" {
		secretFallbacks = append(secretFallbacks, previous)
	}
	// Legacy installs encrypted secrets with GOUP_SESSION_KEY; keep that as a
	// last-resort fallback after the explicit previous key.
	if sessionSecretFallback := strings.TrimSpace(cfg.SessionKey); sessionSecretFallback != "" {
		secretFallbacks = append(secretFallbacks, sessionSecretFallback)
	}
	if err := controlStore.ConfigureSecretKeys(secretKey, secretFallbacks...); err != nil {
		controlStore.Close()
		return nil, fmt.Errorf("configure control-plane secret key: %w", err)
	}
	adminCookieKey := strings.TrimSpace(cfg.ControlPlaneAdminKey)
	// Load all active tenants and start a runner for each one that has a database.
	allTenants, tenantsErr := controlStore.GetAllTenants(ctx)
	if tenantsErr != nil {
		controlStore.Close()
		return nil, fmt.Errorf("load tenants: %w", tenantsErr)
	}

	// Determine the "primary" tenant used for legacy single-tenant OIDC setup and
	// as the TenantStoreManager default: prefer slug=="default", else first active.
	var defaultTenant store.Tenant
	for _, t := range allTenants {
		if t.Slug == "default" && t.Active {
			defaultTenant = t
			break
		}
	}
	if defaultTenant.ID == 0 {
		for _, t := range allTenants {
			if t.Active {
				defaultTenant = t
				break
			}
		}
	}

	hasGlobalOIDC := strings.TrimSpace(cfg.Auth.OIDC.IssuerURL) != "" && strings.TrimSpace(cfg.Auth.OIDC.ClientID) != "" && strings.TrimSpace(cfg.Auth.OIDC.ClientSecret) != ""

	// If OIDC is enabled, ensure default provider for primary tenant.
	if cfg.Auth.Mode == config.AuthModeOIDC && hasGlobalOIDC && defaultTenant.ID > 0 {
		if _, err := controlStore.EnsureDefaultOIDCProvider(ctx, defaultTenant.ID, cfg.Auth.OIDC.IssuerURL, cfg.Auth.OIDC.ClientID, cfg.Auth.OIDC.ClientSecret); err != nil {
			controlStore.Close()
			return nil, fmt.Errorf("ensure default oidc provider: %w", err)
		}
	}

	// Open a store for the primary tenant (used by TenantStoreManager as default).
	// A short lock by another process is retried; other errors stay fatal, so a
	// database written by a newer GoUp still stops the start.
	var sqliteStore *store.Store
	if defaultTenant.ID > 0 && tenantHasAppDatabase(defaultTenant.DBPath) {
		sqliteStore, err = openTenantStore(ctx, logger, controlStore, defaultTenant)
		if err != nil {
			controlStore.Close()
			return nil, err
		}
	}

	sessions := auth.NewSessionManager([]byte(sessionKey), cfg.SecureCookies())

	tenantStores := store.NewTenantStoreManager(controlStore, defaultTenant, sqliteStore)

	// Build one runner per active tenant that has a database.
	runners := make(map[int64]*tenantRunner, len(allTenants))
	for _, t := range allTenants {
		if !t.Active || !tenantHasAppDatabase(t.DBPath) {
			continue
		}
		runner, err := buildTenantRunner(ctx, logger, controlStore, tenantStores, cfg, t)
		if err != nil {
			logger.Error("failed to initialize runner for tenant", "tenant", t.Slug, "error", err)
			continue
		}
		runners[t.ID] = &tenantRunner{tenant: t, runner: runner}
		logger.Info("runner initialized for tenant", "tenant", t.Slug)
	}

	var app *App
	runnerLookup := func(tenantID int64) *monitorrunner.Runner {
		if app == nil {
			return nil
		}
		return app.runnerForTenant(tenantID)
	}
	readyCheck := func(ctx context.Context) []string {
		if app == nil {
			return []string{"app: not initialized"}
		}
		return app.Ready(ctx)
	}

	server, err := httpserver.New(httpserver.Dependencies{
		Config:         cfg,
		Logger:         logger,
		Store:          sqliteStore,
		ControlStore:   controlStore,
		AdminCookieKey: adminCookieKey,
		TenantStores:   tenantStores,
		DefaultTenant:  defaultTenant,
		Sessions:       sessions,
		RunnerLookup:   runnerLookup,
		ReadyCheck:     readyCheck,
	})
	if err != nil {
		tenantStores.Close()
		controlStore.Close()
		return nil, err
	}

	logger.Info("initialized application", "control_db_path", filepath.Clean(cfg.ControlPlaneDBPath))

	if path := cfg.BaseURLPath(); path != "" {
		logger.Error("GOUP_BASE_URL must not have a path: GoUp serves from the root of its host, so links in mails and SSO logins do not work", "path", path)
	}
	if !isLoopbackBind(cfg.Addr) {
		if cfg.MonitorAllowPrivate {
			logger.Warn("monitors may reach private/loopback networks (GOUP_MONITOR_ALLOW_PRIVATE defaults to true); set it to false when hosting untrusted tenants")
		}
	}

	app = &App{
		config:       cfg,
		logger:       logger,
		store:        sqliteStore,
		controlStore: controlStore,
		tenantStores: tenantStores,
		server:       server,
		runners:      runners,
		remoteNodeUp: make(map[string]bool),
		nodeUpAt:     make(map[string]time.Time),
	}
	return app, nil
}

// openControlPlane waits up to a minute for a database that another process has
// locked, for example an open sqlite3 session.
func openControlPlane(ctx context.Context, logger *slog.Logger, cfg config.Config) (*store.ControlPlaneStore, error) {
	var controlStore *store.ControlPlaneStore
	err := retryWhileLocked(ctx, logger, "control plane database", func() error {
		var openErr error
		controlStore, openErr = store.OpenControlPlaneOf(ctx, cfg.DataDir, cfg.ControlPlaneDBPath)
		return openErr
	})
	return controlStore, err
}

// openTenantStore is the same for the primary tenant. Only a lock is retried:
// a damaged or newer database must stop the start, as it always did.
func openTenantStore(ctx context.Context, logger *slog.Logger, control *store.ControlPlaneStore, tenant store.Tenant) (*store.Store, error) {
	var tenantStore *store.Store
	err := retryWhileLocked(ctx, logger, "database of tenant "+tenant.Slug, func() error {
		var openErr error
		tenantStore, openErr = control.OpenTenantDB(ctx, tenant)
		return openErr
	})
	return tenantStore, err
}

// retryWhileLocked retries open for a minute while another process holds the
// write lock. Without it a restart during a short maintenance command fails.
func retryWhileLocked(ctx context.Context, logger *slog.Logger, what string, open func() error) error {
	deadline := time.Now().Add(time.Minute)
	for {
		err := open()
		if err == nil || !store.IsLockedError(err) || time.Now().After(deadline) {
			return err
		}
		logger.Warn(what+" is locked by another process, trying again", "error", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (a *App) Run(ctx context.Context) error {
	a.startConfiguredRunners(ctx)
	if a.controlStore != nil {
		go a.runRemoteNodeHeartbeatWatch(ctx)
	}
	if a.controlStore != nil && a.tenantStores != nil {
		go a.runMaintenance(ctx)
		go a.runDiskCheck(ctx)
		go a.runRunnerReconcile(ctx)
		go a.runChannelHealth(ctx)
		go a.runStaleMonitorWatch(ctx)
	}
	a.logger.Info("starting server", "addr", a.config.Addr)
	return a.server.Run(ctx)
}

func (a *App) Close() error {
	var firstErr error
	a.stopRunners()
	if a.tenantStores != nil {
		if err := a.tenantStores.Close(); err != nil {
			firstErr = err
		}
	}
	if a.controlStore != nil {
		if err := a.controlStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// isLoopbackBind reports whether the configured HTTP bind address listens
// only on loopback interfaces. An empty host (e.g. ":8080") binds all
// interfaces and counts as public.
func isLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newLogger(level, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: parseLogLevel(level)}
	var handler slog.Handler
	switch strings.ToLower(strings.TrimSpace(format)) {
	case config.LogFormatJSON:
		handler = slog.NewJSONHandler(os.Stdout, opts)
	default:
		handler = slog.NewTextHandler(os.Stdout, opts)
	}
	return slog.New(handler)
}

func parseLogLevel(value string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
