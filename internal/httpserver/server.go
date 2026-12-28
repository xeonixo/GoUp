package httpserver

import (
	"context"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"goup/internal/auth"
	"goup/internal/config"
	"goup/internal/monitor"
	webpushnotify "goup/internal/notify/webpush"
	store "goup/internal/store/sqlite"
	"goup/web"
)

type Dependencies struct {
	Config         config.Config
	Logger         *slog.Logger
	Store          *store.Store
	ControlStore   *store.ControlPlaneStore
	AdminCookieKey string
	TenantStores   *store.TenantStoreManager
	DefaultTenant  store.Tenant
	Sessions       *auth.SessionManager
	// RunnerLookup returns the running monitor runner of a tenant (nil if none); used by the system page.
	RunnerLookup func(tenantID int64) *monitor.Runner
	// ReadyCheck returns non-empty failure reasons when the process is not ready
	// (used by GET /readyz). When nil, Server falls back to local shallow checks.
	ReadyCheck func(ctx context.Context) []string
}

type Server struct {
	cfg                 config.Config
	logger              *slog.Logger
	store               *store.Store
	controlStore        *store.ControlPlaneStore
	i18n                translationCatalog
	adminCookieKey      string
	tenantStores        *store.TenantStoreManager
	defaultTenant       store.Tenant
	sessions            *auth.SessionManager
	dynamicOIDC         *auth.DynamicOIDCManager
	templates           map[string]*template.Template
	monitorTests        monitorTestSlots
	appMux              http.Handler
	handler             http.Handler
	iconIndexMu         sync.RWMutex
	iconIndex           []dashboardIconEntry
	iconAssetMu         sync.RWMutex
	iconAssets          map[string]dashboardIconAsset
	localLoginMu        sync.Mutex
	localLoginAttempts  map[string]localLoginAttempt
	adminAccessMu       sync.Mutex
	adminAccessAttempts map[string]localLoginAttempt
	adminTOTPCounter    int64 // of the last code used, guarded by adminAccessMu
	bootstrapMu         sync.Mutex
	bootstrapAttempts   map[string]localLoginAttempt
	passwordResetMu     sync.Mutex
	usedResetTokens     map[string]time.Time
	notifierTestMu      sync.Mutex
	notifierTestLast    map[string]time.Time
	pushOnce            sync.Once
	pushSenderInst      *webpushnotify.Sender
	pushTestLast        map[string]time.Time
	setupTokenMu        sync.Mutex
	setupToken          string
	resetLimitMu        sync.Mutex
	resetAttempts       map[string][]time.Time
	statusCache         statusPageCache
	nodeReportGates     sync.Map // map[int64]*remoteNodeReportGate
	startedAt           time.Time
	runnerFor           func(tenantID int64) *monitor.Runner
	readyCheck          func(ctx context.Context) []string
	memCache            systemMemCache
}

func New(deps Dependencies) (*Server, error) {
	templates, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	i18n, err := loadTranslationCatalog(web.FS, "i18n")
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:                 deps.Config,
		logger:              deps.Logger,
		store:               deps.Store,
		controlStore:        deps.ControlStore,
		i18n:                i18n,
		adminCookieKey:      strings.TrimSpace(deps.AdminCookieKey),
		tenantStores:        deps.TenantStores,
		defaultTenant:       deps.DefaultTenant,
		sessions:            deps.Sessions,
		startedAt:           time.Now().UTC(),
		runnerFor:           deps.RunnerLookup,
		readyCheck:          deps.ReadyCheck,
		dynamicOIDC:         auth.NewDynamicOIDCManager(deps.Config.AllowPrivateIntegrations),
		templates:           templates,
		iconAssets:          make(map[string]dashboardIconAsset),
		localLoginAttempts:  make(map[string]localLoginAttempt),
		adminAccessAttempts: make(map[string]localLoginAttempt),
		bootstrapAttempts:   make(map[string]localLoginAttempt),
		usedResetTokens:     make(map[string]time.Time),
	}
	s.resetAttempts = make(map[string][]time.Time)
	s.loadPersistedRateLimitAttempts(context.Background())
	s.announceSetupToken(context.Background())
	s.appMux = s.buildAppMux()
	s.handler, err = s.routes()
	if err != nil {
		return nil, fmt.Errorf("build routes: %w", err)
	}

	return s, nil
}

func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	mtlsCfg, err := BuildRemoteNodeMTLSServerTLSConfig(s.cfg.RemoteNodeMTLSCAFile, s.cfg.RemoteNodeMTLSRequire)
	if err != nil {
		return err
	}
	if mtlsCfg != nil {
		srv.TLSConfig = mtlsCfg
		if s.cfg.TLSCertFile == "" || s.cfg.TLSKeyFile == "" {
			s.logger.Warn("remote-node mTLS CA configured without GOUP_TLS_CERT_FILE/GOUP_TLS_KEY_FILE; client certificate verification only applies when GoUp terminates TLS")
		} else {
			s.logger.Info("remote-node mTLS client certificate verification enabled",
				"require", s.cfg.RemoteNodeMTLSRequire,
				"ca_file", s.cfg.RemoteNodeMTLSCAFile,
			)
		}
	}

	errCh := make(chan error, 1)
	go s.runSecurityStateSweeper(ctx)
	go func() {
		if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
			errCh <- srv.ListenAndServeTLS(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
			return
		}
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
		err := <-errCh
		if err != nil && err != http.ErrServerClosed {
			return err
		}
		return nil
	}
}
