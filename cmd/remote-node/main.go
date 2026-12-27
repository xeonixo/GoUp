package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"goup/internal/config"
	"goup/internal/monitor"
	"goup/internal/remotenode"
)

func main() {
	monitor.SetAllowPrivateTargets(config.MonitorAllowPrivateFromEnv())
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := remotenode.LoadConfigFromEnv()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	for _, warning := range cfg.Warnings {
		logger.Warn("configuration warning", "message", warning)
	}

	agent, err := remotenode.New(cfg, logger)
	if err != nil {
		logger.Error("invalid TLS configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := agent.Run(ctx); err != nil {
		logger.Error("remote node agent failed", "error", err)
		os.Exit(1)
	}
}
