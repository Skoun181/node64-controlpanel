package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ipv64net/node64/internal/config"
	"github.com/ipv64net/node64/internal/i18n"
	"github.com/ipv64net/node64/internal/logging"
	"github.com/ipv64net/node64/internal/module"
	"github.com/ipv64net/node64/internal/secrets"
	"github.com/ipv64net/node64/internal/store"
	nodesync "github.com/ipv64net/node64/internal/sync"
	"github.com/ipv64net/node64/internal/web"
)

func runPanel(cfg *config.Config) error {
	ctx := context.Background()
	logger := logging.New(cfg.LogLevel, cfg.LogFormat, os.Stdout)
	defer logger.Close()
	if err := os.MkdirAll(cfg.DataDir, 0750); err != nil {
		return err
	}
	raw, err := os.ReadFile(os.Getenv("PANEL_KEY_FILE"))
	if err != nil {
		return err
	}
	box, err := secrets.New(raw)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath(), cfg.BackupDir(), logger.Slog())
	if err != nil {
		return err
	}
	defer st.Close()
	core, err := store.CoreMigrations()
	if err != nil {
		return err
	}
	if err = st.Migrate(ctx, "core", core); err != nil {
		return err
	}
	st.SetTOTPCodec(box.Encrypt, box.Decrypt)
	if err = firstAdminFromEnv(ctx, cfg, st, logger.Slog()); err != nil {
		return err
	}
	host := strings.ToLower(os.Getenv("PANEL_HOST"))
	if strings.ContainsAny(host, " /?#@\\") {
		return errors.New("invalid PANEL_HOST")
	}
	bundle, err := i18n.Load()
	if err != nil {
		return err
	}
	s, err := web.New(web.Deps{PanelDirect: host == "", PanelHost: host, Cfg: cfg, Store: st, Box: box, Log: logger, I18n: bundle, Modules: module.NewRegistry(st, logger.Slog()), Sync: nodesync.NoOp{}, Version: "1.1.0", StartedAt: time.Now()})
	if err != nil {
		return err
	}
	h, err := s.PanelHandler()
	if err != nil {
		return err
	}
	srv := http.Server{Addr: cfg.BindAddr + ":8443", Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	addr := os.Getenv("PANEL_IP")
	if addr == "" {
		addr = "127.0.0.1"
	}
	pair, err := web.PanelCertificate(cfg, addr)
	if err != nil {
		return err
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	logger.Slog().Info("Control Panel HTTPS", "listen", srv.Addr, "version", s.Version)
	return srv.ListenAndServeTLS("", "")
}
