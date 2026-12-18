// Command server serves the VaultLine inventory over HTTP.
//
// It is configured by VAULTLINE_URL and VAULTLINE_API_KEY, both required, and
// LISTEN_ADDR, 127.0.0.1:8080 by default.
package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/api"
	"github.com/CryptoNext-Security/cryptonext-go-challenge/vaultline"
)

// defaultListenAddr is loopback only: the service has no authentication.
const defaultListenAddr = "127.0.0.1:8080"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// run listens and serves until the server fails.
func run(logger *slog.Logger) error {
	srv, err := newServer(os.Getenv, logger)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	logger.Info("listening", "address", listener.Addr().String())
	return srv.Serve(listener)
}

// newServer builds the server from the environment, read through getenv.
func newServer(getenv func(string) string, logger *slog.Logger) (*http.Server, error) {
	cfg := vaultline.ConfigFromEnv(getenv)
	cfg.Logger = logger
	c, err := vaultline.New(cfg)
	if err != nil {
		return nil, err
	}
	addr := strings.TrimSpace(getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = defaultListenAddr
	}
	return &http.Server{
		Addr:              addr,
		Handler:           api.NewHandler(c, logger),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Longer than a scan, so that its 504 can still be written.
		WriteTimeout: api.ScanTimeout + 10*time.Second,
		ErrorLog:     slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}, nil
}
