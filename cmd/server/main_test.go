package main

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/api"
)

func TestNewServer(t *testing.T) {
	tests := map[string]struct{ listen, want string }{
		"default":  {"", "127.0.0.1:8080"},
		"blank":    {"  ", "127.0.0.1:8080"},
		"override": {" 127.0.0.1:9090\n", "127.0.0.1:9090"},
	}
	for name, test := range tests {
		env := map[string]string{
			"VAULTLINE_URL":     "http://127.0.0.1:8085",
			"VAULTLINE_API_KEY": "key",
			"LISTEN_ADDR":       test.listen,
		}
		srv, err := newServer(func(k string) string { return env[k] }, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if srv.Addr != test.want || srv.Handler == nil {
			t.Errorf("%s: address %q, handler %v; want %q", name, srv.Addr, srv.Handler, test.want)
		}
		if srv.ReadHeaderTimeout <= 0 || srv.WriteTimeout <= api.ScanTimeout {
			t.Errorf("%s: timeouts %v, %v", name, srv.ReadHeaderTimeout, srv.WriteTimeout)
		}
	}
}

func TestNewServerNeedsTheVendorConfiguration(t *testing.T) {
	for _, missing := range []string{"VAULTLINE_URL", "VAULTLINE_API_KEY"} {
		env := map[string]string{
			"VAULTLINE_URL":     "http://127.0.0.1:8085",
			"VAULTLINE_API_KEY": "key",
		}
		delete(env, missing)
		_, err := newServer(func(k string) string { return env[k] }, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("without %s: %v", missing, err)
		}
	}
}
