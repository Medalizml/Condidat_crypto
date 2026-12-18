package vaultline

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testKey = "test-secret-key"

// newTestConnector starts a fake vendor and returns a Connector that uses it.
func newTestConnector(t *testing.T, cfg Config, handler http.HandlerFunc) *Connector {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	cfg.BaseURL, cfg.APIKey = server.URL, testKey
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"VAULTLINE_URL":     " http://vaultline.test:8085\n",
		"VAULTLINE_API_KEY": "\tsome-key ",
	}
	cfg := ConfigFromEnv(func(name string) string { return env[name] })
	if cfg.BaseURL != "http://vaultline.test:8085" || cfg.APIKey != "some-key" {
		t.Errorf("got URL %q and key %q", cfg.BaseURL, cfg.APIKey)
	}

	empty := ConfigFromEnv(func(string) string { return "" })
	if empty.BaseURL != "" || empty.APIKey != "" {
		t.Errorf("want no default, got URL %q and key %q", empty.BaseURL, empty.APIKey)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	tests := map[string]Config{
		"missing URL":  {APIKey: testKey},
		"missing key":  {BaseURL: "http://vaultline.test"},
		"relative URL": {BaseURL: "vaultline.test:8085", APIKey: testKey},
		"bad scheme":   {BaseURL: "ftp://vaultline.test", APIKey: testKey},
		"no host":      {BaseURL: "http://", APIKey: testKey},
		"unparsable":   {BaseURL: "http://%zz", APIKey: testKey},
	}
	for name, cfg := range tests {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestGetSendsKeyUnderBasePath(t *testing.T) {
	var path, key string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, key = r.URL.EscapedPath(), r.Header.Get("X-Api-Key")
		w.Write([]byte(`{}`))
	}))
	defer server.Close()
	c, err := New(Config{BaseURL: server.URL + "/clm/", APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}

	var out struct{}
	if err := c.get(context.Background(), "/api/v2/cas/a%2Fb", nil, &out); err != nil {
		t.Fatal(err)
	}
	if path != "/clm/api/v2/cas/a%2Fb" || key != testKey {
		t.Errorf("got path %q and key %q", path, key)
	}
}

func TestGetErrors(t *testing.T) {
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		status  int // 0: not an APIError
		want    string
	}{
		{"unauthorized", reply(401, `{"status":401,"message":"bad key"}`), 401, "bad key"},
		{"not JSON error body", reply(500, "boom"), 500, "Internal Server Error"},
		{"message echoes the key", reply(400, `{"message":"key `+testKey+` refused"}`), 400, "key [redacted] refused"},
		{"long message", reply(400, `{"message":"`+strings.Repeat("x", 500)+`"}`), 400, "x..."},
		{"long message cut inside the key", reply(400, `{"message":"`+strings.Repeat("x", 195)+testKey+`"}`), 400, "x[reda"},
		{"broken JSON", reply(200, `{"results":`), 0, "invalid JSON"},
		{"too large", reply(200, strings.Repeat(" ", maxBodyBytes+1)), 0, "response larger than"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := newTestConnector(t, Config{}, test.handler)
			var out struct{}
			err := c.get(context.Background(), "/api/v2/certificates", nil, &out)
			if err == nil {
				t.Fatal("want an error")
			}
			if msg := err.Error(); !strings.Contains(msg, test.want) || !strings.Contains(msg, "/api/v2/certificates") || strings.Contains(msg, "test-s") {
				t.Errorf("got %q, want it to name the path and contain %q, without the key", msg, test.want)
			}
			var apiErr *APIError
			if errors.As(err, &apiErr) != (test.status != 0) || (apiErr != nil && apiErr.StatusCode != test.status) {
				t.Errorf("got %#v, want status %d", err, test.status)
			}
		})
	}
}

func TestGetTimeoutAndCancel(t *testing.T) {
	release := make(chan struct{})
	c := newTestConnector(t, Config{Timeout: 50 * time.Millisecond}, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	// Runs before the server is closed, so no handler is left waiting.
	t.Cleanup(func() { close(release) })

	var out struct{}
	err := c.get(context.Background(), "/api/v2/certificates", nil, &out)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("timeout: got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = c.get(ctx, "/api/v2/certificates", nil, &out)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: got %v", err)
	}
}

func TestGetDoesNotFollowRedirects(t *testing.T) {
	var reached bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer target.Close()
	c := newTestConnector(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	})

	var out struct{}
	err := c.get(context.Background(), "/api/v2/certificates", nil, &out)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Errorf("got %v, want an APIError with status 302", err)
	}
	if reached {
		t.Error("the redirect target got a request, and with it the API key")
	}
}
