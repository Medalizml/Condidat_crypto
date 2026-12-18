package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
	"github.com/CryptoNext-Security/cryptonext-go-challenge/vaultline"
)

const testKey = "test-secret-key"

type scanFunc func(context.Context, connector.PageRequest) (*connector.ScanResult, error)

func (f scanFunc) Scan(ctx context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
	return f(ctx, req)
}

// serve runs one request through the handler and returns the answer and the log.
func serve(c connector.Connector, r *http.Request) (*httptest.ResponseRecorder, string) {
	var log bytes.Buffer
	w := httptest.NewRecorder()
	NewHandler(c, slog.New(slog.NewTextHandler(&log, nil))).ServeHTTP(w, r)
	return w, log.String()
}

func get(target string) *http.Request {
	return httptest.NewRequest(http.MethodGet, target, nil)
}

// errorMessage returns the message of a JSON error answer.
func errorMessage(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] == "" {
		t.Fatalf("body %q is not a JSON error", w.Body)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type %q", got)
	}
	return body["error"]
}

// vendorConnector returns a VaultLine connector over a fake vendor.
func vendorConnector(t *testing.T, timeout time.Duration, vendor http.HandlerFunc) connector.Connector {
	t.Helper()
	server := httptest.NewServer(vendor)
	t.Cleanup(server.Close)
	c, err := vaultline.New(vaultline.Config{
		BaseURL: server.URL,
		APIKey:  testKey,
		Timeout: timeout,
		Logger:  slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestScanReturnsTheResult(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := &connector.ScanResult{
		Assets: []connector.Asset{{ID: "ab", Subject: "CN=a", NotBefore: at, NotAfter: at, KeySize: 2048}},
		Page:   connector.PageDetails{TotalElements: 9, PageNumber: 2, PageSize: 4, NumberOfElementsInPage: 1},
	}
	c := scanFunc(func(ctx context.Context, _ connector.PageRequest) (*connector.ScanResult, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > ScanTimeout {
			t.Errorf("deadline %v, %v; want within %v", deadline, ok, ScanTimeout)
		}
		return want, nil
	})
	w, _ := serve(c, get("/scan?page=2&pageSize=4"))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q", w.Code, w.Header().Get("Content-Type"))
	}
	var got connector.ScanResult
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(&got, want) {
		t.Errorf("got %s, %v", w.Body, err)
	}
}

func TestScanEmptyPageHasAnAssetsArray(t *testing.T) {
	c := scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
		return &connector.ScanResult{Assets: []connector.Asset{}}, nil
	})
	w, _ := serve(c, get("/scan"))
	if !strings.Contains(w.Body.String(), `"assets":[]`) {
		t.Errorf("body %s", w.Body)
	}
}

func TestScanPageParameters(t *testing.T) {
	tests := map[string]connector.PageRequest{
		"":                    {Page: 0, PageSize: 50},
		"page=3":              {Page: 3, PageSize: 50},
		"pageSize=7":          {Page: 0, PageSize: 7},
		"page=2&pageSize=100": {Page: 2, PageSize: 100},
		"other=x&other=y":     {Page: 0, PageSize: 50},
	}
	for query, want := range tests {
		var got []connector.PageRequest
		c := scanFunc(func(_ context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
			got = append(got, req)
			return &connector.ScanResult{Assets: []connector.Asset{}}, nil
		})
		w, _ := serve(c, get("/scan?"+query))
		if w.Code != http.StatusOK || len(got) != 1 || got[0] != want {
			t.Errorf("%q: status %d, scanned %v, want %v", query, w.Code, got, want)
		}
	}
}

func TestScanRejectsUnreadableParameters(t *testing.T) {
	c := scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
		t.Error("Scan was called")
		return nil, errors.New("unexpected")
	})
	tests := map[string]string{
		"page=a":                    "page must be an integer",
		"page=":                     "page must be an integer",
		"pageSize=":                 "pageSize must be an integer",
		"pageSize=1.5":              "pageSize must be an integer",
		"page=99999999999999999999": "page must be an integer",
		"page=1&page=2":             "page is given more than once",
		"pageSize=5&pageSize=5":     "pageSize is given more than once",
		"pageSize=%zz":              "malformed query string",
		"pageSize=5;page=1":         "malformed query string",
	}
	for query, want := range tests {
		w, _ := serve(c, get("/scan?"+query))
		if got := errorMessage(t, w); w.Code != http.StatusBadRequest || got != want {
			t.Errorf("%q: status %d, %q; want 400, %q", query, w.Code, got, want)
		}
	}
}

func TestScanRejectsOutOfBoundsPages(t *testing.T) {
	c := vendorConnector(t, 0, func(http.ResponseWriter, *http.Request) {
		t.Error("the vendor was called")
	})
	for _, query := range []string{"pageSize=0", "pageSize=101", "page=-1", "page=9223372036854775807"} {
		w, log := serve(c, get("/scan?"+query))
		if errorMessage(t, w); w.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d", query, w.Code)
		}
		if log != "" {
			t.Errorf("%q: logged %s", query, log)
		}
	}
}

func TestScanVendorFailures(t *testing.T) {
	// answer is a vendor that repeats the key it was sent.
	answer := func(status int, format string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			fmt.Fprintf(w, format, r.Header.Get("X-Api-Key"))
		}
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	unreachable, err := vaultline.New(vaultline.Config{BaseURL: closed.URL, APIKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	// The handler is released before the server is closed: cleanups run last first.
	release := make(chan struct{})
	slow := vendorConnector(t, 10*time.Millisecond, func(http.ResponseWriter, *http.Request) { <-release })
	t.Cleanup(func() { close(release) })

	tests := map[string]struct {
		connector connector.Connector
		status    int
		message   string
	}{
		"unauthorized": {vendorConnector(t, 0, answer(401, `{"message":"bad key %s"}`)), 502, "vendor request failed"},
		"server error": {vendorConnector(t, 0, answer(500, `{"message":"boom %s"}`)), 502, "vendor request failed"},
		"invalid JSON": {vendorConnector(t, 0, answer(200, `{"%s`)), 502, "vendor request failed"},
		"unreachable":  {unreachable, 502, "vendor request failed"},
		"slow vendor":  {slow, 504, "vendor timed out"},
		"deadline": {scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
			return nil, fmt.Errorf("vaultline: waiting for CA: %w", context.DeadlineExceeded)
		}), 504, "vendor timed out"},
	}
	for name, test := range tests {
		w, log := serve(test.connector, get("/scan?page=1&pageSize=20"))
		if got := errorMessage(t, w); w.Code != test.status || got != test.message {
			t.Errorf("%s: status %d, %q; want %d, %q", name, w.Code, got, test.status, test.message)
		}
		if strings.Contains(w.Body.String(), testKey) || strings.Contains(log, testKey) {
			t.Errorf("%s: the API key leaked: body %s, log %s", name, w.Body, log)
		}
		if !strings.Contains(log, "page=1 pageSize=20 error=") {
			t.Errorf("%s: log %q", name, log)
		}
	}
}

func TestScanDoesNotSendTheErrorToTheClient(t *testing.T) {
	c := scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
		return nil, errors.New("internal detail " + testKey)
	})
	w, _ := serve(c, get("/scan"))
	if got := errorMessage(t, w); w.Code != http.StatusBadGateway || got != "vendor request failed" {
		t.Errorf("status %d, %q", w.Code, got)
	}
}

func TestScanWritesNothingWhenTheClientLeft(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := scanFunc(func(ctx context.Context, _ connector.PageRequest) (*connector.ScanResult, error) {
		cancel()
		<-ctx.Done()
		return nil, ctx.Err()
	})
	w, log := serve(c, get("/scan").WithContext(ctx))
	if w.Body.Len() != 0 || len(w.Header()) != 0 || log != "" {
		t.Errorf("wrote %q, %v; logged %q", w.Body, w.Header(), log)
	}
}

func TestUnknownRoutes(t *testing.T) {
	c := scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
		t.Error("Scan was called")
		return nil, io.EOF
	})
	tests := []struct {
		method, target string
		status         int
	}{
		{http.MethodPost, "/scan", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/scan/1", http.StatusNotFound},
	}
	for _, test := range tests {
		if w, _ := serve(c, httptest.NewRequest(test.method, test.target, nil)); w.Code != test.status {
			t.Errorf("%s %s: status %d, want %d", test.method, test.target, w.Code, test.status)
		}
	}
}
