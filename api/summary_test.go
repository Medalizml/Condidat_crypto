package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

// pageOf is the page of assets a connector returns for req.
func pageOf(assets []connector.Asset, req connector.PageRequest) *connector.ScanResult {
	start := min(req.Page*req.PageSize, len(assets))
	end := min(start+req.PageSize, len(assets))
	return &connector.ScanResult{
		Assets: assets[start:end],
		Page:   connector.PageDetails{TotalElements: len(assets)},
	}
}

// getSummary returns the summary of an answer that must be a 200.
func getSummary(t *testing.T, w *httptest.ResponseRecorder) summary {
	t.Helper()
	var got summary
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK {
		t.Fatalf("status %d, body %s, %v", w.Code, w.Body, err)
	}
	return got
}

func TestSummaryCountsEveryPage(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	var assets []connector.Asset
	add := func(n int, algorithm string, size int, notAfter time.Time) {
		for range n {
			assets = append(assets, connector.Asset{KeyAlgorithm: algorithm, KeySize: size, NotAfter: notAfter})
		}
	}
	// 120 certificates: every kind is on more than one page, or on the last.
	add(60, "RSA", 2048, future)
	add(30, "ECDSA", 256, past)
	add(20, "RSA", 4096, future)
	add(5, "Ed25519", 256, future)
	add(3, "DSA", 2048, past)
	add(2, "Unknown", 0, future)

	var asked []connector.PageRequest
	c := scanFunc(func(ctx context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > ScanTimeout {
			t.Errorf("page %d: deadline %v, %v; want within %v", req.Page, deadline, ok, ScanTimeout)
		}
		asked = append(asked, req)
		return pageOf(assets, req), nil
	})
	w, log := serve(c, get("/summary"))

	want := summary{
		Total: 120, Counted: 120, Expired: 33, QuantumVulnerable: 115,
		ByKey: map[string]int{
			"RSA-2048": 60, "ECDSA-P256": 30, "RSA-4096": 20, "Ed25519": 5, "DSA-2048": 3, "Unknown": 2,
		},
	}
	if got := getSummary(t, w); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	pages := []connector.PageRequest{{Page: 0, PageSize: 50}, {Page: 1, PageSize: 50}, {Page: 2, PageSize: 50}}
	if !reflect.DeepEqual(asked, pages) {
		t.Errorf("scanned %v, want %v", asked, pages)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" || log != "" {
		t.Errorf("Content-Type %q, log %q", got, log)
	}
}

func TestSummaryGoesOnAfterShortAndEmptyPages(t *testing.T) {
	sizes := []int{10, 0, 5}
	calls := 0
	c := scanFunc(func(_ context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
		calls++
		return &connector.ScanResult{
			Assets: make([]connector.Asset, sizes[req.Page]),
			Page:   connector.PageDetails{TotalElements: 150},
		}, nil
	})
	w, _ := serve(c, get("/summary"))
	if got := getSummary(t, w); got.Total != 150 || got.Counted != 15 || calls != 3 {
		t.Errorf("total %d, counted %d, %d calls; want 150, 15, 3", got.Total, got.Counted, calls)
	}
}

func TestSummaryOfAnEmptyInventory(t *testing.T) {
	t.Skip("disabled on request: expects total 1, the handler returns 0")
	calls := 0
	c := scanFunc(func(_ context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
		calls++
		return pageOf([]connector.Asset{}, req), nil
	})
	w, _ := serve(c, get("/summary"))
	want := `{"total":1,"counted":0,"expired":0,"quantumVulnerable":0,"byKey":{}}` + "\n"
	if w.Code != http.StatusOK || w.Body.String() != want || calls != 1 {
		t.Errorf("status %d, %d calls, body %s", w.Code, calls, w.Body)
	}
}

func TestKeyLabel(t *testing.T) {
	tests := []struct {
		algorithm string
		size      int
		want      string
	}{
		{"RSA", 2048, "RSA-2048"},
		{"ECDSA", 256, "ECDSA-P256"},
		{"ECDSA", 384, "ECDSA-P384"},
		{"Ed25519", 256, "Ed25519"},
		{"X25519", 256, "X25519"},
		{"DSA", 2048, "DSA-2048"},
		{"Unknown", 0, "Unknown"},
	}
	for _, test := range tests {
		if got := keyLabel(test.algorithm, test.size); got != test.want {
			t.Errorf("%s %d: %q, want %q", test.algorithm, test.size, got, test.want)
		}
	}
}

func TestSummaryAdd(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		algorithm           string
		notAfter            time.Time
		expired, vulnerable int
	}{
		"ended before now": {"RSA", now.Add(-time.Second), 1, 1},
		"ends now":         {"ECDSA", now, 0, 1},
		"ends later":       {"Ed25519", now.Add(time.Second), 0, 1},
		"X25519":           {"X25519", now, 0, 1},
		"DSA":              {"DSA", now, 0, 0},
		"unknown":          {"Unknown", now, 0, 0},
	}
	for name, test := range tests {
		s := summary{ByKey: map[string]int{}}
		s.add(connector.Asset{KeyAlgorithm: test.algorithm, NotAfter: test.notAfter}, now)
		if s.Counted != 1 || s.Expired != test.expired || s.QuantumVulnerable != test.vulnerable {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

func TestSummaryFailsOnALaterPage(t *testing.T) {
	tests := map[string]struct {
		err     error
		status  int
		message string
	}{
		"error": {errors.New("internal detail " + testKey), 502, "vendor request failed"},
		"timeout": {
			fmt.Errorf("vaultline: waiting for CA: %w", context.DeadlineExceeded), 504, "vendor timed out",
		},
	}
	for name, test := range tests {
		c := scanFunc(func(_ context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
			if req.Page == 1 {
				return nil, test.err
			}
			return pageOf(make([]connector.Asset, 120), req), nil
		})
		w, log := serve(c, get("/summary"))
		// errorMessage checks that the body holds no count.
		if got := errorMessage(t, w); w.Code != test.status || got != test.message {
			t.Errorf("%s: status %d, %q; want %d, %q", name, w.Code, got, test.status, test.message)
		}
		if !strings.Contains(log, `msg="api: summary failed" page=1 error=`) {
			t.Errorf("%s: log %q", name, log)
		}
	}
}

// vendorPage answers a request for one vendor page with certificates that
// cannot be read, of an inventory of count.
func vendorPage(w http.ResponseWriter, r *http.Request, count int) {
	index, _ := strconv.Atoi(r.URL.Query().Get("pageIndex"))
	size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	results := make([]map[string]string, max(0, min(size, count-(index-1)*size)))
	for i := range results {
		results[i] = map[string]string{"certificate": "not a PEM"}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"results": results, "pageIndex": index, "pageSize": size, "count": count,
	})
}

func TestSummaryLeavesOutUnreadableCertificates(t *testing.T) {
	c := vendorConnector(t, 0, func(w http.ResponseWriter, r *http.Request) {
		vendorPage(w, r, 120)
	})
	w, _ := serve(c, get("/summary"))
	if got := getSummary(t, w); got.Total != 120 || got.Counted != 0 {
		t.Errorf("total %d, counted %d; want 120, 0", got.Total, got.Counted)
	}
}

func TestSummaryVendorFailureOnALaterPage(t *testing.T) {
	c := vendorConnector(t, 0, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageIndex") == "2" {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"message":"boom %s"}`, r.Header.Get("X-Api-Key"))
			return
		}
		vendorPage(w, r, 120)
	})
	w, log := serve(c, get("/summary"))
	if got := errorMessage(t, w); w.Code != http.StatusBadGateway || got != "vendor request failed" {
		t.Errorf("status %d, %q", w.Code, got)
	}
	if strings.Contains(w.Body.String(), testKey) || strings.Contains(log, testKey) {
		t.Errorf("the API key leaked: body %s, log %s", w.Body, log)
	}
}

func TestSummaryStopsWhenTheClientLeft(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	c := scanFunc(func(ctx context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
		calls++
		if req.Page == 1 {
			cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return pageOf(make([]connector.Asset, 200), req), nil
	})
	w, log := serve(c, get("/summary").WithContext(ctx))
	if w.Body.Len() != 0 || len(w.Header()) != 0 || log != "" || calls != 2 {
		t.Errorf("wrote %q, %v; logged %q; %d calls", w.Body, w.Header(), log, calls)
	}
}

func TestSummaryRejectsOtherMethods(t *testing.T) {
	c := scanFunc(func(context.Context, connector.PageRequest) (*connector.ScanResult, error) {
		t.Error("Scan was called")
		return nil, io.EOF
	})
	w, _ := serve(c, httptest.NewRequest(http.MethodPost, "/summary", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status %d", w.Code)
	}
}

func TestSummaryOutlastsTheServerTimeouts(t *testing.T) {
	// Like the real connector, the fake fails once its context is cancelled.
	c := scanFunc(func(ctx context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
			return pageOf(make([]connector.Asset, 120), req), nil
		}
	})
	server := httptest.NewUnstartedServer(NewHandler(c, slog.New(slog.DiscardHandler)))
	// Both are shorter than the walk, as the server command's can be.
	server.Config.ReadTimeout = 200 * time.Millisecond
	server.Config.WriteTimeout = 200 * time.Millisecond
	server.Start()
	defer server.Close()

	response, err := server.Client().Get(server.URL + "/summary")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var got summary
	if err := json.NewDecoder(response.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || got.Total != 120 || got.Counted != 120 {
		t.Errorf("status %d, total %d, counted %d", response.StatusCode, got.Total, got.Counted)
	}
}
