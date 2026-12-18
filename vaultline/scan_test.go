package vaultline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

// vendorCert is a certificate as the fake vendor lists it.
type vendorCert struct {
	ID          string `json:"id"`
	Serial      string `json:"serial"`
	Certificate string `json:"certificate"`
	IssuerID    string `json:"issuerId"`
	NotAfter    string `json:"notAfter"`
}

// writePage answers a certificate list request, echoing what was asked.
func writePage(w http.ResponseWriter, r *http.Request, count int, certs []vendorCert) {
	index, size := r.URL.Query().Get("pageIndex"), r.URL.Query().Get("pageSize")
	json.NewEncoder(w).Encode(map[string]any{
		"results":   certs,
		"pageIndex": json.Number(index),
		"pageSize":  json.Number(size),
		"count":     count,
	})
}

func TestScanAsksForTheRightPage(t *testing.T) {
	var queries []string
	var key string
	// The certificates are empty, so all of them are skipped.
	discard := slog.New(slog.DiscardHandler)
	c := newTestConnector(t, Config{Logger: discard}, func(w http.ResponseWriter, r *http.Request) {
		queries, key = append(queries, r.URL.Path+"?"+r.URL.RawQuery), r.Header.Get("X-Api-Key")
		size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		writePage(w, r, 2012, make([]vendorCert, size))
	})
	tests := []struct {
		page, size int
		want       []string
	}{
		{0, 1, []string{"/api/v2/certificates?pageIndex=1&pageSize=1"}},
		{3, 50, []string{"/api/v2/certificates?pageIndex=4&pageSize=50"}},
		// Item 300 starts the 7th vendor page of 50.
		{3, 100, []string{"/api/v2/certificates?pageIndex=7&pageSize=50", "/api/v2/certificates?pageIndex=8&pageSize=50"}},
	}
	for _, test := range tests {
		queries = nil
		result, err := c.Scan(context.Background(), connector.PageRequest{Page: test.page, PageSize: test.size})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(queries, test.want) || key != testKey {
			t.Errorf("got %q with key %q, want %q", queries, key, test.want)
		}
		want := connector.PageDetails{TotalElements: 2012, PageNumber: test.page, PageSize: test.size}
		if result.Page != want {
			t.Errorf("got %+v, want %+v", result.Page, want)
		}
	}
}

// Like the real vendor, the fake one returns at most 50 certificates a page.
func TestScanWalksAVendorThatCapsPageSize(t *testing.T) {
	signer := newECDSAKey(t)
	var inventory []vendorCert
	var ids []string
	for i := range 150 {
		der := newCertificate(t, strconv.Itoa(i), false, &signer.PublicKey, signer)
		inventory = append(inventory, vendorCert{Certificate: toPEM(der)})
		ids = append(ids, sha256Hex(der))
	}
	for _, count := range []int{0, 120, 150} {
		c := newTestConnector(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
			index, _ := strconv.Atoi(r.URL.Query().Get("pageIndex"))
			size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
			size = min(size, 50)
			start := min((index-1)*size, count)
			json.NewEncoder(w).Encode(map[string]any{
				"results":   inventory[start:min(start+size, count)],
				"pageIndex": index,
				"pageSize":  size,
				"count":     count,
			})
		})
		for _, size := range []int{1, 7, 50, 51, 70, 99, 100} {
			var got []string
			// One page more than the inventory needs: it must be empty.
			for page := range (count+size-1)/size + 1 {
				result, err := c.Scan(context.Background(), connector.PageRequest{Page: page, PageSize: size})
				if err != nil {
					t.Fatalf("count %d, size %d, page %d: %v", count, size, page, err)
				}
				if want := max(0, min(size, count-page*size)); len(result.Assets) != want {
					t.Errorf("count %d, size %d, page %d: got %d assets, want %d", count, size, page, len(result.Assets), want)
				}
				for _, asset := range result.Assets {
					got = append(got, asset.ID)
				}
			}
			if !slices.Equal(got, ids[:count]) {
				t.Errorf("count %d, size %d: the walk did not return every certificate once, in order", count, size)
			}
		}
	}
}

func TestScanStopsOnTheVendorCount(t *testing.T) {
	tests := []struct {
		name     string
		count    int
		lengths  []int // results of each vendor page served
		wantFail bool
	}{
		{"ends on a full vendor page", 50, []int{50}, false},
		{"ends on a short vendor page", 60, []int{50, 10}, false},
		{"first vendor page short before the end", 120, []int{10}, true},
		{"second vendor page short before the end", 120, []int{50, 10}, true},
		{"no results before the end", 120, []int{0}, true},
	}
	for _, test := range tests {
		requests := 0
		c := newTestConnector(t, Config{Logger: slog.New(slog.DiscardHandler)}, func(w http.ResponseWriter, r *http.Request) {
			length := 0
			if requests < len(test.lengths) {
				length = test.lengths[requests]
			}
			requests++
			writePage(w, r, test.count, make([]vendorCert, length))
		})
		_, err := c.Scan(context.Background(), connector.PageRequest{PageSize: 100})
		if (err != nil) != test.wantFail || requests != len(test.lengths) {
			t.Errorf("%s: got %v after %d requests", test.name, err, requests)
		}
	}
}

func TestScanRejectsInvalidRequest(t *testing.T) {
	c := newTestConnector(t, Config{}, func(http.ResponseWriter, *http.Request) {
		t.Error("want no vendor call")
	})
	for _, req := range []connector.PageRequest{
		{Page: 0, PageSize: -1},
		{Page: 0, PageSize: 0},
		{Page: 0, PageSize: 101},
		{Page: -1, PageSize: 10},
		{Page: math.MaxInt, PageSize: 10},
		{Page: math.MaxInt, PageSize: 1},
		{Page: math.MaxInt / 100, PageSize: 100},
	} {
		result, err := c.Scan(context.Background(), req)
		if result != nil || !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%+v: got %v, %v", req, result, err)
		}
	}
}

func TestScanBuildsAssets(t *testing.T) {
	signer := newECDSAKey(t)
	ca := newCertificate(t, "ca", true, &signer.PublicKey, signer)
	leaf := newCertificate(t, "leaf", false, &newECDSAKey(t).PublicKey, signer)
	casAsked := 0
	c := newTestConnector(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/cas/ca-1":
			casAsked++
			writeCA(w, toPEM(ca))
		case "/api/v2/cas/gone":
			http.NotFound(w, r)
		default:
			writePage(w, r, 2, []vendorCert{
				{ID: "1", Certificate: toPEM(leaf), IssuerID: "ca-1", NotAfter: "1999-01-01 00:00:00"},
				{ID: "2", Certificate: toPEM(leaf), IssuerID: "gone"},
			})
		}
	})

	for page := range 2 {
		result, err := c.Scan(context.Background(), connector.PageRequest{Page: page, PageSize: 2})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Assets) != 2 || result.Page.NumberOfElementsInPage != 2 {
			t.Fatalf("got %+v", result)
		}
		first, second := result.Assets[0], result.Assets[1]
		if first.ID != sha256Hex(leaf) || first.ParentID != sha256Hex(ca) || !first.NotAfter.Equal(testNotAfter) {
			t.Errorf("got %+v", first)
		}
		if second.ParentID != "" {
			t.Errorf("CA not found: got parent %q", second.ParentID)
		}
	}
	if casAsked != 1 {
		t.Errorf("got %d CA requests over two pages, want 1", casAsked)
	}
}

func TestScanSkipsUnreadableCertificates(t *testing.T) {
	signer := newECDSAKey(t)
	good := newCertificate(t, "good", false, &signer.PublicKey, signer)
	var logs bytes.Buffer
	c := newTestConnector(t, Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v2/cas/") {
			t.Error("want no CA request for a skipped certificate")
		}
		writePage(w, r, 4, []vendorCert{
			{ID: "not-pem", Serial: "0A", Certificate: "garbage", IssuerID: "ca"},
			{ID: "wrong-type", Certificate: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
			{ID: "good", Certificate: toPEM(good)},
			{ID: "bad-der", Certificate: toPEM(good[:20])},
		})
	})

	result, err := c.Scan(context.Background(), connector.PageRequest{PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 1 || result.Assets[0].ID != sha256Hex(good) {
		t.Errorf("got %+v", result.Assets)
	}
	if result.Page.TotalElements != 4 || result.Page.NumberOfElementsInPage != 1 {
		t.Errorf("got %+v", result.Page)
	}
	for _, want := range []string{"id=not-pem serial=0A", "id=wrong-type", "id=bad-der"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("want %q in the log, got %s", want, logs.String())
		}
	}
}

func TestScanEmptyPage(t *testing.T) {
	for _, results := range []string{`[]`, `null`} {
		c := newTestConnector(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"results":`+results+`,"pageIndex":1,"pageSize":10,"count":0}`)
		})
		result, err := c.Scan(context.Background(), connector.PageRequest{PageSize: 10})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(result.Assets)
		if err != nil || string(encoded) != "[]" {
			t.Errorf("results %s: assets encode as %s, %v", results, encoded, err)
		}
	}
}

func TestScanErrors(t *testing.T) {
	signer := newECDSAKey(t)
	leaf := toPEM(newCertificate(t, "leaf", false, &signer.PublicKey, signer))
	tests := map[string]struct {
		status int
		body   string
		want   string
	}{
		"unauthorized":     {401, `{"message":"bad key"}`, "status 401"},
		"server error":     {500, "boom", "status 500"},
		"broken JSON":      {200, `{`, "invalid JSON"},
		"missing count":    {200, `{"results":[],"pageIndex":1,"pageSize":1}`, "is missing"},
		"negative count":   {200, `{"pageIndex":1,"pageSize":1,"count":-1}`, "negative count"},
		"wrong page":       {200, `{"pageIndex":2,"pageSize":1,"count":0}`, "got pageIndex 2"},
		"wrong size":       {200, `{"pageIndex":1,"pageSize":20,"count":0}`, "got pageSize 20"},
		"too many results": {200, `{"results":[{},{}],"pageIndex":1,"pageSize":1,"count":2}`, "2 results"},
		"CA failure": {200, `{"results":[{"certificate":` + quote(leaf) + `,"issuerId":"ca"}],"pageIndex":1,"pageSize":1,"count":1}`,
			"/api/v2/cas/ca"},
	}
	for name, test := range tests {
		c := newTestConnector(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/v2/cas/") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(test.status)
			io.WriteString(w, test.body)
		})
		result, err := c.Scan(context.Background(), connector.PageRequest{PageSize: 1})
		if result != nil || err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), testKey) {
			t.Errorf("%s: got %v, %v; want an error containing %q", name, result, err, test.want)
		}
	}
}

func quote(s string) string {
	quoted, _ := json.Marshal(s)
	return string(quoted)
}

func writeCA(w http.ResponseWriter, pemText string) {
	json.NewEncoder(w).Encode(map[string]string{"certificate": pemText})
}

func TestParentIDAsksOncePerCA(t *testing.T) {
	// The block is not a certificate Go can parse: only its bytes matter.
	der := []byte("any CA bytes")
	var mu sync.Mutex
	requests := map[string]int{}
	c := newTestConnector(t, Config{}, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.EscapedPath()]++
		mu.Unlock()
		writeCA(w, toPEM(der))
	})

	var group sync.WaitGroup
	for range 20 {
		for _, id := range []string{"ca-1", "ca/2"} {
			group.Go(func() {
				got, err := c.parentID(context.Background(), id)
				if err != nil || got != sha256Hex(der) {
					t.Errorf("%s: got %q, %v", id, got, err)
				}
			})
		}
	}
	group.Wait()

	if len(requests) != 2 || requests["/api/v2/cas/ca-1"] != 1 || requests["/api/v2/cas/ca%2F2"] != 1 {
		t.Errorf("want one request per CA, got %v", requests)
	}
}

func TestParentIDEmpty(t *testing.T) {
	var logs bytes.Buffer
	requests := 0
	c := newTestConnector(t, Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if strings.HasSuffix(r.URL.Path, "/gone") {
			http.NotFound(w, r)
			return
		}
		writeCA(w, "not PEM")
	})

	// No identifier to ask for: no request.
	for _, id := range []string{"", ".", ".."} {
		if got, err := c.parentID(context.Background(), id); got != "" || err != nil {
			t.Errorf("%q: got %q, %v", id, got, err)
		}
	}
	if requests != 0 {
		t.Fatalf("got %d requests, want none", requests)
	}

	// Not found and unreadable are answers: empty, logged and cached.
	for _, id := range []string{"gone", "unreadable", "gone", "unreadable"} {
		if got, err := c.parentID(context.Background(), id); got != "" || err != nil {
			t.Errorf("%q: got %q, %v", id, got, err)
		}
	}
	if requests != 2 {
		t.Errorf("got %d requests, want 2", requests)
	}
	for _, want := range []string{"CA not found", "unreadable CA certificate"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("want %q in the log, got %s", want, logs.String())
		}
	}
}

func TestParentIDRetriesAfterFailure(t *testing.T) {
	requests := 0
	c := newTestConnector(t, Config{}, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeCA(w, toPEM([]byte("ca")))
	})

	_, err := c.parentID(context.Background(), "ca")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
		t.Fatalf("got %v, want an APIError with status 500", err)
	}
	if got, err := c.parentID(context.Background(), "ca"); err != nil || got != sha256Hex([]byte("ca")) {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestParentIDWaitCanBeCancelled(t *testing.T) {
	c := newTestConnector(t, Config{}, func(http.ResponseWriter, *http.Request) {
		t.Error("want no request")
	})
	c.caEntry("ca").lock <- struct{}{} // another call is fetching this CA

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.parentID(ctx, "ca"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}
