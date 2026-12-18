package vaultline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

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
