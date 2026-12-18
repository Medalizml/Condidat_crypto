// Package api serves a connector over HTTP.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
	"github.com/CryptoNext-Security/cryptonext-go-challenge/vaultline"
)

const (
	// ScanTimeout bounds one GET /scan. A page can take several vendor
	// requests, each with its own timeout.
	ScanTimeout = 30 * time.Second

	// summaryWriteTimeout is the time left to write once a page of a summary is
	// asked for: its scan, then the answer.
	summaryWriteTimeout = ScanTimeout + 10*time.Second

	defaultPage = 0
	// defaultPageSize is one vendor request: VaultLine returns at most 50.
	defaultPageSize = 50
)

type handler struct {
	connector connector.Connector
	logger    *slog.Logger
}

// NewHandler returns the routes of the service over c. Vendor failures are
// logged to logger, never sent to the client.
//
// GET /scan returns one page of the inventory, a connector.ScanResult. The
// query parameters are page (0-based, default 0) and pageSize (1 to 100,
// default 50). An error is answered with {"error": "..."}: 400 for a parameter
// that cannot be used, 502 for a vendor failure, 504 for a vendor timeout.
//
// GET /summary counts the whole inventory, reading every page on each request:
//
//	{"total": 3, "counted": 3, "expired": 1, "quantumVulnerable": 3,
//	 "byKey": {"ECDSA-P256": 1, "RSA-2048": 2}}
//
// total is the vendor's count and counted the certificates read: an unreadable
// one is left out of every other number. A page that fails is answered with the
// 502 or 504 of GET /scan, never with partial counts.
func NewHandler(c connector.Connector, logger *slog.Logger) http.Handler {
	h := &handler{connector: c, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /scan", h.scan)
	mux.HandleFunc("GET /summary", h.summary)
	return mux
}

func (h *handler) scan(w http.ResponseWriter, r *http.Request) {
	req, err := pageRequest(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), ScanTimeout)
	defer cancel()

	result, err := h.connector.Scan(ctx, req)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, result)
	// The connector owns the bounds of a page. Its message holds only numbers.
	case errors.Is(err, vaultline.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		h.vendorFailure(w, r, "api: scan failed", err, "page", req.Page, "pageSize", req.PageSize)
	}
}

// vendorFailure answers a request the vendor did not serve. It logs message
// with attrs and err. Nothing is written or logged if the client left.
func (h *handler) vendorFailure(w http.ResponseWriter, r *http.Request, message string, err error, attrs ...any) {
	if r.Context().Err() != nil {
		// The client left: there is nobody to answer.
		return
	}
	// The error can quote the vendor, so only the log gets it.
	h.logger.ErrorContext(r.Context(), message, append(attrs, "error", err)...)
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusGatewayTimeout, "vendor timed out")
		return
	}
	writeError(w, http.StatusBadGateway, "vendor request failed")
}

// pageRequest reads page and pageSize from a query string. It does not check
// their bounds: the connector does. Other parameters are ignored.
func pageRequest(rawQuery string) (connector.PageRequest, error) {
	// r.URL.Query() would drop a malformed pair, and the default would be used.
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return connector.PageRequest{}, errors.New("malformed query string")
	}
	page, err := intParam(query, "page", defaultPage)
	if err != nil {
		return connector.PageRequest{}, err
	}
	pageSize, err := intParam(query, "pageSize", defaultPageSize)
	if err != nil {
		return connector.PageRequest{}, err
	}
	return connector.PageRequest{Page: page, PageSize: pageSize}, nil
}

// intParam returns the integer value of name, or def if the query has none.
func intParam(query url.Values, name string, def int) (int, error) {
	values, ok := query[name]
	if !ok {
		return def, nil
	}
	if len(values) > 1 {
		return 0, fmt.Errorf("%s is given more than once", name)
	}
	n, err := strconv.Atoi(values[0])
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return n, nil
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// writeJSON encodes v before writing the status, so that a value that cannot
// be encoded is not answered as a success.
func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status, body = http.StatusInternalServerError, []byte(`{"error":"internal error"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// A failed write means the client left.
	_, _ = w.Write(append(body, '\n'))
}
