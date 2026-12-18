package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

// summary counts the certificates of the whole inventory, the answer of
// GET /summary. It holds counters only, whatever the size of the inventory.
type summary struct {
	// Total is the number of certificates the vendor reports.
	Total int `json:"total"`
	// Counted is the number of certificates read and counted below.
	Counted           int `json:"counted"`
	Expired           int `json:"expired"`
	QuantumVulnerable int `json:"quantumVulnerable"`
	// ByKey counts by key label, see keyLabel.
	ByKey map[string]int `json:"byKey"`
}

// add counts asset. It is expired if its validity ended before now.
func (s *summary) add(asset connector.Asset, now time.Time) {
	s.Counted++
	s.ByKey[keyLabel(asset.KeyAlgorithm, asset.KeySize)]++
	if asset.NotAfter.Before(now) {
		s.Expired++
	}
	// The definition of EXOS.md.
	switch asset.KeyAlgorithm {
	case "RSA", "ECDSA", "Ed25519", "X25519":
		s.QuantumVulnerable++
	}
}

// keyLabel names a key algorithm and size: RSA-2048, ECDSA-P256, Ed25519. A
// size of 0 is one the connector does not know.
func keyLabel(algorithm string, size int) string {
	switch {
	case size == 0, algorithm == "Ed25519", algorithm == "X25519":
		return algorithm
	case algorithm == "ECDSA":
		return fmt.Sprintf("ECDSA-P%d", size)
	}
	return fmt.Sprintf("%s-%d", algorithm, size)
}

// summarize walks every page of c, one Scan at a time, each bounded by
// ScanTimeout, and calls beforePage before each. It returns no summary if a
// page fails, only that page's number and error.
func summarize(ctx context.Context, c connector.Connector, beforePage func()) (*summary, int, error) {
	s := &summary{ByKey: map[string]int{}}
	now := time.Now()
	for page := 0; ; page++ {
		beforePage()
		pageCtx, cancel := context.WithTimeout(ctx, ScanTimeout)
		result, err := c.Scan(pageCtx, connector.PageRequest{Page: page, PageSize: defaultPageSize})
		cancel()
		if err != nil {
			return nil, page, err
		}
		for _, asset := range result.Assets {
			s.add(asset, now)
		}
		s.Total = result.Page.TotalElements
		// Stop on the count: a page can be short, or empty, before the last one.
		if (page+1)*defaultPageSize >= s.Total {
			return s, page, nil
		}
	}
}

func (h *handler) summary(w http.ResponseWriter, r *http.Request) {
	// A walk can outlast the server's write timeout, so the deadline moves with
	// it. The error is ignored: a writer without deadlines has none to move.
	controller := http.NewResponseController(w)
	s, page, err := summarize(r.Context(), h.connector, func() {
		_ = controller.SetWriteDeadline(time.Now().Add(summaryWriteTimeout))
	})
	if err != nil {
		h.vendorFailure(w, r, "api: summary failed", err, "page", page)
		return
	}
	writeJSON(w, http.StatusOK, s)
}
