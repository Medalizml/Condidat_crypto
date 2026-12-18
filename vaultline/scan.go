package vaultline

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"

	"github.com/CryptoNext-Security/cryptonext-go-challenge/connector"
)

const (
	// firstPageIndex is the vendor's pageIndex of our page 0.
	firstPageIndex = 1
	// maxPageSize is the largest page Scan returns.
	maxPageSize = 100
	// vendorPageSize is the largest page asked of the vendor. VENDOR_API.md
	// says 100, but the vendor silently returns at most 50.
	vendorPageSize = 50
)

// ErrInvalidRequest is wrapped by the error Scan returns for a page it cannot
// ask for. The vendor is not called.
var ErrInvalidRequest = errors.New("vaultline: invalid page request")

var _ connector.Connector = (*Connector)(nil)

type vendorCertificate struct {
	ID          string `json:"id"`
	Serial      string `json:"serial"`
	Certificate string `json:"certificate"`
	IssuerID    string `json:"issuerId"`
}

// certificatePage is the answer of GET /api/v2/certificates. The pointers tell
// a missing field from a zero.
type certificatePage struct {
	Results   []vendorCertificate `json:"results"`
	PageIndex *int                `json:"pageIndex"`
	PageSize  *int                `json:"pageSize"`
	Count     *int                `json:"count"`
}

// check rejects an answer that is not the page that was asked for.
func (p *certificatePage) check(index, size int) error {
	switch {
	case p.Count == nil || p.PageIndex == nil || p.PageSize == nil:
		return errors.New("count, pageIndex or pageSize is missing")
	case *p.Count < 0:
		return fmt.Errorf("negative count %d", *p.Count)
	case *p.PageIndex != index:
		return fmt.Errorf("got pageIndex %d, asked for %d", *p.PageIndex, index)
	case *p.PageSize != size:
		return fmt.Errorf("got pageSize %d, asked for %d", *p.PageSize, size)
	case len(p.Results) > size:
		return fmt.Errorf("%d results for a pageSize of %d", len(p.Results), size)
	}
	// Certificates the count puts on this page: none past the end.
	if want := min(size, max(0, *p.Count-(index-firstPageIndex)*size)); len(p.Results) < want {
		return fmt.Errorf("%d results where a count of %d means %d", len(p.Results), *p.Count, want)
	}
	return nil
}

// listCertificates returns the certificates of one of our pages, and the size
// of the inventory. A page larger than vendorPageSize takes several requests.
func (c *Connector) listCertificates(ctx context.Context, req connector.PageRequest) ([]vendorCertificate, int, error) {
	size := min(req.PageSize, vendorPageSize)
	offset := req.Page * req.PageSize
	// skip is where our page starts inside the first vendor page.
	index, skip := offset/size+firstPageIndex, offset%size
	certs := make([]vendorCertificate, 0, req.PageSize)
	for {
		var page certificatePage
		query := url.Values{
			"pageIndex": {strconv.Itoa(index)},
			"pageSize":  {strconv.Itoa(size)},
		}
		if err := c.get(ctx, "/api/v2/certificates", query, &page); err != nil {
			return nil, 0, err
		}
		if err := page.check(index, size); err != nil {
			return nil, 0, fmt.Errorf("vaultline: unexpected certificate page: %w", err)
		}
		found := page.Results[min(skip, len(page.Results)):]
		certs = append(certs, found[:min(len(found), req.PageSize-len(certs))]...)
		// Stop when our page is full or this vendor page reached the count.
		if len(certs) == req.PageSize || *page.Count-(index-firstPageIndex)*size <= size {
			return certs, *page.Count, nil
		}
		index, skip = index+1, 0
	}
}

// Scan returns one page of the VaultLine inventory. A certificate that cannot
// be read is logged and left out, so a page can be shorter than req.PageSize,
// even empty, before the last one.
func (c *Connector) Scan(ctx context.Context, req connector.PageRequest) (*connector.ScanResult, error) {
	if req.PageSize < 1 || req.PageSize > maxPageSize {
		return nil, fmt.Errorf("%w: pageSize %d is not between 1 and %d", ErrInvalidRequest, req.PageSize, maxPageSize)
	}
	// The bound keeps the offset of the page's end within an int.
	if req.Page < 0 || req.Page > math.MaxInt/req.PageSize-1 {
		return nil, fmt.Errorf("%w: page %d is out of range", ErrInvalidRequest, req.Page)
	}

	certs, count, err := c.listCertificates(ctx, req)
	if err != nil {
		return nil, err
	}

	assets := make([]connector.Asset, 0, len(certs))
	for _, cert := range certs {
		asset, err := parseAsset(cert.Certificate)
		if err != nil {
			c.logger.WarnContext(ctx, "vaultline: skipping unreadable certificate",
				"id", cert.ID, "serial", cert.Serial, "reason", err)
			continue
		}
		asset.ParentID, err = c.parentID(ctx, cert.IssuerID)
		if err != nil {
			return nil, err
		}
		assets = append(assets, asset)
	}
	return &connector.ScanResult{
		Assets: assets,
		Page: connector.PageDetails{
			TotalElements:          count,
			PageNumber:             req.Page,
			PageSize:               req.PageSize,
			NumberOfElementsInPage: len(assets),
		},
	}, nil
}

// caEntry is the cached fingerprint of one CA.
type caEntry struct {
	// lock has one slot. Unlike a mutex, waiting for it can be cancelled.
	lock chan struct{}
	// done and fingerprint are only used while holding lock.
	done        bool
	fingerprint string
}

func (c *Connector) caEntry(id string) *caEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cas[id]
	if !ok {
		entry = &caEntry{lock: make(chan struct{}, 1)}
		c.cas[id] = entry
	}
	return entry
}

// parentID returns the fingerprint of the CA with the vendor identifier
// issuerID, or "" if there is no such CA. The vendor is asked once per CA: an
// answer is cached, a failure is not.
func (c *Connector) parentID(ctx context.Context, issuerID string) (string, error) {
	// "." and ".." would change the request path instead of naming a CA.
	if issuerID == "" || issuerID == "." || issuerID == ".." {
		return "", nil
	}
	entry := c.caEntry(issuerID)
	select {
	case entry.lock <- struct{}{}:
	case <-ctx.Done():
		return "", fmt.Errorf("vaultline: waiting for CA %q: %w", issuerID, ctx.Err())
	}
	defer func() { <-entry.lock }()

	if entry.done {
		return entry.fingerprint, nil
	}
	fp, err := c.fetchCA(ctx, issuerID)
	if err != nil {
		return "", err
	}
	entry.fingerprint, entry.done = fp, true
	return fp, nil
}

func (c *Connector) fetchCA(ctx context.Context, id string) (string, error) {
	var ca struct {
		Certificate string `json:"certificate"`
	}
	err := c.get(ctx, "/api/v2/cas/"+url.PathEscape(id), nil, &ca)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		c.logger.WarnContext(ctx, "vaultline: CA not found, parent left empty", "ca", id)
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// Only the DER is needed, so a CA that Go cannot parse still has an ID.
	der, err := certificateDER(ca.Certificate)
	if err != nil {
		c.logger.WarnContext(ctx, "vaultline: unreadable CA certificate, parent left empty", "ca", id, "reason", err)
		return "", nil
	}
	return fingerprint(der), nil
}
