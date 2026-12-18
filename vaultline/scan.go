package vaultline

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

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
