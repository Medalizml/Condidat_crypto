// Package vaultline implements connector.Connector for the VaultLine CLM API
// described in VENDOR_API.md.
package vaultline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultTimeout = 10 * time.Second
	// maxBodyBytes caps what is read from one vendor response. A page of
	// vendorPageSize certificates is far below it.
	maxBodyBytes = 10 << 20
	// maxMessageBytes caps the vendor error message copied into an APIError.
	maxMessageBytes = 200
)

// Config is what a Connector needs to reach VaultLine.
type Config struct {
	// BaseURL is the vendor address, e.g. "http://127.0.0.1:8085".
	BaseURL string
	// APIKey is sent in the X-Api-Key header.
	APIKey string
	// Timeout bounds each vendor request. Zero means 10 seconds.
	Timeout time.Duration
	// Logger receives what is skipped. Nil means slog.Default().
	Logger *slog.Logger
}

// ConfigFromEnv reads VAULTLINE_URL and VAULTLINE_API_KEY through getenv
// (usually os.Getenv). Neither has a default: New rejects a missing one.
func ConfigFromEnv(getenv func(string) string) Config {
	return Config{
		BaseURL: strings.TrimSpace(getenv("VAULTLINE_URL")),
		APIKey:  strings.TrimSpace(getenv("VAULTLINE_API_KEY")),
	}
}

// Connector reads the certificate inventory of VaultLine. It is safe for
// concurrent use.
type Connector struct {
	baseURL *url.URL
	apiKey  string
	timeout time.Duration
	logger  *slog.Logger
	client  *http.Client

	mu  sync.Mutex
	cas map[string]*caEntry // by vendor CA identifier, guarded by mu
}

// New returns a Connector, or an error if the configuration is incomplete.
func New(cfg Config) (*Connector, error) {
	if cfg.APIKey == "" {
		return nil, errors.New("vaultline: API key is required (VAULTLINE_API_KEY)")
	}
	// The URL is not echoed in the error: it could hold credentials.
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, errors.New("vaultline: URL must be an absolute http or https URL (VAULTLINE_URL)")
	}
	c := &Connector{
		baseURL: base,
		apiKey:  cfg.APIKey,
		timeout: cfg.Timeout,
		logger:  cfg.Logger,
		cas:     make(map[string]*caEntry),
		client: &http.Client{
			// Go would forward X-Api-Key to the host of the redirect.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if c.timeout <= 0 {
		c.timeout = defaultTimeout
	}
	if c.logger == nil {
		c.logger = slog.Default()
	}
	return c, nil
}

// APIError is a vendor answer with a status other than 200.
type APIError struct {
	StatusCode int
	// Path is the request path, relative to the base URL.
	Path string
	// Message is the vendor's message, or the status text if it sent none.
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("vaultline: GET %s: status %d: %q", e.Path, e.StatusCode, e.Message)
}

// get requests path (already escaped) and decodes the JSON answer into out.
func (c *Connector) get(ctx context.Context, path string, query url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	u := c.baseURL.JoinPath(path)
	u.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("vaultline: GET %s: %w", path, err)
	}
	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("vaultline: GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if resp.StatusCode != http.StatusOK {
		// The status says more than a failure to read the error body.
		return &APIError{StatusCode: resp.StatusCode, Path: path, Message: c.errorMessage(resp.StatusCode, body)}
	}
	if err != nil {
		return fmt.Errorf("vaultline: GET %s: read response: %w", path, err)
	}
	if len(body) > maxBodyBytes {
		return fmt.Errorf("vaultline: GET %s: response larger than %d bytes", path, maxBodyBytes)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("vaultline: GET %s: invalid JSON: %w", path, err)
	}
	return nil
}

func (c *Connector) errorMessage(status int, body []byte) string {
	var e struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) != nil || e.Message == "" {
		return http.StatusText(status)
	}
	// Redact before truncating, so that no part of the key survives a cut.
	msg := strings.ReplaceAll(e.Message, c.apiKey, "[redacted]")
	if len(msg) > maxMessageBytes {
		msg = strings.ToValidUTF8(msg[:maxMessageBytes], "") + "..."
	}
	return msg
}
