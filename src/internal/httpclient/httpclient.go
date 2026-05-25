// Package httpclient wraps net/http with the cross-cutting policy that
// every libscan-cli source needs: a fixed per-request timeout, bounded
// exponential-backoff retries on transient failures, a stable
// User-Agent, and a JSON-decode helper.
//
// The package is intentionally small and dependency-free. Sources (OSV,
// Packagist, npm, endoflife.date) build their request URLs and decode
// targets and let this client own the transport concerns.
//
// Retry policy (per task-002):
//   - Retry on network errors and HTTP 5xx (and 429).
//   - Never retry on 4xx other than 429 — those propagate immediately.
//   - Backoff is exponential: delay = base * 2^attempt, capped at 30s.
//   - Honour ctx cancellation between attempts.
package httpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Version is the User-Agent version suffix. The CLI's main package may
// override it via -ldflags; the default keeps tests and ad-hoc builds
// identifiable.
var Version = "dev"

// DefaultBaseBackoff is the initial delay between retry attempts.
const DefaultBaseBackoff = 200 * time.Millisecond

// maxBackoff caps the exponential delay so a pathological 5xx burst
// cannot make a scan hang for minutes.
const maxBackoff = 30 * time.Second

// Client is a configured HTTP client. Construct with New and reuse —
// the underlying http.Client maintains a connection pool.
type Client struct {
	http      *http.Client
	retries   int
	backoff   time.Duration
	userAgent string
}

// New returns a Client with the given per-request timeout, retry count
// and base backoff. A retries value of 0 means "no retries" (one attempt
// total). A non-positive backoff falls back to DefaultBaseBackoff so
// callers cannot accidentally disable the delay.
func New(timeout time.Duration, retries int, backoff time.Duration) *Client {
	if retries < 0 {
		retries = 0
	}
	if backoff <= 0 {
		backoff = DefaultBaseBackoff
	}
	return &Client{
		http:      &http.Client{Timeout: timeout},
		retries:   retries,
		backoff:   backoff,
		userAgent: fmt.Sprintf("libscan-cli/%s", Version),
	}
}

// HTTPError is returned when a request reaches the server but the
// server responds with a non-2xx status that the client gave up on
// (either non-retriable, or retries exhausted).
type HTTPError struct {
	StatusCode int
	Status     string
	URL        string
	Body       string // truncated to a few KiB to keep error messages bounded
}

// Error implements the error interface.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("httpclient: %s %s: %s", e.URL, e.Status, e.Body)
}

// IsRetryable reports whether status is worth another attempt. 5xx and
// 429 (rate-limited) are retried; all other non-2xx are terminal.
func IsRetryable(status int) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	return status >= 500 && status <= 599
}

// DoJSON performs an HTTP request with retries and decodes a successful
// JSON response into `into`. `body` may be nil for GET/DELETE requests.
//
// If `into` is nil the response body is discarded — useful when the
// caller only cares about the status code.
func (c *Client) DoJSON(ctx context.Context, method, url string, body, into any) error {
	if c == nil {
		return errors.New("httpclient: nil client")
	}
	if ctx == nil {
		return errors.New("httpclient: nil context")
	}

	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("httpclient: marshal request body: %w", err)
		}
	}

	var lastErr error
	attempts := c.retries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, backoffFor(c.backoff, attempt-1)); err != nil {
				return err
			}
		}

		req, err := c.buildRequest(ctx, method, url, rawBody)
		if err != nil {
			return err
		}

		resp, err := c.http.Do(req)
		if err != nil {
			// Context cancellation is terminal — surface immediately.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			lastErr = fmt.Errorf("httpclient: %s %s: %w", method, url, err)
			continue
		}

		// 2xx — decode and return.
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			err := decodeAndClose(resp, into)
			if err != nil {
				return fmt.Errorf("httpclient: decode %s: %w", url, err)
			}
			return nil
		}

		// Non-2xx — read a bounded amount of body for diagnostics.
		httpErr := readHTTPError(resp, url)
		if !IsRetryable(resp.StatusCode) {
			return httpErr
		}
		lastErr = httpErr
	}

	if lastErr == nil {
		// Should be unreachable: the loop always sets lastErr on
		// failure. Guarded so callers never see a nil error after a
		// failed call.
		return fmt.Errorf("httpclient: %s %s: retries exhausted", method, url)
	}
	return lastErr
}

func (c *Client) buildRequest(ctx context.Context, method, url string, rawBody []byte) (*http.Request, error) {
	var reader io.Reader
	if rawBody != nil {
		reader = bytes.NewReader(rawBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, fmt.Errorf("httpclient: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if rawBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func decodeAndClose(resp *http.Response, into any) error {
	defer resp.Body.Close()
	if into == nil {
		// Drain so the connection can be reused.
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		if errors.Is(err, io.EOF) {
			// Empty body with a 2xx status is legal for some APIs
			// (e.g. 204). Treat as a no-op rather than an error.
			return nil
		}
		return err
	}
	return nil
}

func readHTTPError(resp *http.Response, url string) *HTTPError {
	defer resp.Body.Close()
	const maxBody = 4 * 1024
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return &HTTPError{
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		URL:        url,
		Body:       string(body),
	}
}

// backoffFor computes the delay before retry attempt `n` (0-indexed).
// Pure function so it is trivially unit-testable.
func backoffFor(base time.Duration, n int) time.Duration {
	if n < 0 {
		n = 0
	}
	// Cap the shift to avoid overflow on absurd retry counts.
	if n > 16 {
		n = 16
	}
	d := base << n
	if d <= 0 || d > maxBackoff {
		return maxBackoff
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
