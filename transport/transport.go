// Package transport provides a response-body-limiting [http.RoundTripper].
package transport

import (
	"errors"
	"fmt"
	"io"
	"net/http"
)

// ErrBodyTooLarge fails a response body read once the response exceeds the
// configured limit: silent truncation would only surface as a decode fault.
var ErrBodyTooLarge = errors.New("response body too large")

// Limit wraps base so every response body read is capped at limit bytes.
// A nil base falls back to [http.DefaultTransport]. A zero or negative limit
// returns base unchanged (no limit). Reading past the cap fails with
// [ErrBodyTooLarge] rather than silently truncating the payload.
func Limit(base http.RoundTripper, limit int64) http.RoundTripper {
	if limit <= 0 {
		return base
	}

	if base == nil {
		base = http.DefaultTransport
	}

	return limitTransport{base: base, max: limit}
}

// limitTransport wraps a base [http.RoundTripper] and caps every response body.
type limitTransport struct {
	base http.RoundTripper
	max  int64
}

// RoundTrip forwards the request and installs the limiting body reader.
func (t limitTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err != nil {
		return response, fmt.Errorf("round trip: %w", err)
	}

	if response != nil {
		response.Body = &limitedBody{body: response.Body, remain: t.max}
	}

	return response, nil
}

// limitedBody caps a response body at remain bytes: reads inside the cap pass
// through and the first read past it fails with [ErrBodyTooLarge].
type limitedBody struct {
	body   io.ReadCloser
	remain int64
}

// Read serves bytes within the cap and errors once the cap is exceeded.
func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remain <= 0 {
		var probe [1]byte

		n, err := b.body.Read(probe[:])
		if n > 0 {
			return 0, ErrBodyTooLarge
		}

		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}

		if err != nil {
			return 0, fmt.Errorf("read response body: %w", err)
		}

		return 0, nil
	}

	if int64(len(p)) > b.remain {
		p = p[:b.remain]
	}

	n, err := b.body.Read(p)
	b.remain -= int64(n)

	if err != nil {
		if errors.Is(err, io.EOF) {
			return n, io.EOF
		}

		return n, fmt.Errorf("read response body: %w", err)
	}

	return n, nil
}

// Close closes the underlying body.
func (b *limitedBody) Close() error {
	if err := b.body.Close(); err != nil {
		return fmt.Errorf("close response body: %w", err)
	}

	return nil
}
