package transport_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-core-fx/httpfx/transport"
)

const (
	testLimit     = 1024
	testBodySize  = 8192
	smallBuffer   = 3
	capPrefixSize = 16
)

// stubTransport is a comparable [http.RoundTripper] serving a fixed body, so
// identity assertions on the values returned by transport.Limit are safe.
type stubTransport struct {
	body string
}

func (s stubTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(s.body)),
		Header:     make(http.Header),
	}, nil
}

// failingTransport always fails the round trip with err.
type failingTransport struct {
	err error
}

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

// readErrBody fails every read after serving its payload once.
type readErrBody struct {
	payload []byte
	err     error
	served  bool
}

func (b *readErrBody) Read(p []byte) (int, error) {
	if !b.served {
		b.served = true

		return copy(p, b.payload), nil
	}

	return 0, b.err
}

func (b *readErrBody) Close() error { return nil }

// eofWithDataBody returns its payload together with [io.EOF] in a single read.
type eofWithDataBody struct {
	payload []byte
	served  bool
}

func (b *eofWithDataBody) Read(p []byte) (int, error) {
	if !b.served {
		b.served = true

		return copy(p, b.payload), io.EOF
	}

	return 0, io.EOF
}

func (b *eofWithDataBody) Close() error { return nil }

// closeErrBody reads as EOF and fails Close with err.
type closeErrBody struct {
	err error
}

func (*closeErrBody) Read([]byte) (int, error) { return 0, io.EOF }

func (b *closeErrBody) Close() error { return b.err }

func roundTripBody(t *testing.T, rt http.RoundTripper) io.ReadCloser {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)

	response, err := rt.RoundTrip(request)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v, want nil", err)
	}

	t.Cleanup(func() { _ = response.Body.Close() })

	return response.Body
}

func TestLimitUnderCapByteIdentical(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		max  int64
	}{
		{name: "empty_body", body: "", max: testLimit},
		{name: "single_byte", body: "x", max: testLimit},
		{name: "typical_body", body: "hello, world", max: testLimit},
		{name: "body_below_cap_with_small_cap", body: strings.Repeat("ab", 8), max: capPrefixSize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body := roundTripBody(t, transport.Limit(stubTransport{body: tt.body}, tt.max))

			got, err := io.ReadAll(body)
			if err != nil {
				t.Fatalf("ReadAll() error = %v, want nil", err)
			}
			if !bytes.Equal(got, []byte(tt.body)) {
				t.Errorf("body = %q, want byte-identical %q", got, tt.body)
			}
		})
	}
}

func TestLimitExactCapReadsCleanlyToEOF(t *testing.T) {
	t.Parallel()

	payload := strings.Repeat("a", capPrefixSize)

	body := roundTripBody(t, transport.Limit(stubTransport{body: payload}, capPrefixSize))

	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v, want nil at exact cap", err)
	}
	if !bytes.Equal(got, []byte(payload)) {
		t.Errorf("body = %q, want %q", got, payload)
	}

	// EOF after an exact-cap body must pass through unwrapped.
	n, readErr := body.Read(make([]byte, 1))
	if n != 0 || readErr != io.EOF {
		t.Errorf("post-cap Read() = (%d, %v), want (0, io.EOF) unwrapped", n, readErr)
	}
}

func TestLimitOverflowFailsWithSentinel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		max  int64
	}{
		{name: "one_byte_over_cap", body: strings.Repeat("a", capPrefixSize+1), max: capPrefixSize},
		{name: "double_cap", body: strings.Repeat("b", 2*capPrefixSize), max: capPrefixSize},
		{name: "large_body_small_cap", body: strings.Repeat("c", testBodySize), max: testLimit},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			body := roundTripBody(t, transport.Limit(stubTransport{body: tt.body}, tt.max))

			got, err := io.ReadAll(body)
			if err == nil {
				t.Fatal("ReadAll() error = nil, want ErrBodyTooLarge (no silent truncation)")
			}
			if !errors.Is(err, transport.ErrBodyTooLarge) {
				t.Errorf("error = %v, want wrapped transport.ErrBodyTooLarge", err)
			}

			// Bytes served before the failure are exactly the cap-sized
			// prefix; nothing past the cap is delivered as data.
			if int64(len(got)) != tt.max {
				t.Errorf("bytes before error = %d, want cap %d", len(got), tt.max)
			}
			if !bytes.Equal(got, []byte(tt.body)[:tt.max]) {
				t.Errorf("body prefix mismatch before overflow error")
			}
		})
	}
}

func TestLimitOverflowWithSmallReadBuffer(t *testing.T) {
	t.Parallel()

	payload := strings.Repeat("d", 2*capPrefixSize)

	body := roundTripBody(t, transport.Limit(stubTransport{body: payload}, capPrefixSize))

	var got []byte

	buf := make([]byte, smallBuffer)

	for {
		n, err := body.Read(buf)
		got = append(got, buf[:n]...)

		if err != nil {
			if !errors.Is(err, transport.ErrBodyTooLarge) {
				t.Fatalf("Read() error = %v, want wrapped transport.ErrBodyTooLarge", err)
			}

			break
		}
	}

	if !bytes.Equal(got, []byte(payload)[:capPrefixSize]) {
		t.Errorf("bytes before error = %q, want cap-sized prefix %q", got, payload[:capPrefixSize])
	}
}

func TestLimitNonPositiveMaxPassesBaseThrough(t *testing.T) {
	t.Parallel()

	base := stubTransport{body: strings.Repeat("z", testBodySize)}

	tests := []struct {
		name string
		max  int64
	}{
		{name: "zero_max", max: 0},
		{name: "negative_max", max: -1},
		{name: "large_negative_max", max: -4096},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := transport.Limit(base, tt.max)
			if got != http.RoundTripper(base) {
				t.Errorf("Limit(base, %d) = %T, want the base transport unchanged", tt.max, got)
			}

			body := roundTripBody(t, got)

			data, err := io.ReadAll(body)
			if err != nil {
				t.Fatalf("ReadAll() error = %v, want nil (unlimited)", err)
			}
			if len(data) != testBodySize {
				t.Errorf("body length = %d, want %d", len(data), testBodySize)
			}
		})
	}
}

func TestLimitNilBase(t *testing.T) {
	t.Parallel()

	if got := transport.Limit(nil, 0); got != nil {
		t.Errorf("Limit(nil, 0) = %v, want nil unchanged", got)
	}

	wrapped := transport.Limit(nil, testLimit)
	if wrapped == nil {
		t.Fatal("Limit(nil, positive max) = nil, want wrapped http.DefaultTransport")
	}
	if wrapped == http.DefaultTransport {
		t.Error("Limit(nil, positive max) returned http.DefaultTransport unwrapped, want limiting wrapper")
	}

	// The nil-base wrapper must round-trip through the default transport.
	const payload = "hello from the default transport"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	t.Cleanup(server.Close)

	request := httptest.NewRequest(http.MethodGet, server.URL, nil)

	response, err := wrapped.RoundTrip(request)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v, want nil", err)
	}

	defer response.Body.Close()

	got, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("ReadAll() error = %v, want nil", err)
	}
	if string(got) != payload {
		t.Errorf("body = %q, want %q", got, payload)
	}
}

func TestLimitRoundTripErrorWrapped(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("dial failed")

	rt := transport.Limit(failingTransport{err: sentinel}, testLimit)

	request := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)

	response, err := rt.RoundTrip(request)
	if response != nil {
		t.Errorf("RoundTrip() response = %v, want nil passthrough", response)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("error = %v, want wrapped sentinel %v", err, sentinel)
	}
}

func TestLimitReadErrorWrapped(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("read blew up")

	base := roundTripFuncFor(&readErrBody{payload: []byte("abc"), err: sentinel})

	body := roundTripBody(t, transport.Limit(base, testLimit))

	if _, err := io.ReadAll(body); !errors.Is(err, sentinel) {
		t.Errorf("ReadAll() error = %v, want wrapped read sentinel %v", err, sentinel)
	}
}

func TestLimitEOFWithDataPassesThroughUnwrapped(t *testing.T) {
	t.Parallel()

	payload := "data-then-eof"

	base := roundTripFuncFor(&eofWithDataBody{payload: []byte(payload)})

	body := roundTripBody(t, transport.Limit(base, testLimit))

	buf := make([]byte, len(payload))

	n, err := body.Read(buf)
	if err != io.EOF {
		t.Errorf("Read() error = %v, want io.EOF unwrapped", err)
	}
	if string(buf[:n]) != payload {
		t.Errorf("Read() data = %q, want %q", buf[:n], payload)
	}
}

func TestLimitCloseErrorWrapped(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("close blew up")

	base := roundTripFuncFor(&closeErrBody{err: sentinel})

	body := roundTripBody(t, transport.Limit(base, testLimit))

	if err := body.Close(); !errors.Is(err, sentinel) {
		t.Errorf("Close() error = %v, want wrapped close sentinel %v", err, sentinel)
	}
}

// roundTripFuncFor adapts a fixed response body into a RoundTripper.
func roundTripFuncFor(body io.ReadCloser) http.RoundTripper {
	return roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       body,
			Header:     make(http.Header),
		}, nil
	})
}

// roundTripFunc is a function-valued [http.RoundTripper] for test doubles.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
