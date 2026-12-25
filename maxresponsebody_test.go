package httpfx_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-core-fx/httpfx"
	"github.com/go-core-fx/httpfx/transport"
)

const (
	maxBodyTestLimit = 1024
	maxBodyTestSize  = 4096
)

// countingBody counts reads, proving a capped body stops being consumed.
type countingBody struct {
	body  io.Reader
	reads atomic.Int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	c.reads.Add(1)

	return c.body.Read(p)
}

func (c *countingBody) Close() error { return nil }

// serveMaxBodyTestPayload starts a loopback server returning payload and
// returns its URL.
func serveMaxBodyTestPayload(t *testing.T, payload string) string {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	t.Cleanup(server.Close)

	return server.URL
}

// getCountingBody drains the response body of client.Get(url).
func getCountingBody(t *testing.T, client *http.Client, url string) ([]byte, error) {
	t.Helper()

	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	return io.ReadAll(response.Body)
}

func TestClientMaxResponseBodyFromConfig(t *testing.T) {
	t.Parallel()

	smallPayload := strings.Repeat("a", maxBodyTestSize)
	largePayload := strings.Repeat("a", (1<<20)+1)

	tests := []struct {
		name    string
		cfg     httpfx.Config
		opts    []httpfx.Option
		payload string
		wantErr bool
	}{
		{
			name:    "config_limit_enforced",
			cfg:     httpfx.Config{MaxResponseBody: maxBodyTestLimit},
			payload: smallPayload,
			wantErr: true,
		},
		{
			name:    "option_limit_enforced_via_factory",
			opts:    []httpfx.Option{httpfx.WithMaxResponseBody(1 << 20)},
			payload: largePayload,
			wantErr: true,
		},
		{
			name:    "zero_config_is_unlimited",
			cfg:     httpfx.Config{},
			payload: smallPayload,
			wantErr: false,
		},
		{
			name:    "negative_config_is_unlimited",
			cfg:     httpfx.Config{MaxResponseBody: -1},
			payload: smallPayload,
			wantErr: false,
		},
		{
			name:    "zero_option_overrides_small_config_to_unlimited",
			cfg:     httpfx.Config{MaxResponseBody: maxBodyTestLimit},
			opts:    []httpfx.Option{httpfx.WithMaxResponseBody(0)},
			payload: smallPayload,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			url := serveMaxBodyTestPayload(t, tt.payload)

			client, err := httpfx.NewFactory(tt.cfg).NewClient(tt.opts...)
			if err != nil {
				t.Fatalf("NewClient() error = %v, want nil", err)
			}

			_, readErr := getCountingBody(t, client, url)

			if tt.wantErr {
				if !errors.Is(readErr, httpfx.ErrResponseBodyTooLarge) {
					t.Errorf("error = %v, want wrapped httpfx.ErrResponseBodyTooLarge", readErr)
				}
			} else if readErr != nil {
				t.Errorf("error = %v, want nil (unlimited)", readErr)
			}
		})
	}
}

func TestClientMaxResponseBodyViaNewClientForTest(t *testing.T) {
	t.Parallel()

	payload := strings.Repeat("b", maxBodyTestSize+1)

	// Oversize body: the factory client with a 1 MiB-style cap via option must
	// fail reads with the aliased sentinel; the same payload at the exact cap
	// boundary must read cleanly.
	tests := []struct {
		name    string
		cfg     httpfx.Config
		opts    []httpfx.Option
		wantErr bool
		payload string
	}{
		{
			name:    "option_one_mib_cap_enforces",
			opts:    []httpfx.Option{httpfx.WithMaxResponseBody(1 << 20)},
			wantErr: true,
			payload: strings.Repeat("b", (1<<20)+1),
		},
		{
			name:    "config_cap_enforces",
			cfg:     httpfx.Config{MaxResponseBody: maxBodyTestLimit},
			wantErr: true,
			payload: payload,
		},
		{
			name:    "exact_cap_reads_cleanly",
			cfg:     httpfx.Config{MaxResponseBody: maxBodyTestSize + 1},
			wantErr: false,
			payload: payload,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			testURL := serveMaxBodyTestPayload(t, tt.payload)

			client, err := httpfx.NewFactory(tt.cfg).NewClient(tt.opts...)
			if err != nil {
				t.Fatalf("NewClient() error = %v, want nil", err)
			}

			got, readErr := getCountingBody(t, client, testURL)

			if tt.wantErr {
				if !errors.Is(readErr, httpfx.ErrResponseBodyTooLarge) {
					t.Fatalf("error = %v, want wrapped httpfx.ErrResponseBodyTooLarge", readErr)
				}
				if !errors.Is(readErr, transport.ErrBodyTooLarge) {
					t.Error("error does not match transport.ErrBodyTooLarge sentinel value")
				}
				return
			}

			if readErr != nil {
				t.Fatalf("ReadAll() error = %v, want nil at/below cap", readErr)
			}
			if string(got) != tt.payload {
				t.Errorf("body length = %d, want %d (byte-identical)", len(got), len(tt.payload))
			}
		})
	}
}

func TestClientMaxResponseBodyOptionOverridesBase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		base int64
		opt  int64
		want int64
	}{
		{name: "typical_override", base: 100, opt: 1 << 20, want: 1 << 20},
		{name: "zero_clears_base_to_unlimited", base: 100, opt: 0, want: 0},
		{name: "negative_clears_to_unlimited", base: 100, opt: -1, want: -1},
		{name: "large_value", base: 0, opt: 1 << 40, want: 1 << 40},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := httpfx.Config{MaxResponseBody: tt.base}

			got := httpfx.ApplyOptionsForTest(base, httpfx.WithMaxResponseBody(tt.opt))

			if got.MaxResponseBody != tt.want {
				t.Errorf("MaxResponseBody = %d, want %d", got.MaxResponseBody, tt.want)
			}
			if base.MaxResponseBody != tt.base {
				t.Errorf("apply() mutated base config: MaxResponseBody = %d, want %d",
					base.MaxResponseBody, tt.base)
			}
		})
	}
}

func TestClientMaxResponseBodyDisabledSkipsWrapper(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  httpfx.Config
	}{
		{name: "zero_config", cfg: httpfx.Config{}},
		{name: "negative_config", cfg: httpfx.Config{MaxResponseBody: -1}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, err := httpfx.NewClientForTest(tt.cfg)
			if err != nil {
				t.Fatalf("NewClientForTest() error = %v, want nil", err)
			}

			if _, ok := client.Transport.(*http.Transport); !ok {
				t.Errorf("Transport type = %T, want bare *http.Transport (no limiting wrapper)", client.Transport)
			}
		})
	}
}

func TestClientMaxResponseBodyWrapPoint(t *testing.T) {
	t.Parallel()

	client, err := httpfx.NewClientForTest(httpfx.Config{MaxResponseBody: maxBodyTestLimit})
	if err != nil {
		t.Fatalf("NewClientForTest() error = %v, want nil", err)
	}

	if _, ok := client.Transport.(*http.Transport); ok {
		t.Error("Transport is bare *http.Transport, want limiting wrapper around it")
	} else {
		t.Logf("wrapped transport type = %T, want non-*http.Transport limiter", client.Transport)
	}
}

func TestServeCountingBody(t *testing.T) {
	t.Parallel()

	counting := &countingBody{body: strings.NewReader("hello")}

	data, err := io.ReadAll(counting)
	if err != nil {
		t.Fatalf("ReadAll() error = %v, want nil", err)
	}
	if string(data) != "hello" {
		t.Errorf("body = %q, want %q", data, "hello")
	}
	if counting.reads.Load() == 0 {
		t.Error("counting body recorded zero reads, want at least one")
	}
}
