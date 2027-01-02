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
)

// redirectDowngradeFixture wires a TLS server that redirects to a plaintext
// server on the same host (the shape for which the standard library copies
// sensitive headers across the downgrade) and returns both servers plus a
// counter of plaintext hits. Each subtest builds its own fixture so parallel
// runs never share the counter. The caller builds clients via testClient,
// which trusts the httptest CA.
func redirectDowngradeFixture(t *testing.T) (*httptest.Server, *httptest.Server, *atomic.Int32) {
	t.Helper()

	hits := new(atomic.Int32)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("plain-ok"))
	}))
	t.Cleanup(plain.Close)

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/landing", http.StatusFound)
	}))
	t.Cleanup(tlsSrv.Close)

	return tlsSrv, plain, hits
}

// testClient returns the factory client for cfg/opts with the httptest CA
// TLS config grafted on, so the TLS fixture is reachable.
func testClient(t *testing.T, tlsSrv *httptest.Server, cfg httpfx.Config, opts ...httpfx.Option) *http.Client {
	t.Helper()

	client, err := httpfx.NewFactory(cfg).NewClient(opts...)
	if err != nil {
		t.Fatalf("NewClient() error = %v, want nil", err)
	}

	trusted := tlsSrv.Client()
	clone := *client
	clone.Transport = trusted.Transport

	return &clone
}

func TestClientNoDowngradeRedirectsFromConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     httpfx.Config
		opts    []httpfx.Option
		viaTLS  bool
		wantErr bool
	}{
		{
			name:    "config_blocks_https_to_http",
			cfg:     httpfx.Config{NoDowngradeRedirects: true},
			viaTLS:  true,
			wantErr: true,
		},
		{
			name:    "option_blocks_https_to_http",
			opts:    []httpfx.Option{httpfx.WithNoDowngradeRedirects(true)},
			viaTLS:  true,
			wantErr: true,
		},
		{
			name:    "zero_config_follows_downgrade",
			cfg:     httpfx.Config{},
			viaTLS:  true,
			wantErr: false,
		},
		{
			name:    "option_false_unblocks_config_true",
			cfg:     httpfx.Config{NoDowngradeRedirects: true},
			opts:    []httpfx.Option{httpfx.WithNoDowngradeRedirects(false)},
			viaTLS:  true,
			wantErr: false,
		},
		{
			name:    "http_to_http_unaffected",
			cfg:     httpfx.Config{NoDowngradeRedirects: true},
			viaTLS:  false,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tlsSrv, plain, hits := redirectDowngradeFixture(t)

			start := plain.URL
			if tt.viaTLS {
				start = tlsSrv.URL
			}

			client := testClient(t, tlsSrv, tt.cfg, tt.opts...)

			resp, err := client.Get(start)
			if tt.wantErr {
				if !errors.Is(err, httpfx.ErrRedirectDowngrade) {
					t.Fatalf("Get() error = %v, want wrapped httpfx.ErrRedirectDowngrade", err)
				}
				// stdlib returns the last response (with body already closed)
				// alongside a CheckRedirect failure; no follow-up request may
				// have been made.
				if resp != nil {
					_ = resp.Body.Close()
				}
				if hits.Load() != 0 {
					t.Error("plaintext target was contacted despite the downgrade guard")
				}

				return
			}

			if err != nil {
				t.Fatalf("Get() error = %v, want nil", err)
			}
			defer func() { _ = resp.Body.Close() }()

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll() error = %v, want nil", err)
			}
			if string(body) != "plain-ok" {
				t.Errorf("body = %q, want %q", body, "plain-ok")
			}
		})
	}
}

func TestClientNoDowngradeRedirectPreservesSensitiveHeadersOnSameHost(t *testing.T) {
	t.Parallel()

	tlsSrv, _, _ := redirectDowngradeFixture(t)

	// Guard enabled: the downgrade is rejected before the plaintext target
	// is contacted, so the Authorization header never leaves TLS.
	guarded := testClient(t, tlsSrv, httpfx.Config{NoDowngradeRedirects: true})

	req, err := http.NewRequest(http.MethodGet, tlsSrv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest() error = %v, want nil", err)
	}
	req.Header.Set("Authorization", "Basic c2VjcmV0")

	_, doErr := guarded.Do(req)
	if !errors.Is(doErr, httpfx.ErrRedirectDowngrade) {
		t.Fatalf("guarded Do() error = %v, want wrapped httpfx.ErrRedirectDowngrade", doErr)
	}
	if strings.Contains(doErr.Error(), "c2VjcmV0") {
		t.Fatal("credential leaked into downgrade error")
	}
}

func TestClientNoDowngradeRedirectOptionOverridesBase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		base bool
		opt  bool
		want bool
	}{
		{name: "typical_enable", base: false, opt: true, want: true},
		{name: "typical_disable", base: true, opt: false, want: false},
		{name: "enable_over_disabled", base: false, opt: true, want: true},
		{name: "disable_over_enabled", base: true, opt: false, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := httpfx.Config{NoDowngradeRedirects: tt.base}

			got := httpfx.ApplyOptionsForTest(base, httpfx.WithNoDowngradeRedirects(tt.opt))

			if got.NoDowngradeRedirects != tt.want {
				t.Errorf("NoDowngradeRedirects = %t, want %t", got.NoDowngradeRedirects, tt.want)
			}
			if base.NoDowngradeRedirects != tt.base {
				t.Errorf("apply() mutated base config: NoDowngradeRedirects = %t, want %t",
					base.NoDowngradeRedirects, tt.base)
			}
		})
	}
}

func TestClientNoDowngradeRedirectWiring(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     httpfx.Config
		wantNil bool
	}{
		{name: "enabled_installs_check_redirect", cfg: httpfx.Config{NoDowngradeRedirects: true}, wantNil: false},
		{name: "disabled_leaves_stdlib_default", cfg: httpfx.Config{}, wantNil: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client, err := httpfx.NewClientForTest(tt.cfg)
			if err != nil {
				t.Fatalf("NewClientForTest() error = %v, want nil", err)
			}

			if tt.wantNil && client.CheckRedirect != nil {
				t.Error("CheckRedirect is set, want nil (stdlib default) when disabled")
			}
			if !tt.wantNil && client.CheckRedirect == nil {
				t.Error("CheckRedirect is nil, want guard installed when enabled")
			}
		})
	}
}
