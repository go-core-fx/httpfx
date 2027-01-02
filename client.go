package httpfx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-core-fx/httpfx/transport"
	"golang.org/x/net/proxy"
)

// defaultDialTimeout mirrors the dial timeout of [http.DefaultTransport]'s
// [net.Dialer], which the SOCKS5 dialer replaces: a proxied dial is bounded by
// default just like a direct one.
const defaultDialTimeout = 30 * time.Second

// maxRedirects mirrors the standard library's redirect cap, applied by
// CheckRedirect only when no prior policy was copied from [http.DefaultClient].
const maxRedirects = 10

func newClient(config Config) (*http.Client, error) {
	if config.DialTimeout < 0 {
		return nil, fmt.Errorf("%w: DialTimeout must not be negative", ErrInvalidConfig)
	}

	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	httpTransport := base.Clone()

	if config.MaxIdleConns != 0 {
		httpTransport.MaxIdleConns = config.MaxIdleConns
	}
	if config.MaxIdleConnsPerHost != 0 {
		httpTransport.MaxIdleConnsPerHost = config.MaxIdleConnsPerHost
	}
	if config.IdleConnTimeout != 0 {
		httpTransport.IdleConnTimeout = config.IdleConnTimeout
	}

	if err := applyProxy(httpTransport, config); err != nil {
		return nil, err
	}

	tlsCfg, err := buildTLSConfig(config.TLS)
	if err != nil {
		return nil, err
	}
	httpTransport.TLSClientConfig = tlsCfg

	client := *http.DefaultClient
	client.Transport = httpTransport
	if config.MaxResponseBody > 0 {
		client.Transport = transport.Limit(client.Transport, config.MaxResponseBody)
	}
	if config.NoDowngradeRedirects {
		prev := client.CheckRedirect
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if isDowngrade(req, via) {
				return fmt.Errorf("%w: %s", ErrRedirectDowngrade, req.URL.Redacted())
			}
			if prev != nil {
				return prev(req, via)
			}
			if len(via) >= maxRedirects {
				return fmt.Errorf("%w: stopped after %d redirects", ErrTooManyRedirects, maxRedirects)
			}
			return nil
		}
	}
	if config.Timeout != 0 {
		client.Timeout = config.Timeout
	}

	return &client, nil
}

// isDowngrade reports whether req downgrades the immediately preceding
// request in via from HTTPS to a non-HTTPS URL. The standard library copies
// sensitive headers (e.g. Authorization) onto same-host redirects regardless
// of scheme, so this guard is the only thing standing between such a redirect
// and plaintext credential leakage.
func isDowngrade(req *http.Request, via []*http.Request) bool {
	if len(via) == 0 {
		return false
	}

	return !strings.EqualFold(req.URL.Scheme, "https") &&
		strings.EqualFold(via[len(via)-1].URL.Scheme, "https")
}

func applyProxy(httpTransport *http.Transport, config Config) error {
	if config.ProxyURL == "" {
		return nil
	}

	u, err := url.Parse(config.ProxyURL)
	if err != nil {
		return fmt.Errorf("%w", ErrInvalidProxyURL)
	}

	// url.Parse lowercases the scheme, so this accepts any case of
	// socks5:// and socks5h://; proxy.FromURL only takes lowercase schemes.
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return fmt.Errorf("%w: %q", ErrInvalidProxyURL, redactedProxyURL(u))
	}

	if u.Hostname() == "" {
		return fmt.Errorf("%w: empty hostname", ErrInvalidProxyURL)
	}

	dialer, err := proxy.FromURL(u, proxy.Direct)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProxyDialFailed, err)
	}

	dialer = applyBypass(dialer, config.Bypass)

	timeout := config.DialTimeout
	if timeout == 0 {
		timeout = defaultDialTimeout
	}
	setTransportDialer(httpTransport, dialer, timeout)

	// Clear any proxy function inherited from the cloned base httpTransport
	// (e.g. http.ProxyFromEnvironment). With SOCKS5 handled at the dialer
	// layer, leaving httpTransport.Proxy set would tunnel requests through
	// the inherited HTTP proxy instead of the configured SOCKS5 dialer.
	httpTransport.Proxy = nil

	return nil
}

// redactedProxyURL renders u without its userinfo, so a rejected proxy URL aborts
// startup without leaking credentials (e.g. socks5h://user:password@host) to logs.
func redactedProxyURL(u *url.URL) string {
	redacted := *u
	redacted.User = nil
	return redacted.String()
}

func applyBypass(dialer proxy.Dialer, bypass string) proxy.Dialer {
	bypass = strings.TrimSpace(bypass)
	if bypass == "" {
		return dialer
	}

	perHost := proxy.NewPerHost(dialer, proxy.Direct)
	perHost.AddFromString(bypass)

	return perHost
}

// setTransportDialer installs dialer as the transport's dial path, bounded by
// timeout. The ContextDialer path - taken by the SOCKS5 dialer - derives each
// dial's deadline from the request context and timeout, whichever is sooner:
// the SOCKS5 layer applies that deadline to the connection for the connect and
// handshake and clears it afterward, so a proxy that accepts the connection
// and stays silent cannot stall the dial while pooled connections stay usable.
//
// A plain proxy.Dialer without DialContext has no cancellation point, so its
// fallback path dials without a bound.
func setTransportDialer(httpTransport *http.Transport, dialer proxy.Dialer, timeout time.Duration) {
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		httpTransport.DialContext = func(
			ctx context.Context,
			network,
			addr string,
		) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return cd.DialContext(ctx, network, addr)
		}
		return
	}

	httpTransport.DialContext = func(
		_ context.Context,
		network,
		addr string,
	) (net.Conn, error) {
		return dialer.Dial(network, addr)
	}
}
