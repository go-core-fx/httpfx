package httpfx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-core-fx/httpfx/transport"
	"golang.org/x/net/proxy"
)

func newClient(config Config) (*http.Client, error) {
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
	if config.Timeout != 0 {
		client.Timeout = config.Timeout
	}

	return &client, nil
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
	setTransportDialer(httpTransport, dialer)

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

func setTransportDialer(httpTransport *http.Transport, dialer proxy.Dialer) {
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		httpTransport.DialContext = cd.DialContext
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
