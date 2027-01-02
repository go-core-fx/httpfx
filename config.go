package httpfx

import "time"

// Config holds the HTTP client configuration.
type Config struct {
	// ProxyURL is an explicit SOCKS5 proxy URL (e.g., "socks5://user:pass@host:port").
	// The socks5/socks5h scheme is case-insensitive. Empty means inherit
	// [http.DefaultTransport]'s value.
	ProxyURL string

	// Bypass is a comma-separated list of hosts that bypass the proxy
	// (e.g., "localhost,127.0.0.1").
	Bypass string

	// DialTimeout bounds one proxied dial: the TCP connect to the proxy and
	// the SOCKS5 exchange. Zero inherits [http.DefaultTransport]'s 30s dial
	// timeout. It is ignored when ProxyURL is empty (direct dials keep the
	// inherited dialer). Negative values are rejected.
	DialTimeout time.Duration

	// Timeout is the HTTP client-level timeout. Zero means inherit
	// [http.DefaultClient]'s timeout (none).
	Timeout time.Duration

	// MaxIdleConns is the maximum number of idle (keep-alive) connections.
	// Zero means inherit [http.DefaultTransport]'s value.
	MaxIdleConns int

	// MaxIdleConnsPerHost is the maximum idle connections per host.
	// Zero means inherit [http.DefaultTransport]'s value.
	MaxIdleConnsPerHost int

	// IdleConnTimeout is the maximum time an idle connection is kept alive.
	// Zero means inherit [http.DefaultTransport]'s value.
	IdleConnTimeout time.Duration

	// MaxResponseBody caps response body reads; zero means no limit.
	MaxResponseBody int64

	// NoDowngradeRedirects rejects redirects from an HTTPS request to a
	// non-HTTPS URL. The standard library copies sensitive request headers
	// (e.g. Authorization) onto same-host redirects regardless of scheme,
	// so an https-to-http redirect would otherwise leak credentials in
	// plaintext. False keeps the standard behavior.
	NoDowngradeRedirects bool

	// TLS configures root CA trust for TLS connections; see [TLSConfig].
	// The zero value keeps the default behavior (system certificate pool only).
	TLS TLSConfig
}

// TLSConfig holds root CA trust configuration for TLS connections.
type TLSConfig struct {
	// RootCAFile is a path to a PEM-encoded root CA certificate file.
	// Multiple certificates in one file are all added to the pool.
	RootCAFile string

	// RootCAPEM is PEM-encoded root CA certificate data. Multiple
	// certificates in one string are all added to the pool.
	RootCAPEM string

	// RootCAReplaceSystem replaces the system certificate pool instead of
	// appending to it. When true, only the configured root CAs are trusted.
	//
	// Note: append mode relies on [x509.SystemCertPool], which returns an
	// empty pool on macOS/darwin (system roots load lazily at verify time),
	// so append-mode behavior can differ by platform. Replace mode always
	// trusts exactly the configured CAs.
	RootCAReplaceSystem bool
}
