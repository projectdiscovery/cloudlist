package custom

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func newTestProvider(urls ...string) *serviceProvider {
	return &serviceProvider{
		client:  retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
		id:      "test",
		urlList: urls,
	}
}

func dnsNames(t *testing.T, p *serviceProvider) []string {
	t.Helper()
	res, err := p.GetResource(context.Background())
	require.NoError(t, err)
	var names []string
	for _, r := range res.Items {
		names = append(names, r.DNSName)
	}
	return names
}

func TestGetResourceSkipsFailedURL(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("api.example.com\n"))
	}))
	defer good.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()

	// a dead and an erroring endpoint in front must not hide the good one
	require.Equal(t, []string{"api.example.com"}, dnsNames(t, newTestProvider(deadURL, bad.URL, good.URL)))
}

func TestGetResourceErrorsWhenEveryURLFails(t *testing.T) {
	dead := httptest.NewServer(nil)
	deadURL := dead.URL
	dead.Close()
	_, err := newTestProvider(deadURL).GetResource(context.Background())
	require.Error(t, err)
}

func TestGetResourceKeepsLinesWithInvalidEscapes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("100% sure www.example.com\n"))
	}))
	defer srv.Close()
	require.Equal(t, []string{"www.example.com"}, dnsNames(t, newTestProvider(srv.URL)))
}

func TestGetResourceKeepsNamesBeforeTruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		_, _ = w.Write([]byte("api.example.com\n"))
		w.(http.Flusher).Flush()
		// cut the connection before the advertised body ends
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	require.Equal(t, []string{"api.example.com"}, dnsNames(t, newTestProvider(srv.URL)))
}

func TestGetResourceReadsLinesLongerThan64KB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("first.example.com\n" + strings.Repeat("x", 100*1024) + "\nlast.example.com\n"))
	}))
	defer srv.Close()
	require.ElementsMatch(t, []string{"first.example.com", "last.example.com"}, dnsNames(t, newTestProvider(srv.URL)))
}

func TestRedactURLHidesSecrets(t *testing.T) {
	got := redactURL("https://user:pass@example.com/path/tok?key=secret")
	require.Equal(t, "https://example.com", got)
	require.Equal(t, "<invalid url>", redactURL("%%bad"))
}

func TestGetResourceErrorDoesNotLeakURLQuery(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	addr := ts.URL
	ts.Close() // connection refused
	p := newTestProvider(addr + "/list?token=supersecret")
	_, err := p.GetResource(context.Background())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "supersecret")
	require.NotContains(t, err.Error(), "token=")
}

func newShortRetryProvider(timeout time.Duration, urls ...string) *serviceProvider {
	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 1
	opts.RetryWaitMin = time.Millisecond
	opts.RetryWaitMax = 2 * time.Millisecond
	opts.Timeout = timeout
	opts.NoAdjustTimeout = true
	return &serviceProvider{client: retryablehttp.NewClient(opts), id: "test", urlList: urls}
}

func dropConnection(w http.ResponseWriter, r *http.Request) {
	if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
		_ = conn.Close()
	}
}

func requireNoSecrets(t *testing.T, p *serviceProvider, rawURL string, secrets ...string) {
	t.Helper()
	_, fetchErr := p.fetchSubdomains(context.Background(), rawURL)
	require.Error(t, fetchErr)
	_, err := p.GetResource(context.Background())
	require.Error(t, err)
	for _, e := range []error{fetchErr, err} {
		for _, secret := range secrets {
			require.NotContains(t, e.Error(), secret)
		}
	}
}

func TestErrorHidesURLOnOverallTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()
	u := srv.URL + "/list?token=timeoutsecret"
	requireNoSecrets(t, newShortRetryProvider(100*time.Millisecond, u), u, "timeoutsecret", "token=")
}

func TestErrorHidesURLOnLastResponseAfterRetries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	u := srv.URL + "/list?token=lastsecret"
	p := newShortRetryProvider(time.Second, u)
	// the default policy doesn't retry a 503, so it never gives up with the URL
	p.client.CheckRetry = func(_ context.Context, resp *http.Response, err error) (bool, error) {
		return resp != nil && resp.StatusCode == http.StatusServiceUnavailable, err
	}
	requireNoSecrets(t, p, u, "lastsecret", "token=")
	_, err := p.fetchSubdomains(context.Background(), u)
	require.ErrorContains(t, err, "giving up after 2 attempts")
}

func TestErrorHidesURLOnDroppedConnectionWithPassword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(dropConnection))
	defer srv.Close()
	u := strings.Replace(srv.URL, "http://", "http://user:pw@", 1) + "/list?token=dropsecret"
	requireNoSecrets(t, newShortRetryProvider(time.Second, u), u, "dropsecret", "token=", "pw", "***")
}

func TestErrorHidesRedirectTargetURL(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(dropConnection))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/other?token=redirectsecret", http.StatusFound)
	}))
	defer srv.Close()
	u := srv.URL + "/list"
	requireNoSecrets(t, newShortRetryProvider(time.Second, u), u, "redirectsecret", "token=")
}

func TestErrorHidesMalformedRedirectTarget(t *testing.T) {
	for _, location := range []string{
		"http://target.invalid/pathsecret%zz?token=redirectsecret",
		"/pathsecret%zz?token=redirectsecret",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)
		}))
		u := srv.URL + "/list"
		requireNoSecrets(t, newShortRetryProvider(time.Second, u), u, "pathsecret", "redirectsecret", "token=")
		srv.Close()
	}
}

func TestErrorHidesURLWithInvalidScheme(t *testing.T) {
	u := "htps://user:pwsecret@example.com/pathsecret?token=querysecret"
	requireNoSecrets(t, newShortRetryProvider(time.Second, u), u, "pwsecret", "pathsecret", "querysecret")
}

func TestResourcesReportsAnUnreadableURL(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	_, err := (&Provider{client: client, urlList: []string{server.URL}}).Resources(context.Background())
	require.ErrorContains(t, err, "404")
}

func TestCustomClientCheckRedirect(t *testing.T) {
	newReq := func(raw string, headers map[string]string) *http.Request {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, raw, nil)
		require.NoError(t, err)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}

	t.Run("cross-host strips api key and keeps accept", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t", "Accept": "text/plain"})
		next := newReq("https://other.example/v2", map[string]string{"X-API-Key": "s3cr3t", "Accept": "text/plain"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Empty(t, next.Header.Get("X-API-Key"))
		require.Equal(t, "text/plain", next.Header.Get("Accept"))
	})

	t.Run("same-host https to http strips api key and auth", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t", "Authorization": "Bearer s3cr3t"})
		next := newReq("http://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t", "Authorization": "Bearer s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Empty(t, next.Header.Get("X-API-Key"))
		require.Empty(t, next.Header.Get("Authorization"))
	})

	t.Run("four-hop http-https-http-http strips headers", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		hop2 := newReq("https://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		hop3 := newReq("http://api.example.com/v3", nil)
		next := newReq("http://api.example.com/v4", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first, hop2, hop3}))
		require.Empty(t, next.Header.Get("X-API-Key"))
	})

	t.Run("same-host https redirect keeps headers", func(t *testing.T) {
		first := newReq("https://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://sub.api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Equal(t, "s3cr3t", next.Header.Get("X-API-Key"))
	})

	t.Run("http to https upgrade keeps headers", func(t *testing.T) {
		first := newReq("http://api.example.com/v1", map[string]string{"X-API-Key": "s3cr3t"})
		next := newReq("https://api.example.com/v2", map[string]string{"X-API-Key": "s3cr3t"})
		require.NoError(t, checkRedirect(next, []*http.Request{first}))
		require.Equal(t, "s3cr3t", next.Header.Get("X-API-Key"))
	})

	t.Run("zoned ipv6 is never a subdomain", func(t *testing.T) {
		require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
		require.False(t, isDomainOrSubdomain("::1%25.api.example.com", "api.example.com"))
	})

	t.Run("stops after 10 redirects", func(t *testing.T) {
		origin := newReq("https://api.example.com/v1", nil)
		via := make([]*http.Request, 10)
		for i := range via {
			via[i] = origin
		}
		require.EqualError(t, checkRedirect(origin, via), "stopped after 10 redirects")
	})
}

type http2StatusLineOnce struct {
	net.Listener
	answered atomic.Bool
}

func (l *http2StatusLineOnce) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil || !l.answered.CompareAndSwap(false, true) {
			return c, err
		}
		_, _ = c.Read(make([]byte, 4096))
		_, _ = c.Write([]byte("HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n"))
		_ = c.Close()
	}
}

type rewriteHostTransport struct {
	from string
	to   string
	base http.RoundTripper
}

func (rt rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == rt.from {
		clone := req.Clone(req.Context())
		clone.URL.Host = rt.to
		return rt.base.RoundTrip(clone)
	}
	return rt.base.RoundTrip(req)
}

func TestCustomClientFallbackRedirectStripsHeaders(t *testing.T) {
	gotAPIKey := make(chan string, 1)
	gotAccept := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey <- r.Header.Get("X-API-Key")
		gotAccept <- r.Header.Get("Accept")
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer target.Close()

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://other.invalid/final", http.StatusFound)
	}))
	onceLn := &http2StatusLineOnce{Listener: origin.Listener}
	origin.Listener = onceLn
	origin.Start()
	defer origin.Close()

	provider, err := New(schema.OptionBlock{})
	require.NoError(t, err)
	defer provider.client.HTTPClient.CloseIdleConnections()
	defer provider.client.HTTPClient2.CloseIdleConnections()

	// Rewrite the redirected host only at transport level so CheckRedirect still
	// observes a cross-host redirect without relying on DNS or extra loopback IPs.
	targetHost := target.Listener.Addr().String()
	for _, c := range []*http.Client{provider.client.HTTPClient, provider.client.HTTPClient2} {
		c.Transport = rewriteHostTransport{from: "other.invalid", to: targetHost, base: c.Transport}
	}

	req, err := retryablehttp.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL+"/start", nil)
	require.NoError(t, err)
	req.Header.Set("X-API-Key", "s3cr3t")
	req.Header.Set("Accept", "text/plain")

	resp, err := provider.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.True(t, onceLn.answered.Load(), "expected fallback path to trigger")
	require.Empty(t, <-gotAPIKey)
	require.Equal(t, "text/plain", <-gotAccept)
}
