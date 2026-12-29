package custom

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// A list line that is a URL, not a bare name, must still yield the host: the
// scheme is not part of the asset, and a name carrying one is not a hostname
// for anything downstream.
func TestGetResourceStripsTheSchemeFromURLines(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https://api.example.com\nhttp://cdn.example.net/path?x=1\nplain.example.org\nHTTPS://Upper.Example.COM\n"))
	}))
	defer srv.Close()

	names := dnsNames(t, newTestProvider(srv.URL))
	require.ElementsMatch(t, []string{"api.example.com", "cdn.example.net", "plain.example.org", "upper.example.com"}, names)
}

// A URL line names its own host. The userinfo it may carry is a credential, so
// it must not reach the inventory as an asset.
func TestGetResourceDoesNotReadCredentialsAsNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https://token.private.example@api.example.com\ncdn.example.net\n"))
	}))
	defer srv.Close()

	names := dnsNames(t, newTestProvider(srv.URL))
	require.ElementsMatch(t, []string{"api.example.com", "cdn.example.net"}, names)
}

// The same holds for a bare host line, where the userinfo is not part of a URL.
func TestGetResourceDoesNotReadBareUserinfoAsAName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("token.private.example@api.example.com\n"))
	}))
	defer srv.Close()

	names := dnsNames(t, newTestProvider(srv.URL))
	require.ElementsMatch(t, []string{"api.example.com"}, names)
}

// A URL line reduces to the same name a bare line does, so a trailing dot or a
// wildcard label cannot keep one host from deduplicating against the other.
func TestGetResourceNormalisesURLinesTheSameWayAsBareOnes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https://api.example.com.\nhttps://*.cdn.example.net\napi.example.com\n"))
	}))
	defer srv.Close()

	names := dnsNames(t, newTestProvider(srv.URL))
	require.ElementsMatch(t, []string{"api.example.com", "cdn.example.net"}, names)
}

// A punycode label carries hyphens, so the name must survive intact instead of
// being cut at the first one.
func TestGetResourceKeepsPunycodeNames(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https://api.example.xn--p1ai\napi.example.xn--p1ai\n"))
	}))
	defer srv.Close()

	names := dnsNames(t, newTestProvider(srv.URL))
	require.ElementsMatch(t, []string{"api.example.xn--p1ai"}, names)
}

// A suffix may be two characters, and a name may end in more than one of them:
// the pattern must not drop api.example.io or cut x.api.example.co.uk short.
func TestGetResourceKeepsTwoCharacterSuffixes(t *testing.T) {
	cases := map[string]string{
		"https://api.example.io":    "api.example.io",
		"api.example.io":            "api.example.io",
		"https://api.example.co.uk": "api.example.co.uk",
		"x.api.example.co.uk":       "x.api.example.co.uk",
		"https://a.example.de":      "a.example.de",
		"api.example.xn--p1ai":      "api.example.xn--p1ai",
	}
	for line, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(line + "\n"))
		}))
		names := dnsNames(t, newTestProvider(srv.URL))
		srv.Close()
		require.ElementsMatch(t, []string{want}, names, "line %q", line)
	}
}

// The shapes a list line comes in, so a change to the pattern cannot quietly
// drop a suffix, cut a name short or keep a delimiter.
func TestGetResourceNameShapes(t *testing.T) {
	cases := map[string]string{
		"api.example.io":                   "api.example.io",
		"api.example.co.uk":                "api.example.co.uk",
		"a.b.c.example.com":                "a.b.c.example.com",
		"api.example.travel":               "api.example.travel",
		"api-1.example.com":                "api-1.example.com",
		"123.example.com":                  "123.example.com",
		"sub.domain.example.museum":        "sub.domain.example.museum",
		"https://api.example.com/path?q=1": "api.example.com",
		"api.example.com:443":              "api.example.com",
	}
	for line, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(line + "\n"))
		}))
		names := dnsNames(t, newTestProvider(srv.URL))
		srv.Close()
		require.ElementsMatch(t, []string{want}, names, "line %q", line)
	}
}

// A userinfo with a password is still a credential, and so is one inside a
// longer line where the URL parse does not apply.
func TestGetResourceDoesNotReadUserinfoWithAPassword(t *testing.T) {
	cases := map[string]string{
		"user.private.example:secret@api.example.com":                  "api.example.com",
		"see https://user.private.example:secret@api.example.com here": "api.example.com",
		"token.private.example@api.example.com":                        "api.example.com",
	}
	for line, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(line + "\n"))
		}))
		names := dnsNames(t, newTestProvider(srv.URL))
		srv.Close()
		require.ElementsMatch(t, []string{want}, names, "line %q", line)
	}
}

// The shapes a credential can take on a list line, so no form of userinfo can
// reach the inventory as an asset.
func TestGetResourceUserinfoCannotReachTheInventory(t *testing.T) {
	cases := map[string][]string{
		"user.private.example:secret@api.example.com":          {"api.example.com"},
		"user.private.example:secret@api.example.com/path?q=1": {"api.example.com"},
		"https://user:p@ss@api.example.com":                    {"api.example.com"},
		"ftp://user:pass@api.example.com":                      {"api.example.com"},
		"user@api.example.com:8443":                            {"api.example.com"},
		"see https://u.example:pass@api.example.com here":      {"api.example.com"},
		"a.example.com,b.example.com":                          {"a.example.com", "b.example.com"},
	}
	for line, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(line + "\n"))
		}))
		names := dnsNames(t, newTestProvider(srv.URL))
		srv.Close()
		require.ElementsMatch(t, want, names, "line %q", line)
	}
}

// A percent-encoded separator in the userinfo must not end the authority: the
// host is the one the URL names, not the credential before it.
func TestGetResourceParsesURLinesBeforeDecoding(t *testing.T) {
	cases := map[string][]string{
		"https://token.private.example%2Fsecret@api.example.com": {"api.example.com"},
		"https://token.private.example%40secret@api.example.com": {"api.example.com"},
		"https://user%40private.example@api.example.com":         {"api.example.com"},
		"%68ttps://api.example.com":                              {"api.example.com"},
	}
	for line, want := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(line + "\n"))
		}))
		names := dnsNames(t, newTestProvider(srv.URL))
		srv.Close()
		require.ElementsMatch(t, want, names, "line %q", line)
	}
}
