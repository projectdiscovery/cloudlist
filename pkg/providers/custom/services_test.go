package custom

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

func TestResourcesReportsAnUnreadableURL(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	_, err := (&Provider{client: client, urlList: []string{server.URL}}).Resources(context.Background())
	require.ErrorContains(t, err, "404")
}
