package arvancloud

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	r1c "git.arvancloud.ir/arvancloud/cdn-go-sdk"
	"github.com/stretchr/testify/require"
)

func TestDNSRecordNamesIncludeTheDomain(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/dns-records") {
			_, _ = w.Write([]byte(`{"data":[
				{"type":"a","name":"@","value":[{"ip":"1.2.3.4"}]},
				{"type":"cname","name":"www","value":{"host":"cdn.example.net","host_header":"source"}}
			]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"d1","name":"example.com"},{"id":"d2","name":"example.org"}]}`))
	}))
	t.Cleanup(server.Close)

	cfg := r1c.NewConfiguration()
	cfg.Servers = r1c.ServerConfigurations{{URL: server.URL}}
	provider := &dnsProvider{id: "test", client: r1c.NewAPIClient(cfg)}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	var got []string
	for _, resource := range resources.Items {
		got = append(got, resource.DNSName)
	}
	require.Equal(t, []string{"example.com", "www.example.com", "example.org", "www.example.org"}, got)
}

func TestDNSRecordWithoutIPIsSkipped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/dns-records") {
			_, _ = w.Write([]byte(`{"data":[
				{"type":"a","name":"www","value":[{"ip":"1.2.3.4"}]},
				{"type":"a","name":"broken","value":[{"port":80}]},
				{"type":"aaaa","name":"v6","value":[{"ip":null}]}
			]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"d1","domain":"example.com","name":"example.com"}]}`))
	}))
	t.Cleanup(server.Close)

	cfg := r1c.NewConfiguration()
	cfg.Servers = r1c.ServerConfigurations{{URL: server.URL}}
	provider := &dnsProvider{id: "test", client: r1c.NewAPIClient(cfg)}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)
	require.Equal(t, "1.2.3.4", resources.Items[0].PublicIPv4)
	require.Equal(t, "www.example.com", resources.Items[0].DNSName)
}

func TestDNSRecordsFromEveryPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		w.Header().Set("Content-Type", "application/json")
		if domain, ok := strings.CutSuffix(r.URL.Path, "/dns-records"); ok {
			_, _ = fmt.Fprintf(w, `{"data":[{"type":"a","name":"r%[1]s","value":[{"ip":"1.2.%[2]s.%[1]s"}]}],"meta":{"current_page":%[1]s,"last_page":3}}`,
				page, strings.TrimPrefix(domain, "/domains/"))
			return
		}
		_, _ = fmt.Fprintf(w, `{"data":[{"id":"%[1]s","name":"d%[1]s.com"}],"meta":{"current_page":%[1]s,"last_page":2}}`, page)
	}))
	t.Cleanup(server.Close)

	cfg := r1c.NewConfiguration()
	cfg.Servers = r1c.ServerConfigurations{{URL: server.URL}}
	provider := &dnsProvider{id: "test", client: r1c.NewAPIClient(cfg)}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	var got []string
	for _, resource := range resources.Items {
		got = append(got, resource.DNSName)
	}
	require.Equal(t, []string{"r1.d1.com", "r2.d1.com", "r3.d1.com", "r1.d2.com", "r2.d2.com", "r3.d2.com"}, got)
}

// The SDK returns no response and no error for an empty body.
func TestDNSRecordsWithEmptyBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
	}))
	t.Cleanup(server.Close)

	cfg := r1c.NewConfiguration()
	cfg.Servers = r1c.ServerConfigurations{{URL: server.URL}}
	provider := &dnsProvider{id: "test", client: r1c.NewAPIClient(cfg)}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Empty(t, resources.Items)
}
