package consul

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

type catalogEntry struct {
	Node           string
	Address        string
	ServiceName    string
	ServiceAddress string
	ServicePort    int
	ServiceTags    []string
}

// newCatalogServer serves the catalog endpoints the provider reads. Like
// Consul, it returns only the instances that carry every requested tag.
func newCatalogServer(t *testing.T) *httptest.Server {
	t.Helper()
	nodes := []map[string]string{
		{"Node": "node-1", "Address": "10.0.0.1"},
		{"Node": "node-2", "Address": "10.0.0.2"},
	}
	instances := []catalogEntry{
		{Node: "node-1", Address: "10.0.0.1", ServiceName: "web", ServicePort: 80, ServiceTags: []string{"blue"}},
		{Node: "node-2", Address: "10.0.0.2", ServiceName: "web", ServiceAddress: "10.0.1.2", ServicePort: 8080, ServiceTags: []string{"green"}},
	}

	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(v))
	}
	mux.HandleFunc("/v1/catalog/datacenters", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []string{"dc1"})
	})
	mux.HandleFunc("/v1/catalog/nodes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, nodes)
	})
	mux.HandleFunc("/v1/catalog/services", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string][]string{"web": {"blue", "green"}})
	})
	mux.HandleFunc("/v1/catalog/service/web", func(w http.ResponseWriter, r *http.Request) {
		tags := r.URL.Query()["tag"]
		matched := []catalogEntry{}
		for _, instance := range instances {
			if !slices.ContainsFunc(tags, func(tag string) bool { return !slices.Contains(instance.ServiceTags, tag) }) {
				matched = append(matched, instance)
			}
		}
		writeJSON(w, matched)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestResourcesUsesConfiguredURLAndListsEveryInstance(t *testing.T) {
	t.Setenv("CONSUL_HTTP_ADDR", "")
	server := newCatalogServer(t)

	provider, err := New(schema.OptionBlock{"consul_url": server.URL + "/", "id": "staging"})
	require.NoError(t, err)

	resources, err := provider.Resources(context.Background())
	require.NoError(t, err)

	var got []string
	for _, resource := range resources.Items {
		got = append(got, resource.Service+" "+resource.PublicIPv4+resource.PrivateIpv4)
	}
	sort.Strings(got)
	require.Equal(t, []string{
		"consul_node 10.0.0.1",
		"consul_node 10.0.0.2",
		"web 10.0.0.1:80",
		"web 10.0.1.2:8080",
	}, got)
}

func TestNewAcceptsAddressWithoutScheme(t *testing.T) {
	t.Setenv("CONSUL_HTTP_ADDR", "")
	provider, err := New(schema.OptionBlock{"consul_url": "consul.internal:8500"})
	require.NoError(t, err)
	require.NotNil(t, provider.client)
}
