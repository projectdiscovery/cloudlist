package scaleway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstancesSecondPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "2" {
			_, _ = w.Write([]byte(`{"servers":[{"id":"b","public_ip":{"address":"51.15.0.2"}}],"total_count":2}`))
			return
		}
		_, _ = w.Write([]byte(`{"servers":[{"id":"a","public_ip":{"address":"51.15.0.1"}}],"total_count":2}`))
	}))
	t.Cleanup(server.Close)

	client, err := scw.NewClient(scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "00000000-0000-0000-0000-000000000000"), scw.WithAPIURL(server.URL), scw.WithHTTPClient(server.Client()))
	require.NoError(t, err)

	require.NotPanics(t, func() {
		list, err := (&instanceProvider{id: "test", instanceAPI: instance.NewAPI(client)}).GetResource(context.Background())
		require.NoError(t, err)
		var ips []string
		for _, r := range list.Items {
			ips = append(ips, r.PublicIPv4)
		}
		assert.ElementsMatch(t, []string{"51.15.0.1", "51.15.0.2"}, ips)
	})
}

func TestInstancesInNewZones(t *testing.T) {
	want := map[string]string{
		"/instance/v1/zones/fr-par-1/servers": "51.15.0.1",
		"/instance/v1/zones/pl-waw-3/servers": "151.115.0.1",
		"/instance/v1/zones/it-mil-1/servers": "51.114.0.1",
	}
	list := listInstances(t, func(path string) string {
		if ip, ok := want[path]; ok {
			return `{"servers":[{"public_ip":{"address":"` + ip + `"}}],"total_count":1}`
		}
		return `{}`
	})
	assert.ElementsMatch(t, []string{"51.15.0.1", "151.115.0.1", "51.114.0.1"}, addresses(list))
}

func TestInstancesPublicAddresses(t *testing.T) {
	for name, tt := range map[string]struct {
		server string
		want   []string
	}{
		"several addresses": {
			server: `{"public_ip":{"address":"51.15.0.1"},"public_ips":[{"address":"51.15.0.1","family":"inet"},{"address":"51.15.0.2","family":"inet"},{"address":"2001:bc8::1","family":"inet6"}]}`,
			want:   []string{"51.15.0.1", "51.15.0.2", "2001:bc8::1"},
		},
		"only IPv6": {
			server: `{"public_ip":null,"public_ips":[{"address":"2001:bc8::1","family":"inet6"}]}`,
			want:   []string{"2001:bc8::1"},
		},
		"IPv6 in the old field": {
			server: `{"public_ip":{"address":"51.15.0.1"},"public_ips":[{"address":"51.15.0.1","family":"inet"}],"ipv6":{"address":"2001:bc8::2"}}`,
			want:   []string{"51.15.0.1", "2001:bc8::2"},
		},
		"private and public": {
			server: `{"private_ip":"10.0.0.1","public_ip":{"address":"51.15.0.1"}}`,
			want:   []string{"10.0.0.1", "51.15.0.1"},
		},
		"no public address": {
			server: `{"private_ip":"10.0.0.1"}`,
			want:   []string{"10.0.0.1"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			list := listInstances(t, func(path string) string {
				if path == "/instance/v1/zones/fr-par-1/servers" {
					return `{"servers":[` + tt.server + `],"total_count":1}`
				}
				return `{}`
			})
			assert.ElementsMatch(t, tt.want, addresses(list))
		})
	}
}

func listInstances(t *testing.T, respond func(path string) string) *schema.Resources {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(respond(r.URL.Path)))
	}))
	t.Cleanup(server.Close)
	client, err := scw.NewClient(scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "00000000-0000-0000-0000-000000000000"), scw.WithAPIURL(server.URL))
	require.NoError(t, err)
	list, err := (&instanceProvider{id: "test", instanceAPI: instance.NewAPI(client)}).GetResource(context.Background())
	require.NoError(t, err)
	return list
}

func addresses(list *schema.Resources) []string {
	var got []string
	for _, r := range list.Items {
		got = append(got, r.PublicIPv4+r.PublicIPv6+r.PrivateIpv4)
	}
	return got
}
