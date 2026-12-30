package scaleway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scaleway/scaleway-sdk-go/api/lb/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadBalancerIPsInMilan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/lb/v1/zones/fr-par-1/ips":
			_, _ = w.Write([]byte(`{"ips":[{"ip_address":"51.15.0.1"}],"total_count":1}`))
		case "/lb/v1/zones/it-mil-1/ips":
			_, _ = w.Write([]byte(`{"ips":[{"ip_address":"51.114.0.1"}],"total_count":1}`))
		case "/lb/v1/zones/fr-par-3/ips":
			// the API has no load balancers in this zone
			w.WriteHeader(http.StatusNotImplemented)
			_, _ = w.Write([]byte(`{"message":"unknown service"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()
	client, err := scw.NewClient(scw.WithAuth("SCWXXXXXXXXXXXXXXXXX", "00000000-0000-0000-0000-000000000000"), scw.WithAPIURL(server.URL))
	require.NoError(t, err)

	list, err := (&ipProvider{id: "test", lbAPI: lb.NewZonedAPI(client)}).GetLoadBalancerIPs(context.Background())
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"51.15.0.1", "51.114.0.1"}, addresses(list))
}
