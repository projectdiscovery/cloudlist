package arvancloud

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	r1c "git.arvancloud.ir/arvancloud/cdn-go-sdk"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

func TestResourcesReportsARefusedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)

	provider, err := New(schema.OptionBlock{apiToken: "token"})
	require.NoError(t, err)
	provider.client.GetConfig().Servers = r1c.ServerConfigurations{{URL: server.URL}}

	_, err = provider.Resources(context.Background())
	require.ErrorContains(t, err, "401 Unauthorized")
}
