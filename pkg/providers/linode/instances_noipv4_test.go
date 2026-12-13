package linode

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstanceWithoutIPv4(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data": [
			{"id": 1, "label": "v4", "ipv4": ["172.105.0.1"], "ipv6": ""},
			{"id": 2, "label": "no-v4", "ipv4": [], "ipv6": "2600:3c00::f03c:91ff:fe24:3a2f/128"}
		], "page": 1, "pages": 1, "results": 2}`))
	}))
	t.Cleanup(server.Close)

	client := linodego.NewClient(nil)
	client.SetBaseURL(server.URL)

	resources, err := (&instanceProvider{client: &client, id: "test"}).GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 2)
	assert.Equal(t, "172.105.0.1", resources.Items[0].PublicIPv4)
	assert.Equal(t, "2600:3c00::f03c:91ff:fe24:3a2f", resources.Items[1].PublicIPv6)
	assert.True(t, resources.Items[1].Public)
}
