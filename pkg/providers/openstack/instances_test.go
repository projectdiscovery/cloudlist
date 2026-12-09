package openstack

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Floating addresses stay listed as public IPs (the schema layer classifies
// by value). Characterization test: passes before and after the panic fix.
func TestInstanceProviderFloatingIP(t *testing.T) {
	client := newTestServiceClient(t, "/v2.0/servers/detail", `{"servers": [
		{"id": "srv-1", "addresses": {"private": [
			{"OS-EXT-IPS:type": "floating", "addr": "185.12.64.30"},
			{"OS-EXT-IPS:type": "fixed", "addr": "10.0.0.9"}
		]}}
	]}`)

	resources, err := (&instanceProvider{id: "test", client: client}).GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)
	require.Equal(t, "185.12.64.30", resources.Items[0].PublicIPv4)
	require.True(t, resources.Items[0].Public)
}

// A malformed addresses value (object instead of array) must not panic.
func TestInstanceProviderMalformedAddresses(t *testing.T) {
	client := newTestServiceClient(t, "/v2.0/servers/detail", `{"servers": [
		{"id": "srv-1", "addresses": {"private": {"addr": "185.12.64.30"}}}
	]}`)

	require.NotPanics(t, func() {
		resources, err := (&instanceProvider{id: "test", client: client}).GetResource(context.Background())
		require.NoError(t, err)
		require.Len(t, resources.Items, 0)
	})
}
