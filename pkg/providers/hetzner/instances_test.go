package hetzner

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstancesWithOnePublicAddressFamily(t *testing.T) {
	previous := fakeResponses["/servers"]
	t.Cleanup(func() { fakeResponses["/servers"] = previous })
	fakeResponses["/servers"] = `{"servers": [
		{"id": 1, "name": "v4-only", "public_net": {"ipv4": {"ip": "95.217.30.1"}}},
		{"id": 2, "name": "v6-only", "public_net": {"ipv6": {"ip": "2a01:4f9:c010:9::/64"}}}
	]}`

	resources, err := newTestProvider(t, "instance").Resources(context.Background())
	require.NoError(t, err)

	require.Len(t, resources.Items, 2, "a server with only a public IPv6 must be listed")
	byIP := map[string]string{}
	for _, r := range resources.Items {
		assert.NotContains(t, r.PublicIPv4+r.PublicIPv6, "<nil>")
		byIP[r.PublicIPv4+r.PublicIPv6] = r.PublicIPv4 + "|" + r.PublicIPv6
	}
	assert.Equal(t, "95.217.30.1|", byIP["95.217.30.1"])
	assert.Equal(t, "|2a01:4f9:c010:9::", byIP["2a01:4f9:c010:9::"])
}
