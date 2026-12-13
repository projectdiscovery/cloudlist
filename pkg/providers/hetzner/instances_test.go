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

	assert.ElementsMatch(t, []string{"95.217.30.1", "2a01:4f9:c010:9::"}, resourcesByService(resources)["instance"], "a server with only a public IPv6 must be listed")
}
