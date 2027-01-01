package gcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloudVMProvider_ListsExternalIPv6OfInstances(t *testing.T) {
	provider := &cloudVMProvider{
		id:       "test",
		projects: []string{"p1"},
		compute: newFakeComputeService(t, map[string]string{
			"/projects/p1/aggregated/instances": `{"items":{"zones/us-central1-a":{"instances":[
				{"name":"dual-stack","networkInterfaces":[{
					"accessConfigs":[{"natIP":"34.10.0.1"}],
					"ipv6AccessConfigs":[{"externalIpv6":"2600:1900:4000:1::1"}]}]},
				{"name":"ipv6-only","networkInterfaces":[{"ipv6AccessConfigs":[{"externalIpv6":"2600:1900:4000:1::2"}]}]},
				{"name":"internal","networkInterfaces":[{"networkIP":"10.128.0.5"}]}]}}}`,
		}),
	}
	list, err := provider.GetResource(context.Background())
	require.NoError(t, err)

	var ips []string
	for _, item := range list.Items {
		for _, ip := range []string{item.PublicIPv4, item.PublicIPv6} {
			if ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	require.ElementsMatch(t, []string{"34.10.0.1", "2600:1900:4000:1::1", "2600:1900:4000:1::2"}, ips)
}
