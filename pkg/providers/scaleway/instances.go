package scaleway

import (
	"context"
	"fmt"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/scaleway/scaleway-sdk-go/api/instance/v1"
	"github.com/scaleway/scaleway-sdk-go/scw"
)

// instanceProvider is an instance provider for scaleway API
type instanceProvider struct {
	id          string
	instanceAPI *instance.API
}

func (d *instanceProvider) name() string {
	return "instance"
}

// GetInstances returns all the instances in the store for a provider.
func (d *instanceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()
	var firstErr error

	for _, zone := range scw.AllZones {
		req := &instance.ListServersRequest{
			Zone: zone,
		}
		resp, err := d.instanceAPI.ListServers(req, scw.WithAllPages(), scw.WithContext(ctx))
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("zone %s: %w", zone, err)
			}
			continue
		}

		for _, server := range resp.Servers {
			var ip4, ip6, privateIP4 string
			if server.PublicIP != nil && server.PublicIP.Address != nil {
				ip4 = server.PublicIP.Address.String()
			}
			if server.IPv6 != nil && server.IPv6.Address != nil {
				ip6 = server.IPv6.Address.String()
			}
			if server.PrivateIP != nil {
				privateIP4 = *server.PrivateIP
			}
			if privateIP4 != "" {
				list.Append(&schema.Resource{
					Provider:    providerName,
					ID:          d.id,
					PrivateIpv4: privateIP4,
					Service:     d.name(),
				})
			}
			list.Append(&schema.Resource{
				Provider:   providerName,
				ID:         d.id,
				PublicIPv4: ip4,
				PublicIPv6: ip6,
				Public:     true,
				Service:    d.name(),
			})
		}
	}
	if len(list.Items) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return list, firstErr
}
