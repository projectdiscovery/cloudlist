package scaleway

import (
	"context"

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

	for _, zone := range scw.AllZones {
		req := &instance.ListServersRequest{
			Zone: zone,
		}
		resp, err := d.instanceAPI.ListServers(req, scw.WithAllPages(), scw.WithContext(ctx))
		if err != nil {
			return nil, err
		}

		for _, server := range resp.Servers {
			if server.PrivateIP != nil && *server.PrivateIP != "" {
				list.Append(&schema.Resource{
					Provider:    providerName,
					ID:          d.id,
					PrivateIpv4: *server.PrivateIP,
					Service:     d.name(),
				})
			}
			for _, ip := range server.PublicIPs {
				list.Append(ipResource(d.id, ip.Address, d.name()))
			}
			// the deprecated fields can still hold the addresses of older servers
			if ip := server.PublicIP; ip != nil { //nolint:staticcheck
				list.Append(ipResource(d.id, ip.Address, d.name()))
			}
			if ip := server.IPv6; ip != nil { //nolint:staticcheck
				list.Append(ipResource(d.id, ip.Address, d.name()))
			}
		}
	}
	return list, nil
}
