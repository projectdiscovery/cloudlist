package consul

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/hashicorp/consul/api"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

// resourceProvider is an resource provider for Consul APIs
type resourceProvider struct {
	id     string
	client *api.Client
}

// GetInstances returns all the instances in the store for a provider.
func (d *resourceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	catalog := d.client.Catalog()
	dcs, err := catalog.Datacenters()
	if err != nil {
		return nil, errors.Wrap(err, "could not list consul datacenters")
	}

	for _, dc := range dcs {
		nodes, _, err := catalog.Nodes(&api.QueryOptions{Datacenter: dc})
		if err != nil {
			return nil, fmt.Errorf("could not list consul nodes for %v: %s", dc, err)
		}
		for _, node := range nodes {
			list.Append(&schema.Resource{
				Provider:   providerName,
				ID:         d.id,
				Service:    "consul_node",
				PublicIPv4: node.Address,
			})
		}

		services, _, err := catalog.Services(&api.QueryOptions{Datacenter: dc})
		if err != nil {
			return nil, fmt.Errorf("could not list consul services for %v: %s", dc, err)
		}
		// The tags here are the union over every instance of the service, and a
		// tag filter keeps only instances that carry all of them, so list each
		// service without one.
		for service := range services {
			serviceCatalog, _, err := catalog.Service(service, "", &api.QueryOptions{
				Datacenter: dc,
			})
			if err != nil {
				return nil, fmt.Errorf("could not get service %v (%v): %s", service, dc, err)
			}
			for _, item := range serviceCatalog {
				var nodeIP string
				if item.ServiceAddress != "" {
					nodeIP = item.ServiceAddress
				} else {
					nodeIP = item.Address
				}
				// A service registered without a port reports port 0, and
				// "address:0" is not an endpoint anyone can scan. The address
				// alone is the asset in that case; the node row already
				// carries it when the service has no address of its own.
				address := nodeIP
				if item.ServicePort != 0 {
					address = net.JoinHostPort(nodeIP, strconv.Itoa(item.ServicePort))
				}

				list.Append(&schema.Resource{
					Provider:   providerName,
					ID:         d.id,
					Service:    item.ServiceName,
					PublicIPv4: address,
				})
			}
		}
	}
	return list, nil
}
