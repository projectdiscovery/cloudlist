package nomad

import (
	"context"
	"net"
	"strconv"

	"github.com/hashicorp/nomad/api"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

// resourceProvider is an resource provider for nomad APIs
type resourceProvider struct {
	id     string
	client *api.Client
	// namespace is the configured namespace (NOMAD_NAMESPACE). When empty,
	// jobs are listed from every namespace.
	namespace string
}

// GetInstances returns all the instances in the store for a provider.
func (d *resourceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	nodes := d.client.Nodes()
	jobs := d.client.Jobs()
	allocations := d.client.Allocations()

	regions, err := d.client.Regions().List()
	if err != nil {
		return nil, errors.Wrap(err, "could not list nomad regions")
	}
	listNamespace := d.namespace
	if listNamespace == "" {
		listNamespace = api.AllNamespacesNamespace
	}
	nodeAddressMap := make(map[string]string)
	for _, region := range regions {
		queryOpts := &api.QueryOptions{Region: region}

		nodeList, _, err := nodes.List(queryOpts)
		if err != nil {
			return nil, errors.Wrap(err, "could not list nodes for nomad region")
		}
		for _, node := range nodeList {
			list.Append(&schema.Resource{
				Provider:   providerName,
				ID:         d.id,
				PublicIPv4: node.Address,
				Service:    "nomad_node",
			})
			nodeAddressMap[node.ID] = node.Address
		}

		// Jobs are scoped to a namespace, and without one the API only
		// returns the default namespace, so list jobs from all of them
		// unless a namespace is configured.
		jobsList, _, err := jobs.List(&api.QueryOptions{Region: region, Namespace: listNamespace})
		if err != nil {
			return nil, errors.Wrap(err, "could not list jobs for nomad region")
		}
		for _, job := range jobsList {
			jobOpts := &api.QueryOptions{Region: region, Namespace: job.Namespace}
			// A token may list jobs in a namespace it cannot read, so skip
			// the job instead of discarding the resources found so far.
			allocs, _, err := jobs.Allocations(job.ID, false, jobOpts)
			if err != nil {
				gologger.Warning().Msgf("nomad: could not list allocations for job %s in namespace %s: %v", job.ID, job.Namespace, err)
				continue
			}
			for _, alloc := range allocs {
				allocData, _, err := allocations.Info(alloc.ID, jobOpts)
				if err != nil {
					gologger.Warning().Msgf("nomad: could not get allocation %s for job %s in namespace %s: %v", alloc.ID, job.ID, job.Namespace, err)
					continue
				}
				nodeAddress := nodeAddressMap[alloc.NodeID]

				if allocData.AllocatedResources == nil {
					continue
				}
				for _, network := range allocData.AllocatedResources.Shared.Networks {
					if !network.HasPorts() {
						continue
					}
					for _, port := range network.ReservedPorts {
						list.Append(&schema.Resource{
							Provider:   providerName,
							Service:    job.Name,
							ID:         d.id,
							PublicIPv4: net.JoinHostPort(nodeAddress, strconv.Itoa(port.Value)),
						})
					}
					for _, port := range network.DynamicPorts {
						list.Append(&schema.Resource{
							Provider:   providerName,
							Service:    job.Name,
							ID:         d.id,
							PublicIPv4: net.JoinHostPort(nodeAddress, strconv.Itoa(port.Value)),
						})
					}
				}
			}
		}
	}
	return list, nil
}
