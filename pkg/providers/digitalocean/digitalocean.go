package digitalocean

import (
	"context"
	"fmt"

	"github.com/digitalocean/godo"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

var Services = []string{"droplet", "app", "instance", "reservedip", "loadbalancer", "kubernetes"}

// Provider is a data provider for digitalocean API
type Provider struct {
	id               string
	client           *godo.Client
	services         schema.ServiceMap
	extendedMetadata bool
}

// New creates a new provider client for digitalocean API
func New(options schema.OptionBlock) (*Provider, error) {
	token, ok := options.GetMetadata(apiKey)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: "digitalocean_token"}
	}
	id, _ := options.GetMetadata("id")

	services := options.ResolveServices(Services)

	// Check for extended metadata option
	extendedMetadata := false
	if em, ok := options.GetMetadata("extended_metadata"); ok {
		extendedMetadata = em == "true"
	}

	return &Provider{
		id:               id,
		client:           godo.NewFromToken(token),
		services:         services,
		extendedMetadata: extendedMetadata,
	}, nil
}

const providerName = "digitalocean"

// Name returns the name of the provider
func (p *Provider) Name() string {
	return providerName
}

// ID returns the name of the provider id
func (p *Provider) ID() string {
	return p.id
}

// Services returns the provider services
func (p *Provider) Services() []string {
	return p.services.Keys()
}

const apiKey = "digitalocean_token"

// Verify reads what discovery needs. Droplets and apps fail discovery when
// they cannot be listed, so each selected one must be readable. The newer
// services only warn during discovery, so when only they are selected one
// readable service is enough; otherwise a token that reads none of them would
// look valid.
func (p *Provider) Verify(ctx context.Context) error {
	page := &godo.ListOptions{PerPage: 1}
	required := []struct {
		enabled bool
		read    func() error
	}{
		{p.services.Has("droplet") || p.services.Has("instance"), func() error { _, _, err := p.client.Droplets.List(ctx, page); return err }},
		{p.services.Has("app"), func() error { _, _, err := p.client.Apps.List(ctx, page); return err }},
	}
	checked := false
	for _, probe := range required {
		if !probe.enabled {
			continue
		}
		if err := probe.read(); err != nil {
			return fmt.Errorf("failed to verify DigitalOcean token: %w", err)
		}
		checked = true
	}
	if checked {
		return nil
	}

	bestEffort := []struct {
		enabled bool
		read    func() error
	}{
		{p.services.Has("reservedip"), func() error { _, _, err := p.client.ReservedIPs.List(ctx, page); return err }},
		{p.services.Has("loadbalancer"), func() error { _, _, err := p.client.LoadBalancers.List(ctx, page); return err }},
		{p.services.Has("kubernetes"), func() error { _, _, err := p.client.Kubernetes.List(ctx, page); return err }},
	}
	var firstErr error
	for _, probe := range bestEffort {
		if !probe.enabled {
			continue
		}
		err := probe.read()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return fmt.Errorf("failed to verify DigitalOcean token: %w", firstErr)
	}
	return fmt.Errorf("failed to verify DigitalOcean token: no services selected")
}

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()

	if p.services.Has("droplet") || p.services.Has("instance") {
		instanceprovider := &instanceProvider{
			client:           p.client,
			id:               p.id,
			extendedMetadata: p.extendedMetadata,
		}
		instances, err := instanceprovider.GetResource(ctx)
		if err != nil {
			return nil, err
		}
		finalResources.Merge(instances)
	}

	if p.services.Has("app") {
		appprovider := &appsProvider{
			client:           p.client,
			id:               p.id,
			extendedMetadata: p.extendedMetadata,
		}
		apps, err := appprovider.GetResource(ctx)
		if err != nil {
			return nil, err
		}
		finalResources.Merge(apps)
	}

	// Newer services only warn on failure so a token scoped to the original
	// services (droplet, app) keeps working after upgrade.
	if p.services.Has("reservedip") {
		reservedipprovider := &reservedIPProvider{
			client:           p.client,
			id:               p.id,
			extendedMetadata: p.extendedMetadata,
		}
		reservedIPs, err := reservedipprovider.GetResource(ctx)
		if reservedIPs != nil {
			finalResources.Merge(reservedIPs)
		}
		if err != nil {
			gologger.Warning().Msgf("digitalocean: could not list reserved ips: %s", err)
		}
	}

	if p.services.Has("loadbalancer") {
		loadbalancerprovider := &loadBalancerProvider{
			client:           p.client,
			id:               p.id,
			extendedMetadata: p.extendedMetadata,
		}
		loadBalancers, err := loadbalancerprovider.GetResource(ctx)
		if loadBalancers != nil {
			finalResources.Merge(loadBalancers)
		}
		if err != nil {
			gologger.Warning().Msgf("digitalocean: could not list load balancers: %s", err)
		}
	}

	if p.services.Has("kubernetes") {
		kubernetesprovider := &kubernetesProvider{
			client:           p.client,
			id:               p.id,
			extendedMetadata: p.extendedMetadata,
		}
		clusters, err := kubernetesprovider.GetResource(ctx)
		if clusters != nil {
			finalResources.Merge(clusters)
		}
		if err != nil {
			gologger.Warning().Msgf("digitalocean: could not list kubernetes clusters: %s", err)
		}
	}

	return finalResources, nil
}
