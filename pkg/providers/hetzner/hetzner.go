package hetzner

import (
	"context"
	"fmt"

	hetzner "github.com/hetznercloud/hcloud-go/hcloud"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

var Services = []string{"instance", "loadbalancer", "floatingip", "primaryip"}

const (
	authToken    = "auth_token"
	providerName = "hetzner"
)

// Provider is a data provider for Hetzner Cloud API
type Provider struct {
	id       string
	client   *hetzner.Client
	services schema.ServiceMap
}

// New creates a new provider client for Hetzner Cloud API
func New(options schema.OptionBlock) (*Provider, error) {
	token, ok := options.GetMetadata(authToken)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: authToken}
	}

	id, _ := options.GetMetadata("id")
	opts := hetzner.WithToken(token)

	services := options.ResolveServices(Services)
	return &Provider{id: id, client: hetzner.NewClient(opts), services: services}, nil
}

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

// Resources returns the provider for an resource
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()
	providers := map[string]interface {
		GetResource(ctx context.Context) (*schema.Resources, error)
	}{
		"instance":     &instanceProvider{client: p.client, id: p.id},
		"loadbalancer": &loadBalancerProvider{client: p.client, id: p.id},
		"floatingip":   &floatingIPProvider{client: p.client, id: p.id},
		"primaryip":    &primaryIPProvider{client: p.client, id: p.id},
	}
	var firstErr error
	listed := 0
	// Address services are merged before instances. The first writer owns a
	// shared address, so an assigned primary IP stays a primaryip resource.
	for _, service := range []string{"loadbalancer", "floatingip", "primaryip", "instance"} {
		if !p.services.Has(service) {
			continue
		}
		resources, err := providers[service].GetResource(ctx)
		if err != nil {
			gologger.Warning().Msgf("hetzner: %s listing failed: %v", service, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		listed++
		finalResources.Merge(resources)
	}
	if listed == 0 && firstErr != nil {
		return nil, fmt.Errorf("no service could be listed: %w", firstErr)
	}
	return finalResources, nil
}
