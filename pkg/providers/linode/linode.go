package linode

import (
	"context"
	"fmt"
	"net/http"

	"github.com/linode/linodego"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
	"golang.org/x/oauth2"
)

var Services = []string{"instance", "nodebalancer", "ip", "lke"}

const (
	apiKey       = "linode_personal_access_token"
	providerName = "linode"
)

// Provider is a data provider for linode API
type Provider struct {
	id       string
	client   *linodego.Client
	services schema.ServiceMap
}

// New creates a new provider client for linode API
func New(options schema.OptionBlock) (*Provider, error) {
	apiKey, ok := options.GetMetadata(apiKey)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: apiKey}
	}
	id, _ := options.GetMetadata("id")

	tokenSource := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: apiKey})
	oc := &http.Client{
		Transport: &oauth2.Transport{
			Source: tokenSource,
			Base:   nil,
		},
	}

	client := linodego.NewClient(oc)

	services := options.ResolveServices(Services)
	return &Provider{id: id, client: &client, services: services}, nil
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

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()
	providers := map[string]interface {
		GetResource(ctx context.Context) (*schema.Resources, error)
	}{
		"instance":     &instanceProvider{client: p.client, id: p.id},
		"nodebalancer": &nodeBalancerProvider{client: p.client, id: p.id},
		"ip":           &ipProvider{client: p.client, id: p.id},
		"lke":          &lkeProvider{client: p.client, id: p.id},
	}
	var firstErr error
	listed := 0
	// Iterate Services, not the map, so output order stays deterministic.
	for _, service := range Services {
		if !p.services.Has(service) {
			continue
		}
		resources, err := providers[service].GetResource(ctx)
		if err != nil {
			gologger.Warning().Msgf("linode: %s listing failed: %v", service, err)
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
