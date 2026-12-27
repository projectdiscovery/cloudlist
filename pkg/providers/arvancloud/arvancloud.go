package arvancloud

import (
	"context"

	r1c "git.arvancloud.ir/arvancloud/cdn-go-sdk"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

var Services = []string{"dns"}

// apiToken is a ArvanCloud user machine token
const apiToken = "api_key"
const providerName = "arvancloud"

// Provider is a data provider for ArvanCloud API
type Provider struct {
	id       string
	client   *r1c.APIClient
	services schema.ServiceMap
}

// New creates a new provider client for ArvanCloud API
func New(options schema.OptionBlock) (*Provider, error) {
	id, _ := options.GetMetadata("id")
	apiToken, ok := options.GetMetadata(apiToken)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: apiToken}
	}

	configuration := r1c.NewConfiguration()
	configuration.AddDefaultHeader("authorization", apiToken)

	// Construct a new API object
	api := r1c.NewAPIClient(configuration)

	services := options.ResolveServices(Services)

	return &Provider{id: id, client: api, services: services}, nil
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

	if p.services.Has("dns") {
		dnsProvider := &dnsProvider{id: p.id, client: p.client}
		resources, err := dnsProvider.GetResource(ctx)
		if err != nil {
			return nil, err
		}
		finalResources.Merge(resources)
	}
	return finalResources, nil
}
