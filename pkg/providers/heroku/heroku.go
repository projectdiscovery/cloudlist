package heroku

import (
	"context"
	"net/http"

	heroku "github.com/heroku/heroku-go/v5"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

var Services = []string{"app"}

const (
	apiKey       = "heroku_api_token"
	providerName = "heroku"
)

// Provider is a data provider for Heroku API
type Provider struct {
	id       string
	client   *heroku.Service
	services schema.ServiceMap
}

// New creates a new provider client for Heroku API
func New(options schema.OptionBlock) (*Provider, error) {
	token, ok := options.GetMetadata(apiKey)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: apiKey}
	}
	id, _ := options.GetMetadata("id")

	services := options.ResolveServices(Services)

	// give each provider its own transport: mutating heroku.DefaultTransport
	// would leak the token of the last configured provider into every other
	// heroku provider (and any other heroku-go consumer) in the process
	client := &http.Client{Transport: &heroku.Transport{BearerToken: token}}

	return &Provider{id: id, client: heroku.NewService(client), services: services}, nil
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
	if p.services.Has("app") {
		provider := &instanceProvider{client: p.client, id: p.id}
		resources, err := provider.GetResource(ctx)
		if err != nil {
			return nil, err
		}
		finalResources.Merge(resources)
	}
	return finalResources, nil
}
