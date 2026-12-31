package vercel

import (
	"context"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

var Services = []string{"deployments", "domains"}

// Provider is a data provider for vercel API
type Provider struct {
	id       string
	client   *vercelClient
	services schema.ServiceMap
}

// New creates a new provider client for vercel API
func New(options schema.OptionBlock) (*Provider, error) {
	accessKey, ok := options.GetMetadata(apiAccessToken)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: apiAccessToken}
	}
	teamID, _ := options.GetMetadata(apiTeamID)

	id, _ := options.GetMetadata("id")
	services := options.ResolveServices(Services)

	client := newAPIClient(newClientConfig{
		Token:  accessKey,
		Teamid: teamID,
	})
	return &Provider{client: client, id: id, services: services}, nil
}

const providerName = "vercel"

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

const apiAccessToken = "vercel_api_token"
const apiTeamID = "vercel_team_id"

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()
	var until int64
	seenUntil := make(map[int64]struct{})
	for {
		projects, err := p.client.ListProjects(ctx, ListProjectsRequest{Until: until})
		if err != nil {
			return nil, err
		}
		for _, project := range projects.Projects {
			if p.services.Has("deployments") {
				for _, deployment := range project.LatestDeployments {
					finalResources.Append(&schema.Resource{
						Public:   !deployment.Private,
						Provider: providerName,
						Service:  "deployments",
						ID:       p.id,
						DNSName:  deployment.URL,
					})
				}
			}

			for _, target := range project.Targets.Production.Alias {
				if p.services.Has("domains") {
					finalResources.Append(&schema.Resource{
						Public:   true,
						Provider: providerName,
						Service:  "domains",
						ID:       p.id,
						DNSName:  target,
					})
				}
			}
		}
		if projects.Pagination.Next == nil {
			break
		}
		next := *projects.Pagination.Next
		if next <= 0 {
			break
		}
		if _, seen := seenUntil[next]; seen {
			break
		}
		seenUntil[next] = struct{}{}
		until = next
	}
	return finalResources, nil
}
