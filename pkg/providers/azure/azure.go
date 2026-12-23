package azure

import (
	"context"
	"fmt"
	"strconv"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

const (
	id                    = `id`
	tenantID              = `tenant_id`
	clientID              = `client_id`
	clientSecret          = `client_secret`
	subscriptionID        = `subscription_id` // optional
	useCliAuth            = `use_cli_auth`
	serviceConcurrencyKey = `service_concurrency`

	providerName = "azure"
)

var Services = []string{"vm", "publicip", "trafficmanager", "cdn", "dns", "loadbalancer", "applicationgateway", "aks", "storage", "containerinstances", "appservice", "functions", "apimanagement", "frontdoor", "containerapps", "staticwebapps", "redis", "mysql", "postgresql", "sql", "cosmosdb", "servicefabric"}

// Provider is a data provider for Azure API using Track 2 SDK
type Provider struct {
	id                 string
	SubscriptionIDs    []string
	Credential         azcore.TokenCredential // Track 2: replaced autorest.Authorizer
	services           schema.ServiceMap
	extendedMetadata   bool
	serviceConcurrency int
	// selectedSubscription is the subscription_id of the config, the only
	// subscription discovery reads when it is set.
	selectedSubscription string
	// clientOptions is nil outside tests, which point it at a fake ARM endpoint.
	clientOptions *arm.ClientOptions
}

// New creates a new provider client for Azure API using Track 2 SDK
func New(options schema.OptionBlock) (*Provider, error) {
	ID, _ := options.GetMetadata(id)
	serviceConcurrency, err := serviceConcurrencyFromOptions(options)
	if err != nil {
		return nil, err
	}

	// Track 2: Create credential using new authentication layer
	credential, err := createCredential(options)
	if err != nil {
		return nil, fmt.Errorf("failed to create Azure credential: %w", err)
	}

	// Parse services
	services := options.ResolveServices(Services)

	provider := &Provider{
		Credential:         credential, // Track 2: use credential instead of authorizer
		id:                 ID,
		services:           services,
		serviceConcurrency: serviceConcurrency,
	}
	if extendedMetadata, ok := options.GetMetadata("extended_metadata"); ok {
		provider.extendedMetadata = extendedMetadata == "true"
	}

	// Check if a specific subscription ID was provided
	specifiedSubID, hasSpecificSub := options.GetMetadata(subscriptionID)

	// If a specific subscription was provided, use only that one
	if hasSpecificSub && specifiedSubID != "" {
		provider.SubscriptionIDs = []string{specifiedSubID}
		provider.selectedSubscription = specifiedSubID
		return provider, nil
	}

	// Otherwise, discover all available subscriptions using Track 2 SDK
	ctx := context.Background()
	subsClient, err := armsubscriptions.NewClient(credential, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create subscriptions client: %w", err)
	}

	var subIDs []string
	pager := subsClient.NewListPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to list subscriptions: %w", err)
		}

		for _, sub := range page.Value {
			if sub.SubscriptionID != nil {
				subIDs = append(subIDs, *sub.SubscriptionID)
			}
		}
	}

	if len(subIDs) == 0 {
		return nil, fmt.Errorf("no subscriptions found for the provided credentials")
	}

	provider.SubscriptionIDs = subIDs
	return provider, nil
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

const azureServiceConcurrency = 2

func serviceConcurrencyFromOptions(options schema.OptionBlock) (int, error) {
	if _, ok := options[serviceConcurrencyKey]; !ok {
		return azureServiceConcurrency, nil
	}
	value, ok := options.GetMetadata(serviceConcurrencyKey)
	if !ok {
		return 0, fmt.Errorf("%s must be a positive integer", serviceConcurrencyKey)
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit < 1 {
		return 0, fmt.Errorf("%s must be a positive integer", serviceConcurrencyKey)
	}
	return limit, nil
}

type azureService struct {
	name        string
	description string
	fetch       func(context.Context) (*schema.Resources, error)
}

type azureServiceResult struct {
	index     int
	resources *schema.Resources
	err       error
}

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	resources := schema.NewResources()
	for _, subscriptionID := range p.SubscriptionIDs {
		fetchAzureServices(ctx, subscriptionID, p.servicesForSubscription(subscriptionID), resources, p.serviceConcurrency)
	}
	return resources, nil
}

func (p *Provider) servicesForSubscription(subscriptionID string) []azureService {
	services := []azureService{
		{"vm", "VM public IPs", (&vmProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"publicip", "public IPs", (&publicIPProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"trafficmanager", "traffic manager", (&trafficManagerProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"cdn", "CDN", (&cdnProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"dns", "DNS records", (&dnsProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"loadbalancer", "load balancers", (&loadBalancerProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"applicationgateway", "application gateways", (&applicationGatewayProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"aks", "AKS clusters", (&aksProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"storage", "storage accounts", (&storageProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"containerinstances", "container instances", (&containerInstancesProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"appservice", "App Service", (&appServiceProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"functions", "Functions", (&functionsProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"apimanagement", "API Management", (&apiManagementProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"containerapps", "container apps", (&containerAppsProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"staticwebapps", "static web apps", (&staticWebAppsProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
		{"frontdoor", "Front Door", (&frontDoorProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource},
	}
	dbp := &databaseProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}
	for _, fetcher := range dbp.fetchers() {
		services = append(services, azureService{name: fetcher.service, description: fetcher.service, fetch: fetcher.fetch})
	}
	services = append(services, azureService{
		name:        "servicefabric",
		description: "Service Fabric clusters",
		fetch:       (&serviceFabricProvider{Credential: p.Credential, SubscriptionID: subscriptionID, id: p.id, extendedMetadata: p.extendedMetadata}).GetResource,
	})
	enabled := make([]azureService, 0, len(services))
	for _, service := range services {
		if p.services.Has(service.name) {
			enabled = append(enabled, service)
		}
	}
	return enabled
}

func fetchAzureServices(ctx context.Context, subscriptionID string, services []azureService, resources *schema.Resources, serviceConcurrency int) {
	if len(services) == 0 {
		return
	}

	logError := func(service azureService, err error) {
		gologger.Warning().Msgf("Error listing %s for subscription %s: %s", service.description, subscriptionID, err)
	}

	limit := min(serviceConcurrency, len(services))
	completed := make(chan azureServiceResult, limit)
	nextStart := 0
	running := 0
	start := func() {
		index := nextStart
		nextStart++
		running++
		go func() {
			fetched, err := services[index].fetch(ctx)
			completed <- azureServiceResult{index: index, resources: fetched, err: err}
		}()
	}

	for running < limit && nextStart < len(services) && ctx.Err() == nil {
		start()
	}
	pending := make([]azureServiceResult, len(services))
	ready := make([]bool, len(services))
	nextMerge := 0
	for running > 0 {
		result := <-completed
		running--
		pending[result.index] = result
		ready[result.index] = true
		if nextStart < len(services) && ctx.Err() == nil {
			start()
		}
		for nextMerge < len(services) && ready[nextMerge] {
			service := services[nextMerge]
			result := pending[nextMerge]
			if result.err != nil {
				logError(service, result.err)
			} else {
				resources.Merge(result.resources)
			}
			pending[nextMerge] = azureServiceResult{}
			nextMerge++
		}
	}
	if err := ctx.Err(); err != nil {
		for _, service := range services[nextStart:] {
			logError(service, err)
		}
	}
}

// Verify checks if the provider is valid using simple API call with Track 2 SDK
func (p *Provider) Verify(ctx context.Context) error {
	// Simple verification: try to create a subscriptions client and ensure at least one subscription exists
	subsClient, err := armsubscriptions.NewClient(p.Credential, p.clientOptions)
	if err != nil {
		return fmt.Errorf("failed to create subscriptions client: %w", err)
	}

	// Discovery reads only the selected subscription when one is set. A role
	// that reads resources without the subscription itself still lists it,
	// so a listed subscription passes too.
	if p.selectedSubscription != "" {
		_, err := subsClient.Get(ctx, p.selectedSubscription, nil)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		pager := subsClient.NewListPager(nil)
		for pager.More() {
			page, listErr := pager.NextPage(ctx)
			if listErr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("failed to verify Azure subscription: %w", listErr)
			}
			for _, sub := range page.Value {
				if sub.SubscriptionID != nil && *sub.SubscriptionID == p.selectedSubscription {
					return nil
				}
			}
		}
		return fmt.Errorf("failed to verify Azure subscription: %w", err)
	}

	pager := subsClient.NewListPager(nil)
	found := false
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("failed to verify Azure credentials: %w", err)
		}
		if len(page.Value) > 0 {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("no subscriptions found with provided credentials")
	}

	return nil
}
