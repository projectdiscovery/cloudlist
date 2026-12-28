package alibaba

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	sdkerrors "github.com/aliyun/alibaba-cloud-sdk-go/sdk/errors"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/alb"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/slb"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/vpc"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

var Services = []string{"instance", "slb", "alb", "eip", "ack"}

const (
	regionID        = "alibaba_region_id"
	accessKeyID     = "alibaba_access_key"
	accessKeySecret = "alibaba_access_key_secret"
	providerName    = "alibaba"
	pageSize        = 100
)

// Provider is a data provider for alibaba API
type Provider struct {
	id        string
	ecsClient *ecs.Client
	slbClient *slb.Client
	albClient *alb.Client
	vpcClient *vpc.Client
	csClient  *cs.Client
	services  schema.ServiceMap
}

// New creates a new provider client for alibaba API
func New(options schema.OptionBlock) (*Provider, error) {
	regionID, ok := options.GetMetadata(regionID)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: regionID}
	}
	accessKeyID, ok := options.GetMetadata(accessKeyID)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: accessKeyID}
	}
	accessKeySecret, ok := options.GetMetadata(accessKeySecret)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: accessKeySecret}
	}

	id, _ := options.GetMetadata("id")
	provider := &Provider{id: id}

	services := options.ResolveServices(Services)
	provider.services = services

	// The SDK defaults to plain HTTP.
	config := sdk.NewConfig().WithScheme("HTTPS")
	credential := credentials.NewAccessKeyCredential(accessKeyID, accessKeySecret)
	var err error
	if services.Has("instance") {
		if provider.ecsClient, err = ecs.NewClientWithOptions(regionID, config, credential); err != nil {
			return nil, err
		}
	}
	if services.Has("slb") {
		if provider.slbClient, err = slb.NewClientWithOptions(regionID, config, credential); err != nil {
			return nil, err
		}
	}
	if services.Has("alb") {
		if provider.albClient, err = alb.NewClientWithOptions(regionID, config, credential); err != nil {
			return nil, err
		}
	}
	if services.Has("eip") {
		if provider.vpcClient, err = vpc.NewClientWithOptions(regionID, config, credential); err != nil {
			return nil, err
		}
	}
	if services.Has("ack") {
		if provider.csClient, err = cs.NewClientWithOptions(regionID, config, credential); err != nil {
			return nil, err
		}
	}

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

// Verify makes the first list call of each selected service until one
// answers. Discovery logs a service it cannot list and goes on, so a key that
// lists one service discovers it; a key that lists none fails here with the
// vendor's error.
func (p *Provider) Verify(ctx context.Context) error {
	probes := []struct {
		enabled bool
		read    func() error
	}{
		{p.ecsClient != nil, func() error {
			request := ecs.CreateDescribeInstancesRequest()
			request.MaxResults = requests.NewInteger(1)
			_, err := p.ecsClient.DescribeInstances(request)
			return err
		}},
		{p.slbClient != nil, func() error {
			request := slb.CreateDescribeLoadBalancersRequest()
			request.PageSize = requests.NewInteger(1)
			request.PageNumber = requests.NewInteger(1)
			_, err := p.slbClient.DescribeLoadBalancers(request)
			return err
		}},
		{p.albClient != nil, func() error {
			request := alb.CreateListLoadBalancersRequest()
			request.MaxResults = requests.NewInteger(1)
			_, err := p.albClient.ListLoadBalancers(request)
			return err
		}},
		{p.vpcClient != nil, func() error {
			request := vpc.CreateDescribeEipAddressesRequest()
			request.PageSize = requests.NewInteger(1)
			request.PageNumber = requests.NewInteger(1)
			_, err := p.vpcClient.DescribeEipAddresses(request)
			return err
		}},
		{p.csClient != nil, func() error {
			request := cs.CreateDescribeClustersV1Request()
			request.PageSize = requests.NewInteger(1)
			request.PageNumber = requests.NewInteger(1)
			_, err := p.csClient.DescribeClustersV1(request)
			return err
		}},
	}
	var firstErr error
	for _, probe := range probes {
		if !probe.enabled {
			continue
		}
		err := probe.read()
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = redactErr(err)
		}
	}
	if firstErr != nil {
		return fmt.Errorf("failed to verify Alibaba Cloud credentials: %w", firstErr)
	}
	return errors.New("failed to verify Alibaba Cloud credentials: no services selected")
}

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()

	var providers []interface {
		GetResource(ctx context.Context) (*schema.Resources, error)
	}
	if p.ecsClient != nil {
		providers = append(providers, &instanceProvider{client: p.ecsClient, id: p.id})
	}
	if p.slbClient != nil {
		providers = append(providers, &slbProvider{client: p.slbClient, id: p.id})
	}
	if p.albClient != nil {
		providers = append(providers, &albProvider{client: p.albClient, id: p.id})
	}
	if p.vpcClient != nil {
		providers = append(providers, &eipProvider{client: p.vpcClient, id: p.id})
	}
	if p.csClient != nil {
		providers = append(providers, &ackProvider{client: p.csClient, id: p.id})
	}

	var firstErr error
	listed := 0
	for _, provider := range providers {
		resources, err := provider.GetResource(ctx)
		if err != nil {
			err = redactErr(err)
			gologger.Warning().Msgf("alibaba: listing failed: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
		// a listing that failed on a later page still returns the earlier ones
		if err == nil || (resources != nil && len(resources.Items) > 0) {
			listed++
			finalResources.Merge(resources)
		}
	}
	if listed == 0 && firstErr != nil {
		return nil, fmt.Errorf("no service could be listed: %w", firstErr)
	}
	return finalResources, nil
}

// redactErr drops the request URL from a transport error, since its query
// holds the access key ID and the signature of the request.
func redactErr(err error) error {
	cause := err
	// a timeout is wrapped by the SDK, whose errors don't implement Unwrap
	var sdkErr sdkerrors.Error
	if errors.As(err, &sdkErr) && sdkErr.OriginError() != nil {
		cause = sdkErr.OriginError()
	}
	var urlErr *url.Error
	if errors.As(cause, &urlErr) {
		// this one quotes the redirect target, which can repeat the query
		if strings.HasPrefix(urlErr.Err.Error(), "failed to parse Location header") {
			return errors.New("failed to parse Location header")
		}
		return urlErr.Err
	}
	return err
}
