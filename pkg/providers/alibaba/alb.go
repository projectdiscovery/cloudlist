package alibaba

import (
	"context"
	"fmt"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/alb"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

// albProvider is an Application Load Balancer provider for alibaba API
type albProvider struct {
	id     string
	client *alb.Client
}

func (d *albProvider) name() string {
	return "alb"
}

// GetResource returns all the resources in the store for a provider.
func (d *albProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	request := alb.CreateListLoadBalancersRequest()
	request.MaxResults = requests.NewInteger(pageSize)
	seenTokens := make(map[string]struct{})
	for {
		if err := ctx.Err(); err != nil {
			return list, err
		}
		response, err := d.client.ListLoadBalancers(request)
		if err != nil {
			return list, err
		}

		for _, lb := range response.LoadBalancers {
			list.Append(&schema.Resource{
				ID:       d.id,
				Provider: providerName,
				DNSName:  lb.DNSName,
				Public:   lb.AddressType == "Internet",
				Service:  d.name(),
			})
		}

		if response.NextToken == "" {
			break
		}
		if _, dup := seenTokens[response.NextToken]; dup {
			return list, fmt.Errorf("alibaba alb pagination repeated next token")
		}
		seenTokens[response.NextToken] = struct{}{}
		request.NextToken = response.NextToken
	}
	return list, nil
}
