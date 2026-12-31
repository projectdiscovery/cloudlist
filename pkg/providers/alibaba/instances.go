package alibaba

import (
	"context"
	"fmt"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

// instanceProvider is an instance provider for alibaba API
type instanceProvider struct {
	id     string
	client *ecs.Client
}

func (d *instanceProvider) name() string {
	return "instance"
}

// GetResource returns all the resources in the store for a provider.
func (d *instanceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	request := ecs.CreateDescribeInstancesRequest()
	// The default page size is 10; 100 is the API maximum.
	request.MaxResults = requests.NewInteger(100)

	seenTokens := make(map[string]struct{})
	for {
		if err := ctx.Err(); err != nil {
			return list, err
		}
		response, err := d.client.DescribeInstances(request)
		if err != nil {
			// A later page can fail after earlier instances were collected.
			// Return them with the error so the caller can keep that page.
			return list, err
		}

		for _, instance := range response.Instances.Instance {

			var ipv4, privateIPv4 string
			if len(instance.PublicIpAddress.IpAddress) > 0 {
				ipv4 = instance.PublicIpAddress.IpAddress[0]
			}
			if len(instance.NetworkInterfaces.NetworkInterface) > 0 && len(instance.NetworkInterfaces.NetworkInterface[0].PrivateIpSets.PrivateIpSet) > 0 {
				privateIPv4 = instance.NetworkInterfaces.NetworkInterface[0].PrivateIpSets.PrivateIpSet[0].PrivateIpAddress
			}
			list.Append(&schema.Resource{
				ID:          d.id,
				Provider:    providerName,
				PublicIPv4:  ipv4,
				PrivateIpv4: privateIPv4,
				Public:      ipv4 != "",
				Service:     d.name(),
			})
		}
		if response.NextToken == "" {
			break
		}
		if _, dup := seenTokens[response.NextToken]; dup {
			return list, fmt.Errorf("alibaba instances pagination repeated next token")
		}
		seenTokens[response.NextToken] = struct{}{}
		request.NextToken = response.NextToken
	}

	return list, nil
}
