package namecheap

import (
	"context"

	"github.com/namecheap/go-namecheap-sdk/v2/namecheap"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

// domainProvider is an domain provider for NameCheap API
type domainProvider struct {
	id     string
	client *namecheap.Client
}

func (d *domainProvider) name() string {
	return "domain"
}

// GetResource returns all the applications for the NameCheap provider.
func (d *domainProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	page := 1
	pageSize := 100

	for {
		domainList, err := d.client.Domains.GetList(&namecheap.DomainsGetListArgs{Page: &page, PageSize: &pageSize})
		if err != nil {
			return nil, err
		}

		if domainList.Domains == nil {
			break
		}
		for _, domain := range *domainList.Domains {
			if domain.Name == nil || *domain.Name == "" {
				continue
			}
			list.Append(&schema.Resource{
				Provider: providerName,
				DNSName:  *domain.Name,
				ID:       d.id,
				Service:  d.name(),
			})
		}
		if !hasNextPage(domainList.Paging) {
			break
		}
		page++
	}

	return list, nil
}

// hasNextPage reports whether the listing has more pages after the current one.
// A response that leaves out the paging block or any of its counters is read as
// the last page.
func hasNextPage(paging *namecheap.DomainsGetListPaging) bool {
	if paging == nil || paging.TotalItems == nil || paging.PageSize == nil || paging.CurrentPage == nil {
		return false
	}
	return *paging.TotalItems > *paging.PageSize**paging.CurrentPage
}
