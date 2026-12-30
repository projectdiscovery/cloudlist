package arvancloud

import (
	"context"
	"fmt"

	r1c "git.arvancloud.ir/arvancloud/cdn-go-sdk"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

// dnsProvider is a provider for ArvanCloud DNS resources
type dnsProvider struct {
	id     string
	client *r1c.APIClient
}

func (d *dnsProvider) name() string {
	return "dns"
}

// recordName returns the full name of a record of domain. The API returns
// names relative to the domain, with "@" for the domain itself.
func recordName(name, domain string) string {
	if name == "" || name == "@" {
		return domain
	}
	return name + "." + domain
}

// GetResource returns all the resources in the store for a provider.
func (d *dnsProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	domains, err := d.listDomains(ctx)
	if err != nil {
		return nil, errors.Wrap(err, "could not get domains")
	}

	for _, domain := range domains {
		dnsRecords, err := d.listRecords(ctx, domain.GetId())
		if err != nil {
			return nil, errors.Wrap(err, fmt.Sprintf("could not get dns records for domain `%s`", domain.GetName()))
		}

		for _, r := range dnsRecords {
			// It's for A/AAAA records that can have multiple values
			arrayRecord := r.DnsRecordGenericArrayValue

			// It's for normal records with one value
			objectRecord := r.DnsRecordGenericObjectValue
			if objectRecord.GetType() == "cname" {
				list.Append(&schema.Resource{
					Public:   true,
					Provider: providerName,
					DNSName:  recordName(objectRecord.GetName(), domain.GetName()),
					ID:       d.id,
					Service:  d.name(),
				})
				continue
			}

			if arrayRecord.GetType() != "a" && arrayRecord.GetType() != "aaaa" {
				continue
			}

			for _, record := range arrayRecord.GetValue() {
				v, ok := record.(map[string]interface{})
				if !ok {
					continue
				}
				ip, ok := v["ip"].(string)
				if !ok || ip == "" {
					continue
				}
				resource := &schema.Resource{
					Public:   true,
					Provider: providerName,
					DNSName:  recordName(arrayRecord.GetName(), domain.GetName()),
					ID:       d.id,
					Service:  d.name(),
				}
				if arrayRecord.GetType() == "a" {
					resource.PublicIPv4 = ip
				} else {
					resource.PublicIPv6 = ip
				}
				list.Append(resource)
			}
		}
	}

	return list, nil
}

// listDomains returns the domains of the account across all pages.
func (d *dnsProvider) listDomains(ctx context.Context) ([]r1c.Domain, error) {
	var domains []r1c.Domain
	for page := int32(1); ; page++ {
		response, _, err := d.client.DomainApi.DomainsIndex(ctx).Page(page).Execute()
		if err != nil {
			return nil, err
		}
		domains = append(domains, response.GetData()...)
		meta := response.GetMeta()
		if page >= meta.GetLastPage() {
			return domains, nil
		}
	}
}

// listRecords returns the DNS records of a domain across all pages.
func (d *dnsProvider) listRecords(ctx context.Context, domain string) ([]r1c.DnsRecordGeneric, error) {
	var records []r1c.DnsRecordGeneric
	for page := int32(1); ; page++ {
		response, _, err := d.client.DNSManagementApi.DnsRecordsIndex(ctx, domain).Page(page).Execute()
		if err != nil {
			return nil, err
		}
		records = append(records, response.GetData()...)
		meta := response.GetMeta()
		if page >= meta.GetLastPage() {
			return records, nil
		}
	}
}
