package aws

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/service/route53"
	"github.com/stretchr/testify/require"
)

func TestListResourcesByZoneReturnsEveryAddress(t *testing.T) {
	const records = `<ListResourceRecordSetsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
  <ResourceRecordSets>
    <ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords>
      <ResourceRecord><Value>8.8.8.8</Value></ResourceRecord><ResourceRecord><Value>8.8.4.4</Value></ResourceRecord>
    </ResourceRecords></ResourceRecordSet>
    <ResourceRecordSet><Name>www.example.com.</Name><Type>AAAA</Type><TTL>300</TTL><ResourceRecords>
      <ResourceRecord><Value>2001:4860:4860::8888</Value></ResourceRecord><ResourceRecord><Value>2001:4860:4860::8844</Value></ResourceRecord>
    </ResourceRecords></ResourceRecordSet>
    <ResourceRecordSet><Name>alias.example.com.</Name><Type>A</Type><AliasTarget>
      <HostedZoneId>Z2</HostedZoneId><DNSName>lb.example.net.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth>
    </AliasTarget></ResourceRecordSet>
    <ResourceRecordSet><Name>note.example.com.</Name><Type>TXT</Type><TTL>300</TTL><ResourceRecords>
      <ResourceRecord><Value>"1.1.1.1"</Value></ResourceRecord>
    </ResourceRecords></ResourceRecordSet>
  </ResourceRecordSets>
  <IsTruncated>false</IsTruncated><MaxItems>300</MaxItems>
</ListResourceRecordSetsResponse>`

	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		if strings.HasSuffix(r.URL.Path, "/rrset") {
			_, _ = w.Write([]byte(records))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	zone := &route53.HostedZone{
		Id:     aws.String("Z1"),
		Name:   aws.String("example.com."),
		Config: &route53.HostedZoneConfig{PrivateZone: aws.Bool(false)},
	}

	for _, extended := range []bool{false, true} {
		provider := &route53Provider{options: ProviderOptions{ExtendedMetadata: extended}}
		resources, err := provider.listResourcesByZone([]*route53.HostedZone{zone}, route53.New(sess))
		require.NoError(t, err)

		var names, ips []string
		for _, item := range resources.Items {
			if item.DNSName != "" {
				names = append(names, item.DNSName)
				continue
			}
			ips = append(ips, item.PublicIPv4+item.PublicIPv6)
			if extended {
				require.Equal(t, "www.example.com", item.Metadata["record_name"])
			}
		}
		require.Equal(t, []string{"www.example.com", "alias.example.com", "note.example.com"}, names)
		require.Equal(t, []string{"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"}, ips)
	}
}
