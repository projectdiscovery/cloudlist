package gcp

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/api/dns/v1"
)

func TestRecordNameTrimsTrailingDot(t *testing.T) {
	response := &dns.ResourceRecordSetsListResponse{Rrsets: []*dns.ResourceRecordSet{
		{Name: "www.example.com.", Type: "A", Rrdatas: []string{"192.0.2.1"}},
	}}
	list := (&cloudDNSProvider{}).parseRecordsForResourceSet(response, nil, "")
	require.Len(t, list.Items, 1)
	require.Equal(t, "www.example.com", list.Items[0].DNSName)

	asset := assetWithData(t, "dns.googleapis.com/ResourceRecordSet", map[string]interface{}{
		"name": "www.example.com.", "type": "A", "rrdatas": []interface{}{"192.0.2.1"},
	})
	resource := (&OrganizationProvider{}).parseAssetToResource(asset)
	require.NotNil(t, resource)
	require.Equal(t, "www.example.com", resource.DNSName)
}
