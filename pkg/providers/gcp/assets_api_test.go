package gcp

import (
	"testing"

	assetpb "cloud.google.com/go/asset/apiv1/assetpb"
	"google.golang.org/protobuf/types/known/structpb"
)

func assetWithData(t *testing.T, assetType string, data map[string]interface{}) *assetpb.Asset {
	t.Helper()
	fields, err := structpb.NewStruct(data)
	if err != nil {
		t.Fatalf("could not build structpb data: %s", err)
	}
	return &assetpb.Asset{
		AssetType: assetType,
		Resource:  &assetpb.Resource{Data: fields},
	}
}

// Cloud run assets carry the full service URL in their data; the resource
// DNS name must be the bare hostname, like the per-project provider
// produces.
func TestParseAssetToResourceStripsURLScheme(t *testing.T) {
	provider := &OrganizationProvider{id: "test"}

	tests := []struct {
		name      string
		assetType string
		data      map[string]interface{}
		want      string
	}{
		{
			name:      "cloud run service url",
			assetType: "run.googleapis.com/Service",
			data:      map[string]interface{}{"status": map[string]interface{}{"url": "https://svc-abc.a.run.app"}},
			want:      "svc-abc.a.run.app",
		},
		{
			name:      "bare hostname is kept as is",
			assetType: "run.googleapis.com/Service",
			data:      map[string]interface{}{"status": map[string]interface{}{"url": "svc-abc.a.run.app"}},
			want:      "svc-abc.a.run.app",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resource := provider.parseAssetToResource(assetWithData(t, test.assetType, test.data))
			if resource == nil {
				t.Fatal("expected a resource")
			}
			if resource.DNSName != test.want {
				t.Fatalf("DNSName = %q, want %q", resource.DNSName, test.want)
			}
		})
	}
}
