package terraform

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

func TestExtractIPsFromText(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []schema.Resource
	}{
		{
			name: "arns are not addresses",
			text: `{"arn": "arn:aws:iam::123456789012:role/web", "bucket_arn": "arn:aws:s3:::my-bucket", "arn2": "arn:aws:s3:::4ba-logs", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}`,
		},
		{
			name: "timestamps and mac addresses are not addresses",
			text: `{"created": "2024-01-02T12:34:56Z", "mac": "0a:1b:2c:3d:4e:5f"}`,
		},
		{
			name: "dotted numbers longer than an ipv4 address are not addresses",
			text: `{"version": "1.2.3.4567", "oid": "1.3.6.1.4.1"}`,
		},
		{
			name: "full ipv6 address",
			text: `{"ipv6_address": "2600:1f18:abcd::1", "ipv6_addresses": ["2a05:d018:0:1:2:3:4:5"]}`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18:abcd::1"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2a05:d018:0:1:2:3:4:5"},
			},
		},
		{
			name: "ipv4 addresses",
			text: `{"public_ip": "54.12.34.56", "private_ip": "10.0.1.5", "endpoint": "http://3.4.5.6:8080/", "cidr": "52.1.2.3/32"}`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "54.12.34.56"},
				{Provider: providerName, Service: "instance", ID: "tf", PrivateIpv4: "10.0.1.5"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "3.4.5.6"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "52.1.2.3"},
			},
		},
		{
			name: "ipv6 address with brackets and port",
			text: `{"endpoint": "https://[2600:1f18::10]:443/"}`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18::10"},
			},
		},
		{
			name: "ipv6 address followed by trailing period",
			text: `{"note": "Connect to 2600:1f18::1."}`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18::1"},
			},
		},
		{
			name: "plain text fallback for non-json input",
			text: `Connect to 2600:1f18::1. and 54.12.34.56.`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "54.12.34.56"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18::1"},
			},
		},
		{
			name: "addresses after json string escapes",
			text: `{"v4_nl": "\n54.12.34.56", "v4_tab": "\t52.1.2.3", "v6_nl": "\n2600:1f18::1", "v6_bs": "\b2600:1f18::2", "literal_word": "\\n54.12.34.99"}`,
			want: []schema.Resource{
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "54.12.34.56"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv4: "52.1.2.3"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18::1"},
				{Public: true, Provider: providerName, Service: "instance", ID: "tf", PublicIPv6: "2600:1f18::2"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &instanceProvider{id: "tf"}
			got := make([]schema.Resource, 0)
			for _, item := range provider.extractIPsFromText(tt.text).Items {
				got = append(got, *item)
			}
			want := tt.want
			if want == nil {
				want = []schema.Resource{}
			}
			require.Equal(t, want, got)
		})
	}
}

func TestResourcesReportsAnUnreadableStateFile(t *testing.T) {
	provider, err := New(schema.OptionBlock{statePathFile: filepath.Join(t.TempDir(), "missing.tfstate")})
	require.NoError(t, err)

	_, err = provider.Resources(context.Background())
	require.ErrorIs(t, err, os.ErrNotExist)
}
