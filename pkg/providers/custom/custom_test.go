package custom

import (
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

func TestParseOptionBlockURLs(t *testing.T) {
	tests := []struct {
		name string
		urls string
		want []string
	}{
		{name: "comma separated", urls: "https://example.com,https://example.org", want: []string{"https://example.com", "https://example.org"}},
		{name: "spaces are trimmed", urls: "https://example.com, https://example.org", want: []string{"https://example.com", "https://example.org"}},
		{name: "same url with different spaces is kept once", urls: "https://example.com, https://example.com ,https://example.com", want: []string{"https://example.com"}},
		{name: "empty entries are dropped", urls: " , https://example.com,,", want: []string{"https://example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts ProviderOptions
			require.NoError(t, opts.ParseOptionBlock(schema.OptionBlock{"urls": tt.urls}))
			require.Equal(t, tt.want, opts.URLs)
		})
	}
}
