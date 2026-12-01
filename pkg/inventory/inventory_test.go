package inventory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Every provider nameToProvider can create must be registered in the
// Providers map: GetProviders() feeds the CLI's default provider list, so a
// missing entry makes default runs silently skip that provider's config.
func TestProvidersMapCoversEveryCreatableProvider(t *testing.T) {
	// canonical names accepted by nameToProvider (aliases included)
	names := []string{
		"r1c", "arvancloud",
		"aws",
		"do", "digitalocean",
		"gcp",
		"scw", "scaleway",
		"azure",
		"cloudflare",
		"heroku",
		"linode",
		"fastly",
		"alibaba",
		"namecheap",
		"terraform",
		"consul",
		"nomad",
		"hetzner",
		"openstack",
		"ovh",
		"kubernetes",
		"vercel",
		"custom",
		"dnssimple",
	}
	registered := make(map[string]struct{}, len(GetProviders()))
	for _, name := range GetProviders() {
		registered[name] = struct{}{}
	}
	for _, name := range names {
		require.Contains(t, registered, name, "provider %q is creatable but missing from the Providers map", name)
	}
}
