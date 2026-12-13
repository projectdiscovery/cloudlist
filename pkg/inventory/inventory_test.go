package inventory

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

// Names registered in the Providers map pass the default provider filter, so
// nameToProvider must dispatch them to their constructor instead of rejecting
// them as invalid. An empty block makes each constructor fail on its first
// missing key, which proves the name was accepted.
func TestNameToProviderAcceptsRegisteredAliases(t *testing.T) {
	for _, name := range []string{"scw", "scaleway", "dnssimple"} {
		t.Run(name, func(t *testing.T) {
			_, err := nameToProvider(name, schema.OptionBlock{})
			var errNoSuchKey *schema.ErrNoSuchKey
			require.ErrorAs(t, err, &errNoSuchKey, "provider %q was not dispatched to its constructor", name)
		})
	}
}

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

func TestNewRejectsBlockWithoutProvider(t *testing.T) {
	_, err := New(schema.Options{{"id": "staging", "aws_access_key": "secret-value"}})
	if err == nil {
		t.Fatal("expected an error for a block with no provider")
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("error leaks a config value: %v", err)
	}
}
