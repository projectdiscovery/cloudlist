package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

func TestWriteOutputReportsWriteFailure(t *testing.T) {
	if helper := os.Getenv("TEST_WRITE_OUTPUT_HELPER"); helper != "" {
		file, err := os.CreateTemp("", "cloudlist-output")
		if err != nil {
			os.Exit(2)
		}
		_ = file.Close()
		if helper == "bytes" {
			writeOutputBytes(file, []byte("data\n"))
		} else {
			writeOutputString(file, "data\n")
		}
		os.Exit(0)
	}

	for _, helper := range []string{"string", "bytes"} {
		cmd := exec.Command(os.Args[0], "-test.run=TestWriteOutputReportsWriteFailure")
		cmd.Env = append(os.Environ(), "TEST_WRITE_OUTPUT_HELPER="+helper)
		err := cmd.Run()
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("%s: write failure did not exit non-zero: %v", helper, err)
		}
		if exitErr.ExitCode() != 1 {
			t.Fatalf("%s: expected exit status 1, got %d", helper, exitErr.ExitCode())
		}
	}
}

func TestSanitizePrivateIPs(t *testing.T) {
	resource := &schema.Resource{
		PublicIPv4:  "1.2.3.4",
		PrivateIpv4: "10.0.0.5",
		PrivateIpv6: "fd00::1",
		PublicIPv6:  "2606:4700:4700::1111",
		DNSName:     "example.internal",
	}

	sanitizePrivateIPs(resource, true)

	if resource.PrivateIpv4 != "" || resource.PrivateIpv6 != "" {
		t.Fatalf("expected private addresses to be cleared, got %q and %q", resource.PrivateIpv4, resource.PrivateIpv6)
	}

	if resource.PublicIPv4 == "" || resource.PublicIPv6 == "" || resource.DNSName == "" {
		t.Fatalf("public fields should remain untouched: %+v", resource)
	}

	resource.PrivateIpv4 = "10.0.0.5"
	resource.PrivateIpv6 = "fd00::1"
	sanitizePrivateIPs(resource, false)

	if resource.PrivateIpv4 == "" || resource.PrivateIpv6 == "" {
		t.Fatalf("expected private addresses to remain when exclusion disabled")
	}

	sanitizePrivateIPs(nil, true)
}

func TestSanitizePrivateIPsOnMisclassifiedFields(t *testing.T) {
	resource := &schema.Resource{
		PublicIPv4: "10.10.0.5",
		PublicIPv6: "fd00::5",
	}

	sanitizePrivateIPs(resource, true)

	if resource.PublicIPv4 != "" || resource.PublicIPv6 != "" {
		t.Fatalf("expected private addresses in public fields to be cleared, got ipv4=%q ipv6=%q", resource.PublicIPv4, resource.PublicIPv6)
	}

	resource.PublicIPv4 = "8.8.8.8"
	resource.PublicIPv6 = "2606:4700:4700::1111"
	sanitizePrivateIPs(resource, true)

	if resource.PublicIPv4 == "" || resource.PublicIPv6 == "" {
		t.Fatalf("expected public addresses to remain when exclusion enabled")
	}
}

func TestNewWithAutoDiscoveryIgnoresProviderConfig(t *testing.T) {
	r, err := New(&Options{AutoDiscovery: true, ProviderConfig: filepath.Join(t.TempDir(), "missing.yaml")})
	require.NoError(t, err)

	var providers []string
	for _, block := range r.config {
		providers = append(providers, block["provider"])
	}
	require.Equal(t, autoDiscoveryProviders, providers)
}

func newRunnerFromConfig(t *testing.T, yamlConfig string, options *Options) *Runner {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provider-config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yamlConfig), 0o600))
	options.ProviderConfig = path
	r, err := New(options)
	require.NoError(t, err)
	return r
}

// a provider's service filters must stay with that provider: several providers
// (azure, cloudflare, ovh, ...) have a service called "dns"
func TestProviderConfigKeepsServicesPerProvider(t *testing.T) {
	r := newRunnerFromConfig(t, `
- provider: azure
  id: az
  exclude_services: [dns]
- provider: cloudflare
  id: cf
`, &Options{})

	blocks, err := r.providerConfig()
	require.NoError(t, err)
	require.Len(t, blocks, 2)
	require.Equal(t, "dns", blocks[0]["exclude_services"])
	require.NotContains(t, blocks[1], "exclude_services", "cloudflare must not inherit azure's exclude")
	require.NotContains(t, blocks[1], "services")
}

func TestProviderConfigServicesFromConfigAreNotShared(t *testing.T) {
	r := newRunnerFromConfig(t, `
- provider: aws
  id: a
  services: [ec2]
- provider: gcp
  id: g
`, &Options{})

	blocks, err := r.providerConfig()
	require.NoError(t, err)
	require.Equal(t, "ec2", blocks[0]["services"])
	require.NotContains(t, blocks[1], "services")
}

func TestProviderConfigFlagsOverrideEveryBlock(t *testing.T) {
	r := newRunnerFromConfig(t, `
- provider: azure
  id: az
  exclude_services: [dns]
  services: [vm]
- provider: cloudflare
  id: cf
`, &Options{Services: []string{"dns"}, ExcludeServices: []string{"storage"}})

	blocks, err := r.providerConfig()
	require.NoError(t, err)
	for _, block := range blocks {
		require.Equal(t, "dns", block["services"])
		require.Equal(t, "storage", block["exclude_services"])
	}
}

// A block with no provider key must fail loudly at the runner level: with
// default providers enabled the filter would otherwise drop the block
// silently and the inventory never sees it.
func TestProviderConfigRejectsBlockWithoutProvider(t *testing.T) {
	r := newRunnerFromConfig(t, `
- id: staging
  aws_access_key: secret-value
`, &Options{})

	_, err := r.providerConfig()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret-value", "error must not leak config values")
}

// A whitespace-only provider name must be rejected the same way: it
// passes a plain empty check but the provider filter drops the block,
// so the run would finish without reporting the invalid configuration.
func TestProviderConfigRejectsWhitespaceOnlyProvider(t *testing.T) {
	r := newRunnerFromConfig(t, `
- id: staging
  provider: "   "
  aws_access_key: secret-value
`, &Options{})

	_, err := r.providerConfig()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret-value", "error must not leak config values")
}
