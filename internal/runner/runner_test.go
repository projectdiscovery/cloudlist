package runner

import (
	"bytes"
	"errors"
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

// A provider that cannot list its assets must be reported at the default log
// level while the providers after it are still listed. A normal run then
// fails, but auto-discovery stays best effort and exits 0.
func TestEnumerateProviderFailure(t *testing.T) {
	t.Parallel()

	if configPath := os.Getenv("TEST_ENUMERATE_HELPER"); configPath != "" {
		enumerateHelper(configPath, os.Getenv("TEST_ENUMERATE_AUTO_DISCOVERY") != "")
	}

	config := writeFailingProviderConfig(t)

	t.Run("failed provider fails the run", func(t *testing.T) {
		t.Parallel()

		stdout, stderr, exitCode := runEnumerateHelper(t, config, false)
		require.Equal(t, 1, exitCode, stderr)
		require.Contains(t, stderr, "ERR")
		require.Contains(t, stderr, "Could not get resources for provider kubernetes stopped")
		require.Contains(t, stdout, "54.12.34.56", "providers after the failed one must still be listed")
	})

	t.Run("auto-discovery skips the failed provider", func(t *testing.T) {
		t.Parallel()

		stdout, stderr, exitCode := runEnumerateHelper(t, config, true)
		require.Equal(t, 0, exitCode, stderr)
		require.NotContains(t, stderr, "ERR")
		require.Contains(t, stderr, "Skipping provider: kubernetes stopped")
		require.Contains(t, stdout, "54.12.34.56", "providers after the failed one must still be listed")
	})
}

// enumerateHelper runs Enumerate in the re-executed test binary, which exits
// through gologger.Fatal when a provider fails.
func enumerateHelper(configPath string, autoDiscovery bool) {
	options := new(Options)
	options.ProviderConfig = configPath
	options.AutoDiscovery = autoDiscovery

	runner, err := New(options)
	if err != nil {
		os.Exit(2)
	}

	if autoDiscovery {
		// auto-discovery ignores the provider config, so load the blocks the
		// test needs through the same path
		runner.config, err = readProviderConfig(configPath)
		if err != nil {
			os.Exit(2)
		}
	}

	runner.Enumerate()
	os.Exit(0)
}

func runEnumerateHelper(t *testing.T, config string, autoDiscovery bool) (string, string, int) {
	t.Helper()

	//nolint:gosec // re-executes the test binary as the helper process
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestEnumerateProviderFailure$")

	cmd.Env = append(os.Environ(), "TEST_ENUMERATE_HELPER="+config, "TEST_ENUMERATE_AUTO_DISCOVERY=")

	if autoDiscovery {
		cmd.Env = append(cmd.Env, "TEST_ENUMERATE_AUTO_DISCOVERY=1")
	}

	var outBuf, errBuf bytes.Buffer

	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	err := cmd.Run()

	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return outBuf.String(), errBuf.String(), exitErr.ExitCode()
	}

	require.NoError(t, err)

	return outBuf.String(), errBuf.String(), 0
}

// writeFailingProviderConfig writes a provider config whose first provider
// initializes but cannot list, followed by one that lists an address. The
// kubeconfig points at a port that refuses connections.
func writeFailingProviderConfig(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	state := filepath.Join(dir, "terraform.tfstate")
	require.NoError(t, os.WriteFile(state, []byte(`{"public_ip": "54.12.34.56"}`), 0o600))

	kubeconfig := filepath.Join(dir, "kubeconfig")
	require.NoError(t, os.WriteFile(kubeconfig, []byte(`
apiVersion: v1
kind: Config
clusters:
- name: stopped
  cluster:
    server: https://127.0.0.1:1
contexts:
- name: stopped
  context:
    cluster: stopped
    user: nobody
current-context: stopped
users:
- name: nobody
  user: {}
`), 0o600))

	config := filepath.Join(dir, "provider-config.yaml")
	require.NoError(t, os.WriteFile(config, []byte(`
- provider: kubernetes
  id: stopped
  kubeconfig_file: `+kubeconfig+`
- provider: terraform
  id: tf
  tf_state_file: `+state+`
`), 0o600))

	return config
}
