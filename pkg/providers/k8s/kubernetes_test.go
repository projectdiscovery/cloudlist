package k8s

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

const testKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: one
  cluster:
    server: https://one.example.test:6443
- name: two
  cluster:
    server: https://two.example.test:6443
users:
- name: test
  user:
    token: test
contexts:
- name: one
  context:
    cluster: one
    user: test
- name: two
  context:
    cluster: two
    user: test
current-context: %s
`

func writeKubeconfig(t *testing.T, currentContext string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf(testKubeconfig, currentContext)), 0o600))
	return path
}

func host(t *testing.T, p *Provider) string {
	t.Helper()
	return p.clientSet.CoreV1().RESTClient().Get().URL().Host
}

func TestNew(t *testing.T) {
	envConfig := writeKubeconfig(t, "one")
	fileConfig := writeKubeconfig(t, "two")

	tests := []struct {
		name    string
		options schema.OptionBlock
		host    string
		err     string
	}{
		{name: "no kubeconfig fails without opt-in", options: schema.OptionBlock{}, err: "no kubeconfig_file or kubeconfig_encoded provided"},
		{name: "empty kubeconfig_file fails without opt-in", options: schema.OptionBlock{"kubeconfig_file": ""}, err: "no kubeconfig_file or kubeconfig_encoded provided"},
		{name: "opt-in uses KUBECONFIG", options: schema.OptionBlock{"use_default_kubeconfig": "true"}, host: "one.example.test:6443"},
		{name: "opt-in honours context", options: schema.OptionBlock{"use_default_kubeconfig": "true", "context": "two"}, host: "two.example.test:6443"},
		{name: "explicit file ignores KUBECONFIG", options: schema.OptionBlock{"kubeconfig_file": fileConfig}, host: "two.example.test:6443"},
		{name: "explicit file honours context", options: schema.OptionBlock{"kubeconfig_file": fileConfig, "context": "one"}, host: "one.example.test:6443"},
		{name: "missing explicit file fails", options: schema.OptionBlock{"kubeconfig_file": filepath.Join(t.TempDir(), "missing")}, err: "could not read kubeconfig file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", "")
			t.Setenv("KUBECONFIG", envConfig)

			p, err := New(tt.options)
			if tt.err != "" {
				require.ErrorContains(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.host, host(t, p))
		})
	}
}

func TestNewDefaultKubeconfigNotFound(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))

	_, err := New(schema.OptionBlock{"use_default_kubeconfig": "true"})
	require.ErrorContains(t, err, "no kubeconfig found")
}

// A service that carries only the singular clusterIP field must still be
// listed. The clusterIPs list was added in Kubernetes 1.20, and an API server
// that predates it, or a managed one that leaves the list empty, returns only
// clusterIP; reading the list alone drops every ClusterIP service address on
// such a cluster without an error.
func TestServiceProviderListsServiceWithOnlyClusterIPField(t *testing.T) {
	provider := &K8sServiceProvider{
		id: "test",
		serviceClient: &corev1.ServiceList{Items: []corev1.Service{
			{
				Spec: corev1.ServiceSpec{
					Type:      corev1.ServiceTypeClusterIP,
					ClusterIP: "10.0.0.99",
				},
			},
		}},
	}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)
	require.Equal(t, "10.0.0.99", resources.Items[0].PrivateIpv4)
	require.Equal(t, "cluster_ip", resources.Items[0].Service)
}

// The fallback must not resurrect a headless service: a service whose only
// cluster address is the "None" placeholder has no address to list.
func TestServiceProviderSkipsHeadlessServiceWithOnlyClusterIPField(t *testing.T) {
	provider := &K8sServiceProvider{
		id: "test",
		serviceClient: &corev1.ServiceList{Items: []corev1.Service{
			{
				Spec: corev1.ServiceSpec{
					Type:      corev1.ServiceTypeClusterIP,
					ClusterIP: "None",
				},
			},
		}},
	}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Empty(t, resources.Items)
}

// When the API server populates the list, it stays authoritative: the singular
// field is not added on top of it.
func TestServiceProviderPrefersClusterIPsList(t *testing.T) {
	provider := &K8sServiceProvider{
		id: "test",
		serviceClient: &corev1.ServiceList{Items: []corev1.Service{
			{
				Spec: corev1.ServiceSpec{
					Type:       corev1.ServiceTypeClusterIP,
					ClusterIP:  "10.0.0.99",
					ClusterIPs: []string{"10.0.0.11"},
				},
			},
		}},
	}

	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)
	require.Equal(t, "10.0.0.11", resources.Items[0].PrivateIpv4)
}
