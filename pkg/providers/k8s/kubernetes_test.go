package k8s

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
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

// A user who selects only the ingress service must not need permission to list
// services. A token that may read ingresses but not services is a common RBAC
// setup, and listing services anyway failed the whole run with "could not list
// kubernetes services" instead of listing the ingresses that were asked for.
func TestResourcesDoesNotListServicesWhenOnlyIngressIsSelected(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/services"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
		case strings.HasSuffix(r.URL.Path, "/ingresses"):
			_, _ = fmt.Fprint(w, `{"kind":"IngressList","apiVersion":"networking.k8s.io/v1","metadata":{},"items":[{"metadata":{"name":"one"},"spec":{"rules":[{"host":"a.example.com"}]},"status":{}}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	clientset, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
	require.NoError(t, err)

	provider := &Provider{
		id:        "test",
		clientSet: clientset,
		services:  schema.ServiceMap{"ingress": {}},
	}

	resources, err := provider.Resources(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)
	require.Equal(t, "a.example.com", resources.Items[0].DNSName)
	for _, path := range paths {
		require.NotContains(t, path, "/services")
	}
}

// Selecting the service service still lists services, and a listing failure is
// still reported rather than dropped.
func TestResourcesReportsServiceListingFailureWhenSelected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
	}))
	defer server.Close()

	clientset, err := kubernetes.NewForConfig(&rest.Config{Host: server.URL})
	require.NoError(t, err)

	provider := &Provider{
		id:        "test",
		clientSet: clientset,
		services:  schema.ServiceMap{"service": {}},
	}

	_, err = provider.Resources(context.Background())
	require.ErrorContains(t, err, "could not list kubernetes services")
}
