package nomad

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

// isolateNomadEnv clears the variables the nomad client reads so a
// developer's environment cannot change the result of a test.
func isolateNomadEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"NOMAD_ADDR", "NOMAD_REGION", "NOMAD_NAMESPACE", "NOMAD_TOKEN",
		"NOMAD_HTTP_AUTH", "NOMAD_CACERT", "NOMAD_CAPATH", "NOMAD_CLIENT_CERT",
		"NOMAD_CLIENT_KEY", "NOMAD_TLS_SERVER_NAME", "NOMAD_SKIP_VERIFY",
	} {
		t.Setenv(name, "")
	}
}

// fakeNomad serves the endpoints the provider reads. Like a real server it
// scopes jobs and allocations to the namespace in the query, which is
// "default" when none is given, and "*" lists jobs from every namespace.
// Reading jobs in a namespace listed in forbidden returns 403, like a token
// with list-jobs but not read-job there.
func fakeNomad(t *testing.T, forbidden ...string) *httptest.Server {
	t.Helper()
	jobs := []api.JobListStub{
		{ID: "web", Name: "web", Namespace: "default"},
		{ID: "api", Name: "api", Namespace: "prod"},
	}
	allocs := map[string]api.Allocation{
		"alloc-web": {ID: "alloc-web", Namespace: "default", JobID: "web", NodeID: "node-1"},
		"alloc-api": {ID: "alloc-api", Namespace: "prod", JobID: "api", NodeID: "node-1"},
	}
	ports := map[string]int{"alloc-web": 8080, "alloc-api": 9090}

	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(v))
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		namespace := r.URL.Query().Get("namespace")
		if namespace == "" {
			namespace = "default"
		}
		inNamespace := func(ns string) bool { return namespace == "*" || namespace == ns }
		isForbidden := func() bool {
			for _, ns := range forbidden {
				if namespace == ns {
					return true
				}
			}
			return false
		}
		switch {
		case r.URL.Path == "/v1/regions":
			writeJSON(w, []string{"global"})
		case r.URL.Path == "/v1/nodes":
			writeJSON(w, []api.NodeListStub{{ID: "node-1", Address: "10.0.0.1"}})
		case r.URL.Path == "/v1/jobs":
			var out []api.JobListStub
			for _, job := range jobs {
				if inNamespace(job.Namespace) {
					out = append(out, job)
				}
			}
			writeJSON(w, out)
		case strings.HasPrefix(r.URL.Path, "/v1/job/") && strings.HasSuffix(r.URL.Path, "/allocations"):
			if isForbidden() {
				http.Error(w, "Permission denied", http.StatusForbidden)
				return
			}
			jobID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/job/"), "/allocations")
			out := []api.AllocationListStub{}
			for _, alloc := range allocs {
				if alloc.JobID == jobID && namespace == alloc.Namespace {
					out = append(out, api.AllocationListStub{ID: alloc.ID, Namespace: alloc.Namespace, JobID: alloc.JobID, NodeID: alloc.NodeID})
				}
			}
			writeJSON(w, out)
		case strings.HasPrefix(r.URL.Path, "/v1/allocation/"):
			if isForbidden() {
				http.Error(w, "Permission denied", http.StatusForbidden)
				return
			}
			alloc, ok := allocs[strings.TrimPrefix(r.URL.Path, "/v1/allocation/")]
			if !ok || namespace != alloc.Namespace {
				http.Error(w, "alloc not found", http.StatusNotFound)
				return
			}
			alloc.AllocatedResources = &api.AllocatedResources{
				Shared: api.AllocatedSharedResources{
					Networks: []*api.NetworkResource{{DynamicPorts: []api.Port{{Label: "http", Value: ports[alloc.ID]}}}},
				},
			}
			writeJSON(w, alloc)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// listServices runs the provider against server and returns the job
// services it found as "name address", sorted.
func listServices(t *testing.T, server *httptest.Server, namespace string) []string {
	t.Helper()
	config := api.DefaultConfig()
	config.Address = server.URL
	client, err := api.NewClient(config)
	require.NoError(t, err)

	provider := &resourceProvider{id: "test", client: client, namespace: namespace}
	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)

	var services []string
	for _, item := range resources.Items {
		if item.Service != "nomad_node" {
			services = append(services, item.Service+" "+item.PrivateIpv4)
		}
	}
	sort.Strings(services)
	return services
}

func TestGetResourceListsJobsInEveryNamespace(t *testing.T) {
	isolateNomadEnv(t)
	services := listServices(t, fakeNomad(t), "")
	require.Equal(t, []string{"api 10.0.0.1:9090", "web 10.0.0.1:8080"}, services)
}

func TestGetResourceSkipsJobsInUnreadableNamespaces(t *testing.T) {
	isolateNomadEnv(t)
	services := listServices(t, fakeNomad(t, "prod"), "")
	require.Equal(t, []string{"web 10.0.0.1:8080"}, services)
}

func TestGetResourceUsesConfiguredNamespace(t *testing.T) {
	isolateNomadEnv(t)
	services := listServices(t, fakeNomad(t), "prod")
	require.Equal(t, []string{"api 10.0.0.1:9090"}, services)
}

func TestNewProviderReadsNomadNamespaceEnv(t *testing.T) {
	isolateNomadEnv(t)
	server := fakeNomad(t)
	t.Setenv("NOMAD_NAMESPACE", "prod")

	provider, err := New(schema.OptionBlock{"nomad_url": server.URL, "id": "test"})
	require.NoError(t, err)

	resources, err := provider.Resources(context.Background())
	require.NoError(t, err)

	var services []string
	for _, item := range resources.Items {
		if item.Service != "nomad_node" {
			services = append(services, item.Service+" "+item.PrivateIpv4)
		}
	}
	sort.Strings(services)
	require.Equal(t, []string{"api 10.0.0.1:9090"}, services)
}

func TestGetResourceSkipsUnreadableAllocationInfo(t *testing.T) {
	isolateNomadEnv(t)
	base := fakeNomad(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/allocation/alloc-api" {
			http.Error(w, "Permission denied", http.StatusForbidden)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, base.URL+r.URL.RequestURI(), nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		var payload any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&payload))
		require.NoError(t, json.NewEncoder(w).Encode(payload))
	}))
	t.Cleanup(server.Close)

	services := listServices(t, server, "")
	require.Equal(t, []string{"web 10.0.0.1:8080"}, services)
}

func TestResourcesReportsARefusedToken(t *testing.T) {
	isolateNomadEnv(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)

	provider, err := New(schema.OptionBlock{nomadURL: server.URL})
	require.NoError(t, err)
	_, err = provider.Resources(context.Background())
	require.ErrorContains(t, err, "response code: 403")
}
