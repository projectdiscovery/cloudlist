package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
	run "google.golang.org/api/run/v1"
)

// TestCloudRunPublicServiceDetection verifies that a Cloud Run service whose
// IAM policy grants roles/run.invoker to allUsers is reported as public.
// The IAM policy lookup must use the full resource name
// (projects/{project}/locations/{location}/services/{service}); a bare
// service name makes the API return 404 and the service is silently
// reported as non-public.
func TestCloudRunPublicServiceDetection(t *testing.T) {
	var iamPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/projects/p/locations":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"locations": []map[string]interface{}{
					{"name": "projects/p/locations/l", "locationId": "l"},
				},
			})
		case "/v1/projects/p/locations/l/services":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"items": []map[string]interface{}{
					{
						"metadata": map[string]interface{}{"name": "svc", "namespace": "p"},
						"status":   map[string]interface{}{"url": "https://svc-abc.a.run.app"},
					},
				},
			})
		case "/v1/projects/p/locations/l/services/svc:getIamPolicy":
			iamPath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"bindings": []map[string]interface{}{
					{"role": "roles/run.invoker", "members": []string{"allUsers"}},
				},
			})
		default:
			if r.URL.Path == "/v1/svc:getIamPolicy" {
				iamPath = r.URL.Path
			}
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
		}
	}))
	defer server.Close()

	runService, err := run.NewService(context.Background(),
		option.WithoutAuthentication(),
		option.WithEndpoint(server.URL+"/"),
	)
	require.NoError(t, err)

	provider := &cloudRunProvider{id: "test", run: runService, projects: []string{"p"}}
	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 1)

	require.Equal(t, "/v1/projects/p/locations/l/services/svc:getIamPolicy", iamPath,
		"IAM policy must be fetched with the full resource name")
	require.True(t, resources.Items[0].Public,
		"service granting run.invoker to allUsers must be reported as public")
}

// TestCloudRunListsEveryPage verifies that locations and services that span
// several pages are all returned. Locations page with pageToken and the
// Knative services list pages with a continue token.
func TestCloudRunListsEveryPage(t *testing.T) {
	svc := func(name string) map[string]interface{} {
		return map[string]interface{}{
			"metadata": map[string]interface{}{"name": name, "namespace": "p"},
			"status":   map[string]interface{}{"url": "https://" + name + ".a.run.app"},
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		switch r.URL.Path {
		case "/v1/projects/p/locations":
			if q.Get("pageToken") == "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"locations":     []map[string]interface{}{{"locationId": "l1"}},
					"nextPageToken": "t2",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"locations": []map[string]interface{}{{"locationId": "l2"}},
			})
		case "/v1/projects/p/locations/l1/services":
			if q.Get("continue") == "" {
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"items":    []map[string]interface{}{svc("a")},
					"metadata": map[string]interface{}{"continue": "c2"},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"items": []map[string]interface{}{svc("b")},
			})
		case "/v1/projects/p/locations/l2/services":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"items": []map[string]interface{}{svc("c")},
			})
		default:
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
		}
	}))
	defer server.Close()

	runService, err := run.NewService(context.Background(),
		option.WithoutAuthentication(),
		option.WithEndpoint(server.URL+"/"),
	)
	require.NoError(t, err)

	provider := &cloudRunProvider{id: "test", run: runService, projects: []string{"p"}}
	resources, err := provider.GetResource(context.Background())
	require.NoError(t, err)
	require.Len(t, resources.Items, 3)
}
