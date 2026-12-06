package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerify uses an app registration that can read subscription sub-a but
// has no role on sub-b.
func TestVerify(t *testing.T) {
	var paths []string
	listFails := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/subscriptions" && listFails:
			w.Header().Set("x-ms-error-code", "ListUnavailable")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"ListUnavailable","message":"try later"}}`))
		case r.URL.Path == "/subscriptions":
			_, _ = w.Write([]byte(`{"value":[{"id":"/subscriptions/sub-a","subscriptionId":"sub-a"},{"id":"/subscriptions/sub-c","subscriptionId":"sub-c"}]}`))
		case r.URL.Path == "/subscriptions/sub-a":
			_, _ = w.Write([]byte(`{"id":"/subscriptions/sub-a","subscriptionId":"sub-a"}`))
		default:
			w.Header().Set("x-ms-error-code", "AuthorizationFailed")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no access"}}`))
		}
	}))
	t.Cleanup(server.Close)
	options := &arm.ClientOptions{ClientOptions: policy.ClientOptions{
		Cloud: cloud.Configuration{Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
			cloud.ResourceManager: {Endpoint: server.URL, Audience: "https://management.azure.com"},
		}},
		Transport: server.Client(),
	}}
	provider := func(selected string) *Provider {
		p := &Provider{Credential: fakeCredential{}, clientOptions: options, selectedSubscription: selected}
		if selected != "" {
			p.SubscriptionIDs = []string{selected}
		}
		return p
	}

	for _, tt := range []struct {
		name      string
		selected  string
		listFails bool
		ok        bool
		path      string
		errText   string
	}{
		{"no subscription selected, one readable", "", false, true, "/subscriptions", ""},
		{"readable selected subscription", "sub-a", false, true, "/subscriptions/sub-a", ""},
		{"selected subscription without access", "sub-b", false, false, "/subscriptions/sub-b", "AuthorizationFailed"},
		// The read is refused and the list that could confirm access fails: say why the list failed.
		{"selected subscription refused, list fails", "sub-c", true, false, "/subscriptions", "ListUnavailable"},
		// A role that reads resources but not the subscription itself: the
		// subscription is listed, so discovery can use it.
		{"selected subscription listed, its own read refused", "sub-c", false, true, "/subscriptions", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			paths = nil
			listFails = tt.listFails
			err := provider(tt.selected).Verify(context.Background())
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errText)
			}
			assert.Contains(t, paths, tt.path)
		})
	}
}
