package fastly

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastly/go-fastly/v3/fastly"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// verifyConnection checks a provider the way aurora does: Verify when the
// provider has one, otherwise a full listing.
func verifyConnection(p schema.Provider) error {
	if v, ok := p.(schema.VerifiableProvider); ok {
		return v.Verify(context.Background())
	}
	_, err := p.Resources(context.Background())
	return err
}

func TestVerify(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"token that lists services", http.StatusOK, `[{"id":"s1","name":"site"}]`, true},
		{"token with no services", http.StatusOK, `[]`, true},
		{"refused token", http.StatusUnauthorized, `{"msg":"Provided credentials are missing or invalid"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)
			client, err := fastly.NewClientForEndpoint("key", server.URL)
			require.NoError(t, err)

			err = verifyConnection(&Provider{client: client, id: "test"})
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			assert.Equal(t, []string{"/service"}, paths)
		})
	}
}

func TestResourcesReportsARefusedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)
	client, err := fastly.NewClientForEndpoint("key", server.URL)
	require.NoError(t, err)

	_, err = (&Provider{client: client, id: "test"}).Resources(context.Background())
	require.ErrorContains(t, err, "401 - Unauthorized")
}
