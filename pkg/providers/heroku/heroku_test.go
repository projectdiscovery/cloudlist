package heroku

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	heroku "github.com/heroku/heroku-go/v5"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

func TestProvidersKeepTheirOwnTokens(t *testing.T) {
	var authHeaders []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer server.Close()

	first, err := New(schema.OptionBlock{apiKey: "token-one", "id": "first"})
	if err != nil {
		t.Fatalf("could not create first provider: %v", err)
	}
	if _, err := New(schema.OptionBlock{apiKey: "token-two", "id": "second"}); err != nil {
		t.Fatalf("could not create second provider: %v", err)
	}

	first.client.URL = server.URL
	if _, err := first.client.AppList(context.Background(), &heroku.ListRange{Field: "id", Max: 100}); err != nil {
		t.Fatalf("could not list apps: %v", err)
	}

	if len(authHeaders) == 0 {
		t.Fatal("expected at least one request")
	}
	for _, header := range authHeaders {
		if header != "Bearer token-one" {
			t.Errorf("first provider authenticated with %q, want %q (last configured token leaked into it)", header, "Bearer token-one")
		}
	}
}

func TestResourcesUseApplicationHostname(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"app-1","web_url":"https://example-0123456789ab.herokuapp.com/"}]`))
	}))
	defer server.Close()

	provider, err := New(schema.OptionBlock{apiKey: "token", "id": "heroku"})
	if err != nil {
		t.Fatalf("could not create provider: %v", err)
	}
	provider.client.URL = server.URL

	resources, err := provider.Resources(context.Background())
	if err != nil {
		t.Fatalf("could not list resources: %v", err)
	}
	if len(resources.Items) != 1 {
		t.Fatalf("got %d resources, want 1", len(resources.Items))
	}
	if got, want := resources.Items[0].DNSName, "example-0123456789ab.herokuapp.com"; got != want {
		t.Fatalf("DNSName = %q, want %q", got, want)
	}
}
