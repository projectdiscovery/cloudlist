package heroku

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	heroku "github.com/heroku/heroku-go/v5"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

func TestResourcesReportsARefusedToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"id":"unauthorized","message":"Invalid credentials provided."}`))
	}))
	defer server.Close()

	provider, err := New(schema.OptionBlock{apiKey: "token"})
	if err != nil {
		t.Fatalf("could not create provider: %v", err)
	}
	provider.client.URL = server.URL
	_, err = provider.Resources(context.Background())
	var apiErr heroku.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Errorf("got error %v, want the 401 of the refused token", err)
	}
}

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

func TestApplicationsAreListedByHostname(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"name": "example", "web_url": "https://example-0123456789ab.herokuapp.com/"},
			{"name": "no-url", "web_url": null}
		]`))
	}))
	defer server.Close()

	provider, err := New(schema.OptionBlock{apiKey: "token"})
	if err != nil {
		t.Fatalf("could not create provider: %v", err)
	}
	provider.client.URL = server.URL
	resources, err := provider.Resources(context.Background())
	if err != nil {
		t.Fatalf("could not list resources: %v", err)
	}

	var got []string
	for _, resource := range resources.Items {
		got = append(got, resource.DNSName)
	}
	if want := []string{"example-0123456789ab.herokuapp.com"}; !slices.Equal(got, want) {
		t.Errorf("listed %q, want %q", got, want)
	}
}
