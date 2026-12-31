package vercel

import (
	"context"
	"errors"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func projectJSON(name string) map[string]interface{} {
	return map[string]interface{}{
		"name": name,
		"latestDeployments": []map[string]interface{}{
			{"url": name + ".vercel.app", "private": false},
		},
		"targets": map[string]interface{}{
			"production": map[string]interface{}{"alias": []string{name + ".example.com"}},
		},
	}
}

func TestResourcesFollowsPagination(t *testing.T) {
	next := int64(111)
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v8/projects" {
			http.NotFound(w, r)
			return
		}
		requests = append(requests, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("until") {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"projects":   []map[string]interface{}{projectJSON("one"), projectJSON("two")},
				"pagination": map[string]interface{}{"count": 2, "next": next, "prev": nil},
			})
		case "111":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"projects":   []map[string]interface{}{projectJSON("three")},
				"pagination": map[string]interface{}{"count": 1, "next": nil, "prev": nil},
			})
		default:
			t.Errorf("unexpected until cursor %q", r.URL.Query().Get("until"))
		}
	}))
	defer server.Close()

	provider, err := New(map[string]string{apiAccessToken: "test-token"})
	if err != nil {
		t.Fatalf("could not create provider: %v", err)
	}
	provider.client.url = server.URL

	resources, err := provider.Resources(context.Background())
	if err != nil {
		t.Fatalf("could not list resources: %v", err)
	}

	got := make(map[string]bool)
	for _, item := range resources.Items {
		got[item.DNSName] = true
	}
	for _, name := range []string{"one", "two", "three"} {
		if !got[name+".vercel.app"] {
			t.Errorf("missing deployment DNS name %s.vercel.app (page boundary lost)", name)
		}
		if !got[name+".example.com"] {
			t.Errorf("missing domain %s.example.com (page boundary lost)", name)
		}
	}

	if len(requests) != 2 {
		t.Fatalf("expected 2 paginated requests, got %d: %v", len(requests), requests)
	}
	for _, q := range requests {
		if got := r_query(q, "limit"); got != "100" {
			t.Errorf("expected limit=100 on every request, got %q in %q", got, q)
		}
	}
}

func r_query(rawQuery, key string) string {
	values, _ := url.ParseQuery(rawQuery)
	return values.Get(key)
}

type closeTracker struct {
	io.Reader
	closed *int32
}

func (c closeTracker) Close() error { atomic.AddInt32(c.closed, 1); return nil }

type errorTransport struct{ closed int32 }

func (e *errorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusForbidden,
		Status:     "403 Forbidden",
		Header:     http.Header{},
		Body:       closeTracker{Reader: strings.NewReader(`{"error":{"code":"forbidden"}}`), closed: &e.closed},
		Request:    r,
	}, nil
}

func TestErrorResponseBodyIsClosed(t *testing.T) {
	provider, err := New(map[string]string{apiAccessToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	tr := &errorTransport{}
	provider.client.httpClient.Transport = tr

	if _, err := provider.Resources(context.Background()); err == nil {
		t.Fatal("expected an error for a 403 response")
	}
	if got := atomic.LoadInt32(&tr.closed); got != 1 {
		t.Fatalf("error response body closed %d times, want 1", got)
	}
}

func TestResourcesStopsOnStuckOrZeroPaginationCursor(t *testing.T) {
	for _, tc := range []struct {
		name      string
		next      int64
		wantCalls int32
		wantItems int
	}{
		{name: "zero cursor", next: 0, wantCalls: 1, wantItems: 2},
		{name: "repeating cursor", next: 111, wantCalls: 2, wantItems: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if atomic.AddInt32(&calls, 1) > 5 {
					http.Error(w, "loop guard triggered", http.StatusLoopDetected)
					return
				}
				name := "one"
				if r.URL.Query().Get("until") == "111" {
					name = "two"
				}
				next := tc.next
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"projects":   []map[string]interface{}{projectJSON(name)},
					"pagination": map[string]interface{}{"count": 1, "next": next, "prev": nil},
				})
			}))
			defer server.Close()

			provider, err := New(map[string]string{apiAccessToken: "test-token"})
			if err != nil {
				t.Fatal(err)
			}
			provider.client.url = server.URL

			resources, err := provider.Resources(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := atomic.LoadInt32(&calls); got != tc.wantCalls {
				t.Fatalf("expected %d requests, got %d", tc.wantCalls, got)
			}
			if len(resources.Items) != tc.wantItems {
				t.Fatalf("expected %d resources, got %d", tc.wantItems, len(resources.Items))
			}
		})
	}
}

func TestResourcesHonorsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
	}))
	defer server.Close()

	provider, err := New(map[string]string{apiAccessToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	provider.client.url = server.URL

	_, err = provider.Resources(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type canceled503Transport struct{ closed int32 }

func (c *canceled503Transport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Status:     "503 Service Unavailable",
		Header:     http.Header{},
		Body:       closeTracker{Reader: errReader{err: context.Canceled}, closed: &c.closed},
		Request:    r,
	}, nil
}

func TestNon2xxDecodePreservesContextCanceled(t *testing.T) {
	provider, err := New(map[string]string{apiAccessToken: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	tr := &canceled503Transport{}
	provider.client.httpClient.Transport = tr

	_, err = provider.Resources(context.Background())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled to be preserved, got %v", err)
	}
	if !strings.Contains(err.Error(), "503") {
		t.Fatalf("expected status code 503 in error, got %v", err)
	}
	if got := atomic.LoadInt32(&tr.closed); got != 1 {
		t.Fatalf("response body closed %d times, want 1", got)
	}
}
