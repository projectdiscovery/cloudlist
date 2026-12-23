package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAzureServiceSelection(t *testing.T) {
	provider := &Provider{services: make(schema.ServiceMap)}
	for _, name := range Services {
		provider.services[name] = struct{}{}
	}

	services := provider.servicesForSubscription("subscription")
	actual := make([]string, 0, len(services))
	for _, service := range services {
		actual = append(actual, service.name)
	}
	want := []string{"vm", "publicip", "trafficmanager", "cdn", "dns", "loadbalancer", "applicationgateway", "aks", "storage", "containerinstances", "appservice", "functions", "apimanagement", "containerapps", "staticwebapps", "frontdoor", "redis", "mysql", "postgresql", "sql", "cosmosdb", "servicefabric"}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("service order = %v, want %v", actual, want)
	}

	provider.services = schema.ServiceMap{"dns": {}, "redis": {}}
	services = provider.servicesForSubscription("subscription")
	if len(services) != 2 || services[0].name != "dns" || services[1].name != "redis" {
		t.Fatalf("filtered services = %v, want dns and redis", services)
	}
}

func TestAzureServiceConcurrencyOption(t *testing.T) {
	for _, test := range []struct {
		name    string
		value   string
		want    int
		wantErr bool
	}{
		{name: "default", want: azureServiceConcurrency},
		{name: "serial", value: "1", want: 1},
		{name: "higher", value: "4", want: 4},
		{name: "zero", value: "0", wantErr: true},
		{name: "negative", value: "-1", wantErr: true},
		{name: "not an integer", value: "many", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := schema.OptionBlock{}
			if test.value != "" {
				options["service_concurrency"] = test.value
			}
			got, err := serviceConcurrencyFromOptions(options)
			if (err != nil) != test.wantErr {
				t.Fatalf("serviceConcurrencyFromOptions() error = %v, wantErr %t", err, test.wantErr)
			}
			if !test.wantErr && got != test.want {
				t.Fatalf("service concurrency = %d, want %d", got, test.want)
			}
		})
	}
}

func TestAzureNewUsesServiceConcurrency(t *testing.T) {
	provider, err := New(schema.OptionBlock{
		useCliAuth:            "true",
		subscriptionID:        "subscription",
		serviceConcurrencyKey: "3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if provider.serviceConcurrency != 3 {
		t.Fatalf("service concurrency = %d, want 3", provider.serviceConcurrency)
	}
}

func TestAzureServicesMergeInOriginalOrder(t *testing.T) {
	secondFinished := make(chan struct{})
	services := []azureService{
		{name: "first", fetch: func(context.Context) (*schema.Resources, error) {
			<-secondFinished
			return azureTestResources("same.example.com", "first"), nil
		}},
		{name: "second", fetch: func(context.Context) (*schema.Resources, error) {
			close(secondFinished)
			return azureTestResources("same.example.com", "second"), nil
		}},
		{name: "third", fetch: func(context.Context) (*schema.Resources, error) {
			return azureTestResources("last.example.com", "third"), nil
		}},
	}

	resources := schema.NewResources()
	fetchAzureServices(context.Background(), "subscription", services, resources, azureServiceConcurrency)
	if len(resources.Items) != 2 {
		t.Fatalf("resource count = %d, want 2", len(resources.Items))
	}
	if resources.Items[0].DNSName != "same.example.com" || resources.Items[0].Metadata["source"] != "first" {
		t.Fatalf("first resource = %+v, want first service metadata", resources.Items[0])
	}
	if resources.Items[1].DNSName != "last.example.com" {
		t.Fatalf("second resource = %+v, want last.example.com", resources.Items[1])
	}
}

func TestAzureServicesContinueAfterError(t *testing.T) {
	var calls atomic.Int32
	services := []azureService{
		{name: "first", description: "first", fetch: func(context.Context) (*schema.Resources, error) {
			calls.Add(1)
			return nil, errors.New("unavailable")
		}},
		{name: "second", description: "second", fetch: func(context.Context) (*schema.Resources, error) {
			calls.Add(1)
			return azureTestResources("working.example.com", "second"), nil
		}},
	}

	resources := schema.NewResources()
	fetchAzureServices(context.Background(), "subscription", services, resources, azureServiceConcurrency)
	if calls.Load() != 2 || len(resources.Items) != 1 || resources.Items[0].DNSName != "working.example.com" {
		t.Fatalf("calls = %d, resources = %+v", calls.Load(), resources.Items)
	}
}

func TestAzureServicesBoundedConcurrency(t *testing.T) {
	for _, limit := range []int{1, azureServiceConcurrency, 3} {
		t.Run(fmt.Sprintf("limit-%d", limit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var active atomic.Int32
				release := make(chan struct{})
				defer close(release)
				services := make([]azureService, 5)
				for index := range services {
					services[index] = azureService{name: "test", fetch: func(context.Context) (*schema.Resources, error) {
						active.Add(1)
						<-release
						active.Add(-1)
						return schema.NewResources(), nil
					}}
				}
				go fetchAzureServices(t.Context(), "subscription", services, schema.NewResources(), limit)
				for completed := range services {
					synctest.Wait()
					require.EqualValues(t, min(limit, len(services)-completed), active.Load(), "after %d completions", completed)
					release <- struct{}{}
				}
			})
		})
	}
}

func TestAzureServicesReuseSlotBeforeEarlierServiceFinishes(t *testing.T) {
	releaseFirst := make(chan struct{})
	defer func() {
		select {
		case <-releaseFirst:
		default:
			close(releaseFirst)
		}
	}()
	started := make(chan int, 3)
	services := []azureService{
		{name: "first", fetch: func(context.Context) (*schema.Resources, error) {
			started <- 0
			<-releaseFirst
			return azureTestResources("first.example.com", "first"), nil
		}},
		{name: "second", fetch: func(context.Context) (*schema.Resources, error) {
			started <- 1
			return azureTestResources("second.example.com", "second"), nil
		}},
		{name: "third", fetch: func(context.Context) (*schema.Resources, error) {
			started <- 2
			return azureTestResources("third.example.com", "third"), nil
		}},
	}
	resources := schema.NewResources()
	done := make(chan struct{})
	go func() {
		fetchAzureServices(context.Background(), "subscription", services, resources, azureServiceConcurrency)
		close(done)
	}()
	seen := make(map[int]bool)
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for len(seen) < len(services) {
		select {
		case index := <-started:
			seen[index] = true
		case <-timeout.C:
			t.Fatalf("services started while first was blocked = %v, want all three", seen)
		}
	}
	close(releaseFirst)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("service fetches did not finish")
	}
	if got := []string{resources.Items[0].DNSName, resources.Items[1].DNSName, resources.Items[2].DNSName}; !reflect.DeepEqual(got, []string{"first.example.com", "second.example.com", "third.example.com"}) {
		t.Fatalf("merged resource order = %v", got)
	}
}

type azureWarningLog []string

func (log *azureWarningLog) Write(data []byte, level levels.Level) {
	if level == levels.LevelWarning {
		*log = append(*log, string(data))
	}
}

func captureAzureWarnings(t *testing.T) *azureWarningLog {
	t.Helper()
	warnings := &azureWarningLog{}
	original := gologger.DefaultLogger
	t.Cleanup(func() { gologger.DefaultLogger = original })
	gologger.DefaultLogger = &gologger.Logger{}
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(false))
	gologger.DefaultLogger.SetWriter(warnings)
	return warnings
}

func TestAzureResourcesAlreadyCanceled(t *testing.T) {
	warnings := captureAzureWarnings(t)

	provider := &Provider{SubscriptionIDs: []string{"sub"}, services: schema.ServiceMap{"dns": {}, "vm": {}}, serviceConcurrency: azureServiceConcurrency}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	resources, err := provider.Resources(ctx)
	require.NoError(t, err)
	require.NotNil(t, resources)
	assert.Empty(t, resources.Items)
	require.Len(t, *warnings, 2)
	assert.Contains(t, (*warnings)[0], "Error listing VM public IPs for subscription sub: context canceled")
	assert.Contains(t, (*warnings)[1], "Error listing DNS records for subscription sub: context canceled")
}

func TestAzureServicesCancellation(t *testing.T) {
	warnings := captureAzureWarnings(t)
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 2)
	services := make([]azureService, 3)
	for index := range services {
		services[index] = azureService{name: "test", description: fmt.Sprintf("service %d", index), fetch: func(ctx context.Context) (*schema.Resources, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	}
	done := make(chan struct{})
	go func() {
		fetchAzureServices(ctx, "subscription", services, schema.NewResources(), azureServiceConcurrency)
		close(done)
	}()
	for range azureServiceConcurrency {
		<-started
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("service fetches ignored cancellation")
	}
	require.Len(t, *warnings, len(services))
	for index, warning := range *warnings {
		assert.Contains(t, warning, fmt.Sprintf("Error listing service %d for subscription subscription: context canceled", index))
	}
}

func TestAzureServicesSyntheticAssetParity(t *testing.T) {
	for _, test := range []struct {
		name          string
		subscriptions int
		services      int
		assets        int
	}{
		{name: "small", subscriptions: 1, services: 4, assets: 8},
		{name: "large", subscriptions: 2, services: 22, assets: 1200},
	} {
		t.Run(test.name, func(t *testing.T) {
			serial := schema.NewResources()
			parallel := schema.NewResources()
			for sub := range test.subscriptions {
				services := azureSyntheticServices(sub, test.services, test.assets, 0)
				for _, service := range services {
					fetched, err := service.fetch(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					serial.Merge(fetched)
				}
				fetchAzureServices(context.Background(), "subscription", services, parallel, azureServiceConcurrency)
			}
			if !reflect.DeepEqual(parallel.Items, serial.Items) {
				t.Fatalf("parallel assets differ from serial assets: got %d, want %d", len(parallel.Items), len(serial.Items))
			}
			if len(parallel.Items) != test.subscriptions*test.services*test.assets {
				t.Fatalf("asset count = %d", len(parallel.Items))
			}
		})
	}
}

func BenchmarkAzureServiceFetch(b *testing.B) {
	for _, size := range []struct {
		name          string
		subscriptions int
		services      int
		assets        int
	}{
		{name: "small", subscriptions: 1, services: 4, assets: 8},
		{name: "large", subscriptions: 2, services: 22, assets: 1200},
	} {
		for _, mode := range []string{"serial", "bounded2"} {
			b.Run(size.name+"/"+mode, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					resources := schema.NewResources()
					for sub := range size.subscriptions {
						services := azureSyntheticServices(sub, size.services, size.assets, 2*time.Millisecond)
						if mode == "serial" {
							for _, service := range services {
								fetched, err := service.fetch(context.Background())
								if err != nil {
									b.Fatal(err)
								}
								resources.Merge(fetched)
							}
							continue
						}
						fetchAzureServices(context.Background(), "subscription", services, resources, azureServiceConcurrency)
					}
					if got, want := len(resources.Items), size.subscriptions*size.services*size.assets; got != want {
						b.Fatalf("asset count = %d, want %d", got, want)
					}
				}
			})
		}
	}
}

func BenchmarkAzureServiceFetchSlowFirst(b *testing.B) {
	for _, mode := range []string{"serial", "bounded2"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				services := azureSyntheticServices(0, 22, 2400, 0)
				first := services[0].fetch
				services[0].fetch = func(ctx context.Context) (*schema.Resources, error) {
					time.Sleep(100 * time.Millisecond)
					return first(ctx)
				}
				resources := schema.NewResources()
				if mode == "serial" {
					for _, service := range services {
						fetched, err := service.fetch(context.Background())
						if err != nil {
							b.Fatal(err)
						}
						resources.Merge(fetched)
					}
				} else {
					fetchAzureServices(context.Background(), "subscription", services, resources, azureServiceConcurrency)
				}
				if len(resources.Items) != 22*2400 {
					b.Fatalf("asset count = %d", len(resources.Items))
				}
			}
		})
	}
}

func azureSyntheticServices(subscription, count, assets int, pageDelay time.Duration) []azureService {
	services := make([]azureService, count)
	for service := range services {
		services[service] = azureService{name: fmt.Sprintf("service-%d", service), fetch: func(context.Context) (*schema.Resources, error) {
			for range 4 {
				if pageDelay > 0 {
					time.Sleep(pageDelay)
				}
			}
			fetched := schema.NewResources()
			for asset := range assets {
				fetched.Append(&schema.Resource{
					Provider: "azure",
					Service:  fmt.Sprintf("service-%d", service),
					DNSName:  fmt.Sprintf("asset-%d-%d-%d.example.com", subscription, service, asset),
					Metadata: map[string]string{"owner_id": fmt.Sprintf("subscription-%d", subscription), "kind": "synthetic"},
				})
			}
			return fetched, nil
		}}
	}
	return services
}

func azureTestResources(name, source string) *schema.Resources {
	resources := schema.NewResources()
	resources.Append(&schema.Resource{
		Provider: "azure",
		Service:  source,
		DNSName:  name,
		Metadata: map[string]string{"source": source},
	})
	return resources
}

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
