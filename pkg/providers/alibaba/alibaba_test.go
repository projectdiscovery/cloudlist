package alibaba

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/alb"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/slb"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/vpc"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAlibabaAPI answers the RPC (Action=...) and ROA (path) calls used by the
// provider. SLB and ALB return two pages to exercise pagination.
func fakeAlibabaAPI(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		w.Header().Set("Content-Type", "application/json")

		var body string
		switch {
		case r.Form.Get("Action") == "DescribeLoadBalancers" && r.Form.Get("PageNumber") == "1":
			body = `{"TotalCount":101,"LoadBalancers":{"LoadBalancer":[{"Address":"47.88.1.10","AddressType":"internet"}]}}`
		case r.Form.Get("Action") == "DescribeLoadBalancers" && r.Form.Get("PageNumber") == "2":
			body = `{"TotalCount":101,"LoadBalancers":{"LoadBalancer":[{"Address":"10.0.0.11","AddressType":"intranet"}]}}`
		case r.Form.Get("Action") == "ListLoadBalancers" && r.Form.Get("NextToken") == "":
			body = `{"NextToken":"page-2","LoadBalancers":[{"DNSName":"alb-public.cn-hangzhou.alb.aliyuncs.com","AddressType":"Internet"}]}`
		case r.Form.Get("Action") == "ListLoadBalancers" && r.Form.Get("NextToken") == "page-2":
			body = `{"LoadBalancers":[{"DNSName":"alb-internal.cn-hangzhou.alb.aliyuncs.com","AddressType":"Intranet"}]}`
		case r.Form.Get("Action") == "DescribeEipAddresses":
			body = `{"TotalCount":1,"EipAddresses":{"EipAddress":[{"IpAddress":"47.88.1.30","Status":"Available"}]}}`
		case r.URL.Path == "/api/v1/clusters":
			body = `{"clusters":[` +
				`{"master_url":"{\"api_server_endpoint\":\"https://47.88.1.40:6443\",\"intranet_api_server_endpoint\":\"https://192.168.0.10:6443\"}"},` +
				`{"master_url":""}` +
				`],"page_info":{"total_count":2}}`
		default:
			t.Errorf("unexpected request: %s %s", r.URL.Path, r.Form.Encode())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestResources(t *testing.T) {
	server := fakeAlibabaAPI(t)
	// ROA requests build "domain:port/path" with an empty port, which Go 1.26
	// rejects when the domain already has one, so keep the domain portless and
	// route requests to the server.
	domain := "alibaba.test"
	config := sdk.NewConfig().WithScheme("HTTP")
	config.Transport = hostRewriter(server.Listener.Addr().String())
	credential := credentials.NewAccessKeyCredential("test", "test")

	slbClient, err := slb.NewClientWithOptions("cn-hangzhou", config, credential)
	require.NoError(t, err)
	albClient, err := alb.NewClientWithOptions("cn-hangzhou", config, credential)
	require.NoError(t, err)
	vpcClient, err := vpc.NewClientWithOptions("cn-hangzhou", config, credential)
	require.NoError(t, err)
	csClient, err := cs.NewClientWithOptions("cn-hangzhou", config, credential)
	require.NoError(t, err)
	slbClient.Domain, albClient.Domain, vpcClient.Domain, csClient.Domain = domain, domain, domain, domain

	provider := &Provider{id: "test", slbClient: slbClient, albClient: albClient, vpcClient: vpcClient, csClient: csClient}
	resources, err := provider.Resources(context.Background())
	require.NoError(t, err)

	got := map[string]*schema.Resource{}
	for _, item := range resources.Items {
		for _, value := range []string{item.PublicIPv4, item.PrivateIpv4, item.DNSName} {
			if value != "" {
				got[value] = item
			}
		}
	}

	expected := map[string]struct {
		service string
		public  bool
	}{
		"47.88.1.10": {"slb", true},
		"10.0.0.11":  {"slb", false},
		"alb-public.cn-hangzhou.alb.aliyuncs.com": {"alb", true},
		// schema.Resources marks every DNS name public, whatever the provider set.
		"alb-internal.cn-hangzhou.alb.aliyuncs.com": {"alb", true},
		"47.88.1.30":   {"eip", true},
		"47.88.1.40":   {"ack", true},
		"192.168.0.10": {"ack", false},
	}
	require.Len(t, got, len(expected))
	for value, want := range expected {
		resource, ok := got[value]
		require.True(t, ok, "missing %s", value)
		assert.Equal(t, want.service, resource.Service, value)
		assert.Equal(t, want.public, resource.Public, value)
		assert.Equal(t, providerName, resource.Provider, value)
	}
}

func TestResourcesKeepsEarlierSLBPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("Action") == "DescribeLoadBalancers" && r.Form.Get("PageNumber") == "1" {
			_, _ = w.Write([]byte(`{"TotalCount":101,"LoadBalancers":{"LoadBalancer":[{"Address":"47.88.1.10","AddressType":"internet"}]}}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	config := sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false)
	client, err := slb.NewClientWithOptions("cn-hangzhou", config, credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	resources, err := (&Provider{id: "test", slbClient: client}).Resources(context.Background())
	require.NoError(t, err)

	var public []string
	for _, item := range resources.Items {
		if item.PublicIPv4 != "" {
			public = append(public, item.PublicIPv4)
		}
	}
	assert.Equal(t, []string{"47.88.1.10"}, public)
}

func TestResourcesErrorDoesNotLeakCredentials(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	// net/http quotes a redirect target it cannot parse
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/%zz?"+r.URL.RawQuery)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	for _, test := range []struct {
		server    *httptest.Server
		autoRetry bool
	}{{closed, false}, {closed, true}, {redirect, false}, {redirect, true}} {
		config := sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(test.autoRetry)
		client, err := slb.NewClientWithOptions("cn-hangzhou", config, credentials.NewAccessKeyCredential("test-key-id", "test"))
		require.NoError(t, err)
		client.Domain = strings.TrimPrefix(test.server.URL, "http://")

		_, err = (&Provider{id: "test", slbClient: client}).Resources(context.Background())
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "test-key-id")
		assert.NotContains(t, err.Error(), "Signature")

		err = (&Provider{id: "test", slbClient: client}).Verify(context.Background())
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "test-key-id")
		assert.NotContains(t, err.Error(), "Signature")
	}
}

// hostRewriter sends every request to host. The SDK overrides DialContext on an
// *http.Transport, so a RoundTripper is used instead.
type hostRewriter string

func (h hostRewriter) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host = string(h)
	return http.DefaultTransport.RoundTrip(r)
}

// TestVerify checks a connection the way aurora does (Verify when the provider
// has one, otherwise a full listing) against an API that refuses the key for
// some services.
func TestVerify(t *testing.T) {
	refusal := `{"RequestId":"r","Code":"InvalidAccessKeyId.NotFound","Message":"Specified access key is not found."}`
	newProvider := func(t *testing.T, allowed func(r *http.Request) bool) *Provider {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.NoError(t, r.ParseForm())
			w.Header().Set("Content-Type", "application/json")
			// The API refuses a page size sent without a page number.
			for _, pair := range [][2]string{{"PageSize", "PageNumber"}, {"page_size", "page_number"}} {
				if r.Form.Get(pair[0]) != "" && r.Form.Get(pair[1]) == "" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"RequestId":"r","Code":"MissingPageNumber","Message":"PageNumber is mandatory with PageSize."}`))
					return
				}
			}
			if !allowed(r) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(refusal))
				return
			}
			_, _ = w.Write([]byte(`{"TotalCount":0,"LoadBalancers":{"LoadBalancer":[]}}`))
		}))
		t.Cleanup(server.Close)
		config := sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false)
		config.Transport = hostRewriter(server.Listener.Addr().String())
		credential := credentials.NewAccessKeyCredential("test", "test")
		ecsClient, err := ecs.NewClientWithOptions("cn-hangzhou", config, credential)
		require.NoError(t, err)
		slbClient, err := slb.NewClientWithOptions("cn-hangzhou", config, credential)
		require.NoError(t, err)
		albClient, err := alb.NewClientWithOptions("cn-hangzhou", config, credential)
		require.NoError(t, err)
		vpcClient, err := vpc.NewClientWithOptions("cn-hangzhou", config, credential)
		require.NoError(t, err)
		csClient, err := cs.NewClientWithOptions("cn-hangzhou", config, credential)
		require.NoError(t, err)
		ecsClient.Domain, slbClient.Domain, albClient.Domain, vpcClient.Domain, csClient.Domain = "alibaba.test", "alibaba.test", "alibaba.test", "alibaba.test", "alibaba.test"
		return &Provider{id: "test", ecsClient: ecsClient, slbClient: slbClient, albClient: albClient, vpcClient: vpcClient, csClient: csClient}
	}
	verify := func(p schema.Provider) error {
		if v, ok := p.(schema.VerifiableProvider); ok {
			return v.Verify(context.Background())
		}
		_, err := p.Resources(context.Background())
		return err
	}

	t.Run("a key every service refuses fails", func(t *testing.T) {
		err := verify(newProvider(t, func(*http.Request) bool { return false }))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "InvalidAccessKeyId.NotFound")
	})
	t.Run("a key every service refuses fails the listing too", func(t *testing.T) {
		_, err := newProvider(t, func(*http.Request) bool { return false }).Resources(context.Background())
		require.ErrorContains(t, err, "InvalidAccessKeyId.NotFound")
	})
	for _, action := range []string{"DescribeLoadBalancers", "DescribeEipAddresses", "ack"} {
		t.Run("a key that lists only "+action+" passes, as its discovery finds that service", func(t *testing.T) {
			require.NoError(t, verify(newProvider(t, func(r *http.Request) bool {
				return r.Form.Get("Action") == action || (action == "ack" && r.URL.Path == "/api/v1/clusters")
			})))
		})
	}
}

func TestALBStopsOnRepeatedNextToken(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n > 5 {
			t.Errorf("repeated NextToken caused unbounded ALB pagination (%d requests)", n)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		dns := "alb-1.cn-hangzhou.alb.aliyuncs.com"
		if n == 2 {
			dns = "alb-2.cn-hangzhou.alb.aliyuncs.com"
		}
		_, _ = w.Write([]byte(`{"NextToken":"loop","LoadBalancers":[{"DNSName":"` + dns + `","AddressType":"Internet"}]}`))
	}))
	t.Cleanup(server.Close)

	client, err := alb.NewClientWithOptions("cn-hangzhou", sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false), credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	resources, err := (&albProvider{id: "test", client: client}).GetResource(context.Background())
	require.Error(t, err)
	require.Len(t, resources.Items, 2)
	assert.Equal(t, int32(2), calls.Load())
}
