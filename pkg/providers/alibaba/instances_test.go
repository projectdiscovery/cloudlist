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
	"github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstancesAllPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("NextToken") == "page-2" {
			_, _ = w.Write([]byte(`{"RequestId":"2","Instances":{"Instance":[{"PublicIpAddress":{"IpAddress":["47.88.1.2"]}}]},"NextToken":""}`))
			return
		}
		_, _ = w.Write([]byte(`{"RequestId":"1","Instances":{"Instance":[{"PublicIpAddress":{"IpAddress":["47.88.1.1"]}}]},"NextToken":"page-2"}`))
	}))
	t.Cleanup(server.Close)

	client, err := ecs.NewClientWithOptions("cn-hangzhou", sdk.NewConfig().WithScheme("HTTP"), credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	resources, err := (&instanceProvider{id: "test", client: client}).GetResource(context.Background())
	require.NoError(t, err)

	var ips []string
	for _, r := range resources.Items {
		ips = append(ips, r.PublicIPv4)
	}
	assert.ElementsMatch(t, []string{"47.88.1.1", "47.88.1.2"}, ips)
}

func TestInstancesKeepsEarlierPageWhenLaterPageFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		if r.Form.Get("NextToken") == "page-2" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"RequestId":"1","Instances":{"Instance":[{"PublicIpAddress":{"IpAddress":["47.88.1.1"]}}]},"NextToken":"page-2"}`))
	}))
	t.Cleanup(server.Close)

	client, err := ecs.NewClientWithOptions("cn-hangzhou", sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false), credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	resources, err := (&instanceProvider{id: "test", client: client}).GetResource(context.Background())
	require.Error(t, err)
	require.NotNil(t, resources)
	require.Equal(t, []string{"47.88.1.1"}, publicIPs(resources))

	kept, err := (&Provider{id: "test", ecsClient: client}).Resources(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []string{"47.88.1.1"}, publicIPs(kept))
}

func publicIPs(resources *schema.Resources) []string {
	var ips []string
	for _, item := range resources.Items {
		ips = append(ips, item.PublicIPv4)
	}
	return ips
}

func TestInstancesStopsOnRepeatedNextToken(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n > 5 {
			t.Errorf("repeated NextToken caused unbounded pagination (%d requests)", n)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		ip := "47.88.1.1"
		if n == 2 {
			ip = "47.88.1.2"
		}
		_, _ = w.Write([]byte(`{"RequestId":"1","Instances":{"Instance":[{"PublicIpAddress":{"IpAddress":["` + ip + `"]}}]},"NextToken":"loop"}`))
	}))
	t.Cleanup(server.Close)

	client, err := ecs.NewClientWithOptions("cn-hangzhou", sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false), credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	resources, err := (&instanceProvider{id: "test", client: client}).GetResource(context.Background())
	require.Error(t, err)
	assert.Equal(t, []string{"47.88.1.1", "47.88.1.2"}, publicIPs(resources))
	assert.Equal(t, int32(2), calls.Load())
}

func TestInstancesStopsOnCanceledContext(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 5 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"RequestId":"1","Instances":{"Instance":[{"PublicIpAddress":{"IpAddress":["47.88.1.1"]}}]},"NextToken":"page-2"}`))
	}))
	t.Cleanup(server.Close)

	client, err := ecs.NewClientWithOptions("cn-hangzhou", sdk.NewConfig().WithScheme("HTTP").WithAutoRetry(false), credentials.NewAccessKeyCredential("test", "test"))
	require.NoError(t, err)
	client.Domain = strings.TrimPrefix(server.URL, "http://")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = (&instanceProvider{id: "test", client: client}).GetResource(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), calls.Load())
}
