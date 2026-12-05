package aws

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/apigateway"
	"github.com/aws/aws-sdk-go/service/ec2"
	"github.com/aws/aws-sdk-go/service/ecs"
	"github.com/aws/aws-sdk-go/service/elbv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newPagingTestSession(t *testing.T, handler http.HandlerFunc) *session.Session {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	sess, err := session.NewSession(&aws.Config{
		Region:      aws.String("us-east-1"),
		Endpoint:    aws.String(server.URL),
		Credentials: credentials.NewStaticCredentials("test", "test", ""),
	})
	require.NoError(t, err)
	return sess
}

func TestGetLoadBalancersFollowsNextMarker(t *testing.T) {
	const page = `<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeLoadBalancersResult>%s<LoadBalancers><member><LoadBalancerName>%s</LoadBalancerName><DNSName>%s</DNSName></member></LoadBalancers>
  </DescribeLoadBalancersResult>
</DescribeLoadBalancersResponse>`
	render := func(marker, name string) string {
		out := strings.Replace(page, "%s", marker, 1)
		out = strings.Replace(out, "%s", name, 1)
		return strings.Replace(out, "%s", name+".example.com", 1)
	}

	var markers []string
	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		if !assert.NoError(t, r.ParseForm()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		markers = append(markers, r.Form.Get("Marker"))
		w.Header().Set("Content-Type", "text/xml")
		if r.Form.Get("Marker") == "page2" {
			_, _ = w.Write([]byte(render("", "lb-two")))
			return
		}
		_, _ = w.Write([]byte(render("<NextMarker>page2</NextMarker>", "lb-one")))
	})

	ep := &elbV2Provider{}
	lbs, err := ep.getLoadBalancers(elbv2.New(sess))
	require.NoError(t, err)
	require.Len(t, lbs, 2, "load balancers on the second page must be listed")
	require.Equal(t, "lb-one", aws.StringValue(lbs[0].LoadBalancerName))
	require.Equal(t, "lb-two", aws.StringValue(lbs[1].LoadBalancerName))
	require.Equal(t, []string{"", "page2"}, markers)
}

func TestListECSResourcesFollowsListTasksNextToken(t *testing.T) {
	var listTokens []string
	var described [][]string
	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var in map[string]any
		if !assert.NoError(t, json.Unmarshal(body, &in)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AmazonEC2ContainerServiceV20141113.") {
		case "ListClusters":
			_, _ = w.Write([]byte(`{"clusterArns":["arn:cluster"]}`))
		case "ListServices":
			_, _ = w.Write([]byte(`{"serviceArns":["arn:service"]}`))
		case "ListTasks":
			token, _ := in["nextToken"].(string)
			listTokens = append(listTokens, token)
			if token == "tasks-page-2" {
				_, _ = w.Write([]byte(`{"taskArns":["arn:task-2"]}`))
				return
			}
			_, _ = w.Write([]byte(`{"taskArns":["arn:task-1"],"nextToken":"tasks-page-2"}`))
		case "DescribeTasks":
			var arns []string
			for _, v := range in["tasks"].([]any) {
				arns = append(arns, v.(string))
			}
			described = append(described, arns)
			_, _ = w.Write([]byte(`{"tasks":[]}`))
		default:
			t.Errorf("unexpected target %q", r.Header.Get("X-Amz-Target"))
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	ep := &ecsProvider{}
	_, err := ep.listECSResources(ecs.New(sess), ec2.New(sess))
	require.NoError(t, err)
	require.Equal(t, []string{"", "tasks-page-2"}, listTokens)
	require.Equal(t, [][]string{{"arn:task-1"}, {"arn:task-2"}}, described)
}

// newECSRegionTestProvider returns an ecs provider with one worker per region.
// ListClusters fails for the regions in failing and returns no clusters for
// the others.
func newECSRegionTestProvider(t *testing.T, regions []string, failing map[string]bool) *ecsProvider {
	t.Helper()
	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		for region := range failing {
			if strings.Contains(r.Header.Get("Authorization"), "/"+region+"/") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"__type":"ClientException","message":"denied"}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"clusterArns":[]}`))
	})
	out := &ec2.DescribeRegionsOutput{}
	for _, region := range regions {
		out.Regions = append(out.Regions, &ec2.Region{RegionName: aws.String(region)})
	}
	return &ecsProvider{session: sess, regions: out}
}

func TestECSGetResourceEmptyWorkerIsNotFailure(t *testing.T) {
	ep := newECSRegionTestProvider(t, []string{"us-east-1", "us-west-2"}, map[string]bool{"us-west-2": true})
	list, err := ep.GetResource(context.Background())
	require.NoError(t, err, "a worker that succeeds with no resources must not be treated as failed")
	require.NotNil(t, list)
	require.Empty(t, list.Items)
}

func TestECSGetResourceAllWorkersFailed(t *testing.T) {
	ep := newECSRegionTestProvider(t, []string{"us-east-1", "us-west-2"}, map[string]bool{"us-east-1": true, "us-west-2": true})
	list, err := ep.GetResource(context.Background())
	require.Error(t, err)
	require.Nil(t, list)
}

func TestGetRestAPIsFollowsPosition(t *testing.T) {
	var positions []string
	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		positions = append(positions, r.URL.Query().Get("position"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("position") == "page2" {
			_, _ = w.Write([]byte(`{"item":[{"id":"api-two","name":"two"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"position":"page2","item":[{"id":"api-one","name":"one"}]}`))
	})

	apis, err := getRestAPIs(apigateway.New(sess))
	require.NoError(t, err)
	require.Len(t, apis, 2, "APIs on the second page must be listed")
	assert.Equal(t, "api-one", aws.StringValue(apis[0].Id))
	assert.Equal(t, "api-two", aws.StringValue(apis[1].Id))
	assert.Equal(t, []string{"", "page2"}, positions)
}

func TestGetRestAPIsKeepsEarlierPagesOnError(t *testing.T) {
	sess := newPagingTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("position") == "page2" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
			return
		}
		_, _ = w.Write([]byte(`{"position":"page2","item":[{"id":"api-one","name":"one"}]}`))
	})

	apis, err := getRestAPIs(apigateway.New(sess))
	require.Error(t, err)
	require.Len(t, apis, 1, "APIs read before the failing page must be kept")

	res, err := (&lambdaAndapiGatewayProvider{}).listAPIGateways("us-east-1", apigateway.New(sess))
	require.NoError(t, err)
	require.NotEmpty(t, res.Items)
}
