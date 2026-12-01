package aws

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/ec2"
	"github.com/aws/aws-sdk-go/service/ecs"
	"github.com/aws/aws-sdk-go/service/elbv2"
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
		require.NoError(t, r.ParseForm())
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
		require.NoError(t, err)
		var in map[string]any
		require.NoError(t, json.Unmarshal(body, &in))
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
