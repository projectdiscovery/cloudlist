package aws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/apigateway"
	"github.com/aws/aws-sdk-go/service/apigatewayv2"
	"github.com/aws/aws-sdk-go/service/cloudfront"
	"github.com/aws/aws-sdk-go/service/ec2"
	"github.com/aws/aws-sdk-go/service/eks"
	"github.com/aws/aws-sdk-go/service/elb"
	"github.com/aws/aws-sdk-go/service/elbv2"
	"github.com/aws/aws-sdk-go/service/lightsail"
	"github.com/aws/aws-sdk-go/service/route53"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/stretchr/testify/require"
)

func newDeniedTestSession(t *testing.T, handler http.HandlerFunc) *session.Session {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	sess, err := session.NewSession(&aws.Config{
		Region:           aws.String("us-east-1"),
		Endpoint:         aws.String(server.URL),
		Credentials:      credentials.NewStaticCredentials("test", "test", ""),
		MaxRetries:       aws.Int(0),
		S3ForcePathStyle: aws.Bool(true),
	})
	require.NoError(t, err)
	return sess
}

func writeAccessDenied(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	if strings.Contains(r.Header.Get("Content-Type"), "json") || strings.Contains(r.Header.Get("X-Amz-Target"), ".") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"__type":"AccessDeniedException","message":"denied"}`))
		return
	}
	w.Header().Set("Content-Type", "text/xml")
	_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`))
}

func TestAWSProvidersReportAllWorkerErrors(t *testing.T) {
	sess := newDeniedTestSession(t, writeAccessDenied)
	regions := &ec2.DescribeRegionsOutput{
		Regions: []*ec2.Region{
			{RegionName: aws.String("us-east-1")},
			{RegionName: aws.String("eu-west-1")},
		},
	}

	cases := []struct {
		name string
		run  func() error
	}{
		{
			name: "cloudfront",
			run: func() error {
				p := &cloudfrontProvider{options: ProviderOptions{Id: "test"}, cloudFrontClient: cloudfront.New(sess), session: sess}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "s3",
			run: func() error {
				p := &s3Provider{options: ProviderOptions{Id: "test"}, s3: s3.New(sess), session: sess}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "route53",
			run: func() error {
				p := &route53Provider{options: ProviderOptions{Id: "test"}, route53: route53.New(sess), session: sess}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "alb",
			run: func() error {
				p := &elbV2Provider{options: ProviderOptions{Id: "test"}, albClient: elbv2.New(sess), session: sess, regions: regions}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "elb",
			run: func() error {
				p := &elbProvider{options: ProviderOptions{Id: "test"}, elbClient: elb.New(sess), session: sess, regions: regions}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "eks",
			run: func() error {
				p := &eksProvider{options: ProviderOptions{Id: "test"}, eksClient: eks.New(sess), session: sess, regions: regions}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "lightsail",
			run: func() error {
				p := &lightsailProvider{
					options:  ProviderOptions{Id: "test"},
					lsClient: lightsail.New(sess),
					session:  sess,
					regions:  []*lightsail.Region{{Name: aws.String("us-east-1")}, {Name: aws.String("eu-west-1")}},
				}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "lambda-apigateway",
			run: func() error {
				p := &lambdaAndapiGatewayProvider{
					options:      ProviderOptions{Id: "test"},
					apiGateway:   apigateway.New(sess),
					apiGatewayV2: apigatewayv2.New(sess),
					session:      sess,
					regions:      regions,
				}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
		{
			name: "instance",
			run: func() error {
				p := &instanceProvider{options: ProviderOptions{Id: "test"}, ec2Client: ec2.New(sess), session: sess, regions: regions}
				_, err := p.GetResource(context.Background())
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			require.Error(t, err, "denied listing in every worker must not look like an empty account")
			require.Contains(t, err.Error(), "all workers failed")
		})
	}
}

func TestCloudFrontEmptyDistributionListDoesNotPanic(t *testing.T) {
	sess := newDeniedTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<ListDistributionsResult xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/"></ListDistributionsResult>`))
	})

	p := &cloudfrontProvider{options: ProviderOptions{Id: "test"}, cloudFrontClient: cloudfront.New(sess), session: sess}
	var err error
	require.NotPanics(t, func() {
		var res interface{}
		res, err = p.GetResource(context.Background())
		_ = res
	})
	require.NoError(t, err)
}

func TestELBV2PartialRegionFailureSucceeds(t *testing.T) {
	sess := newDeniedTestSession(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), "/us-east-1/") {
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/"><DescribeLoadBalancersResult><LoadBalancers/></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`))
			return
		}
		writeAccessDenied(w, r)
	})

	p := &elbV2Provider{
		options:   ProviderOptions{Id: "test"},
		albClient: elbv2.New(sess),
		session:   sess,
		regions: &ec2.DescribeRegionsOutput{
			Regions: []*ec2.Region{
				{RegionName: aws.String("us-east-1")},
				{RegionName: aws.String("eu-west-1")},
			},
		},
	}

	resources, err := p.GetResource(context.Background())
	require.NoError(t, err, "partial region success with empty inventory must not return all-workers-failed")
	require.NotNil(t, resources)
	require.Empty(t, resources.Items)
}
