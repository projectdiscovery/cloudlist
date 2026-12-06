package aws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/eks"
	"github.com/aws/aws-sdk-go/service/elbv2"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

// TestParseOptionBlockExcludeServices covers exclude_services resolution:
// the excluded entries are dropped from the effective set, exclusion composes
// with the services allowlist, and unknown values are ignored.
func TestParseOptionBlockExcludeServices(t *testing.T) {
	tests := []struct {
		name        string
		block       schema.OptionBlock
		wantPresent []string
		wantAbsent  []string
	}{
		{
			name:        "exclude from default-all set",
			block:       schema.OptionBlock{"exclude_services": "s3,route53"},
			wantPresent: []string{"ec2", "lambda"},
			wantAbsent:  []string{"s3", "route53"},
		},
		{
			name:        "exclude composes with services allowlist",
			block:       schema.OptionBlock{"services": "ec2,s3,lambda", "exclude_services": "s3"},
			wantPresent: []string{"ec2", "lambda"},
			wantAbsent:  []string{"s3"},
		},
		{
			name:        "whitespace is trimmed in both lists",
			block:       schema.OptionBlock{"services": "ec2, s3, lambda", "exclude_services": "s3, lambda"},
			wantPresent: []string{"ec2"},
			wantAbsent:  []string{"s3", "lambda"},
		},
		{
			name:        "unknown exclude value is ignored",
			block:       schema.OptionBlock{"exclude_services": "not-a-service"},
			wantPresent: []string{"ec2", "s3"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts ProviderOptions
			require.NoError(t, opts.ParseOptionBlock(tt.block))
			for _, s := range tt.wantPresent {
				require.True(t, opts.Services.Has(s), "expected service %q to be present", s)
			}
			for _, s := range tt.wantAbsent {
				require.False(t, opts.Services.Has(s), "expected service %q to be excluded", s)
			}
		})
	}
}

// TestParseOptionBlock covers the static-credential pair validation that backs
// keyless authentication: both keys present is valid, both omitted is valid
// (keyless), and a half-configured pair is rejected.
func TestParseOptionBlock(t *testing.T) {
	tests := []struct {
		name          string
		block         schema.OptionBlock
		wantErr       bool
		wantAccessKey string
		wantSecretKey string
	}{
		{
			name:          "both keys present",
			block:         schema.OptionBlock{"aws_access_key": "AKIAEXAMPLE", "aws_secret_key": "secret"},
			wantAccessKey: "AKIAEXAMPLE",
			wantSecretKey: "secret",
		},
		{
			name:  "both keys omitted is keyless",
			block: schema.OptionBlock{},
		},
		{
			name:    "only access key is an error",
			block:   schema.OptionBlock{"aws_access_key": "AKIAEXAMPLE"},
			wantErr: true,
		},
		{
			name:    "only secret key is an error",
			block:   schema.OptionBlock{"aws_secret_key": "secret"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts ProviderOptions
			err := opts.ParseOptionBlock(tt.block)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAccessKey, opts.AccessKey)
			require.Equal(t, tt.wantSecretKey, opts.SecretKey)
		})
	}
}

func TestActiveOrgAccounts(t *testing.T) {
	accounts := []orgtypes.Account{
		{Id: awsv2.String("111111111111"), Name: awsv2.String("prod"), State: orgtypes.AccountStateActive},
		{Id: awsv2.String("222222222222"), Name: awsv2.String("old"), State: orgtypes.AccountStateSuspended},
		{Id: awsv2.String("333333333333"), State: orgtypes.AccountStatePendingClosure},
		{Id: awsv2.String("444444444444"), State: orgtypes.AccountStateActive},
		// Status alone no longer marks an account active: AWS retired it.
		{Id: awsv2.String("555555555555"), Status: orgtypes.AccountStatusActive},
		{Name: awsv2.String("no id"), State: orgtypes.AccountStateActive},
	}
	ids, names := activeOrgAccounts(accounts)
	require.Equal(t, []string{"111111111111", "444444444444"}, ids)
	require.Equal(t, map[string]string{"111111111111": "prod"}, names)
}

func TestVerifyMembersWithoutMemberAccounts(t *testing.T) {
	for name, options := range map[string]*ProviderOptions{
		"no member role": {AccountIds: []string{"111111111111"}},
		"no accounts":    {AssumeRoleName: "pd-read"},
	} {
		t.Run(name, func(t *testing.T) {
			members, err := (&Provider{options: options}).VerifyMembers(context.Background())
			require.NoError(t, err)
			require.Nil(t, members)
		})
	}
}

type fakeOUs struct {
	accounts map[string][]string
	ous      map[string][]string
	// pageSize, when set, splits every listing into pages of that size and
	// answers with a NextToken until the last one.
	pageSize int
	// err, when set, fails the listing under that parent.
	err map[string]error
}

// page returns the slice of ids a request with the given token covers and
// the token of the next page, nil on the last one.
func (f fakeOUs) page(ids []string, token *string) ([]string, *string) {
	if f.pageSize <= 0 {
		return ids, nil
	}
	start := 0
	if token != nil {
		start, _ = strconv.Atoi(*token)
	}
	end := start + f.pageSize
	if end >= len(ids) {
		return ids[start:], nil
	}
	return ids[start:end], awsv2.String(strconv.Itoa(end))
}

func (f fakeOUs) ListAccountsForParent(_ context.Context, in *organizations.ListAccountsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	if err := f.err[*in.ParentId]; err != nil {
		return nil, err
	}
	ids, next := f.page(f.accounts[*in.ParentId], in.NextToken)
	out := &organizations.ListAccountsForParentOutput{NextToken: next}
	for _, id := range ids {
		out.Accounts = append(out.Accounts, orgtypes.Account{Id: awsv2.String(id), State: orgtypes.AccountStateActive})
	}
	return out, nil
}

func (f fakeOUs) ListOrganizationalUnitsForParent(_ context.Context, in *organizations.ListOrganizationalUnitsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	ids, next := f.page(f.ous[*in.ParentId], in.NextToken)
	out := &organizations.ListOrganizationalUnitsForParentOutput{NextToken: next}
	for _, id := range ids {
		out.OrganizationalUnits = append(out.OrganizationalUnits, orgtypes.OrganizationalUnit{Id: awsv2.String(id)})
	}
	return out, nil
}

func TestAccountsUnder(t *testing.T) {
	client := fakeOUs{
		accounts: map[string][]string{"ou-prod": {"111"}, "ou-prod-eu": {"222"}, "ou-dev": {"333"}},
		ous:      map[string][]string{"ou-prod": {"ou-prod-eu"}},
	}
	accounts, err := accountsUnder(context.Background(), client, []string{"ou-prod", "ou-prod-eu"})
	require.NoError(t, err)
	ids, _ := activeOrgAccounts(accounts)
	assert.Equal(t, []string{"111", "222"}, ids, "nested OUs are walked once; other OUs are left out")
}

func TestOrganizationalUnitIdsFromYAML(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{name: "one root", yaml: "- provider: aws\n  organizational_unit_ids:\n    - r-ab12\n", want: []string{"r-ab12"}},
		{name: "two OUs", yaml: "- provider: aws\n  organizational_unit_ids: [ou-ab12-cd34ef56, ou-ab12-gh78ij90]\n", want: []string{"ou-ab12-cd34ef56", "ou-ab12-gh78ij90"}},
		{name: "comma separated", yaml: "- provider: aws\n  organizational_unit_ids: r-ab12, ou-ab12-cd34ef56\n", want: []string{"r-ab12", "ou-ab12-cd34ef56"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts schema.Options
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &opts))
			parsed := &ProviderOptions{}
			require.NoError(t, parsed.ParseOptionBlock(opts[0]))
			assert.Equal(t, tt.want, parsed.OrganizationalUnitIds)
		})
	}
}

func TestAccountIdListsFromYAML(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantIds     []string
		wantExclude []string
	}{
		{name: "yaml list", yaml: "- provider: aws\n  account_ids:\n    - \"111111111111\"\n    - \"222222222222\"\n", wantIds: []string{"111111111111", "222222222222"}},
		{name: "comma without spaces", yaml: "- provider: aws\n  account_ids: \"111111111111,222222222222\"\n", wantIds: []string{"111111111111", "222222222222"}},
		{name: "comma with spaces", yaml: "- provider: aws\n  account_ids: \"111111111111, 222222222222\"\n", wantIds: []string{"111111111111", "222222222222"}},
		{name: "empty entries and duplicates dropped", yaml: "- provider: aws\n  account_ids: \" 111111111111 ,, 111111111111, \"\n", wantIds: []string{"111111111111"}},
		{name: "exclude with spaces", yaml: "- provider: aws\n  exclude_account_ids: \"111111111111, 222222222222\"\n", wantExclude: []string{"111111111111", "222222222222"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var opts schema.Options
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &opts))
			parsed := &ProviderOptions{}
			require.NoError(t, parsed.ParseOptionBlock(opts[0]))
			assert.Equal(t, tt.wantIds, parsed.AccountIds)
			assert.Equal(t, tt.wantExclude, parsed.ExcludeAccountIds)
		})
	}
}

func TestCheckAssumeRoleArn(t *testing.T) {
	const arn = "arn:aws:iam::111122223333:role/reader"
	tests := []struct {
		name    string
		options ProviderOptions
		wantErr string
		wantIds []string
	}{
		{name: "no arn keeps account_ids", options: ProviderOptions{AssumeRoleName: "reader", AccountIds: []string{"111111111111"}}, wantIds: []string{"111111111111"}},
		{name: "arn alone", options: ProviderOptions{AssumeRoleArn: arn}},
		{name: "arn ignores account_ids", options: ProviderOptions{AssumeRoleArn: arn, AccountIds: []string{"111122223333"}}},
		{name: "arn with assume_role_name", options: ProviderOptions{AssumeRoleArn: arn, AssumeRoleName: "reader"}, wantErr: "assume_role_arn and assume_role_name cannot be used together"},
		{name: "arn with org_discovery_role_arn", options: ProviderOptions{AssumeRoleArn: arn, OrgDiscoveryRoleArn: arn}, wantErr: "assume_role_arn and org_discovery_role_arn cannot be used together"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := tt.options
			err := options.checkAssumeRoleArn()
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantIds, options.AccountIds)
		})
	}
}

// TestCallThatNeverAnswersFails is a member account whose AssumeRole gets no
// answer: the load balancer listing must fail instead of waiting forever.
func TestCallThatNeverAnswersFails(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	old := requestTimeout
	requestTimeout = 100 * time.Millisecond
	t.Cleanup(func() { requestTimeout = old })

	sess, err := newSession(&aws.Config{
		Region:      aws.String("us-east-1"),
		Endpoint:    aws.String(server.URL),
		Credentials: credentials.NewStaticCredentials("test", "test", ""),
		MaxRetries:  aws.Int(0),
	})
	require.NoError(t, err)
	ep := &elbV2Provider{session: sess, options: ProviderOptions{AssumeRoleName: "pd-read", AccountIds: []string{"111111111111"}}}
	albClients, ec2Clients := ep.getElbV2AndEc2Clients(aws.String("us-east-1"))
	require.Len(t, albClients, 2)
	for _, c := range albClients {
		require.NotNil(t, c.Config.HTTPClient)
		assert.Equal(t, requestTimeout, c.Config.HTTPClient.Timeout)
	}
	for _, c := range ec2Clients {
		assert.Equal(t, requestTimeout, c.Config.HTTPClient.Timeout)
	}

	done := make(chan error, 1)
	go func() {
		_, err := albClients[1].DescribeLoadBalancers(&elbv2.DescribeLoadBalancersInput{})
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the call never ended")
	}
}

// TestMemberRegionsStopAtAStalledEndpoint lists regions through member roles
// when the base keys cannot. A role an account refuses moves on to the next
// account; an endpoint that does not answer ends the search, instead of one
// timeout per member account.
func TestMemberRegionsStopAtAStalledEndpoint(t *testing.T) {
	old := requestTimeout
	requestTimeout = 100 * time.Millisecond
	t.Cleanup(func() { requestTimeout = old })
	options := &ProviderOptions{AssumeRoleName: "pd-read", AccountIds: []string{"111111111111", "222222222222", "333333333333", "444444444444", "555555555555"}}

	for _, tt := range []struct {
		name     string
		stall    bool
		status   int
		code     string
		requests int32
	}{
		{"refused by every account", false, http.StatusForbidden, "AccessDenied", 5},
		{"stalled endpoint", true, 0, "", 1},
		{"service unavailable", false, http.StatusServiceUnavailable, "ServiceUnavailable", 1},
		{"throttled", false, http.StatusBadRequest, "Throttling", 1},
		{"STS 429 without a known code", false, http.StatusTooManyRequests, "SlowDownPlease", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tt.stall {
					select {
					case <-release:
					case <-r.Context().Done():
					}
					return
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>` + tt.code + `</Code><Message>no</Message></Error></ErrorResponse>`))
			}))
			t.Cleanup(func() {
				close(release)
				server.Close()
			})
			sess, err := newSession(&aws.Config{
				Region:      aws.String("us-east-1"),
				Endpoint:    aws.String(server.URL),
				Credentials: credentials.NewStaticCredentials("test", "test", ""),
				MaxRetries:  aws.Int(0),
			})
			require.NoError(t, err)

			_, err = regionsFromMemberRoles(options, sess, sess.Config)
			require.Error(t, err)
			assert.Equal(t, tt.requests, requests.Load())
		})
	}
}

// TestEKSTokenUsesTheAccountSession checks the cluster token is signed with
// the account's credentials, never the host's default chain.
func TestEKSTokenUsesTheAccountSession(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"} {
		t.Setenv(name, "")
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", none)
	t.Setenv("AWS_CONFIG_FILE", none)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	sess, err := newSession(&aws.Config{
		Region:      aws.String("eu-west-1"),
		Credentials: credentials.NewStaticCredentials("AKIDMEMBERACCOUNT", "secret", ""),
	})
	require.NoError(t, err)
	cluster := &eks.Cluster{
		Name:                 aws.String("prod"),
		Endpoint:             aws.String("https://prod.eks.example"),
		CertificateAuthority: &eks.Certificate{Data: aws.String(base64.StdEncoding.EncodeToString([]byte("ca")))},
	}

	config, err := newRESTConfig(cluster, eks.New(sess))
	require.NoError(t, err)
	presigned, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(config.BearerToken, "k8s-aws-v1."))
	require.NoError(t, err)
	assert.Contains(t, string(presigned), "AKIDMEMBERACCOUNT")
	assert.Equal(t, requestTimeout, config.Timeout)
}

// TestMemberRegionsMoveOnFromAnAccountThrottle: EC2 limits are per account,
// so a member whose DescribeRegions is throttled hands over to the next one.
func TestMemberRegionsMoveOnFromAnAccountThrottle(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		switch r.Form.Get("Action") {
		case "AssumeRole":
			account := strings.Split(r.Form.Get("RoleArn"), ":")[4]
			calls = append(calls, "AssumeRole "+account)
			_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>AKID` + account + `</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
		case "DescribeRegions":
			throttled := strings.Contains(r.Header.Get("Authorization"), "AKID111111111111")
			calls = append(calls, fmt.Sprintf("DescribeRegions throttled=%v", throttled))
			if throttled {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>Request limit exceeded.</Message></Error></Errors><RequestID>r</RequestID></Response>`))
				return
			}
			_, _ = w.Write([]byte(`<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>r</requestId><regionInfo><item><regionName>us-east-1</regionName><regionEndpoint>ec2.us-east-1.amazonaws.com</regionEndpoint></item></regionInfo></DescribeRegionsResponse>`))
		default:
			t.Errorf("unexpected request %s", r.Form.Encode())
		}
	}))
	t.Cleanup(server.Close)
	sess, err := newSession(&aws.Config{
		Region:      aws.String("us-east-1"),
		Endpoint:    aws.String(server.URL),
		Credentials: credentials.NewStaticCredentials("test", "test", ""),
		MaxRetries:  aws.Int(0),
	})
	require.NoError(t, err)
	options := &ProviderOptions{AssumeRoleName: "pd-read", AccountIds: []string{"111111111111", "222222222222"}}

	regions, err := regionsFromMemberRoles(options, sess, sess.Config)
	require.NoError(t, err)
	require.Len(t, regions.Regions, 1)
	assert.Equal(t, []string{"AssumeRole 111111111111", "DescribeRegions throttled=true", "AssumeRole 222222222222", "DescribeRegions throttled=false"}, calls)
}

// TestAccountsUnderWalksNestedOUs names only the top OU: the accounts of the
// OUs below it are reachable through it alone, so they are listed only if the
// walk goes down.
func TestAccountsUnderWalksNestedOUs(t *testing.T) {
	client := fakeOUs{
		accounts: map[string][]string{"ou-prod": {"111"}, "ou-prod-eu": {"222"}, "ou-prod-eu-a": {"333"}, "ou-dev": {"444"}},
		ous:      map[string][]string{"ou-prod": {"ou-prod-eu"}, "ou-prod-eu": {"ou-prod-eu-a"}},
	}
	accounts, err := accountsUnder(context.Background(), client, []string{"ou-prod"})
	require.NoError(t, err)
	ids, _ := activeOrgAccounts(accounts)
	assert.Equal(t, []string{"111", "222", "333"}, ids, "children and grandchildren come with the top OU; the sibling OU stays out")
}

// TestAccountsUnderListsAnAccountOnce reaches the same accounts through two
// parents, directly and through an OU both of them contain.
func TestAccountsUnderListsAnAccountOnce(t *testing.T) {
	client := fakeOUs{
		accounts: map[string][]string{"ou-a": {"111", "222"}, "ou-b": {"222", "333"}, "ou-shared": {"333", "444"}},
		ous:      map[string][]string{"ou-a": {"ou-shared"}, "ou-b": {"ou-shared"}},
	}
	accounts, err := accountsUnder(context.Background(), client, []string{"ou-a", "ou-b"})
	require.NoError(t, err)
	ids, _ := activeOrgAccounts(accounts)
	assert.Equal(t, []string{"111", "222", "333", "444"}, ids)
}

// TestAccountsUnderFollowsNextToken pages both listings one entry at a time.
func TestAccountsUnderFollowsNextToken(t *testing.T) {
	client := fakeOUs{
		pageSize: 1,
		accounts: map[string][]string{"ou-a": {"111", "222", "333"}, "ou-b": {"444"}, "ou-c": {"555"}},
		ous:      map[string][]string{"ou-a": {"ou-b", "ou-c"}},
	}
	accounts, err := accountsUnder(context.Background(), client, []string{"ou-a"})
	require.NoError(t, err)
	ids, _ := activeOrgAccounts(accounts)
	assert.Equal(t, []string{"111", "222", "333", "444", "555"}, ids, "every page of accounts and of OUs is read")
}

// TestAccountsUnderFailsWithTheOU names the OU whose listing failed instead
// of returning the accounts found so far.
func TestAccountsUnderFailsWithTheOU(t *testing.T) {
	client := fakeOUs{
		accounts: map[string][]string{"ou-a": {"111"}},
		ous:      map[string][]string{"ou-a": {"ou-b"}},
		err:      map[string]error{"ou-b": fmt.Errorf("access denied")},
	}
	accounts, err := accountsUnder(context.Background(), client, []string{"ou-a"})
	require.Error(t, err)
	assert.Nil(t, accounts)
	assert.Contains(t, err.Error(), "ou-b")
	assert.Contains(t, err.Error(), "access denied")
}

// memberServer plays STS and EC2 for VerifyMembers. An account in
// denyAssume gets no role, one in denyEC2 gets a role that cannot list
// regions, and every other account reads fine. A status set in outage fails
// every AssumeRole with it instead.
type memberServer struct {
	denyAssume map[string]bool
	denyEC2    map[string]bool
	outage     int

	mu      sync.Mutex
	assumed []string
	listed  []string
}

func (m *memberServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.Form.Get("Action") {
	case "AssumeRole":
		account := strings.Split(r.Form.Get("RoleArn"), ":")[4]
		m.mu.Lock()
		m.assumed = append(m.assumed, account)
		m.mu.Unlock()
		if m.outage != 0 {
			w.WriteHeader(m.outage)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Receiver</Type><Code>ServiceUnavailable</Code><Message>down</Message></Error></ErrorResponse>`))
			return
		}
		if m.denyAssume[account] {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>not allowed to assume</Message></Error></ErrorResponse>`))
			return
		}
		_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>AKID` + account + `</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
	case "DescribeRegions":
		// The member session signs with the AKID<account> its AssumeRole returned.
		account := strings.SplitN(strings.SplitN(r.Header.Get("Authorization"), "Credential=AKID", 2)[1], "/", 2)[0]
		m.mu.Lock()
		m.listed = append(m.listed, account)
		m.mu.Unlock()
		if m.denyEC2[account] {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>not allowed to list regions</Message></Error></Errors><RequestID>r</RequestID></Response>`))
			return
		}
		_, _ = w.Write([]byte(`<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>r</requestId><regionInfo><item><regionName>us-east-1</regionName><regionEndpoint>ec2.us-east-1.amazonaws.com</regionEndpoint></item></regionInfo></DescribeRegionsResponse>`))
	default:
		http.Error(w, "unexpected "+r.Form.Encode(), http.StatusBadRequest)
	}
}

func newMemberProvider(t *testing.T, server *memberServer, accountIDs ...string) *Provider {
	t.Helper()
	httpServer := httptest.NewServer(server)
	t.Cleanup(httpServer.Close)
	sess, err := newSession(&aws.Config{
		Region:      aws.String("us-east-1"),
		Endpoint:    aws.String(httpServer.URL),
		Credentials: credentials.NewStaticCredentials("test", "test", ""),
		MaxRetries:  aws.Int(0),
	})
	require.NoError(t, err)
	return &Provider{
		session:      sess,
		accountNames: map[string]string{"111111111111": "prod", "222222222222": "dev"},
		options: &ProviderOptions{
			AssumeRoleName: "pd-read",
			AccountIds:     accountIDs,
			Services:       schema.ServiceMap{"ec2": {}},
		},
	}
}

// TestVerifyMembersKeepsEachAccountsResult has one account that refuses the
// role, one that assumes it but cannot read, and one good account between
// them. Each failure is recorded on its own account and the others are still
// checked.
func TestVerifyMembersKeepsEachAccountsResult(t *testing.T) {
	server := &memberServer{
		denyAssume: map[string]bool{"111111111111": true},
		denyEC2:    map[string]bool{"333333333333": true},
	}
	p := newMemberProvider(t, server, "111111111111", "222222222222", "333333333333")

	members, err := p.VerifyMembers(context.Background())
	require.NoError(t, err, "a member failing does not fail the run")
	require.Len(t, members, 3)

	assert.Equal(t, "111111111111", members[0].ID)
	assert.Equal(t, "prod", members[0].Name)
	require.Error(t, members[0].Err)
	assert.Contains(t, members[0].Err.Error(), "AccessDenied")

	assert.Equal(t, "222222222222", members[1].ID)
	assert.Equal(t, "dev", members[1].Name)
	assert.NoError(t, members[1].Err)

	assert.Equal(t, "333333333333", members[2].ID)
	assert.Empty(t, members[2].Name, "an account without a known name has none")
	require.Error(t, members[2].Err)
	assert.Contains(t, members[2].Err.Error(), "UnauthorizedOperation")

	sort.Strings(server.assumed)
	assert.Equal(t, []string{"111111111111", "222222222222", "333333333333"}, server.assumed, "every account is tried")
	sort.Strings(server.listed)
	assert.Equal(t, []string{"222222222222", "333333333333"}, server.listed, "the account without a role is never read")
}

// TestVerifyMembersSharedOutage has every account fail the same way. Each is
// recorded with the error and the run still returns them all: only the region
// lookup (TestMemberRegionsStopAtAStalledEndpoint) ends on a shared failure.
func TestVerifyMembersSharedOutage(t *testing.T) {
	ids := []string{"111111111111", "222222222222", "333333333333", "444444444444"}
	server := &memberServer{outage: http.StatusServiceUnavailable}
	p := newMemberProvider(t, server, ids...)

	members, err := p.VerifyMembers(context.Background())
	require.NoError(t, err)
	require.Len(t, members, len(ids))
	for i, member := range members {
		assert.Equal(t, ids[i], member.ID)
		require.Error(t, member.Err, member.ID)
		assert.Contains(t, member.Err.Error(), "ServiceUnavailable", member.ID)
	}
	assert.Len(t, server.assumed, len(ids), "each account is asked once")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// orgServer plays STS and AWS Organizations for discoverOrgAccounts. The
// organizations client has no endpoint option, so the test sends any request
// for an organizations host to the server through the provider's orgTransport
// and refuses every other host.
type orgServer struct {
	// accounts, accountsByParent and ous answer by NextToken: the entry for
	// the requested token holds the page and the token of the next one.
	accounts         map[string]string
	accountsByParent map[string]string
	ous              map[string]string

	mu       sync.Mutex
	assumeIn []url.Values
	calls    []string
	tokens   []string
}

func (o *orgServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if target := r.Header.Get("X-Amz-Target"); target != "" {
		var in struct{ ParentId, NextToken string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		op := strings.TrimPrefix(target, "AWSOrganizationsV20161128.")
		o.mu.Lock()
		o.calls = append(o.calls, op+" "+in.ParentId)
		o.tokens = append(o.tokens, in.NextToken)
		o.mu.Unlock()
		var pages map[string]string
		switch op {
		case "ListAccounts":
			pages = o.accounts
		case "ListAccountsForParent":
			pages = o.accountsByParent
		case "ListOrganizationalUnitsForParent":
			pages = o.ous
		}
		body, ok := pages[in.ParentId+"|"+in.NextToken]
		if !ok {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"AccessDeniedException","Message":"unexpected ` + op + ` ` + in.ParentId + `"}`))
			return
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(body))
		return
	}

	if err := r.ParseForm(); err != nil || r.Form.Get("Action") != "AssumeRole" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	o.mu.Lock()
	o.assumeIn = append(o.assumeIn, r.Form)
	o.mu.Unlock()
	if strings.Contains(r.Form.Get("RoleArn"), "denied") {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`))
		return
	}
	_, _ = w.Write([]byte(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>AKID</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
}

func newOrgProvider(t *testing.T, org *orgServer, options *ProviderOptions) (*Provider, *session.Session) {
	t.Helper()
	server := httptest.NewServer(org)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	orgTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == target.Host {
			return http.DefaultTransport.RoundTrip(r)
		}
		if !strings.HasPrefix(r.URL.Host, "organizations.") {
			return nil, fmt.Errorf("unexpected request to %s", r.URL.Host)
		}
		redirected := r.Clone(r.Context())
		redirected.URL.Scheme = target.Scheme
		redirected.URL.Host = target.Host
		redirected.Host = target.Host
		return http.DefaultTransport.RoundTrip(redirected)
	})

	sess, err := newSession(&aws.Config{
		Region:      aws.String("us-east-1"),
		Endpoint:    aws.String(server.URL),
		Credentials: credentials.NewStaticCredentials("test", "test", ""),
		MaxRetries:  aws.Int(0),
	})
	require.NoError(t, err)
	return &Provider{options: options, session: sess, orgTransport: orgTransport}, sess
}

const orgDiscoveryRole = "arn:aws:iam::999999999999:role/pd-org"

// TestDiscoverOrgAccountsListsTheWholeOrganization takes the whole-org path:
// no OU is configured, so ListAccounts is read page by page, only active
// accounts are returned and their names are kept for VerifyMembers.
func TestDiscoverOrgAccountsListsTheWholeOrganization(t *testing.T) {
	t.Parallel()
	org := &orgServer{accounts: map[string]string{
		"|":   `{"NextToken":"p2","Accounts":[{"Id":"111111111111","Name":"prod","State":"ACTIVE"},{"Id":"222222222222","Name":"old","State":"SUSPENDED"}]}`,
		"|p2": `{"Accounts":[{"Id":"333333333333","Name":"dev","State":"ACTIVE"}]}`,
	}}
	p, sess := newOrgProvider(t, org, &ProviderOptions{OrgDiscoveryRoleArn: orgDiscoveryRole, ExternalId: "ext-1"})

	ids, err := p.discoverOrgAccounts(context.Background(), sess, sess.Config)
	require.NoError(t, err)
	assert.Equal(t, []string{"111111111111", "333333333333"}, ids)
	assert.Equal(t, map[string]string{"111111111111": "prod", "333333333333": "dev"}, p.accountNames)
	assert.Equal(t, []string{"ListAccounts ", "ListAccounts "}, org.calls)
	assert.Equal(t, []string{"", "p2"}, org.tokens, "the second request carries the NextToken of the first page")

	require.Len(t, org.assumeIn, 1)
	assert.Equal(t, orgDiscoveryRole, org.assumeIn[0].Get("RoleArn"))
	assert.Equal(t, "cloudlist-org-discovery", org.assumeIn[0].Get("RoleSessionName"))
	assert.Equal(t, "ext-1", org.assumeIn[0].Get("ExternalId"))
}

// TestDiscoverOrgAccountsScopesToOUs takes the OU path: the accounts come
// from the configured OU and the OUs below it, and the organization-wide
// ListAccounts is never called (the server has an account there that must not
// show up).
func TestDiscoverOrgAccountsScopesToOUs(t *testing.T) {
	t.Parallel()
	org := &orgServer{
		accounts: map[string]string{"|": `{"Accounts":[{"Id":"999999999999","Name":"elsewhere","State":"ACTIVE"}]}`},
		accountsByParent: map[string]string{
			"ou-a|":   `{"NextToken":"p2","Accounts":[{"Id":"111111111111","Name":"prod","State":"ACTIVE"}]}`,
			"ou-a|p2": `{"Accounts":[{"Id":"222222222222","Name":"closed","State":"PENDING_CLOSURE"}]}`,
			"ou-b|":   `{"Accounts":[{"Id":"333333333333","Name":"nested","State":"ACTIVE"}]}`,
		},
		ous: map[string]string{
			"ou-a|": `{"OrganizationalUnits":[{"Id":"ou-b"}]}`,
			"ou-b|": `{"OrganizationalUnits":[]}`,
		},
	}
	p, sess := newOrgProvider(t, org, &ProviderOptions{OrgDiscoveryRoleArn: orgDiscoveryRole, OrganizationalUnitIds: []string{"ou-a"}})

	ids, err := p.discoverOrgAccounts(context.Background(), sess, sess.Config)
	require.NoError(t, err)
	assert.Equal(t, []string{"111111111111", "333333333333"}, ids)
	assert.Equal(t, map[string]string{"111111111111": "prod", "333333333333": "nested"}, p.accountNames)
	assert.NotContains(t, org.calls, "ListAccounts ")
	assert.Contains(t, org.calls, "ListAccountsForParent ou-a")
	assert.Contains(t, org.calls, "ListOrganizationalUnitsForParent ou-a")
	assert.Contains(t, org.calls, "ListAccountsForParent ou-b")
}

// TestDiscoverOrgAccountsErrors covers a role that cannot be assumed and a
// listing AWS refuses, on both paths.
func TestDiscoverOrgAccountsErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		options ProviderOptions
		want    string
	}{
		{name: "role refused", options: ProviderOptions{OrgDiscoveryRoleArn: "arn:aws:iam::999999999999:role/denied"}, want: "could not assume org discovery role"},
		{name: "org listing refused", options: ProviderOptions{OrgDiscoveryRoleArn: orgDiscoveryRole}, want: "could not list org accounts"},
		{name: "OU listing refused", options: ProviderOptions{OrgDiscoveryRoleArn: orgDiscoveryRole, OrganizationalUnitIds: []string{"ou-a"}}, want: "could not list accounts under ou-a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			options := tt.options
			p, sess := newOrgProvider(t, &orgServer{}, &options)
			ids, err := p.discoverOrgAccounts(context.Background(), sess, sess.Config)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.Nil(t, ids)
			assert.Nil(t, p.accountNames, "a failed discovery leaves no names behind")
		})
	}
}
