package aws

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	credentialsv2 "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/request"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/apigateway"
	"github.com/aws/aws-sdk-go/service/apigatewayv2"
	"github.com/aws/aws-sdk-go/service/cloudfront"
	"github.com/aws/aws-sdk-go/service/ec2"
	"github.com/aws/aws-sdk-go/service/ecs"
	"github.com/aws/aws-sdk-go/service/eks"
	"github.com/aws/aws-sdk-go/service/elasticache"
	"github.com/aws/aws-sdk-go/service/elb"
	"github.com/aws/aws-sdk-go/service/elbv2"
	"github.com/aws/aws-sdk-go/service/lambda"
	"github.com/aws/aws-sdk-go/service/lightsail"
	"github.com/aws/aws-sdk-go/service/rds"
	"github.com/aws/aws-sdk-go/service/route53"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/aws/aws-sdk-go/service/sts"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

var Services = []string{"ec2", "instance", "route53", "s3", "ecs", "eks", "lambda", "apigateway", "apigatewayv2", "alb", "elb", "lightsail", "cloudfront", "rds", "elasticache"}

type ProviderOptions struct {
	Id                    string
	AccessKey             string
	SecretKey             string
	Token                 string
	AssumeRoleArn         string
	AssumeRoleSessionName string
	ExternalId            string
	AssumeRoleName        string
	OrgDiscoveryRoleArn   string
	OrganizationalUnitIds []string
	AccountIds            []string
	ExcludeAccountIds     []string
	Services              schema.ServiceMap
	ExtendedMetadata      bool
}

func (p *ProviderOptions) ParseOptionBlock(block schema.OptionBlock) error {
	p.Id, _ = block.GetMetadata("id")
	// aws_access_key/aws_secret_key are optional. When both are omitted the
	// provider falls back to the AWS SDK default credential chain, which
	// supports keyless auth such as IRSA (IAM Roles for Service Accounts),
	// EC2/ECS instance profiles and AWS_* environment variables.
	accessKey, _ := block.GetMetadata(apiAccessKey)
	secretKey, _ := block.GetMetadata(apiSecretKey)
	// If one of the static-credential pair is set, both must be set;
	// a half-configured pair is almost always a mistake.
	if (accessKey == "") != (secretKey == "") {
		return errors.Errorf("both %s and %s must be provided together", apiAccessKey, apiSecretKey)
	}
	p.Token, _ = block.GetMetadata(sessionToken)
	p.AccessKey = accessKey
	p.SecretKey = secretKey

	if assumeRoleArn, ok := block.GetMetadata(assumeRoleArn); ok {
		p.AssumeRoleArn = assumeRoleArn
	}
	if assumeRoleSessionName, ok := block.GetMetadata(assumeRoleSessionName); ok {
		p.AssumeRoleSessionName = assumeRoleSessionName
	}

	if externalId, ok := block.GetMetadata(externalId); ok {
		p.ExternalId = externalId
	}

	if assumeRoleName, ok := block.GetMetadata(assumeRoleName); ok {
		p.AssumeRoleName = assumeRoleName
	}

	if orgRoleArn, ok := block.GetMetadata(orgDiscoveryRoleArn); ok {
		p.OrgDiscoveryRoleArn = orgRoleArn
	}
	if ous, ok := block.GetMetadata(organizationalUnitIds); ok {
		p.OrganizationalUnitIds = splitList(ous)
	}

	p.Services = block.ResolveServices(Services)

	if extendedMetadata, ok := block.GetMetadata("extended_metadata"); ok {
		p.ExtendedMetadata = extendedMetadata == "true"
	}

	if accountIds, ok := block.GetMetadata(accountIds); ok {
		p.AccountIds = splitList(accountIds)
	}
	if eids, ok := block.GetMetadata(excludeAccountIds); ok {
		p.ExcludeAccountIds = splitList(eids)
	}
	return nil
}

// checkAssumeRoleArn refuses the fields that need the raw credentials session,
// which assume_role_arn replaces entirely. Stored configs combine
// assume_role_arn with account_ids and cloudlist used to ignore account_ids
// there, so it is dropped with a warning instead of refused.
func (p *ProviderOptions) checkAssumeRoleArn() error {
	if p.AssumeRoleArn == "" {
		return nil
	}
	if p.AssumeRoleName != "" {
		return errors.New("assume_role_arn and assume_role_name cannot be used together")
	}
	if p.OrgDiscoveryRoleArn != "" {
		return errors.New("assume_role_arn and org_discovery_role_arn cannot be used together")
	}
	if len(p.AccountIds) > 0 {
		gologger.Warning().Msg("[aws] account_ids is ignored with assume_role_arn")
		p.AccountIds = nil
	}
	return nil
}

// splitList splits a comma separated option into its trimmed, non-empty,
// unique entries, so "a, b" yields "b" and not " b".
func splitList(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return sliceutil.Dedupe(out)
}

// Provider is a data provider for aws API
type Provider struct {
	options *ProviderOptions
	// orgTransport is the round tripper of the organizations client; nil
	// means http.DefaultTransport. Tests inject a fake without touching the
	// global default.
	orgTransport      http.RoundTripper
	accountNamesMu    sync.Mutex
	accountNames      map[string]string
	ec2Client         *ec2.EC2
	route53Client     *route53.Route53
	s3Client          *s3.S3
	ecsClient         *ecs.ECS
	eksClient         *eks.EKS
	lambdaClient      *lambda.Lambda
	apiGateway        *apigateway.APIGateway
	apiGatewayV2      *apigatewayv2.ApiGatewayV2
	albClient         *elbv2.ELBV2
	elbClient         *elb.ELB
	lightsailClient   *lightsail.Lightsail
	cloudFrontClient  *cloudfront.CloudFront
	rdsClient         *rds.RDS
	elastiCacheClient *elasticache.ElastiCache
	regions           *ec2.DescribeRegionsOutput
	session           *session.Session
}

// requestTimeout bounds one AWS API request, the response body included, so a
// call that gets no answer fails (after the SDK's retries) instead of holding
// the discovery forever. List pages come back in seconds; two minutes leaves
// room for a large page on a slow link.
var requestTimeout = 2 * time.Minute

// newSession is session.NewSession with requestTimeout on the HTTP client.
// The SDK's default client has no timeout.
func newSession(config *aws.Config) (*session.Session, error) {
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: requestTimeout}
	}
	return session.NewSession(config)
}

// New creates a new provider client for aws API
func New(block schema.OptionBlock) (*Provider, error) {
	options := &ProviderOptions{}
	if err := options.ParseOptionBlock(block); err != nil {
		return nil, err
	}

	if err := options.checkAssumeRoleArn(); err != nil {
		return nil, err
	}

	provider := &Provider{options: options}
	config := aws.NewConfig()
	config.WithRegion("us-east-1")
	// Only set static credentials when explicitly provided. Otherwise leave
	// config.Credentials nil so session.NewSession resolves credentials via the
	// SDK default chain (env vars, shared config, IRSA web identity, EC2/ECS
	// instance profile), enabling keyless authentication.
	if options.AccessKey != "" && options.SecretKey != "" {
		config.WithCredentials(credentials.NewStaticCredentials(options.AccessKey, options.SecretKey, options.Token))
	} else {
		gologger.Verbose().Msgf("[aws] No static credentials configured for %q; using AWS SDK default credential chain (IRSA / instance profile / environment / shared config)", options.Id)
	}

	var sess *session.Session
	var err error

	// Handle role assumption for assume_role_arn case
	if options.AssumeRoleArn != "" {
		stsSession, err := newSession(config)
		if err != nil {
			return nil, errors.Wrap(err, "could not establish session with AWS config")
		}

		stsClient := sts.New(stsSession)
		roleInput := &sts.AssumeRoleInput{
			RoleArn: aws.String(options.AssumeRoleArn),
		}

		// Only set optional fields if they are provided
		if options.AssumeRoleSessionName != "" {
			roleInput.RoleSessionName = aws.String(options.AssumeRoleSessionName)
		} else {
			roleInput.RoleSessionName = aws.String("cloudlist-session")
		}

		if options.ExternalId != "" {
			roleInput.ExternalId = aws.String(options.ExternalId)
		}

		assumeRoleOutput, err := stsClient.AssumeRole(roleInput)
		if err != nil {
			return nil, errors.Wrap(err, "failed to assume role")
		}

		assumedCredentials := assumeRoleOutput.Credentials
		sess, err = newSession(&aws.Config{
			Credentials: credentials.NewStaticCredentials(
				*assumedCredentials.AccessKeyId,
				*assumedCredentials.SecretAccessKey,
				*assumedCredentials.SessionToken,
			),
			Region: config.Region,
		})
		if err != nil {
			return nil, errors.Wrap(err, "could not assume role")
		}
	} else {
		sess, err = newSession(config)
		if err != nil {
			return nil, errors.Wrap(err, "could not establish a session")
		}
	}

	provider.session = sess

	// Discover accounts from AWS Organizations if configured
	if options.OrgDiscoveryRoleArn != "" {
		if options.AssumeRoleName == "" {
			return nil, errors.New("assume_role_name is required when using org_discovery_role_arn")
		}
		discovered, err := provider.discoverOrgAccounts(context.Background(), sess, config)
		if err != nil {
			return nil, errors.Wrap(err, "failed to discover org accounts")
		}
		gologger.Info().Msgf("Discovered %d accounts from AWS Organizations", len(discovered))
		options.AccountIds = sliceutil.Dedupe(append(options.AccountIds, discovered...))
	}

	// Apply exclude filter to account_ids (works with both manual and discovered accounts)
	if len(options.ExcludeAccountIds) > 0 && len(options.AccountIds) > 0 {
		excludeSet := make(map[string]struct{})
		for _, id := range options.ExcludeAccountIds {
			excludeSet[id] = struct{}{}
		}
		filtered := make([]string, 0, len(options.AccountIds))
		for _, id := range options.AccountIds {
			if _, excluded := excludeSet[id]; !excluded {
				filtered = append(filtered, id)
			}
		}
		options.AccountIds = filtered
	}

	if len(options.AccountIds) > 0 && options.AssumeRoleName != "" {
		gologger.Info().Msgf("Will assume role %s in %d accounts", options.AssumeRoleName, len(options.AccountIds))
	}

	// Handle DescribeRegions call with fallback for assume_role_name case
	var regions *ec2.DescribeRegionsOutput
	rc := ec2.New(sess)
	regions, err = rc.DescribeRegions(&ec2.DescribeRegionsInput{})

	if err != nil && options.AssumeRoleName != "" && len(options.AccountIds) > 0 {
		// Base user doesn't have DescribeRegions permission, try with assumed role
		regions, err = regionsFromMemberRoles(options, sess, config)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, errors.Wrap(err, "could not get list of regions")
	}

	provider.regions = regions

	provider.initServices(sess)
	return provider, nil
}

// regionsFromMemberRoles lists the regions with the member role of each
// account in turn until one answers. An account that refuses moves on to the
// next one; a failure of the service ends the search (see sharedFailure).
func regionsFromMemberRoles(options *ProviderOptions, sess *session.Session, config *aws.Config) (*ec2.DescribeRegionsOutput, error) {
	var regionErr error
	for _, accountId := range options.AccountIds {
		tempSession, err := createAssumedRoleSession(options, sess, config, accountId)
		if err != nil {
			regionErr = err
			if sharedFailure(err, true) {
				break
			}
			continue
		}
		regions, err := ec2.New(tempSession).DescribeRegions(&ec2.DescribeRegionsInput{})
		if err == nil {
			return regions, nil
		}
		regionErr = err
		if sharedFailure(err, false) {
			break
		}
	}
	return nil, errors.Wrap(regionErr, "could not get list of regions with any account")
}

// sharedFailure reports whether a failed call, after the SDK's own retries,
// would fail the same way for the next account: no answer from AWS (a
// timeout, a refused connection) or a 5xx. Throttling counts too on the STS
// call every account shares (sharedCall), but a member's EC2 throttle is that
// account's own quota, which EC2 reports as a 503.
func sharedFailure(err error, sharedCall bool) bool {
	var answered awserr.RequestFailure
	if !stderrors.As(err, &answered) {
		return true
	}
	if answered.StatusCode() == http.StatusTooManyRequests || request.IsErrorThrottle(answered) {
		return sharedCall
	}
	return answered.StatusCode() >= 500
}

func createAssumedRoleSession(options *ProviderOptions, sess *session.Session, config *aws.Config, accountId string) (*session.Session, error) {
	return createAssumedRoleSessionContext(context.Background(), options, sess, config, accountId)
}

func createAssumedRoleSessionContext(ctx context.Context, options *ProviderOptions, sess *session.Session, config *aws.Config, accountId string) (*session.Session, error) {
	stsClient := sts.New(sess)
	roleArn := fmt.Sprintf("arn:aws:iam::%s:role/%s", accountId, options.AssumeRoleName)

	roleInput := &sts.AssumeRoleInput{
		RoleArn: aws.String(roleArn),
	}

	if options.AssumeRoleSessionName != "" {
		roleInput.RoleSessionName = aws.String(options.AssumeRoleSessionName)
	} else {
		roleInput.RoleSessionName = aws.String("cloudlist-session")
	}

	if options.ExternalId != "" {
		roleInput.ExternalId = aws.String(options.ExternalId)
	}

	assumeRoleOutput, err := stsClient.AssumeRoleWithContext(ctx, roleInput)
	if err != nil {
		return nil, errors.Wrap(err, "failed to assume role for DescribeRegions")
	}

	assumedCredentials := assumeRoleOutput.Credentials
	tempSession, err := newSession(&aws.Config{
		Credentials: credentials.NewStaticCredentials(
			*assumedCredentials.AccessKeyId,
			*assumedCredentials.SecretAccessKey,
			*assumedCredentials.SessionToken,
		),
		Region: config.Region,
		// Unset outside tests, which point every call at one server.
		Endpoint:   config.Endpoint,
		MaxRetries: config.MaxRetries,
	})
	if err != nil {
		return nil, errors.Wrap(err, "could not create assumed role session for DescribeRegions")
	}
	return tempSession, nil
}

// discoverOrgAccounts assumes the org discovery role and lists all active
// accounts in the AWS Organization via organizations:ListAccounts.
func (p *Provider) discoverOrgAccounts(ctx context.Context, sess *session.Session, config *aws.Config) ([]string, error) {
	stsClient := sts.New(sess)

	roleInput := &sts.AssumeRoleInput{
		RoleArn:         aws.String(p.options.OrgDiscoveryRoleArn),
		RoleSessionName: aws.String("cloudlist-org-discovery"),
	}
	if p.options.ExternalId != "" {
		roleInput.ExternalId = aws.String(p.options.ExternalId)
	}

	assumeOut, err := stsClient.AssumeRoleWithContext(ctx, roleInput)
	if err != nil {
		return nil, errors.Wrap(err, "could not assume org discovery role")
	}

	// aws-sdk-go v1 only knows the account Status field, which AWS retired on
	// 9 September 2026; State replaces it and needs the v2 client.
	orgClient := organizations.New(organizations.Options{
		Region:     aws.StringValue(config.Region),
		HTTPClient: &http.Client{Timeout: requestTimeout, Transport: p.orgTransport},
		Credentials: awsv2.NewCredentialsCache(credentialsv2.NewStaticCredentialsProvider(
			*assumeOut.Credentials.AccessKeyId,
			*assumeOut.Credentials.SecretAccessKey,
			*assumeOut.Credentials.SessionToken,
		)),
	})
	var accounts []orgtypes.Account
	if len(p.options.OrganizationalUnitIds) > 0 {
		accounts, err = accountsUnder(ctx, orgClient, p.options.OrganizationalUnitIds)
		if err != nil {
			return nil, err
		}
	} else {
		pages := organizations.NewListAccountsPaginator(orgClient, &organizations.ListAccountsInput{})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, errors.Wrap(err, "could not list org accounts")
			}
			accounts = append(accounts, page.Accounts...)
		}
	}

	accountIDs, names := activeOrgAccounts(accounts)
	p.accountNamesMu.Lock()
	p.accountNames = names
	p.accountNamesMu.Unlock()
	return accountIDs, nil
}

// ouLister lists what sits directly under an organization root or OU.
type ouLister interface {
	organizations.ListAccountsForParentAPIClient
	organizations.ListOrganizationalUnitsForParentAPIClient
}

// accountsUnder lists the accounts under each root or OU, walking nested OUs.
// An account reached through two parents is listed once.
func accountsUnder(ctx context.Context, client ouLister, parents []string) ([]orgtypes.Account, error) {
	var accounts []orgtypes.Account
	seenAccount := make(map[string]struct{})
	seenParent := make(map[string]struct{})
	queue := append([]string(nil), parents...)
	for len(queue) > 0 {
		parent := queue[0]
		queue = queue[1:]
		if _, ok := seenParent[parent]; ok {
			continue
		}
		seenParent[parent] = struct{}{}

		accountPages := organizations.NewListAccountsForParentPaginator(client, &organizations.ListAccountsForParentInput{ParentId: awsv2.String(parent)})
		for accountPages.HasMorePages() {
			page, err := accountPages.NextPage(ctx)
			if err != nil {
				return nil, errors.Wrapf(err, "could not list accounts under %s", parent)
			}
			for _, acct := range page.Accounts {
				if acct.Id == nil {
					continue
				}
				if _, ok := seenAccount[*acct.Id]; ok {
					continue
				}
				seenAccount[*acct.Id] = struct{}{}
				accounts = append(accounts, acct)
			}
		}

		ouPages := organizations.NewListOrganizationalUnitsForParentPaginator(client, &organizations.ListOrganizationalUnitsForParentInput{ParentId: awsv2.String(parent)})
		for ouPages.HasMorePages() {
			page, err := ouPages.NextPage(ctx)
			if err != nil {
				return nil, errors.Wrapf(err, "could not list organizational units under %s", parent)
			}
			for _, ou := range page.OrganizationalUnits {
				if ou.Id != nil {
					queue = append(queue, *ou.Id)
				}
			}
		}
	}
	return accounts, nil
}

// activeOrgAccounts returns the IDs of the active accounts and the name of
// each.
func activeOrgAccounts(accounts []orgtypes.Account) ([]string, map[string]string) {
	var ids []string
	names := make(map[string]string)
	for _, acct := range accounts {
		if acct.Id == nil || acct.State != orgtypes.AccountStateActive {
			continue
		}
		ids = append(ids, *acct.Id)
		if acct.Name != nil {
			names[*acct.Id] = *acct.Name
		}
	}
	return ids, names
}

// VerifyMembers checks each member account through its member role, with the
// rule verifyContext uses: the account is readable when one selected service
// can be listed. It reports nothing for a connection without member accounts.
func (p *Provider) VerifyMembers(ctx context.Context) ([]schema.MemberAccess, error) {
	if p.options.AssumeRoleName == "" || len(p.options.AccountIds) == 0 {
		return nil, nil
	}
	p.accountNamesMu.Lock()
	names := p.accountNames
	p.accountNamesMu.Unlock()

	results := make([]schema.MemberAccess, len(p.options.AccountIds))
	var wg sync.WaitGroup
	sem := make(chan struct{}, memberVerifyConcurrency)
	for i, accountID := range p.options.AccountIds {
		results[i] = schema.MemberAccess{ID: accountID, Name: names[accountID]}
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return nil, ctx.Err()
		}
		wg.Add(1)
		go func(i int, accountID string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i].Err = p.verifyMember(ctx, accountID)
		}(i, accountID)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}

const memberVerifyConcurrency = 20

func (p *Provider) verifyMember(ctx context.Context, accountID string) error {
	memberSession, err := createAssumedRoleSessionContext(ctx, p.options, p.session, p.session.Config, accountID)
	if err != nil {
		return err
	}
	member := &Provider{options: p.options, session: memberSession}
	member.initServices(memberSession)
	return member.verifyContext(ctx)
}

func (p *Provider) initServices(sess *session.Session) {
	services := p.options.Services

	if services.Has("ec2") || services.Has("instance") {
		p.ec2Client = ec2.New(sess)
	}
	if services.Has("route53") {
		p.route53Client = route53.New(sess)
	}
	if services.Has("s3") {
		p.s3Client = s3.New(sess)
	}
	if services.Has("ecs") {
		p.ecsClient = ecs.New(sess)
	}
	if services.Has("eks") {
		p.eksClient = eks.New(sess)
	}
	if services.Has("lambda") {
		p.lambdaClient = lambda.New(sess)
	}
	if services.Has("apigateway") {
		p.apiGatewayV2 = apigatewayv2.New(sess)
		p.apiGateway = apigateway.New(sess)
	}
	if services.Has("alb") {
		p.albClient = elbv2.New(sess)
	}
	if services.Has("elb") {
		p.elbClient = elb.New(sess)
	}
	if services.Has("lightsail") {
		p.lightsailClient = lightsail.New(sess)
	}
	if services.Has("cloudfront") {
		p.cloudFrontClient = cloudfront.New(sess)
	}
	if services.Has("rds") {
		p.rdsClient = rds.New(sess)
	}
	if services.Has("elasticache") {
		p.elastiCacheClient = elasticache.New(sess)
	}
}

const providerName = "aws"
const apiAccessKey = "aws_access_key"
const apiSecretKey = "aws_secret_key"
const sessionToken = "aws_session_token"
const assumeRoleName = "assume_role_name"
const assumeRoleArn = "assume_role_arn"
const externalId = "external_id"
const assumeRoleSessionName = "assume_role_session_name"
const accountIds = "account_ids"
const excludeAccountIds = "exclude_account_ids"
const orgDiscoveryRoleArn = "org_discovery_role_arn"

// organizationalUnitIds limits organization discovery to the accounts under
// these OUs or roots, nested OUs included.
const organizationalUnitIds = "organizational_unit_ids"

// Name returns the name of the provider
func (p *Provider) Name() string {
	return providerName
}

// ID returns the name of the provider id
func (p *Provider) ID() string {
	return p.options.Id
}

// Services returns the provider services
func (p *Provider) Services() []string {
	return p.options.Services.Keys()
}

type result struct {
	resources *schema.Resources
	err       error
}

type getResourcesFunc func(context.Context) (*schema.Resources, error)

func worker(ctx context.Context, fn getResourcesFunc, ch chan<- result) {
	defer func() {
		if r := recover(); r != nil {
			ch <- result{resources: nil, err: fmt.Errorf("panic in provider worker: %v", r)}
		}
	}()
	resources, err := fn(ctx)
	ch <- result{resources, err}
}

func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()

	var workersWaitGroup sync.WaitGroup
	results := make(chan result)

	assignWorker := func(fn getResourcesFunc) {
		workersWaitGroup.Add(1)
		go func() {
			defer workersWaitGroup.Done()
			worker(ctx, fn, results)
		}()
	}

	if p.ec2Client != nil {
		ec2provider := &instanceProvider{ec2Client: p.ec2Client, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(ec2provider.GetResource)
	}
	if p.route53Client != nil {
		route53Provider := &route53Provider{route53: p.route53Client, options: *p.options, session: p.session}
		assignWorker(route53Provider.GetResource)
	}
	if p.s3Client != nil {
		s3Provider := &s3Provider{s3: p.s3Client, options: *p.options, session: p.session}
		assignWorker(s3Provider.GetResource)
	}
	if p.ecsClient != nil {
		ecsProvider := &ecsProvider{ecsClient: p.ecsClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(ecsProvider.GetResource)
	}
	if p.eksClient != nil {
		eksProvider := &eksProvider{eksClient: p.eksClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(eksProvider.GetResource)
	}
	if (p.apiGateway != nil || p.apiGatewayV2 != nil) && p.lambdaClient != nil {
		lambdaAndApiGatewayProvider := &lambdaAndapiGatewayProvider{apiGateway: p.apiGateway, apiGatewayV2: p.apiGatewayV2, lambdaClient: p.lambdaClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(lambdaAndApiGatewayProvider.GetResource)
	}
	if p.albClient != nil {
		albProvider := &elbV2Provider{albClient: p.albClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(albProvider.GetResource)
	}
	if p.elbClient != nil {
		elbProvider := &elbProvider{elbClient: p.elbClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(elbProvider.GetResource)
	}
	if p.lightsailClient != nil {
		lsRegions, err := p.lightsailClient.GetRegions(&lightsail.GetRegionsInput{})
		if err == nil {
			lightsailProvider := &lightsailProvider{lsClient: p.lightsailClient, options: *p.options, session: p.session, regions: lsRegions.Regions}
			assignWorker(lightsailProvider.GetResource)
		}
	}
	if p.cloudFrontClient != nil {
		cloudfrontProvider := &cloudfrontProvider{cloudFrontClient: p.cloudFrontClient, options: *p.options, session: p.session}
		assignWorker(cloudfrontProvider.GetResource)
	}
	if p.rdsClient != nil {
		rdsProvider := &rdsProvider{rdsClient: p.rdsClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(rdsProvider.GetResource)
	}
	if p.elastiCacheClient != nil {
		elastiCacheProvider := &elastiCacheProvider{elastiCacheClient: p.elastiCacheClient, options: *p.options, session: p.session, regions: p.regions}
		assignWorker(elastiCacheProvider.GetResource)
	}

	go func() {
		workersWaitGroup.Wait()
		close(results)
	}()

	var errs []error
	successfulWorkers := 0
	for result := range results {
		if result.err != nil {
			gologger.Warning().Msgf("provider worker error: %v", result.err)
			errs = append(errs, result.err)
			continue
		}
		successfulWorkers++
		finalResources.Merge(result.resources)
	}
	if len(errs) > 0 && successfulWorkers == 0 {
		return finalResources, fmt.Errorf("all provider workers failed: %v", errs)
	}
	return finalResources, nil
}

// Verify checks if the provider is valid using simple API calls
func (p *Provider) Verify(ctx context.Context) error {
	// Verify org discovery role can assume and list accounts
	if p.options.OrgDiscoveryRoleArn != "" {
		if _, err := p.discoverOrgAccounts(ctx, p.session, p.session.Config); err != nil {
			return errors.Wrap(err, "org discovery verification failed")
		}
	}

	err := p.verify()
	if err == nil {
		return nil
	}

	if p.options.AssumeRoleName != "" && len(p.options.AccountIds) > 0 {
		var mu sync.Mutex
		var failedAccounts []string
		var wg sync.WaitGroup
		sem := make(chan struct{}, 200)

		for _, accountId := range p.options.AccountIds {
			wg.Add(1)
			sem <- struct{}{}
			go func(id string) {
				defer wg.Done()
				defer func() { <-sem }()
				tempSession, err := createAssumedRoleSession(p.options, p.session, p.session.Config, id)
				if err != nil {
					mu.Lock()
					failedAccounts = append(failedAccounts, id)
					mu.Unlock()
					return
				}
				tempProvider := &Provider{options: p.options, session: tempSession}
				tempProvider.initServices(tempSession)
				if err := tempProvider.verify(); err != nil {
					mu.Lock()
					failedAccounts = append(failedAccounts, id)
					mu.Unlock()
				}
			}(accountId)
		}
		wg.Wait()

		if len(failedAccounts) > 0 {
			msg := fmt.Sprintf("failed to assume role %s in accounts: %s", p.options.AssumeRoleName, strings.Join(failedAccounts, ", "))
			if p.options.OrgDiscoveryRoleArn != "" {
				msg += ". Add these to exclude_account_ids if they should not be part of discovery"
			}
			return errors.New(msg)
		}
		return nil
	}
	return err
}

func (p *Provider) verify() error {
	return p.verifyContext(context.Background())
}

// verifyContext succeeds when one read of an enabled service works. It
// returns the last read's error otherwise, so the caller can say why.
func (p *Provider) verifyContext(ctx context.Context) error {
	probes := []func() error{}
	add := func(enabled bool, probe func() error) {
		if enabled {
			probes = append(probes, probe)
		}
	}
	add(p.ec2Client != nil, func() error {
		_, err := p.ec2Client.DescribeRegionsWithContext(ctx, &ec2.DescribeRegionsInput{})
		return err
	})
	add(p.route53Client != nil, func() error {
		_, err := p.route53Client.ListHostedZonesWithContext(ctx, &route53.ListHostedZonesInput{MaxItems: aws.String("1")})
		return err
	})
	add(p.s3Client != nil, func() error {
		_, err := p.s3Client.ListBucketsWithContext(ctx, &s3.ListBucketsInput{})
		return err
	})
	add(p.lambdaClient != nil, func() error {
		_, err := p.lambdaClient.ListFunctionsWithContext(ctx, &lambda.ListFunctionsInput{MaxItems: aws.Int64(1)})
		return err
	})
	add(p.apiGateway != nil, func() error {
		_, err := p.apiGateway.GetRestApisWithContext(ctx, &apigateway.GetRestApisInput{Limit: aws.Int64(1)})
		return err
	})
	add(p.apiGatewayV2 != nil, func() error {
		_, err := p.apiGatewayV2.GetApisWithContext(ctx, &apigatewayv2.GetApisInput{MaxResults: aws.String("1")})
		return err
	})
	add(p.albClient != nil, func() error {
		_, err := p.albClient.DescribeLoadBalancersWithContext(ctx, &elbv2.DescribeLoadBalancersInput{PageSize: aws.Int64(1)})
		return err
	})
	add(p.elbClient != nil, func() error {
		_, err := p.elbClient.DescribeLoadBalancersWithContext(ctx, &elb.DescribeLoadBalancersInput{PageSize: aws.Int64(1)})
		return err
	})
	add(p.lightsailClient != nil, func() error {
		_, err := p.lightsailClient.GetRegionsWithContext(ctx, &lightsail.GetRegionsInput{})
		return err
	})
	add(p.cloudFrontClient != nil, func() error {
		_, err := p.cloudFrontClient.ListDistributionsWithContext(ctx, &cloudfront.ListDistributionsInput{MaxItems: aws.Int64(1)})
		return err
	})
	add(p.ecsClient != nil, func() error {
		_, err := p.ecsClient.ListClustersWithContext(ctx, &ecs.ListClustersInput{MaxResults: aws.Int64(1)})
		return err
	})
	add(p.eksClient != nil, func() error {
		_, err := p.eksClient.ListClustersWithContext(ctx, &eks.ListClustersInput{MaxResults: aws.Int64(1)})
		return err
	})
	add(p.rdsClient != nil, func() error {
		_, err := p.rdsClient.DescribeDBInstancesWithContext(ctx, &rds.DescribeDBInstancesInput{MaxRecords: aws.Int64(20)})
		return err
	})
	add(p.elastiCacheClient != nil, func() error {
		_, err := p.elastiCacheClient.DescribeCacheClustersWithContext(ctx, &elasticache.DescribeCacheClustersInput{MaxRecords: aws.Int64(20)})
		return err
	})

	// The first enabled service decides the reason shown; later ones only
	// rescue a role that can read some services but not that one.
	var firstErr error
	for _, probe := range probes {
		err := probe()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return errors.Wrap(firstErr, "failed to verify AWS credentials")
	}
	return errors.New("failed to verify AWS credentials: no accessible services found")
}

type ARNComponents struct {
	Partition    string   // e.g., "aws"
	Service      string   // e.g., "s3", "ec2", "iam"
	Region       string   // e.g., "us-east-1"
	AccountID    string   // e.g., "123456789012"
	Resource     string   // e.g., "bucket/my-bucket" or "instance/i-1234567890abcdef0"
	ResourcePath []string // Resource split by "/" for hierarchical resources
}

// parseARN parses an AWS ARN and returns its components
func parseARN(arn string) *ARNComponents {
	if arn == "" {
		return nil
	}

	parts := strings.Split(arn, ":")
	if len(parts) < 6 {
		return nil
	}

	components := &ARNComponents{
		Partition: parts[1],
		Service:   parts[2],
		Region:    parts[3],
		AccountID: parts[4],
		Resource:  strings.Join(parts[5:], ":"),
	}

	// Split resource by "/" for hierarchical resources
	components.ResourcePath = strings.Split(components.Resource, "/")

	return components
}

// GetResourceName returns the last component of the resource path
// For example: "cluster/my-cluster" returns "my-cluster"
func (a *ARNComponents) GetResourceName() string {
	if len(a.ResourcePath) > 0 {
		return a.ResourcePath[len(a.ResourcePath)-1]
	}
	return ""
}
