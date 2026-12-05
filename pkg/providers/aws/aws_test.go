package aws

import (
	"context"
	"testing"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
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
}

func (f fakeOUs) ListAccountsForParent(_ context.Context, in *organizations.ListAccountsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsForParentOutput, error) {
	out := &organizations.ListAccountsForParentOutput{}
	for _, id := range f.accounts[*in.ParentId] {
		out.Accounts = append(out.Accounts, orgtypes.Account{Id: awsv2.String(id), State: orgtypes.AccountStateActive})
	}
	return out, nil
}

func (f fakeOUs) ListOrganizationalUnitsForParent(_ context.Context, in *organizations.ListOrganizationalUnitsForParentInput, _ ...func(*organizations.Options)) (*organizations.ListOrganizationalUnitsForParentOutput, error) {
	out := &organizations.ListOrganizationalUnitsForParentOutput{}
	for _, id := range f.ous[*in.ParentId] {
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
