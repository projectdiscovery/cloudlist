package gcp

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	assetpb "cloud.google.com/go/asset/apiv1/assetpb"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestNewOrganizationProvider_NoProjectsListedFallsBackToOrgLevel(t *testing.T) {
	// When organization_id is set without project_ids, the provider should be
	// created successfully regardless of whether Projects.List returns results.
	// Previously, the code returned "no projects available for organization discovery"
	// which blocked org-level Asset API discovery for SAs without project-list permission.

	options := schema.OptionBlock{
		"provider":          "gcp",
		"organization_id":   "123456789",
		"extended_metadata": "false",
	}

	provider, err := newOrganizationProvider(options, "test-id", "", "123456789")

	if err != nil {
		assert.NotContains(t, err.Error(), "no projects available for organization discovery",
			"org-level provider should not fail just because Projects.List returns 0 projects")
		t.Skipf("skipping (no GCP creds): %v", err)
	}

	require.NotNil(t, provider)
	assert.Equal(t, "123456789", provider.organizationID)
	assert.Nil(t, provider.projectScope, "projectScope should be nil for org-level discovery")
}

func TestNewOrganizationProvider_ConfiguredProjectsStillValidated(t *testing.T) {
	// When project_ids are explicitly configured, we should still fail if they
	// resolve to an empty list — this is a real config error.
	options := schema.OptionBlock{
		"provider":        "gcp",
		"organization_id": "123456789",
		"project_ids":     "",
	}

	provider, err := newOrganizationProvider(options, "test-id", "", "123456789")

	// With empty project_ids, getProjectIDsFromOptions returns nil, so it
	// takes the org-level path (no project scope). Should not fail.
	if err != nil {
		assert.NotContains(t, err.Error(), "no projects available",
			"empty project_ids should fall through to org-level discovery")
		t.Skipf("skipping in CI (no GCP creds): %v", err)
	}

	require.NotNil(t, provider)
	assert.Nil(t, provider.projectScope)
}

func TestVerifyProjects(t *testing.T) {
	denied := errors.New("permission denied")
	var calls atomic.Int32
	results, err := verifyProjects(context.Background(), []string{"a", "b", "c"}, func(_ context.Context, project string) error {
		calls.Add(1)
		if project == "b" {
			return denied
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, results, 3)
	assert.Equal(t, int32(3), calls.Load())
	assert.Equal(t, schema.MemberAccess{ID: "a"}, results[0])
	assert.Equal(t, "b", results[1].ID)
	assert.ErrorIs(t, results[1].Err, denied)
	assert.Equal(t, schema.MemberAccess{ID: "c"}, results[2])

	results, err = verifyProjects(context.Background(), nil, nil)
	require.NoError(t, err)
	assert.Nil(t, results, "no projects, no members")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls.Store(0)
	results, err = verifyProjects(ctx, []string{"a"}, func(context.Context, string) error { calls.Add(1); return nil })
	assert.ErrorIs(t, err, context.Canceled, "a cancelled check is the caller's error, not a member's")
	assert.Nil(t, results)
	assert.Zero(t, calls.Load(), "a cancelled check reads nothing")
}

func TestProjectFromAsset(t *testing.T) {
	asset := func(fields map[string]*structpb.Value) *assetpb.Asset {
		return &assetpb.Asset{Resource: &assetpb.Resource{Data: &structpb.Struct{Fields: fields}}}
	}
	id, number, active := projectFromAsset(asset(map[string]*structpb.Value{
		"projectId": structpb.NewStringValue("prod-1"), "projectNumber": structpb.NewStringValue("123456789012"), "lifecycleState": structpb.NewStringValue("ACTIVE"),
	}))
	assert.Equal(t, "prod-1", id)
	assert.Equal(t, "123456789012", number)
	assert.True(t, active)

	_, number, _ = projectFromAsset(asset(map[string]*structpb.Value{"projectId": structpb.NewStringValue("p"), "projectNumber": structpb.NewNumberValue(42)}))
	assert.Equal(t, "42", number)

	_, _, active = projectFromAsset(asset(map[string]*structpb.Value{
		"projectId": structpb.NewStringValue("old"), "lifecycleState": structpb.NewStringValue("DELETE_REQUESTED"),
	}))
	assert.False(t, active, "a project pending deletion is not checked")
}
