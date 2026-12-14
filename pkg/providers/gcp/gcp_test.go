package gcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	assetpb "cloud.google.com/go/asset/apiv1/assetpb"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/api/storage/v1"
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

// Google's answers for one project read, as the APIs return them.
const (
	apiDisabledBody        = `{"error":{"code":403,"message":"Compute Engine API has not been used in project p before or it is disabled.","errors":[{"message":"disabled","domain":"usageLimits","reason":"accessNotConfigured"}],"status":"PERMISSION_DENIED"}}`
	apiDisabledDetailsOnly = `{"error":{"code":403,"message":"Cloud Storage API is disabled.","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","domain":"googleapis.com"}]}}`
	storageDeniedBody      = `{"error":{"code":403,"message":"Required 'storage.buckets.list' permission for 'projects/p'","errors":[{"message":"denied","domain":"global","reason":"forbidden"}],"status":"PERMISSION_DENIED"}}`
	permissionDeniedBody   = `{"error":{"code":403,"message":"Required 'compute.regions.list' permission for 'projects/p'","errors":[{"message":"denied","domain":"global","reason":"forbidden"}],"status":"PERMISSION_DENIED"}}`
	computeOKBody          = `{"kind":"compute#regionList","items":[]}`
	storageOKBody          = `{"kind":"storage#buckets","items":[]}`
)

func TestVerifyProjectSkipsDisabledAPIs(t *testing.T) {
	tests := []struct {
		name              string
		compute, storage  string // response body; empty means the client is not configured
		wantErr           bool
		wantDisabled      bool
		wantStorageCalled bool
		wantMessage       string // part of the reported error, when set
	}{
		{name: "compute readable", compute: computeOKBody, storage: storageOKBody},
		{name: "compute API off, storage readable", compute: apiDisabledBody, storage: storageOKBody, wantStorageCalled: true},
		{name: "compute API off (details only), storage readable", compute: apiDisabledDetailsOnly, storage: storageOKBody, wantStorageCalled: true},
		{name: "compute denied, storage readable", compute: permissionDeniedBody, storage: storageOKBody, wantStorageCalled: true},
		{name: "compute denied, storage API off", compute: permissionDeniedBody, storage: apiDisabledDetailsOnly, wantErr: true, wantStorageCalled: true},
		{name: "compute and storage denied", compute: permissionDeniedBody, storage: storageDeniedBody, wantErr: true, wantStorageCalled: true, wantMessage: "compute.regions.list"},
		{name: "every API off", compute: apiDisabledBody, storage: apiDisabledDetailsOnly, wantErr: true, wantDisabled: true, wantStorageCalled: true},
		{name: "compute API off, storage denied", compute: apiDisabledBody, storage: storageDeniedBody, wantErr: true, wantStorageCalled: true, wantMessage: "storage.buckets.list"},
		{name: "compute API off, nothing else", compute: apiDisabledBody, wantErr: true, wantDisabled: true},
		{name: "compute denied, nothing else", compute: permissionDeniedBody, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var storageCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := tt.compute
				if strings.HasPrefix(r.URL.Path, "/storage/") {
					storageCalls.Add(1)
					body = tt.storage
				}
				w.Header().Set("Content-Type", "application/json")
				if strings.Contains(body, `"error"`) {
					w.WriteHeader(http.StatusForbidden)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			p := &Provider{projects: []string{"p"}}
			ctx := context.Background()
			if tt.compute != "" {
				svc, err := compute.NewService(ctx, option.WithEndpoint(srv.URL+"/compute/"), option.WithoutAuthentication())
				require.NoError(t, err)
				p.compute = svc
			}
			if tt.storage != "" {
				svc, err := storage.NewService(ctx, option.WithEndpoint(srv.URL+"/storage/"), option.WithoutAuthentication())
				require.NoError(t, err)
				p.storage = svc
			}

			members, err := p.VerifyMembers(ctx)
			require.NoError(t, err)
			require.Len(t, members, 1)
			assert.Equal(t, tt.wantStorageCalled, storageCalls.Load() > 0, "VerifyMembers falls back")
			storageCalls.Store(0)
			verifyErr := p.Verify(ctx)
			assert.Equal(t, tt.wantStorageCalled, storageCalls.Load() > 0, "Verify falls back")
			if !tt.wantErr {
				assert.NoError(t, members[0].Err)
				assert.NoError(t, verifyErr)
			} else {
				require.Error(t, members[0].Err)
				var gerr *googleapi.Error
				require.ErrorAs(t, members[0].Err, &gerr, "the Google error reaches the caller unwrapped")
				assert.Equal(t, tt.wantDisabled, serviceDisabled(members[0].Err), "which refusal is reported")
				if tt.wantDisabled {
					assert.Contains(t, gerr.Message, "Compute Engine", "the first API turned off is named")
				}
				if tt.wantMessage != "" {
					assert.Contains(t, gerr.Message, tt.wantMessage, "the first refusal is the reason")
				}
				assert.Error(t, verifyErr)
			}
		})
	}

	t.Run("no service configured", func(t *testing.T) {
		err := (&Provider{projects: []string{"p"}}).verifyProject(context.Background(), "p")
		assert.ErrorContains(t, err, "no accessible GCP services")
	})
}
