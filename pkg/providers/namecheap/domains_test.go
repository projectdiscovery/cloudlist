package namecheap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/namecheap/go-namecheap-sdk/v2/namecheap"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestProvider(t *testing.T, body string) *domainProvider {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	client := namecheap.NewClient(&namecheap.ClientOptions{UserName: "u", ApiUser: "u", ApiKey: "k", ClientIp: "127.0.0.1"})
	client.BaseURL = server.URL
	return &domainProvider{id: "test", client: client}
}

func names(p *domainProvider, t *testing.T) []string {
	t.Helper()
	resources, err := p.GetResource(context.Background())
	require.NoError(t, err)
	var out []string
	for _, r := range resources.Items {
		out = append(out, r.DNSName)
	}
	return out
}

// A response without a Paging element used to panic on a nil dereference.
func TestDomainsWithoutPaging(t *testing.T) {
	p := newTestProvider(t, `<ApiResponse Status="OK"><CommandResponse><DomainGetListResult><Domain Name="example.com"/></DomainGetListResult></CommandResponse></ApiResponse>`)
	assert.Equal(t, []string{"example.com"}, names(p, t))
}

// A Domain element with no Name attribute used to panic on a nil dereference.
func TestDomainWithoutName(t *testing.T) {
	p := newTestProvider(t, `<ApiResponse Status="OK"><CommandResponse><DomainGetListResult><Domain ID="1"/><Domain Name="example.org"/></DomainGetListResult><Paging><TotalItems>2</TotalItems><CurrentPage>1</CurrentPage><PageSize>100</PageSize></Paging></CommandResponse></ApiResponse>`)
	assert.Equal(t, []string{"example.org"}, names(p, t))
}

func TestResourcesReportsARefusedKey(t *testing.T) {
	p := newTestProvider(t, `<ApiResponse Status="ERROR"><Errors><Error Number="1011102">API Key is invalid or API access has not been enabled</Error></Errors></ApiResponse>`)
	provider := &Provider{client: p.client, services: schema.ServiceMap{"domain": {}}}

	_, err := provider.Resources(context.Background())
	require.ErrorContains(t, err, "API Key is invalid")
}
