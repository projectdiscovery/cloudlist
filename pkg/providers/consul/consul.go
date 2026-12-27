package consul

import (
	"context"
	"net/url"
	"strings"

	"github.com/hashicorp/consul/api"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

var Services = []string{"consul"}

// Provider is a data provider for consul resources
type Provider struct {
	id       string
	client   *api.Client
	services schema.ServiceMap
}

// New creates a new provider client for consul resources API
func New(options schema.OptionBlock) (*Provider, error) {
	consulURL, ok := options.GetMetadata(consulURL)
	if !ok {
		return nil, &schema.ErrNoSuchKey{Name: consulURL}
	}

	scheme, host, pathPrefix, err := parseAddress(consulURL)
	if err != nil {
		return nil, err
	}
	config := api.DefaultConfig()
	// Set the scheme explicitly so it wins over CONSUL_HTTP_SSL, and keep a
	// reverse-proxy path prefix the way the consul client expects it.
	config.Scheme = scheme
	config.Address = host
	config.PathPrefix = pathPrefix
	if scheme == "https" {
		consulCA, ok := options.GetMetadata(consulCAFile)
		if !ok {
			return nil, &schema.ErrNoSuchKey{Name: consulCAFile}
		}
		consulCert, ok := options.GetMetadata(consulCertFile)
		if !ok {
			return nil, &schema.ErrNoSuchKey{Name: consulCertFile}
		}
		consulKey, ok := options.GetMetadata(consulKeyFile)
		if !ok {
			return nil, &schema.ErrNoSuchKey{Name: consulKeyFile}
		}

		// Let the consul client build the transport from its TLS settings so
		// verification follows the client defaults: certificates and host names
		// are verified unless CONSUL_HTTP_SSL_VERIFY=false, and
		// CONSUL_TLS_SERVER_NAME still overrides the server name.
		config.TLSConfig.CAFile = consulCA
		config.TLSConfig.CertFile = consulCert
		config.TLSConfig.KeyFile = consulKey
		if config.TLSConfig.Address == "" {
			config.TLSConfig.Address = host
		}
	}
	if consulHTTPToken, ok := options.GetMetadata(consulHTTPToken); ok && consulHTTPToken != "" {
		config.Token = consulHTTPToken
	}
	if consulHTTPAuth, ok := options.GetMetadata(consulHTTPAuth); ok && consulHTTPAuth != "" {
		var username, password string
		if strings.Contains(consulHTTPAuth, ":") {
			split := strings.SplitN(consulHTTPAuth, ":", 2)
			username = split[0]
			password = split[1]
		} else {
			username = consulHTTPAuth
		}

		config.HttpAuth = &api.HttpBasicAuth{
			Username: username,
			Password: password,
		}
	}
	conn, err := api.NewClient(config)
	if err != nil {
		return nil, errors.Wrap(err, "could not create consul api client")
	}
	id, _ := options.GetMetadata("id")

	services := make(schema.ServiceMap)
	for _, s := range Services {
		services[s] = struct{}{}
	}
	return &Provider{id: id, client: conn, services: services}, nil
}

// parseAddress splits consul_url into the scheme, host[:port] and optional
// path prefix the consul client is configured with. A value without a scheme
// ("consul.internal:8500") is treated as http.
func parseAddress(raw string) (scheme, host, pathPrefix string, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", "", errors.Wrap(err, "could not parse consul URL")
	}
	scheme = strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", "", errors.Errorf("unsupported consul URL scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", "", "", errors.New("consul URL has no host")
	}
	// The consul client escapes the prefix when it builds each request, so keep
	// the decoded path here to avoid encoding it twice.
	if p := strings.TrimRight(parsed.Path, "/"); p != "" {
		pathPrefix = p
	}
	return scheme, parsed.Host, pathPrefix, nil
}

const providerName = "consul"

// Name returns the name of the provider
func (p *Provider) Name() string {
	return providerName
}

// ID returns the name of the provider id
func (p *Provider) ID() string {
	return p.id
}

// Services returns the provider services
func (p *Provider) Services() []string {
	return p.services.Keys()
}

const (
	consulURL       = "consul_url"
	consulHTTPToken = "consul_http_token"
	consulHTTPAuth  = "consul_http_auth"
	consulCAFile    = "consul_ca_file"
	consulCertFile  = "consul_cert_file"
	consulKeyFile   = "consul_key_file"
)

// Resources returns the provider for an resource deployment source.
func (p *Provider) Resources(ctx context.Context) (*schema.Resources, error) {
	finalResources := schema.NewResources()
	provider := &resourceProvider{client: p.client, id: p.id}
	resources, err := provider.GetResource(ctx)
	if err != nil {
		return nil, err
	}
	finalResources.Merge(resources)
	return finalResources, nil
}
