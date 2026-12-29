package consul

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/stretchr/testify/require"
)

type catalogEntry struct {
	Node           string
	Address        string
	ServiceName    string
	ServiceAddress string
	ServicePort    int
	ServiceTags    []string
}

// isolateConsulEnv clears every variable the consul client reads so a
// developer's environment cannot change the result of a test.
func isolateConsulEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"CONSUL_HTTP_ADDR", "CONSUL_HTTP_TOKEN", "CONSUL_HTTP_TOKEN_FILE",
		"CONSUL_HTTP_AUTH", "CONSUL_HTTP_SSL", "CONSUL_HTTP_SSL_VERIFY",
		"CONSUL_CACERT", "CONSUL_CAPATH", "CONSUL_CLIENT_CERT", "CONSUL_CLIENT_KEY",
		"CONSUL_TLS_SERVER_NAME", "CONSUL_NAMESPACE", "CONSUL_PARTITION",
	} {
		t.Setenv(name, "")
	}
}

// writeSelfSignedCert creates a throwaway certificate for 127.0.0.1, writes it
// and its key to disk, and returns the paths and the pair for a TLS server.
func writeSelfSignedCert(t *testing.T) (certFile, keyFile string, pair tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "consul.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	pair, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return certFile, keyFile, pair
}

// catalogServer is a fake consul that records the request paths it received.
type catalogServer struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string
}

func (c *catalogServer) requested() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.paths)
}

// newCatalogServer serves the catalog endpoints the provider reads under the
// given path prefix, like a reverse proxy would. Like Consul, it returns only
// the instances that carry every requested tag.
func newCatalogServer(t *testing.T, tlsPair *tls.Certificate, prefix string) *catalogServer {
	t.Helper()
	nodes := []map[string]string{
		{"Node": "node-1", "Address": "10.0.0.1"},
		{"Node": "node-2", "Address": "10.0.0.2"},
	}
	instances := []catalogEntry{
		{Node: "node-1", Address: "10.0.0.1", ServiceName: "web", ServicePort: 80, ServiceTags: []string{"blue"}},
		{Node: "node-2", Address: "10.0.0.2", ServiceName: "web", ServiceAddress: "10.0.1.2", ServicePort: 8080, ServiceTags: []string{"green"}},
		{Node: "node-1", Address: "10.0.0.1", ServiceName: "web", ServicePort: 0, ServiceTags: []string{"blue"}},
	}

	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		require.NoError(t, json.NewEncoder(w).Encode(v))
	}
	mux.HandleFunc("/v1/catalog/datacenters", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []string{"dc1"})
	})
	mux.HandleFunc("/v1/catalog/nodes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, nodes)
	})
	mux.HandleFunc("/v1/catalog/services", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string][]string{"web": {"blue", "green"}})
	})
	mux.HandleFunc("/v1/catalog/service/web", func(w http.ResponseWriter, r *http.Request) {
		tags := r.URL.Query()["tag"]
		matched := []catalogEntry{}
		for _, instance := range instances {
			if !slices.ContainsFunc(tags, func(tag string) bool { return !slices.Contains(instance.ServiceTags, tag) }) {
				matched = append(matched, instance)
			}
		}
		writeJSON(w, matched)
	})

	server := &catalogServer{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.mu.Lock()
		server.paths = append(server.paths, r.URL.Path)
		server.mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
		mux.ServeHTTP(w, r)
	})
	server.Server = httptest.NewUnstartedServer(handler)
	if tlsPair != nil {
		server.TLS = &tls.Config{Certificates: []tls.Certificate{*tlsPair}}
		server.StartTLS()
	} else {
		server.Start()
	}
	t.Cleanup(server.Close)
	return server
}

func requireEveryInstance(t *testing.T, provider *Provider) {
	t.Helper()
	resources, err := provider.Resources(context.Background())
	require.NoError(t, err)

	var got []string
	for _, resource := range resources.Items {
		// A service registered without a port has no endpoint to report: its
		// address alone collapses into the node row rather than appearing as
		// "address:0".
		require.NotContains(t, resource.PublicIPv4+resource.PrivateIpv4, ":0")
		got = append(got, resource.Service+" "+resource.PublicIPv4+resource.PrivateIpv4)
	}
	sort.Strings(got)
	require.Equal(t, []string{
		"consul_node 10.0.0.1",
		"consul_node 10.0.0.2",
		"web 10.0.0.1:80",
		"web 10.0.1.2:8080",
	}, got)
}

func TestResourcesUsesConfiguredURLAndListsEveryInstance(t *testing.T) {
	isolateConsulEnv(t)
	server := newCatalogServer(t, nil, "")

	provider, err := New(schema.OptionBlock{"consul_url": server.URL + "/", "id": "staging"})
	require.NoError(t, err)

	requireEveryInstance(t, provider)
}

func TestNewHonoursConsulURL(t *testing.T) {
	tests := []struct {
		name   string
		tls    bool
		prefix string
		url    func(server *catalogServer) string
		env    map[string]string
	}{
		{
			name: "http url",
			url:  func(s *catalogServer) string { return s.URL },
		},
		{
			name: "scheme-less host and port",
			url:  func(s *catalogServer) string { return strings.TrimPrefix(s.URL, "http://") },
		},
		{
			name:   "path prefix behind a reverse proxy",
			prefix: "/consul",
			url:    func(s *catalogServer) string { return s.URL + "/consul" },
		},
		{
			name:   "path prefix with trailing slash",
			prefix: "/team/consul",
			url:    func(s *catalogServer) string { return s.URL + "/team/consul/" },
		},
		{
			name:   "escaped characters in the path prefix are encoded once",
			prefix: "/team one/consul",
			url:    func(s *catalogServer) string { return s.URL + "/team%20one/consul" },
		},
		{
			name: "scheme-less 127.0.0.1 with port",
			url: func(s *catalogServer) string {
				host := strings.TrimPrefix(s.URL, "http://")
				require.True(t, strings.HasPrefix(host, "127.0.0.1:"), host)
				return host
			},
		},
		{
			name: "http scheme wins over CONSUL_HTTP_SSL",
			url:  func(s *catalogServer) string { return s.URL },
			env:  map[string]string{"CONSUL_HTTP_SSL": "true"},
		},
		{
			name: "address variable does not override consul_url",
			url:  func(s *catalogServer) string { return s.URL },
			env:  map[string]string{"CONSUL_HTTP_ADDR": "127.0.0.1:1"},
		},
		{
			name: "https url",
			tls:  true,
			url:  func(s *catalogServer) string { return s.URL },
		},
		{
			name:   "https url with path prefix",
			tls:    true,
			prefix: "/consul",
			url:    func(s *catalogServer) string { return s.URL + "/consul" },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateConsulEnv(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			var pair *tls.Certificate
			options := schema.OptionBlock{}
			if tc.tls {
				certFile, keyFile, serverPair := writeSelfSignedCert(t)
				pair = &serverPair
				options["consul_ca_file"] = certFile
				options["consul_cert_file"] = certFile
				options["consul_key_file"] = keyFile
			}
			server := newCatalogServer(t, pair, tc.prefix)
			options["consul_url"] = tc.url(server)

			provider, err := New(options)
			require.NoError(t, err)
			requireEveryInstance(t, provider)

			paths := server.requested()
			require.NotEmpty(t, paths)
			for _, path := range paths {
				require.True(t, strings.HasPrefix(path, tc.prefix+"/v1/"), "unexpected path %q", path)
			}
		})
	}
}

func TestParseAddress(t *testing.T) {
	tests := []struct {
		raw                      string
		scheme, host, pathPrefix string
	}{
		{"http://consul.internal:8500", "http", "consul.internal:8500", ""},
		{"https://consul.internal:8501/", "https", "consul.internal:8501", ""},
		{"HTTPS://consul.internal", "https", "consul.internal", ""},
		{"https://gateway.example.com/consul/", "https", "gateway.example.com", "/consul"},
		{"consul.internal:8500", "http", "consul.internal:8500", ""},
		{"10.0.0.5:8500", "http", "10.0.0.5:8500", ""},
		{"localhost", "http", "localhost", ""},
		{"[::1]:8500", "http", "[::1]:8500", ""},
		{" gateway.example.com/consul ", "http", "gateway.example.com", "/consul"},
		{"http://gateway.example.com/team%20one/consul", "http", "gateway.example.com", "/team one/consul"},
		{"https://127.0.0.1:18500", "https", "127.0.0.1:18500", ""},
		{"127.0.0.1:18500", "http", "127.0.0.1:18500", ""},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			scheme, host, pathPrefix, err := parseAddress(tc.raw)
			require.NoError(t, err)
			require.Equal(t, tc.scheme, scheme)
			require.Equal(t, tc.host, host)
			require.Equal(t, tc.pathPrefix, pathPrefix)
		})
	}

	for _, raw := range []string{"", "http://", "ftp://consul.internal", "unix:///var/run/consul.sock"} {
		_, _, _, err := parseAddress(raw)
		require.Error(t, err, raw)
	}
}

// TestHTTPSVerifiesServerCertificate checks that the https transport verifies
// the server certificate against consul_ca_file and the consul client
// defaults, and that CONSUL_HTTP_SSL_VERIFY=false is the only way to turn
// verification off.
func TestHTTPSVerifiesServerCertificate(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		trustedCA bool
		reachable bool
	}{
		{name: "trusted CA is accepted", trustedCA: true, reachable: true},
		{name: "untrusted server certificate is rejected"},
		{
			name:      "untrusted server certificate with verification disabled",
			env:       map[string]string{"CONSUL_HTTP_SSL_VERIFY": "false"},
			reachable: true,
		},
		{
			name: "verification stays on when CONSUL_HTTP_SSL_VERIFY is true",
			env:  map[string]string{"CONSUL_HTTP_SSL_VERIFY": "true"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateConsulEnv(t)
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			certFile, keyFile, pair := writeSelfSignedCert(t)
			caFile := certFile
			if !tc.trustedCA {
				// a different self-signed certificate: the server's is not trusted
				caFile, _, _ = writeSelfSignedCert(t)
			}
			server := newCatalogServer(t, &pair, "")

			provider, err := New(schema.OptionBlock{
				"consul_url":       server.URL,
				"consul_ca_file":   caFile,
				"consul_cert_file": certFile,
				"consul_key_file":  keyFile,
			})
			require.NoError(t, err)

			if tc.reachable {
				requireEveryInstance(t, provider)
				return
			}
			_, err = provider.Resources(context.Background())
			require.ErrorContains(t, err, "certificate")
			require.Empty(t, server.requested(), "no request may reach a server with an untrusted certificate")
		})
	}
}
