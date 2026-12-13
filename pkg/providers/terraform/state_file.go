package terraform

import (
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
)

// instanceProvider is an instance provider for terraform state file
type instanceProvider struct {
	path string
	id   string
}

func (d *instanceProvider) name() string {
	return "instance"
}

// GetInstances returns all the instances in the store for a provider.
func (d *instanceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	file, err := os.Open(d.path)
	if err != nil {
		return nil, errors.Wrap(err, "could not open state file")
	}
	defer func() {
		if err := file.Close(); err != nil {
			gologger.Error().Msgf("Could not close provider config file: %s\n", err)
		}
	}()

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, errors.Wrap(err, "could not read state file")
	}

	resources := d.extractIPsFromText(string(data))
	return resources, nil
}

// ipv4Candidate and ipv6Candidate match every run of characters that can
// make up an address. A run is reported only when it is not part of a longer
// word and the whole run parses as an address, so a match is never cut out of
// a longer token such as an ARN (arn:aws:iam::123456789012:root,
// arn:aws:iam::aws:policy/ReadOnlyAccess), an OID (1.3.6.1.4.1) or a longer
// IPv6 address.
var (
	ipv4Candidate = regexp.MustCompile(`[0-9.]+`)
	ipv6Candidate = regexp.MustCompile(`[0-9A-Fa-f:.]+`)
)

func (d *instanceProvider) extractIPsFromText(text string) *schema.Resources {
	resources := schema.NewResources()
	searchable := decodeJSONStrings(text)

	for _, candidate := range addressCandidates(ipv4Candidate, searchable) {
		candidate = strings.Trim(candidate, ".")
		if addr, err := netip.ParseAddr(candidate); err != nil || !addr.Is4() {
			continue
		}
		resources.Append(&schema.Resource{
			Provider:   providerName,
			ID:         d.id,
			PublicIPv4: candidate,
			Service:    d.name(),
		})
	}

	for _, candidate := range addressCandidates(ipv6Candidate, searchable) {
		candidate = strings.Trim(candidate, ".")
		if !strings.Contains(candidate, ":") {
			continue
		}
		if addr, err := netip.ParseAddr(candidate); err != nil || !addr.Is6() {
			continue
		}
		resources.Append(&schema.Resource{
			Provider:   providerName,
			ID:         d.id,
			PublicIPv6: candidate,
			Service:    d.name(),
		})
	}

	return resources
}

// decodeJSONStrings decodes JSON string tokens so escape sequences such as
// "\n54.12.34.56" or "\t2600:1f18::1" are checked on their decoded text rather
// than treating the escape letter as an adjacent word character. Non-JSON
// input is returned unchanged.
func decodeJSONStrings(text string) string {
	dec := json.NewDecoder(strings.NewReader(text))
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return b.String()
		}
		if err != nil {
			return text
		}
		if s, ok := tok.(string); ok {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(s)
		}
	}
}

// addressCandidates returns the runs of pattern in text that are not part of
// a longer word, such as "::a" in "iam::aws".
func addressCandidates(pattern *regexp.Regexp, text string) []string {
	var candidates []string
	for _, loc := range pattern.FindAllStringIndex(text, -1) {
		if (loc[0] > 0 && isWordByte(text[loc[0]-1])) || (loc[1] < len(text) && isWordByte(text[loc[1]])) {
			continue
		}
		candidates = append(candidates, text[loc[0]:loc[1]])
	}
	return candidates
}

func isWordByte(c byte) bool {
	return c == '_' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
