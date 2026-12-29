package custom

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/retryablehttp-go"
)

type serviceProvider struct {
	client     *retryablehttp.Client
	id         string
	urlList    []string
	headerList map[string]string
}

// The host is the capture group, so the scheme of a URL line is not part of the
// name that reaches the inventory: a name carrying "https://" is not a hostname
// for anything downstream and does not deduplicate against the bare name.
var re = regexp.MustCompile(`(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z0-9-]+\.[a-z]{2}(?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z]{2}(?:[a-z0-9-]*[a-z0-9])?)?)\b`)

// GetResource returns all the resources in the store for a provider.
// A URL that cannot be fetched is reported and skipped, so one dead endpoint
// no longer discards the subdomains of the others. An error is returned only
// when none of the URLs could be read.
func (d *serviceProvider) GetResource(ctx context.Context) (*schema.Resources, error) {
	list := schema.NewResources()

	var firstErr error
	succeeded := 0
	for _, urlStr := range d.urlList {
		subdomains, err := d.fetchSubdomains(ctx, urlStr)
		if err != nil {
			gologger.Warning().Msgf("Could not read custom provider url %s: %s\n", redactURL(urlStr), redactErr(err))
			// a body cut off partway still yields the names read before the cut
			if len(subdomains) == 0 {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		succeeded++
		for subdomain := range subdomains {
			list.Append(&schema.Resource{
				Provider: providerName,
				ID:       d.id,
				DNSName:  subdomain,
				Service:  providerName,
			})
		}
	}
	if succeeded == 0 && firstErr != nil {
		return nil, redactErr(firstErr)
	}
	return list, nil
}

// fetchSubdomains downloads one URL and extracts the subdomains in its lines.
func (d *serviceProvider) fetchSubdomains(ctx context.Context, urlStr string) (map[string]struct{}, error) {
	req, err := retryablehttp.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		// the error repeats the URL
		return nil, errors.New("invalid url")
	}
	for k, v := range d.headerList {
		req.Header.Set(k, v)
	}

	response, err := d.client.Do(req)
	if err != nil {
		return nil, redactReqURL(err, req.String(), urlStr)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			gologger.Error().Msgf("Could not close response body of %s: %s\n", redactURL(urlStr), redactErr(err))
		}
	}()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", response.Status)
	}

	subdomainSet := make(map[string]struct{})
	scanner := bufio.NewScanner(response.Body)
	// the default 64KB token limit ends the scan silently on a long line
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// A line that is a URL names one host, its own: the userinfo of
		// https://token.private.example@api.example.com is a credential, not an
		// asset, so only the hostname is read from it. The raw line is parsed,
		// because decoding it first would let an encoded separator end the
		// authority early and turn the userinfo into the host.
		if parsed, err := url.Parse(line); err == nil && parsed.Scheme != "" && parsed.Host != "" {
			// A wildcard label and a trailing dot are not part of the name, and
			// both would otherwise keep it from deduplicating against the same
			// host on a bare line. Nothing else of the hostname is touched.
			host := strings.TrimSuffix(strings.TrimPrefix(parsed.Hostname(), "*."), ".")
			if re.MatchString(host) {
				subdomainSet[strings.ToLower(host)] = struct{}{}
			}
			continue
		}
		// QueryUnescape returns an empty string on an invalid escape, which
		// used to drop the whole line; keep the raw line in that case
		if unescaped, err := url.QueryUnescape(line); err == nil {
			line = unescaped
		}
		// A token that carries userinfo, with or without a password, names only
		// the host after its last @: everything before it is a credential, and
		// matching the token as it stands would read that credential as a name.
		// A line that parses as a URL never reaches here, so this covers the
		// tokens a URL parse does not take.
		for _, token := range strings.FieldsFunc(line, isListDelimiter) {
			if at := strings.LastIndexByte(token, '@'); at >= 0 {
				token = token[at+1:]
			}
			for _, match := range re.FindAllStringSubmatch(token, -1) {
				subdomainSet[strings.ToLower(match[1])] = struct{}{}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return subdomainSet, err
	}
	return subdomainSet, nil
}

// isListDelimiter reports whether r separates two tokens of a list line.
func isListDelimiter(r rune) bool {
	switch r {
	case ' ', '\t', '\r', '\n', ',', ';', '"', '\'', '<', '>', '(', ')', '[', ']', '{', '}':
		return true
	}
	return false
}

// redactURL keeps only the scheme and host of a configured URL, because the
// path, query and credentials of a custom provider URL commonly carry tokens.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<invalid url>"
	}
	return u.Scheme + "://" + u.Host
}

// redactReqURL drops the *url.Error with every URL in it first, then replaces
// the request URL in the text that is left: the timeout and last-response
// errors of retryablehttp carry the request URL as plain text.
func redactReqURL(err error, reqURL, raw string) error {
	err = redactErr(err)
	msg := err.Error()
	redacted := msg
	for _, u := range []string{reqURL, raw} {
		if u != "" {
			redacted = strings.ReplaceAll(redacted, u, redactURL(raw))
		}
	}
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

// redactErr drops the request URL that net/http embeds in transport errors.
func redactErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		// this one quotes the redirect target, which can hold a token too
		if strings.HasPrefix(ue.Err.Error(), "failed to parse Location header") {
			return errors.New("failed to parse Location header")
		}
		return ue.Err
	}
	return err
}
