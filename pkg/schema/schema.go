package schema

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/projectdiscovery/cloudlist/pkg/schema/validate"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// Provider is an interface implemented by any cloud service provider.
//
// It provides the bare minimum of methods to allow complete overview of user
// data.
type Provider interface {
	// Name returns the name of the provider
	Name() string
	// ID returns the name of the provider id
	ID() string
	// Resources returns the provider for an resource deployment source.
	Resources(ctx context.Context) (*Resources, error)
	// Services returns the services provided by the Provider.
	// If no services set, it will return all the supported services.
	Services() []string
}

// VerifiableProvider is a Provider that can be verified
// with additional optional verification mechanism.
type VerifiableProvider interface {
	Provider
	// Verify checks if the provider is valid
	Verify(ctx context.Context) error
}

// MemberVerifier is a Provider that spans several members (AWS accounts in an
// organization, GCP projects) and can report access to each one.
type MemberVerifier interface {
	Provider
	// VerifyMembers checks that each member can be read, with the same rule
	// the provider's Verify uses for the connection. It returns no members
	// when the provider has none, and an error only when no member could be
	// checked at all.
	VerifyMembers(ctx context.Context) ([]MemberAccess, error)
}

// MemberAccess is the result of checking one member.
type MemberAccess struct {
	// ID is the member's ID: an AWS account ID or a GCP project ID.
	ID string
	// Name is the member's display name, when the provider knows it.
	Name string
	// Err is why the member could not be read; nil when it could.
	Err error
}

// Resources is a container of multiple resource returned from providers
type Resources struct {
	Items        []*Resource
	deduplicator *ResourceDeduplicator
}

// NewResources creates a new resources structure
func NewResources() *Resources {
	return &Resources{
		Items:        make([]*Resource, 0),
		deduplicator: NewResourceDeduplicator(),
	}
}

var (
	validator *validate.Validator
)

func init() {
	// Create validator
	var err error
	validator, err = validate.NewValidator()
	if err != nil {
		panic(fmt.Sprintf("Could not create validator: %s\n", err))
	}
}

// appendResourceWithTypeAndMeta appends a resource with a type and metadata
func (r *Resources) appendResourceWithTypeAndMeta(resourceType validate.ResourceType, item, id, provider, service string, metadata map[string]string) {
	resource := &Resource{
		Provider: provider,
		ID:       id,
		Service:  service,
		Metadata: metadata,
	}
	switch resourceType {
	case validate.DNSName:
		resource.Public = true
		resource.DNSName = item
	case validate.PublicIPv4:
		resource.Public = true
		resource.PublicIPv4 = item
	case validate.PublicIPv6:
		resource.Public = true
		resource.PublicIPv6 = item
	case validate.PrivateIPv4:
		resource.PrivateIpv4 = item
	case validate.PrivateIPv6:
		resource.PrivateIpv6 = item
	default:
		return
	}
	r.Items = append(r.Items, resource)
}

// appendResource appends a resource to the resources list
func (r *Resources) appendResource(resource *Resource) {
	// Special handling for DNS providers: if resource has BOTH DNS name and IP, keep them together
	hasDNS := resource.DNSName != ""
	hasIP := resource.PublicIPv4 != "" || resource.PublicIPv6 != "" || resource.PrivateIpv4 != "" || resource.PrivateIpv6 != ""

	if hasDNS && hasIP && resource.Service == "dns" {
		// For DNS service records with both DNS and IP, append as-is without splitting
		// Check if any value is new
		anyNew := false
		if hasDNS && !r.deduplicator.Contains(resource.DNSName) {
			r.deduplicator.Add(resource.DNSName)
			anyNew = true
		}
		if resource.PublicIPv4 != "" && !r.deduplicator.Contains(resource.PublicIPv4) {
			r.deduplicator.Add(resource.PublicIPv4)
			anyNew = true
		}
		if resource.PublicIPv6 != "" && !r.deduplicator.Contains(resource.PublicIPv6) {
			r.deduplicator.Add(resource.PublicIPv6)
			anyNew = true
		}
		if resource.PrivateIpv4 != "" && !r.deduplicator.Contains(resource.PrivateIpv4) {
			r.deduplicator.Add(resource.PrivateIpv4)
			anyNew = true
		}
		if resource.PrivateIpv6 != "" && !r.deduplicator.Contains(resource.PrivateIpv6) {
			r.deduplicator.Add(resource.PrivateIpv6)
			anyNew = true
		}
		if anyNew {
			r.Items = append(r.Items, resource)
		}
		return
	}

	// Original behavior for all other cases: split into separate records
	if resource.DNSName != "" && !r.deduplicator.Contains(resource.DNSName) {
		resourceType := validator.Identify(resource.DNSName)
		r.appendResourceWithTypeAndMeta(resourceType, resource.DNSName, resource.ID, resource.Provider, resource.Service, resource.Metadata)
		r.deduplicator.Add(resource.DNSName)
	}

	if resource.PublicIPv4 != "" && !r.deduplicator.Contains(resource.PublicIPv4) {
		resourceType := validator.Identify(resource.PublicIPv4)
		r.appendResourceWithTypeAndMeta(resourceType, resource.PublicIPv4, resource.ID, resource.Provider, resource.Service, resource.Metadata)
		r.deduplicator.Add(resource.PublicIPv4)
	}

	if resource.PublicIPv6 != "" && !r.deduplicator.Contains(resource.PublicIPv6) {
		resourceType := validator.Identify(resource.PublicIPv6)
		r.appendResourceWithTypeAndMeta(resourceType, resource.PublicIPv6, resource.ID, resource.Provider, resource.Service, resource.Metadata)
		r.deduplicator.Add(resource.PublicIPv6)
	}

	if resource.PrivateIpv4 != "" && !r.deduplicator.Contains(resource.PrivateIpv4) {
		resourceType := validator.Identify(resource.PrivateIpv4)
		r.appendResourceWithTypeAndMeta(resourceType, resource.PrivateIpv4, resource.ID, resource.Provider, resource.Service, resource.Metadata)
		r.deduplicator.Add(resource.PrivateIpv4)
	}

	if resource.PrivateIpv6 != "" && !r.deduplicator.Contains(resource.PrivateIpv6) {
		resourceType := validator.Identify(resource.PrivateIpv6)
		r.appendResourceWithTypeAndMeta(resourceType, resource.PrivateIpv6, resource.ID, resource.Provider, resource.Service, resource.Metadata)
		r.deduplicator.Add(resource.PrivateIpv6)
	}
}

// Append appends a single resource to the resource list
func (r *Resources) Append(resource *Resource) {
	r.appendResource(resource)
}

// Merge merges a list of resources into the main list
func (r *Resources) Merge(resources *Resources) {
	if resources == nil {
		return
	}
	for _, item := range resources.Items {
		r.appendResource(item)
	}
}

// Resource is a cloud resource belonging to the organization
type Resource struct {
	// Public specifies whether the asset is public facing or private
	Public bool `json:"public"`
	// Provider is the name of provider for instance
	Provider string `json:"provider"`
	// Service is the name of the service under the provider
	Service string `json:"service,omitempty"`
	// ID is the id name of the resource provider
	ID string `json:"id,omitempty"`
	// PublicIPv4 is the public ipv4 address of the instance.
	PublicIPv4 string `json:"public_ipv4,omitempty"`
	// PublicIPv6 is the public ipv6 address of the instance.
	PublicIPv6 string `json:"public_ipv6,omitempty"`
	// PrivateIpv4 is the private ipv4 address of the instance
	PrivateIpv4 string `json:"private_ipv4,omitempty"`
	// PrivateIpv6 is the private ipv6 address of the instance
	PrivateIpv6 string `json:"private_ipv6,omitempty"`
	// DNSName is the DNS name of the resource
	DNSName string `json:"dns_name,omitempty"`
	// Metadata is the additional metadata for the resource
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ErrNoSuchKey means no such key exists in metadata.
type ErrNoSuchKey struct {
	Name string
}

// Error returns the value of the metadata key
func (e *ErrNoSuchKey) Error() string {
	return fmt.Sprintf("no such key: %s", e.Name)
}

// Options contains configuration options for a provider
type Options []OptionBlock

// GetServiceNames returns the services from the options
func (o Options) GetServiceNames() []string {
	return o.collectListValues("services")
}

// GetExcludeServiceNames returns the excluded services from the options
func (o Options) GetExcludeServiceNames() []string {
	return o.collectListValues("exclude_services")
}

// collectListValues flattens a comma-separated option key across all blocks,
// trimming blanks.
func (o Options) collectListValues(key string) []string {
	values := make([]string, 0)
	for _, option := range o {
		list, ok := option[key]
		if !ok {
			continue
		}
		for _, value := range strings.Split(list, ",") {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				values = append(values, trimmed)
			}
		}
	}
	return values
}

// optionText holds the text of a yaml scalar or of each item of a yaml list.
type optionText []string

func (o *optionText) UnmarshalYAML(unmarshal func(interface{}) error) error {
	var list []string
	if err := unmarshal(&list); err == nil {
		*o = list
		return nil
	}
	var single string
	if err := unmarshal(&single); err != nil {
		return err
	}
	*o = []string{single}
	return nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// OptionBlock is a single option on which operation is possible
type OptionBlock map[string]string

func (ob *OptionBlock) UnmarshalYAML(unmarshal func(interface{}) error) error {
	// Unmarshal into a raw map
	var rawMap map[string]interface{}
	if err := unmarshal(&rawMap); err != nil {
		return err
	}
	// Read the same values as text too: yaml.v2 resolves an unquoted
	// 012345670123 as an octal number, which changes the account id.
	// Decoding into strings keeps the text as written.
	var textMap map[string]optionText
	_ = unmarshal(&textMap)
	// Initialize the OptionBlock
	*ob = make(OptionBlock)
	// Convert raw map to OptionBlock and handle special cases
	for key, value := range rawMap {
		switch key {
		case "account_ids", "exclude_account_ids", "organizational_unit_ids", "urls", "services", "exclude_services", "project_ids", "exclude_project_ids":
			if value == nil {
				continue
			}
			// accept a yaml list as well as a single value (which may itself
			// be comma separated), instead of silently dropping it
			values, ok := value.([]interface{})
			if !ok {
				values = []interface{}{value}
			}
			texts := textMap[key]
			var strArr []string
			for i, v := range values {
				text := ""
				if len(texts) == len(values) {
					text = texts[i]
				}
				str, err := optionListItem(key, v, text)
				if err != nil {
					return err
				}
				strArr = append(strArr, str)
			}
			(*ob)[key] = strings.Join(strArr, ",")
		case "headers":
			if value == nil {
				continue
			}
			valueMap, ok := value.(map[interface{}]interface{})
			if !ok {
				return fmt.Errorf("unsupported type %T in %s, expected a map", value, key)
			}
			var strArr []string
			for k, v := range valueMap {
				strArr = append(strArr, fmt.Sprintf("%s: %s", k, v))
			}
			(*ob)[key] = strings.Join(strArr, ",")
		default:
			if value == nil {
				continue
			}
			(*ob)[key] = fmt.Sprint(value)
		}
	}
	return nil
}

// optionListItem converts a single yaml value of a list-type option to a string.
// Numeric account ids are zero padded to the 12 digits of an AWS account id.
func optionListItem(key string, v interface{}, text string) (string, error) {
	isAccountID := key == "account_ids" || key == "exclude_account_ids"
	if _, isString := v.(string); isAccountID && !isString && isDigits(text) {
		// keep the digits as written, only restore the padding
		if len(text) < 12 {
			text = strings.Repeat("0", 12-len(text)) + text
		}
		return text, nil
	}
	switch v := v.(type) {
	case string:
		return v, nil
	case int:
		if isAccountID {
			return fmt.Sprintf("%012d", v), nil
		}
		return fmt.Sprint(v), nil
	case int64:
		if isAccountID {
			return fmt.Sprintf("%012d", v), nil
		}
		return fmt.Sprint(v), nil
	case float64:
		if isAccountID {
			return fmt.Sprintf("%012.0f", v), nil
		}
		return fmt.Sprint(v), nil
	}
	return "", fmt.Errorf("unsupported type %T in %s", v, key)
}

// LiteralValues is an option block key. When it is "true", GetMetadata returns
// every value as written and never reads a $NAME value from the environment.
// A service that runs option blocks written by other people sets it.
const LiteralValues = "literal_values"

// GetMetadata returns the value for a key if it exists.
func (o OptionBlock) GetMetadata(key string) (string, bool) {
	data, ok := o[key]
	if !ok || data == "" {
		return "", false
	}
	// if data starts with $, treat it as an env var
	if data[0] == '$' && o[LiteralValues] != "true" {
		envData := os.Getenv(data[1:])
		if envData != "" {
			return envData, true
		}
	}
	return data, true
}

// ResolveServices computes the effective service set for a provider from the
// option block. It starts from the `services` allowlist (falling back to all
// supported services when the allowlist is empty), then removes any
// `exclude_services` entries. Entries are whitespace-trimmed and values that
// are not in supported are ignored.
func (o OptionBlock) ResolveServices(supported []string) ServiceMap {
	supportedSet := make(map[string]struct{}, len(supported))
	for _, s := range supported {
		supportedSet[s] = struct{}{}
	}

	services := make(ServiceMap)
	if allow, ok := o.GetMetadata("services"); ok {
		for _, s := range strings.Split(allow, ",") {
			s = strings.TrimSpace(s)
			if _, ok := supportedSet[s]; ok {
				services[s] = struct{}{}
			}
		}
	}

	// default to all supported services when no allowlist is provided
	if len(services) == 0 {
		for _, s := range supported {
			services[s] = struct{}{}
		}
	}

	if exclude, ok := o.GetMetadata("exclude_services"); ok {
		for _, s := range strings.Split(exclude, ",") {
			delete(services, strings.TrimSpace(s))
		}
	}

	return services
}

type ServiceMap map[string]struct{}

func (s ServiceMap) Has(service string) bool {
	_, ok := s[service]
	return ok
}

func (s ServiceMap) Keys() []string {
	return mapsutil.GetKeys(s)
}

// ResourceDeduplicator provides thread-safe deduplication for resources
type ResourceDeduplicator struct {
	items *sync.Map
}

// NewResourceDeduplicator creates a new resource deduplicator
func NewResourceDeduplicator() *ResourceDeduplicator {
	return &ResourceDeduplicator{
		items: &sync.Map{},
	}
}

// Contains checks if a value exists in the deduplicator
func (d *ResourceDeduplicator) Contains(value string) bool {
	if value == "" {
		return false
	}
	_, exists := d.items.Load(value)
	return exists
}

// Add adds a value to the deduplicator if it doesn't exist
// Returns true if the value was added (was unique)
func (d *ResourceDeduplicator) Add(value string) bool {
	if value == "" {
		return false
	}
	_, loaded := d.items.LoadOrStore(value, struct{}{})
	return !loaded
}

// ProcessResource adds a resource's values to deduplication and returns if any were new
func (d *ResourceDeduplicator) ProcessResource(resource *Resource) bool {
	added := false

	if resource.DNSName != "" && !d.Contains(resource.DNSName) {
		d.Add(resource.DNSName)
		added = true
	}

	if resource.PublicIPv4 != "" && !d.Contains(resource.PublicIPv4) {
		d.Add(resource.PublicIPv4)
		added = true
	}

	if resource.PublicIPv6 != "" && !d.Contains(resource.PublicIPv6) {
		d.Add(resource.PublicIPv6)
		added = true
	}

	if resource.PrivateIpv4 != "" && !d.Contains(resource.PrivateIpv4) {
		d.Add(resource.PrivateIpv4)
		added = true
	}

	if resource.PrivateIpv6 != "" && !d.Contains(resource.PrivateIpv6) {
		d.Add(resource.PrivateIpv6)
		added = true
	}

	return added
}

// Helper functions for metadata handling
func AddMetadata(metadata map[string]string, key string, value *string) {
	if value != nil && *value != "" {
		metadata[key] = ptrStringValue(value)
	}
}

func ptrStringValue(v *string) string {
	if v != nil {
		return *v
	}
	return ""
}

func ptrStringValueSlice(src []*string) []string {
	dst := make([]string, len(src))
	for i := 0; i < len(src); i++ {
		if src[i] != nil {
			dst[i] = *(src[i])
		}
	}
	return dst
}

func AddMetadataList(metadata map[string]string, key string, values []*string) {
	if len(values) > 0 {
		metadata[key] = strings.Join(ptrStringValueSlice(values), ",")
	}
}

func AddMetadataInt(metadata map[string]string, key string, value int) {
	if value > 0 {
		metadata[key] = fmt.Sprintf("%d", value)
	}
}
