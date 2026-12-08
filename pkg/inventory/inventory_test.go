package inventory

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/cloudlist/pkg/schema"
)

func TestNewRejectsBlockWithoutProvider(t *testing.T) {
	_, err := New(schema.Options{{"id": "staging", "aws_access_key": "secret-value"}})
	if err == nil {
		t.Fatal("expected an error for a block with no provider")
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("error leaks a config value: %v", err)
	}
}
