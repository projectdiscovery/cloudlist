package runner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteDefaultProviderConfigIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "provider-config.yaml")
	if err := writeDefaultProviderConfig(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("config file mode %v is readable by group or others", perm)
	}
}
