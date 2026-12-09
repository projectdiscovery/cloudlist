package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteDefaultProviderConfigIsPrivate(t *testing.T) {
	// Windows maps file modes to the read-only bit only; group/other
	// permission bits do not exist there.
	if runtime.GOOS == "windows" {
		t.Skip("unix permission bits are not meaningful on windows")
	}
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
