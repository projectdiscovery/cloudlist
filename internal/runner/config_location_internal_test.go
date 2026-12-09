package runner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUserHomeDirHonorsHomeEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // os.UserHomeDir reads this on windows

	if got := userHomeDir(); got != home {
		t.Fatalf("userHomeDir() = %q, want %q", got, home)
	}
}

//nolint:paralleltest // subtests replace the package-level defaultProviderConfigLocation
func TestCheckAndCreateProviderConfigFile(t *testing.T) {
	tests := []struct {
		name           string
		providerConfig func(defaultPath, otherPath string) string
		defaultDir     bool // the default config directory already exists
		wantDefault    bool
	}{
		{"explicit path elsewhere", func(_, other string) string { return other }, false, false},
		// An existing default directory, such as one holding config.yaml, must
		// not make an explicit -pc fall through to writing the default template.
		{"explicit path elsewhere, default dir exists", func(_, other string) string { return other }, true, false},
		{"explicit default path", func(def, _ string) string { return def }, false, true},
		{"empty path means default", func(_, _ string) string { return "" }, false, true},
	}

	for _, testCase := range tests { //nolint:paralleltest // see above
		t.Run(testCase.name, func(t *testing.T) {
			dir := t.TempDir()
			defaultPath := filepath.Join(dir, "default", "provider-config.yaml")
			otherPath := filepath.Join(dir, "other", "provider-config.yaml")

			if testCase.defaultDir {
				err := os.MkdirAll(filepath.Dir(defaultPath), configDirPerm)
				if err != nil {
					t.Fatal(err)
				}
			}

			previous := defaultProviderConfigLocation
			defaultProviderConfigLocation = defaultPath

			t.Cleanup(func() { defaultProviderConfigLocation = previous })

			options := new(Options)
			options.ProviderConfig = testCase.providerConfig(defaultPath, otherPath)
			checkAndCreateProviderConfigFile(options)

			if got := exists(defaultPath); got != testCase.wantDefault {
				t.Errorf("default template written = %v, want %v", got, testCase.wantDefault)
			}

			if exists(otherPath) {
				t.Error("explicit -pc path must not be created")
			}
		})
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)

	return err == nil
}
