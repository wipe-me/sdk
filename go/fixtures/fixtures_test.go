package fixtures

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
)

const canonicalDirectory = "../../fixtures/v1"

func TestEmbeddedFixturesMatchCanonical(t *testing.T) {
	entries, err := os.ReadDir(canonicalDirectory)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("canonical fixtures are only available in the SDK repository")
	}
	if err != nil {
		t.Fatal(err)
	}
	canonical := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		canonical[name] = true
		want, err := os.ReadFile(path.Join(canonicalDirectory, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := FS.ReadFile("v1/" + name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s differs from the canonical fixture; run go generate ./fixtures", name)
		}
	}
	if len(canonical) == 0 {
		t.Fatal("no canonical fixtures found")
	}
	embedded, err := FS.ReadDir("v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range embedded {
		if !canonical[entry.Name()] {
			t.Errorf("%s has no canonical fixture; run go generate ./fixtures", entry.Name())
		}
	}
}
