package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDatabaseReadyRejectsMissingAndInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	if DatabaseReady("") || DatabaseReady(filepath.Join(dir, "missing.mmdb")) {
		t.Fatal("missing database must not be ready")
	}
	invalid := filepath.Join(dir, "bad.mmdb")
	if err := os.WriteFile(invalid, []byte("not an mmdb"), 0o600); err != nil {
		t.Fatal(err)
	}
	if DatabaseReady(invalid) {
		t.Fatal("corrupt database must not be ready")
	}
}
