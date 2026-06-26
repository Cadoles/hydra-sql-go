package assets

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestOverlayDiskWinsThenFallsBack(t *testing.T) {
	embedded, err := Defaults("translations")
	if err != nil {
		t.Fatalf("Defaults: %v", err)
	}

	dir := t.TempDir()
	override := []byte(`{"title":"OVERRIDDEN"}`)
	if err := os.WriteFile(filepath.Join(dir, "messages.fr.json"), override, 0o644); err != nil {
		t.Fatal(err)
	}

	o := NewOverlay(dir, embedded)

	// Disk file shadows the embedded default.
	got, err := fs.ReadFile(o, "messages.fr.json")
	if err != nil {
		t.Fatalf("read overridden: %v", err)
	}
	if string(got) != string(override) {
		t.Errorf("got %q, want disk override", got)
	}

	// A file only present in the embedded defaults still resolves.
	if _, err := fs.ReadFile(o, "messages.en.json"); err != nil {
		t.Errorf("embedded fallback failed: %v", err)
	}
}

func TestOverlayMissingDiskDirUsesEmbedded(t *testing.T) {
	embedded, _ := Defaults("translations")
	o := NewOverlay("/nonexistent/path/xyz", embedded)
	if _, err := fs.ReadFile(o, "messages.fr.json"); err != nil {
		t.Errorf("expected embedded fallback, got %v", err)
	}
}

// A partial theme that overrides only one of several files must still expose the
// embedded-only files when the directory is globbed (template.ParseFS path).
func TestOverlayReadDirMergesSources(t *testing.T) {
	embedded := fstest.MapFS{
		"base.tmpl":  {Data: []byte("base")},
		"login.tmpl": {Data: []byte("embedded login")},
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "login.tmpl"), []byte("themed login"), 0o644); err != nil {
		t.Fatal(err)
	}
	o := NewOverlay(dir, embedded)

	matches, err := fs.Glob(o, "*.tmpl")
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("glob = %v, want both base.tmpl and login.tmpl", matches)
	}
	// Overridden file resolves to the disk copy; untouched file to embedded.
	if got, _ := fs.ReadFile(o, "login.tmpl"); string(got) != "themed login" {
		t.Errorf("login.tmpl = %q, want disk override", got)
	}
	if got, _ := fs.ReadFile(o, "base.tmpl"); string(got) != "base" {
		t.Errorf("base.tmpl = %q, want embedded default", got)
	}
}
