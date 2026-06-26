// Package assets provides an overlay filesystem: a user-supplied on-disk
// directory layered over baked-in defaults, resolved per file. This lets a
// downstream Docker image override individual templates, styles, or
// translations (via COPY) without re-supplying every file.
package assets

import (
	"io/fs"
	"os"
	"sort"
)

// Overlay is an fs.FS that serves a file from the on-disk directory when it
// exists there, falling back to the embedded default otherwise.
type Overlay struct {
	disk     fs.FS // nil when the directory does not exist
	embedded fs.FS
}

// NewOverlay pairs an on-disk directory with embedded defaults. If diskDir does
// not exist, only the embedded defaults are served.
func NewOverlay(diskDir string, embedded fs.FS) Overlay {
	var disk fs.FS
	if diskDir != "" {
		if info, err := os.Stat(diskDir); err == nil && info.IsDir() {
			disk = os.DirFS(diskDir)
		}
	}
	return Overlay{disk: disk, embedded: embedded}
}

// Open implements fs.FS, preferring the on-disk copy.
func (o Overlay) Open(name string) (fs.File, error) {
	if o.disk != nil {
		if f, err := o.disk.Open(name); err == nil {
			return f, nil
		}
	}
	return o.embedded.Open(name)
}

// ReadDir implements fs.ReadDirFS by merging both sources, with the on-disk
// entry winning on name collisions. Without this, template.ParseFS globbing
// would only see one source — a partial theme override (replacing one of
// several templates) would drop the embedded-only files.
func (o Overlay) ReadDir(name string) ([]fs.DirEntry, error) {
	merged := make(map[string]fs.DirEntry)
	var anyOK bool

	if entries, err := fs.ReadDir(o.embedded, name); err == nil {
		anyOK = true
		for _, e := range entries {
			merged[e.Name()] = e
		}
	}
	if o.disk != nil {
		if entries, err := fs.ReadDir(o.disk, name); err == nil {
			anyOK = true
			for _, e := range entries {
				merged[e.Name()] = e // disk wins
			}
		}
	}
	if !anyOK {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}

	out := make([]fs.DirEntry, 0, len(merged))
	for _, e := range merged {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}
