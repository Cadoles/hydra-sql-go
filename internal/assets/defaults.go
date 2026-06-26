package assets

import (
	"embed"
	"io/fs"
)

//go:embed all:defaults
var defaultsFS embed.FS

// Defaults returns the embedded default files rooted at the given subdirectory
// ("templates", "static", or "translations").
func Defaults(sub string) (fs.FS, error) {
	return fs.Sub(defaultsFS, "defaults/"+sub)
}
