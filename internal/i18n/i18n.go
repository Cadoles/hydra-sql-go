// Package i18n loads translation catalogs from an fs.FS and resolves the
// request locale. Catalog files are named messages.<locale>.json.
package i18n

import (
	"encoding/json"
	"fmt"
	"io/fs"
)

// Catalog holds loaded translations and the supported/default locales.
type Catalog struct {
	messages map[string]map[string]string
	locales  []string
	def      string
}

// Load reads messages.<locale>.json for each locale in `locales`. The default
// locale must be among them and must load successfully.
func Load(fsys fs.FS, locales []string, defaultLocale string) (*Catalog, error) {
	c := &Catalog{messages: make(map[string]map[string]string), def: defaultLocale}
	for _, loc := range locales {
		raw, err := fs.ReadFile(fsys, "messages."+loc+".json")
		if err != nil {
			return nil, fmt.Errorf("read catalog for %q: %w", loc, err)
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("parse catalog for %q: %w", loc, err)
		}
		c.messages[loc] = m
		c.locales = append(c.locales, loc)
	}
	if _, ok := c.messages[defaultLocale]; !ok {
		return nil, fmt.Errorf("default locale %q has no catalog", defaultLocale)
	}
	return c, nil
}

// T returns the translation for key in locale, falling back to the default
// locale and finally to the key itself.
func (c *Catalog) T(locale, key string) string {
	if m, ok := c.messages[locale]; ok {
		if v, ok := m[key]; ok {
			return v
		}
	}
	if v, ok := c.messages[c.def][key]; ok {
		return v
	}
	return key
}

// Supported reports whether a catalog exists for the locale.
func (c *Catalog) Supported(locale string) bool {
	_, ok := c.messages[locale]
	return ok
}

// Locales returns the supported locales in configured order.
func (c *Catalog) Locales() []string { return c.locales }

// Default returns the default locale.
func (c *Catalog) Default() string { return c.def }

// Resolve picks the request locale by precedence:
//  1. explicit param (user choice),
//  2. Hydra ui_locales (the RP's request),
//  3. remembered cookie,
//  4. default.
//
// Only supported locales are considered at each step.
func (c *Catalog) Resolve(param string, uiLocales []string, cookie string) string {
	if c.Supported(param) {
		return param
	}
	for _, l := range uiLocales {
		if c.Supported(l) {
			return l
		}
	}
	if c.Supported(cookie) {
		return cookie
	}
	return c.def
}
