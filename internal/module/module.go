// Package module defines the platform's tool registry. A module is one tool
// mounted on the shared dashboard: it declares itself through a Descriptor,
// mounts its own routes under the base path the host hands it, and is the unit
// the dashboard's tool switcher lists.
//
// The host owns the mux, the store and the chrome; a module owns only its own
// routes and tables. The default module owns the root paths (/api/...) so that
// existing clients keep working; every other module is mounted under
// /api/m/<id>. See docs/PLATFORM.md for the ownership rules.
package module

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Descriptor is what a module tells the host about itself. It is also the wire
// shape GET /api/modules returns, so these field names are part of the API.
type Descriptor struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Summary string `json:"summary"`
	// Category groups the tool in the picker and the header switcher, e.g.
	// "Web / AppSec" or "Network VAPT". It is required: a tool with no bucket
	// would render headless in the picker.
	Category string `json:"category"`
	// Default marks the module mounted at the root paths. At most one module
	// may be the default; the others are mounted under /api/m/<id>.
	Default bool `json:"default"`
	// Home is the dashboard hash route the tool switcher opens, e.g. "#/scan".
	// Empty means the module has an API but no view.
	Home string `json:"home_href"`
}

// Module is one tool mounted on the shared dashboard.
type Module interface {
	Descriptor() Descriptor
	// Register mounts this module's routes. base is "" for the default module,
	// which owns the root paths, and "/api/m/<id>" for every other module;
	// patterns must be prefixed with base.
	Register(mux *http.ServeMux, base string)
}

// Registry is the ordered set of mounted modules.
type Registry struct {
	mods []Module
	byID map[string]Module
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byID: map[string]Module{}}
}

var (
	ErrNilModule     = errors.New("module: nil module")
	ErrInvalidID     = errors.New("module: id must be 1-32 chars of [a-z0-9_-] and start alphanumeric")
	ErrDuplicateID   = errors.New("module: duplicate id")
	ErrSecondDefault = errors.New("module: a default module is already registered")
	ErrEmptyCategory = errors.New("module: category is required")
)

// Add registers a module. IDs must be unique and URL-safe, every module must
// name a category, and only one module may be the default.
func (r *Registry) Add(m Module) error {
	if m == nil {
		return ErrNilModule
	}
	d := m.Descriptor()
	if !validID(d.ID) {
		return fmt.Errorf("%w: %q", ErrInvalidID, d.ID)
	}
	if strings.TrimSpace(d.Category) == "" {
		return fmt.Errorf("%w: %q", ErrEmptyCategory, d.ID)
	}
	if _, ok := r.byID[d.ID]; ok {
		return fmt.Errorf("%w: %q", ErrDuplicateID, d.ID)
	}
	if d.Default {
		if def := r.Default(); def != nil {
			return fmt.Errorf("%w: %q", ErrSecondDefault, def.Descriptor().ID)
		}
	}
	r.mods = append(r.mods, m)
	r.byID[d.ID] = m
	return nil
}

// Default returns the module mounted at the root paths, or nil when none is
// registered.
func (r *Registry) Default() Module {
	for _, m := range r.mods {
		if m.Descriptor().Default {
			return m
		}
	}
	return nil
}

// Descriptors returns every registered module in registration order. The slice
// is always non-nil, so it serialises as [] rather than null.
func (r *Registry) Descriptors() []Descriptor {
	out := make([]Descriptor, 0, len(r.mods))
	for _, m := range r.mods {
		out = append(out, m.Descriptor())
	}
	return out
}

// Base is the URL prefix a module's routes are mounted under: empty for the
// default module, "/api/m/<id>" otherwise. An unknown id yields "".
func (r *Registry) Base(id string) string {
	m, ok := r.byID[id]
	if !ok || m.Descriptor().Default {
		return ""
	}
	return "/api/m/" + id
}

// Mount asks every module to register its routes on mux.
func (r *Registry) Mount(mux *http.ServeMux) error {
	if mux == nil {
		return errors.New("module: nil mux")
	}
	for _, m := range r.mods {
		m.Register(mux, r.Base(m.Descriptor().ID))
	}
	return nil
}

func validID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}
