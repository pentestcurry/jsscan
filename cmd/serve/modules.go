package main

import (
	"net/http"

	"jsscan/internal/module"
)

// defaultBrand names the platform in the shell, the footer and the page title.
// It is what the dashboard calls itself; each tool keeps its own name.
const defaultBrand = "Attack Surface Platform"

// jsscanModule is the JS scanner as the platform sees it: a descriptor plus the
// route table it has always had. It owns the root /api paths, so it is the
// default module and never mounts under /api/m/jsscan — a prefixed alias would
// need every literal pattern rewritten for nothing to consume it.
type jsscanModule struct{ srv *server }

func (m jsscanModule) Descriptor() module.Descriptor {
	return module.Descriptor{
		ID:       "jsscan",
		Name:     "JS Scanner",
		Summary:  "Subdomain enumeration, URI crawling, secret detection, TLS analysis and differential auth replay for one target domain.",
		Category: "Web / AppSec",
		Default:  true,
		Home:     "#/scan",
	}
}

func (m jsscanModule) Register(mux *http.ServeMux, base string) {
	if base != "" {
		return
	}
	m.srv.routesJSScan(mux)
}

// newRegistry builds the platform's tool list. Every future tool is one Add
// call here plus its own package.
func newRegistry(s *server) *module.Registry {
	reg := module.NewRegistry()
	for _, m := range []module.Module{
		jsscanModule{srv: s},
		netvaptModule{srv: s},
	} {
		if err := reg.Add(m); err != nil {
			// The registry is built from literals, so a failure is a programming
			// error and must not be swallowed at startup.
			panic(err)
		}
	}
	return reg
}

// handleModules is what the dashboard shell reads to build the tool switcher
// and the tool picker.
func (s *server) handleModules(w http.ResponseWriter, r *http.Request) {
	brand := s.brand
	if brand == "" {
		brand = defaultBrand
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"brand":   brand,
		"modules": s.registry.Descriptors(),
	})
}
