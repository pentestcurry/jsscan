package module

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeModule mounts a single /ping route at whatever base it is handed, which is
// exactly the contract the host relies on.
type fakeModule struct {
	desc Descriptor
}

func (f fakeModule) Descriptor() Descriptor { return f.desc }

func (f fakeModule) Register(mux *http.ServeMux, base string) {
	mux.HandleFunc("GET "+base+"/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, f.desc.ID)
	})
}

func newFake(id string, def bool) fakeModule {
	return fakeModule{desc: Descriptor{ID: id, Name: id, Category: "Test", Default: def}}
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestRegistryMountsDefaultAtRoot(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Add(newFake("root", true)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := reg.Mount(mux); err != nil {
		t.Fatal(err)
	}

	code, body := get(t, mux, "/ping")
	if code != http.StatusOK || body != "root" {
		t.Fatalf("root mount = %d %q, want 200 root", code, body)
	}
	if code, _ := get(t, mux, "/api/m/root/ping"); code != http.StatusNotFound {
		t.Errorf("default module also answered a prefixed path: %d", code)
	}
}

func TestRegistryMountsPrefixedModule(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Add(newFake("root", true)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(newFake("second", false)); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := reg.Mount(mux); err != nil {
		t.Fatal(err)
	}

	code, body := get(t, mux, "/api/m/second/ping")
	if code != http.StatusOK || body != "second" {
		t.Fatalf("prefixed mount = %d %q, want 200 second", code, body)
	}
	if code, _ := get(t, mux, "/ping"); code != http.StatusOK {
		t.Errorf("root route lost after mounting a second module: %d", code)
	}
}

func TestRegistryRejectsDuplicateID(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Add(newFake("dup", true)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(newFake("dup", false)); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("second add = %v, want ErrDuplicateID", err)
	}
}

func TestRegistryRejectsSecondDefault(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Add(newFake("one", true)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(newFake("two", true)); !errors.Is(err, ErrSecondDefault) {
		t.Fatalf("second default = %v, want ErrSecondDefault", err)
	}
}

func TestRegistryRejectsInvalidID(t *testing.T) {
	for _, id := range []string{"", "Upper", "with/slash", "-lead", "sp ace"} {
		if err := NewRegistry().Add(newFake(id, false)); !errors.Is(err, ErrInvalidID) {
			t.Errorf("id %q = %v, want ErrInvalidID", id, err)
		}
	}
}

func TestRegistryOrderIsStable(t *testing.T) {
	reg := NewRegistry()
	for _, id := range []string{"a", "b", "c"} {
		if err := reg.Add(newFake(id, id == "a")); err != nil {
			t.Fatal(err)
		}
	}
	got := reg.Descriptors()
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	for i, want := range []string{"a", "b", "c"} {
		if got[i].ID != want {
			t.Errorf("order[%d] = %q, want %q", i, got[i].ID, want)
		}
	}
}

func TestRegistryBase(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Add(newFake("root", true)); err != nil {
		t.Fatal(err)
	}
	if err := reg.Add(newFake("other", false)); err != nil {
		t.Fatal(err)
	}
	if got := reg.Base("root"); got != "" {
		t.Errorf("Base(root) = %q, want empty", got)
	}
	if got := reg.Base("other"); got != "/api/m/other" {
		t.Errorf("Base(other) = %q, want /api/m/other", got)
	}
	if got := reg.Base("missing"); got != "" {
		t.Errorf("Base(missing) = %q, want empty", got)
	}
}

func TestDescriptorsNeverNil(t *testing.T) {
	if got := NewRegistry().Descriptors(); got == nil {
		t.Fatal("empty registry returned a nil slice; it must serialise as []")
	}
}

// A tool with no category would render headless in the picker, so the registry
// refuses it at startup rather than letting the shell decide what to do.
func TestRegistryRejectsEmptyCategory(t *testing.T) {
	for _, category := range []string{"", "   "} {
		reg := NewRegistry()
		m := fakeModule{desc: Descriptor{ID: "nocat", Name: "No Category", Category: category}}
		err := reg.Add(m)
		if !errors.Is(err, ErrEmptyCategory) {
			t.Fatalf("Add(category=%q) = %v, want ErrEmptyCategory", category, err)
		}
		if got := len(reg.Descriptors()); got != 0 {
			t.Fatalf("rejected module was registered anyway: %d descriptors", got)
		}
	}
}
