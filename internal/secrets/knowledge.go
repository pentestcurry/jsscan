package secrets

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
)

// KnowledgeRow is one compiled jsdetect record. Detection still runs from the Go
// registry in this wave; the pack is the validated, versioned source of record and
// the parity gate for the later pattern migration.
type KnowledgeRow struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Type           string          `json:"type"`
	Pattern        string          `json:"pattern"`
	Flags          string          `json:"flags"`
	Severity       string          `json:"severity"`
	Validator      string          `json:"validator"`
	Verifier       json.RawMessage `json:"verifier"`
	BenchRows      int             `json:"bench_rows"`
	PublicByDesign bool            `json:"public_by_design"`
	Safety         string          `json:"safety"`
	Status         string          `json:"status"`
	ReviewedAt     string          `json:"reviewed_at"`
	Source         string          `json:"source"`
	SourceURL      string          `json:"source_url"`
	RetrievedAt    string          `json:"retrieved_at"`
	RowHash        string          `json:"row_hash"`
}

// KnowledgeCatalog is the compiled pack.
type KnowledgeCatalog struct {
	SchemaVersion    int            `json:"schema_version"`
	Pack             string         `json:"pack"`
	KnowledgeVersion string         `json:"knowledge_version"`
	BuiltAt          string         `json:"built_at"`
	Rows             []KnowledgeRow `json:"rows"`
}

type unmigrated struct {
	Types []string `json:"types"`
}

var (
	knowledgeOnce    sync.Once
	knowledgeCatalog *KnowledgeCatalog
	knowledgeErr     error
)

// KnowledgeBase resolves the compiled artifact directory. The server runs from the
// repo root; tests run from this package, so the compile-time file path is the fallback.
func KnowledgeBase() string {
	if dir := os.Getenv("JSSCAN_KNOWLEDGE_DIR"); dir != "" {
		return dir
	}
	local := filepath.Join("data", "knowledge")
	if _, err := os.Stat(filepath.Join(local, "jsdetect", "catalog.json")); err == nil {
		return local
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return local
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "data", "knowledge"))
}

// LoadKnowledge reads and validates one catalog file.
func LoadKnowledge(path string) (*KnowledgeCatalog, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var catalog KnowledgeCatalog
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil, err
	}
	if err := ValidateKnowledge(&catalog); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &catalog, nil
}

// DefaultKnowledge loads data/knowledge/jsdetect/catalog.json once.
func DefaultKnowledge() (*KnowledgeCatalog, error) {
	knowledgeOnce.Do(func() {
		knowledgeCatalog, knowledgeErr = LoadKnowledge(
			filepath.Join(KnowledgeBase(), "jsdetect", "catalog.json"),
		)
	})
	return knowledgeCatalog, knowledgeErr
}

// KnowledgeVersion is the jsdetect pack version pinned on a scan; empty when the
// artifact is missing, which the caller must record as unpinned rather than invent.
func KnowledgeVersion() string {
	catalog, err := DefaultKnowledge()
	if err != nil || catalog == nil {
		return ""
	}
	return catalog.KnowledgeVersion
}

// ValidateKnowledge enforces the contract before the runtime trusts a row.
func ValidateKnowledge(catalog *KnowledgeCatalog) error {
	if catalog.SchemaVersion != 1 {
		return fmt.Errorf("schema %d is not 1", catalog.SchemaVersion)
	}
	if catalog.Pack != "jsdetect" {
		return fmt.Errorf("pack %q is not jsdetect", catalog.Pack)
	}
	if catalog.KnowledgeVersion == "" {
		return fmt.Errorf("missing knowledge_version")
	}
	seen := map[string]bool{}
	for _, row := range catalog.Rows {
		if row.ID == "" {
			return fmt.Errorf("row without id")
		}
		if row.Kind == "detector" && row.Type == "" {
			return fmt.Errorf("%s: detector without type", row.ID)
		}
		if seen[row.ID] {
			return fmt.Errorf("duplicate id %s", row.ID)
		}
		seen[row.ID] = true
		switch row.Status {
		case "implemented", "queued", "manual", "out_of_scope", "retired":
		default:
			return fmt.Errorf("%s: bad status %q", row.ID, row.Status)
		}
		if row.Pattern != "" {
			if _, err := regexp.Compile(row.Pattern); err != nil {
				return fmt.Errorf("%s: pattern: %w", row.ID, err)
			}
		}
		if row.Status == "implemented" {
			if row.Kind != "detector" {
				return fmt.Errorf("%s: only a detector may be implemented", row.ID)
			}
			if row.ReviewedAt == "" || row.Source == "" {
				return fmt.Errorf("%s: implemented without reviewed_at/source", row.ID)
			}
			if row.Safety != "passive" {
				return fmt.Errorf("%s: a detector may only be passive", row.ID)
			}
			if row.Pattern == "" {
				return fmt.Errorf("%s: implemented without a pattern", row.ID)
			}
		}
	}
	return nil
}

// RegistryTypes returns the detector type names the Go registry actually implements.
func RegistryTypes() map[string]bool {
	out := map[string]bool{}
	for _, pattern := range patterns {
		out[pattern.typeName] = true
	}
	return out
}

// UnmigratedTypes reads the explicit gap list next to the pack.
func UnmigratedTypes() (map[string]bool, error) {
	raw, err := os.ReadFile(filepath.Join(KnowledgeBase(), "jsdetect", "unmigrated.json"))
	if err != nil {
		return nil, err
	}
	var list unmigrated
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, name := range list.Types {
		out[name] = true
	}
	return out, nil
}
