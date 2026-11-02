package secrets

import "testing"

func TestKnowledgeCatalogCompiles(t *testing.T) {
	catalog, err := DefaultKnowledge()
	if err != nil {
		t.Fatalf("load jsdetect catalog: %v", err)
	}
	if catalog.KnowledgeVersion == "" {
		t.Fatal("empty knowledge_version")
	}
	if len(catalog.Rows) < 10 {
		t.Fatalf("only %d rows", len(catalog.Rows))
	}
	if got := KnowledgeVersion(); got != catalog.KnowledgeVersion {
		t.Fatalf("KnowledgeVersion()=%q, catalog=%q", got, catalog.KnowledgeVersion)
	}
}

func TestKnowledgePackCoversRegistry(t *testing.T) {
	catalog, err := DefaultKnowledge()
	if err != nil {
		t.Fatalf("load jsdetect catalog: %v", err)
	}
	packed := map[string]bool{}
	for _, row := range catalog.Rows {
		if row.Type != "" {
			packed[row.Type] = true
		}
	}
	unmigrated, err := UnmigratedTypes()
	if err != nil {
		t.Fatalf("load unmigrated list: %v", err)
	}
	registry := RegistryTypes()
	for name := range packed {
		if !registry[name] {
			t.Errorf("pack type %q is not in the Go registry", name)
		}
	}
	for name := range registry {
		if !packed[name] && !unmigrated[name] {
			t.Errorf("registry type %q is neither packed nor explicitly unmigrated", name)
		}
	}
}

func TestKnowledgeRowsAreNeverUnsafe(t *testing.T) {
	catalog, err := DefaultKnowledge()
	if err != nil {
		t.Fatalf("load jsdetect catalog: %v", err)
	}
	for _, row := range catalog.Rows {
		if row.Status == "implemented" && row.Safety != "passive" {
			t.Errorf("%s: implemented detector is %q, not passive", row.ID, row.Safety)
		}
		if row.Status == "retired" && row.Pattern == "" && row.BenchRows > 0 {
			t.Errorf("%s: retired row carries bench rows without a pattern", row.ID)
		}
	}
}
