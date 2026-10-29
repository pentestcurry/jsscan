package enum

import (
	"context"
	"testing"
)

func TestCompareOnlyThis(t *testing.T) {
	a := stub{label: "a", names: []string{"x.example.com", "y.example.com"}}
	b := stub{label: "b", names: []string{"y.example.com", "z.example.com"}}
	res, err := Compare(context.Background(), "example.com", []Source{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if res.Union != 3 {
		t.Fatalf("union=%d", res.Union)
	}
	by := map[string]SourceScore{}
	for _, s := range res.Sources {
		by[s.Name] = s
	}
	if by["a"].OnlyThis != 1 || by["b"].OnlyThis != 1 {
		t.Fatalf("%+v", res.Sources)
	}
	if res.Overlap["a|b"] != 1 {
		t.Fatalf("overlap=%v", res.Overlap)
	}
	if len(res.Names) != 3 {
		t.Fatalf("names=%d", len(res.Names))
	}
	srcs := map[string][]string{}
	for _, n := range res.Names {
		srcs[n.Name] = n.Sources
	}
	if got := srcs["x.example.com"]; len(got) != 1 || got[0] != "a" {
		t.Fatalf("attribution x: %v", srcs)
	}
	if got := srcs["y.example.com"]; len(got) != 2 {
		t.Fatalf("attribution y: %v", srcs)
	}
}
