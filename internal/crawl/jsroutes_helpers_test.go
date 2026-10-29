package crawl

import "strings"

// Shared by the cgo and !cgo jsroutes test files; deliberately build-tag free.
// Prefixed to avoid colliding with helpers already in crawl_test.go.
func routeListHas(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func routeContainsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
