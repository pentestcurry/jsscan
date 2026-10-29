//go:build !cgo

// The labelling measurement needs jsluice, which needs cgo. Without cgo this
// stub explains itself rather than failing to build — the same degradation
// rule the scanner's own cgo-only features follow.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "labeler needs the cgo build: go build with CGO_ENABLED=1")
	os.Exit(2)
}
