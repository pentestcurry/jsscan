package main

import (
	"fmt"
	"jsscan/internal/platform"
)

func main() {
	store, err := platform.OpenStore("/mnt/d/JS_SCANNER/JS_SCANNER/data/scans.db")
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	defer store.Close()

	scans, err := store.ListScans()
	if err != nil {
		fmt.Printf("Error listing scans: %v\n", err)
		return
	}

	for _, s := range scans {
		sc, err := store.GetScan(s.ID)
		if err != nil {
			continue
		}
		fmt.Printf("Scan: %s (%s) - Status: %s - Nuclei: %d\n", s.Domain, s.ID[:8], s.Status, len(sc.NucleiResults))
	}
}