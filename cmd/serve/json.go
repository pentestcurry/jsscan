package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	"jsscan/internal/platform"
)

func writeSSE(w http.ResponseWriter, flusher http.Flusher, ev platform.Event) {
	b, _ := json.Marshal(ev)
	fmt.Fprintf(w, "data: %s\n\n", b)
	flusher.Flush()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		log.Printf("writeJSON encode error: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func writeJSONL(w http.ResponseWriter, flusher http.Flusher, ev platform.StreamEvent) {
	b, _ := json.Marshal(ev)
	fmt.Fprintf(w, "%s\n", b)
	flusher.Flush()
}
