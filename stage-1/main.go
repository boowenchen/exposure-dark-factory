package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
)

// This initial executable is deliberately small so the verifier can build and
// start the Stage 1 container while the API implementation is being filled in.
func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	http.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "not_found", "message": "unknown endpoint"}})
	})
	log.Printf("exposure listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}
