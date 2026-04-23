package main

import (
	"flag"
	"log"
	"net/http"
	"path/filepath"
)

func main() {
	listen := flag.String("listen", ":3000", "Dashboard listen address")
	dir := flag.String("dir", "web/dashboard", "Path to dashboard static files")
	flag.Parse()

	absDir, err := filepath.Abs(*dir)
	if err != nil {
		log.Fatalf("failed to resolve directory: %v", err)
	}

	log.Printf("Starting standalone dashboard on %s", *listen)
	log.Printf("Serving files from %s", absDir)

	err = http.ListenAndServe(*listen, http.FileServer(http.Dir(absDir)))
	if err != nil {
		log.Fatalf("server exited: %v", err)
	}
}
