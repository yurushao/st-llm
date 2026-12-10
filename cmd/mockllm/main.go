// Command mockllm runs the fake LLM provider used for demos, load tests and conformance runs.
package main

import (
	"flag"
	"log"
	"net/http"

	"stllm/internal/mockllm"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:4010", "listen address")
	flag.Parse()
	log.Printf("mockllm listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, mockllm.New().Handler()))
}
