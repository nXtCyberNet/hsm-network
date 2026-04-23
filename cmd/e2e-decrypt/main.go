package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/e2e"
)

func main() {
	eventJSON := flag.String("event-json", "", "Encrypted event JSON string")
	eventFile := flag.String("event-file", "", "Path to file containing encrypted event JSON")
	recipientPriv := flag.String("recipient-private", "", "Recipient X25519 private key (hex)")
	flag.Parse()

	if *eventJSON == "" && *eventFile == "" {
		log.Fatal("either --event-json or --event-file is required")
	}
	if *recipientPriv == "" {
		log.Fatal("--recipient-private is required")
	}

	resolvedJSON := *eventJSON
	if *eventFile != "" {
		body, err := os.ReadFile(*eventFile)
		if err != nil {
			log.Fatalf("read event file: %v", err)
		}
		resolvedJSON = string(body)
	}

	var event chain.Event
	if err := json.Unmarshal([]byte(resolvedJSON), &event); err != nil {
		log.Fatalf("parse event json: %v", err)
	}
	if !event.Encrypted {
		log.Fatal("event is not marked encrypted")
	}

	aad := []byte(fmt.Sprintf("%s|%s|%s", event.From, event.RecipientID, event.Type))
	plaintext, err := e2e.DecryptWithPrivate(e2e.Envelope{
		Algorithm:    event.E2EAlgorithm,
		EphemeralPub: event.E2EEphemeralPub,
		Nonce:        event.E2ENonce,
		Ciphertext:   event.Ciphertext,
	}, *recipientPriv, aad)
	if err != nil {
		log.Fatalf("decrypt message: %v", err)
	}

	fmt.Println(string(plaintext))
}
