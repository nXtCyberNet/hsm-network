package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/e2e"
)

func main() {
	message := flag.String("message", "", "Plaintext message to encrypt")
	recipientID := flag.String("recipient-id", "", "Recipient node/user ID")
	recipientPub := flag.String("recipient-pub", "", "Recipient X25519 public key (hex)")
	eventType := flag.String("type", "private_message", "Event type")
	from := flag.String("from", "sender", "Sender identifier")
	sensorID := flag.String("sensor-id", "sender-client", "Sender sensor/client ID")
	flag.Parse()

	if *message == "" {
		log.Fatal("--message is required")
	}
	if *recipientID == "" {
		log.Fatal("--recipient-id is required")
	}
	if *recipientPub == "" {
		log.Fatal("--recipient-pub is required")
	}

	aad := []byte(fmt.Sprintf("%s|%s|%s", *from, *recipientID, *eventType))
	env, err := e2e.EncryptForRecipient([]byte(*message), *recipientPub, aad)
	if err != nil {
		log.Fatalf("encrypt message: %v", err)
	}

	event := chain.Event{
		Type:            *eventType,
		From:            *from,
		Desc:            "[ENCRYPTED_PAYLOAD]",
		SensorID:        *sensorID,
		Encrypted:       true,
		RecipientID:     *recipientID,
		E2EAlgorithm:    env.Algorithm,
		E2EEphemeralPub: env.EphemeralPub,
		E2ENonce:        env.Nonce,
		Ciphertext:      env.Ciphertext,
	}

	body, err := json.MarshalIndent(event, "", "  ")
	if err != nil {
		log.Fatalf("marshal encrypted event: %v", err)
	}
	fmt.Println(string(body))
}
