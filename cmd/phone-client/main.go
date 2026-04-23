package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/client"
	"github.com/nxcybernet/forgesentinel/internal/e2e"
	"github.com/nxcybernet/forgesentinel/internal/keys"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "ForgeSentinel FSP server address")
	serverPubHex := flag.String("server-pub", "", "Server Ed25519 public key in hex")
	privateKeyHex := flag.String("private-key", "", "Client Ed25519 private key in hex")
	nodeID := flag.String("node-id", "phone-01", "Phone client node ID")
	sensorID := flag.String("sensor-id", "phone-01", "Sensor ID for events")
	e2eMode := flag.Bool("e2e", false, "Send optional user-to-user encrypted events")
	recipientID := flag.String("recipient-id", "", "Recipient node/user ID for --e2e mode")
	recipientPub := flag.String("recipient-pub", "", "Recipient X25519 public key (hex) for --e2e mode")
	message := flag.String("message", "", "Plaintext message for --e2e mode")
	interval := flag.Duration("interval", 5*time.Second, "Interval between generated events")
	once := flag.Bool("once", false, "Send one event then exit")
	flag.Parse()

	if *serverPubHex == "" || *privateKeyHex == "" {
		log.Fatal("flags --server-pub and --private-key are required")
	}
	if *e2eMode {
		if *recipientID == "" || *recipientPub == "" || *message == "" {
			log.Fatal("--e2e requires --recipient-id, --recipient-pub, and --message")
		}
	}

	serverPub, err := keys.ParseEd25519PublicHex(*serverPubHex)
	if err != nil {
		log.Fatalf("parse server public key: %v", err)
	}
	privateKey, err := keys.ParseEd25519PrivateHex(*privateKeyHex)
	if err != nil {
		log.Fatalf("parse phone private key: %v", err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)

	node, err := client.Dial(*address, protocol.Identity{
		Role:       "phone",
		NodeID:     *nodeID,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, serverPub, 1024*1024)
	if err != nil {
		log.Fatalf("connect phone client: %v", err)
	}
	defer node.Close()

	send := func() {
		event := chain.Event{}
		if *e2eMode {
			aad := []byte(fmt.Sprintf("%s|%s|%s", "Phone", *recipientID, "private_message"))
			env, err := e2e.EncryptForRecipient([]byte(*message), *recipientPub, aad)
			if err != nil {
				log.Printf("encrypt message failed: %v", err)
				return
			}
			event = chain.Event{
				Type:            "private_message",
				From:            "Phone",
				Desc:            "[ENCRYPTED_PAYLOAD]",
				SensorID:        *sensorID,
				Encrypted:       true,
				RecipientID:     *recipientID,
				E2EAlgorithm:    env.Algorithm,
				E2EEphemeralPub: env.EphemeralPub,
				E2ENonce:        env.Nonce,
				Ciphertext:      env.Ciphertext,
			}
		} else {
			event = chain.Event{
				Type:     "motion_detected",
				From:     "Phone",
				Desc:     fmt.Sprintf("Phone sensor pulse at %s", time.Now().Format(time.RFC3339)),
				SensorID: *sensorID,
			}
		}

		ack, err := node.SendEvent(event)
		if err != nil {
			log.Printf("send event failed: %v", err)
			return
		}
		if !ack.OK {
			log.Printf("event rejected: %s", ack.Error)
			return
		}
		log.Printf("event accepted in block #%d", ack.Block)
	}

	if *once {
		send()
		return
	}

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	send()
	for range ticker.C {
		send()
	}
}
