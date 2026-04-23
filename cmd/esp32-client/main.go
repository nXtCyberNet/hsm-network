package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"log"
	"time"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/client"
	"github.com/nxcybernet/forgesentinel/internal/keys"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "ForgeSentinel FSP server address")
	serverPubHex := flag.String("server-pub", "", "Server Ed25519 public key in hex")
	privateKeyHex := flag.String("private-key", "", "ESP32 client Ed25519 private key in hex")
	nodeID := flag.String("node-id", "esp32-01", "ESP32 client node ID")
	sensorID := flag.String("sensor-id", "esp32-reed-01", "Sensor ID for events")
	interval := flag.Duration("interval", 7*time.Second, "Interval between generated events")
	once := flag.Bool("once", false, "Send one event then exit")
	flag.Parse()

	if *serverPubHex == "" || *privateKeyHex == "" {
		log.Fatal("flags --server-pub and --private-key are required")
	}

	serverPub, err := keys.ParseEd25519PublicHex(*serverPubHex)
	if err != nil {
		log.Fatalf("parse server public key: %v", err)
	}
	privateKey, err := keys.ParseEd25519PrivateHex(*privateKeyHex)
	if err != nil {
		log.Fatalf("parse ESP32 private key: %v", err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)

	node, err := client.Dial(*address, protocol.Identity{
		Role:       "esp32",
		NodeID:     *nodeID,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, serverPub, 1024*1024)
	if err != nil {
		log.Fatalf("connect esp32 client: %v", err)
	}
	defer node.Close()

	send := func() {
		event := chain.Event{
			Type:     "door_open",
			From:     "ESP32",
			Desc:     fmt.Sprintf("Reed switch trigger at %s", time.Now().Format(time.RFC3339)),
			SensorID: *sensorID,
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
