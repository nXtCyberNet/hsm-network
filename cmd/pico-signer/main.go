package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/client"
	"github.com/nxcybernet/forgesentinel/internal/keys"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
)

type controlMessage struct {
	Type      string `json:"type"`
	Reason    string `json:"reason,omitempty"`
	TS        int64  `json:"ts"`
	Signature string `json:"signature,omitempty"`
}

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "ForgeSentinel FSP server address")
	serverPubHex := flag.String("server-pub", "", "Server Ed25519 public key in hex")
	privateKeyHex := flag.String("private-key", "", "Pico Ed25519 private key in hex")
	nodeID := flag.String("node-id", "pico-01", "Pico signer node ID")
	manualApprove := flag.Bool("manual", false, "Require y/n prompt for each sign request")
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
		log.Fatalf("parse pico private key: %v", err)
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)

	node, err := client.Dial(*address, protocol.Identity{
		Role:       "pico",
		NodeID:     *nodeID,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
	}, serverPub, 1024*1024)
	if err != nil {
		log.Fatalf("connect pico signer: %v", err)
	}
	defer node.Close()

	log.Printf("Pico signer connected as %s", *nodeID)
	log.Printf("Type 'tamper' then Enter to trigger COMPROMISED state")

	if !*manualApprove {
		go listenForTamper(node, privateKey)
	}

	for {
		frame, err := node.ReadFrame()
		if err != nil {
			log.Fatalf("read frame: %v", err)
		}
		if frame.Kind != protocol.KindSignReq {
			continue
		}

		var req chain.SignRequest
		if err := json.Unmarshal(frame.Payload, &req); err != nil {
			log.Printf("invalid sign request payload: %v", err)
			continue
		}

		approved := true
		reason := ""
		if *manualApprove {
			choice := promptUser(req)
			switch choice {
			case "y":
				approved = true
			case "t":
				reason = "tamper switch triggered"
				if err := sendCompromised(node, privateKey, reason); err != nil {
					log.Printf("send compromised frame: %v", err)
				}
				approved = false
			default:
				approved = false
				reason = "manual reject"
			}
		}

		resp := chain.SignatureResponse{
			Version:   1,
			RequestID: req.RequestID,
			Approved:  approved,
			Reason:    reason,
		}
		if approved {
			digest, err := chain.SigningDigest(req)
			if err != nil {
				log.Printf("build signing digest: %v", err)
				resp.Approved = false
				resp.Reason = "digest error"
			} else {
				sig := ed25519.Sign(privateKey, digest)
				resp.Signature = hex.EncodeToString(sig)
			}
		}

		payload, err := json.Marshal(resp)
		if err != nil {
			log.Printf("encode sign response: %v", err)
			continue
		}
		if err := node.WriteFrame(protocol.Frame{Kind: protocol.KindSignResp, StreamID: req.RequestID, Payload: payload}); err != nil {
			log.Printf("send sign response: %v", err)
		}
	}
}

func promptUser(req chain.SignRequest) string {
	fmt.Printf("Sign block #%d from request %d? [y/n/t] ", req.Index, req.RequestID)
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(strings.ToLower(line))
	if line == "" {
		return "n"
	}
	return string(line[0])
}

func listenForTamper(node *client.Node, privateKey ed25519.PrivateKey) {
	reader := bufio.NewReader(os.Stdin)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		if strings.EqualFold(strings.TrimSpace(line), "tamper") {
			if err := sendCompromised(node, privateKey, "tamper switch triggered"); err != nil {
				log.Printf("send compromised frame: %v", err)
			}
		}
	}
}

func sendCompromised(node *client.Node, privateKey ed25519.PrivateKey, reason string) error {
	ts := time.Now().Unix()
	signRaw := fmt.Sprintf("COMPROMISED|%d|%s", ts, reason)
	h := sha256.Sum256([]byte(signRaw))
	sig := ed25519.Sign(privateKey, h[:])

	msg := controlMessage{
		Type:      "COMPROMISED",
		Reason:    reason,
		TS:        ts,
		Signature: hex.EncodeToString(sig),
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return node.WriteFrame(protocol.Frame{Kind: protocol.KindControl, StreamID: 0, Payload: body})
}
