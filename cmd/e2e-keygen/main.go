package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/nxcybernet/forgesentinel/internal/e2e"
)

func main() {
	name := flag.String("name", "user", "Identifier used in output labels")
	flag.Parse()

	pub, priv, err := e2e.GenerateKeyPairHex()
	if err != nil {
		log.Fatalf("generate x25519 keypair: %v", err)
	}

	fmt.Printf("%s_E2E_PUBLIC_KEY=%s\n", *name, pub)
	fmt.Printf("%s_E2E_PRIVATE_KEY=%s\n", *name, priv)
}
