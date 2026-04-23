package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/nxcybernet/forgesentinel/internal/keys"
)

func main() {
	name := flag.String("name", "node", "Identifier used in output labels")
	flag.Parse()

	pub, priv, err := keys.GenerateKeyPair()
	if err != nil {
		log.Fatalf("generate keypair: %v", err)
	}

	fmt.Printf("%s_PUBLIC_KEY=%s\n", *name, keys.EncodePublicHex(pub))
	fmt.Printf("%s_PRIVATE_KEY=%s\n", *name, keys.EncodePrivateHex(priv))
}
