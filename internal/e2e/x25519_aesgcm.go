package e2e

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const AlgorithmX25519AESGCM = "X25519-AES256-GCM"

type Envelope struct {
	Algorithm    string `json:"alg"`
	EphemeralPub string `json:"ephemeral_pub"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
}

func GenerateKeyPairHex() (string, string, error) {
	priv, pub, err := generateX25519KeyPair()
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(pub[:]), hex.EncodeToString(priv[:]), nil
}

func PublicKeyFromPrivateHex(privateHex string) (string, error) {
	priv, err := parseHex32(privateHex)
	if err != nil {
		return "", err
	}
	clampX25519Scalar(&priv)
	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("derive public key: %w", err)
	}
	return hex.EncodeToString(pubSlice), nil
}

func EncryptForRecipient(plaintext []byte, recipientPubHex string, aad []byte) (Envelope, error) {
	recipientPub, err := parseHex32(recipientPubHex)
	if err != nil {
		return Envelope{}, fmt.Errorf("parse recipient public key: %w", err)
	}

	ephPriv, ephPub, err := generateX25519KeyPair()
	if err != nil {
		return Envelope{}, err
	}

	shared, err := curve25519.X25519(ephPriv[:], recipientPub[:])
	if err != nil {
		return Envelope{}, fmt.Errorf("derive shared secret: %w", err)
	}

	key, err := deriveSymmetricKey(shared, ephPub[:], recipientPub[:])
	if err != nil {
		return Envelope{}, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	return Envelope{
		Algorithm:    AlgorithmX25519AESGCM,
		EphemeralPub: hex.EncodeToString(ephPub[:]),
		Nonce:        hex.EncodeToString(nonce),
		Ciphertext:   hex.EncodeToString(ciphertext),
	}, nil
}

func DecryptWithPrivate(envelope Envelope, recipientPrivateHex string, aad []byte) ([]byte, error) {
	if envelope.Algorithm != "" && envelope.Algorithm != AlgorithmX25519AESGCM {
		return nil, fmt.Errorf("unsupported algorithm: %s", envelope.Algorithm)
	}

	recipientPriv, err := parseHex32(recipientPrivateHex)
	if err != nil {
		return nil, fmt.Errorf("parse recipient private key: %w", err)
	}
	clampX25519Scalar(&recipientPriv)

	ephPub, err := parseHex32(envelope.EphemeralPub)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral pubkey: %w", err)
	}

	recipientPubSlice, err := curve25519.X25519(recipientPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("derive recipient public key: %w", err)
	}
	var recipientPub [32]byte
	copy(recipientPub[:], recipientPubSlice)

	shared, err := curve25519.X25519(recipientPriv[:], ephPub[:])
	if err != nil {
		return nil, fmt.Errorf("derive shared secret: %w", err)
	}

	key, err := deriveSymmetricKey(shared, ephPub[:], recipientPub[:])
	if err != nil {
		return nil, err
	}

	nonce, err := hex.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := hex.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt ciphertext: %w", err)
	}
	return plaintext, nil
}

func deriveSymmetricKey(shared []byte, ephemeralPub []byte, recipientPub []byte) ([]byte, error) {
	saltInput := make([]byte, 0, len(ephemeralPub)+len(recipientPub))
	saltInput = append(saltInput, ephemeralPub...)
	saltInput = append(saltInput, recipientPub...)
	saltHash := sha256.Sum256(saltInput)

	info := []byte("ForgeSentinel-E2E-v1")
	reader := hkdf.New(sha256.New, shared, saltHash[:], info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive symmetric key: %w", err)
	}
	return key, nil
}

func generateX25519KeyPair() ([32]byte, [32]byte, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("generate private key: %w", err)
	}
	clampX25519Scalar(&priv)

	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("derive public key: %w", err)
	}

	var pub [32]byte
	copy(pub[:], pubSlice)
	return priv, pub, nil
}

func parseHex32(value string) ([32]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return [32]byte{}, err
	}
	if len(decoded) != 32 {
		return [32]byte{}, fmt.Errorf("invalid length: got %d, want 32", len(decoded))
	}
	var out [32]byte
	copy(out[:], decoded)
	return out, nil
}

func clampX25519Scalar(priv *[32]byte) {
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
}
