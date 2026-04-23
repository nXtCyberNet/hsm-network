package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const handshakeVersion = 1

type Identity struct {
	Role       string
	NodeID     string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
}

type PeerInfo struct {
	Role      string
	NodeID    string
	PublicKey ed25519.PublicKey
}

type ServerHandshakeConfig struct {
	Identity              Identity
	ExpectedPicoPublicKey ed25519.PublicKey
	AllowedClients        map[string]map[string]struct{}
	MaxFrameSize          int
}

type ClientHandshakeConfig struct {
	Identity        Identity
	ServerPublicKey ed25519.PublicKey
	MaxFrameSize    int
}

type clientHello struct {
	Version   int    `json:"version"`
	Role      string `json:"role"`
	NodeID    string `json:"node_id"`
	StaticPub string `json:"static_pub"`
	EphPub    string `json:"eph_pub"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

type serverHello struct {
	Version     int    `json:"version"`
	ServerPub   string `json:"server_pub"`
	EphPub      string `json:"eph_pub"`
	Nonce       string `json:"nonce"`
	ClientEph   string `json:"client_eph"`
	ClientNonce string `json:"client_nonce"`
	Signature   string `json:"signature"`
}

func BuildAllowlist(input map[string][]string) map[string]map[string]struct{} {
	output := make(map[string]map[string]struct{}, len(input))
	for role, keys := range input {
		normRole := strings.ToLower(strings.TrimSpace(role))
		if normRole == "" {
			continue
		}
		if _, exists := output[normRole]; !exists {
			output[normRole] = map[string]struct{}{}
		}
		for _, item := range keys {
			norm := strings.ToLower(strings.TrimSpace(item))
			if norm == "" {
				continue
			}
			output[normRole][norm] = struct{}{}
		}
	}
	return output
}

func ClientHandshake(conn net.Conn, cfg ClientHandshakeConfig) (PeerInfo, []byte, error) {
	if err := validateIdentity(cfg.Identity); err != nil {
		return PeerInfo{}, nil, err
	}
	if len(cfg.ServerPublicKey) != ed25519.PublicKeySize {
		return PeerInfo{}, nil, fmt.Errorf("invalid server public key length")
	}

	clientPriv, clientPub, err := generateX25519KeyPair()
	if err != nil {
		return PeerInfo{}, nil, err
	}

	clientNonce := randomHex(16)
	hello := clientHello{
		Version:   handshakeVersion,
		Role:      strings.ToLower(cfg.Identity.Role),
		NodeID:    cfg.Identity.NodeID,
		StaticPub: hex.EncodeToString(cfg.Identity.PublicKey),
		EphPub:    hex.EncodeToString(clientPub[:]),
		Nonce:     clientNonce,
	}
	hello.Signature = signHex(cfg.Identity.PrivateKey, clientHelloMessage(hello))

	helloBody, err := json.Marshal(hello)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("marshal client hello: %w", err)
	}
	if err := WritePlainFrame(conn, KindHandshake, 0, helloBody); err != nil {
		return PeerInfo{}, nil, err
	}

	frame, err := ReadPlainFrame(conn, cfg.MaxFrameSize)
	if err != nil {
		return PeerInfo{}, nil, err
	}
	if frame.Kind != KindHandshake {
		return PeerInfo{}, nil, fmt.Errorf("expected handshake frame, got %d", frame.Kind)
	}

	var reply serverHello
	if err := json.Unmarshal(frame.Payload, &reply); err != nil {
		return PeerInfo{}, nil, fmt.Errorf("unmarshal server hello: %w", err)
	}
	if reply.Version != handshakeVersion {
		return PeerInfo{}, nil, fmt.Errorf("unsupported handshake version: %d", reply.Version)
	}

	serverStaticPub, err := decodeHexSized(reply.ServerPub, ed25519.PublicKeySize)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("server static key: %w", err)
	}
	if !bytes.Equal(serverStaticPub, cfg.ServerPublicKey) {
		return PeerInfo{}, nil, fmt.Errorf("server public key mismatch")
	}

	sig, err := decodeHexSized(reply.Signature, ed25519.SignatureSize)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("server signature: %w", err)
	}
	if !ed25519.Verify(serverStaticPub, serverHelloMessage(reply), sig) {
		return PeerInfo{}, nil, fmt.Errorf("invalid server handshake signature")
	}

	if reply.ClientEph != hello.EphPub || reply.ClientNonce != hello.Nonce {
		return PeerInfo{}, nil, fmt.Errorf("server hello does not bind client challenge")
	}

	serverEph, err := decodeHexSized(reply.EphPub, 32)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("server ephemeral key: %w", err)
	}
	shared, err := curve25519.X25519(clientPriv[:], serverEph)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("derive shared secret: %w", err)
	}

	sessionKey, err := deriveSessionKey(shared, hello.Nonce, reply.Nonce, hello.EphPub, reply.EphPub)
	if err != nil {
		return PeerInfo{}, nil, err
	}

	peer := PeerInfo{Role: "server", NodeID: "forgesentinel-server", PublicKey: serverStaticPub}
	return peer, sessionKey, nil
}

func ServerHandshake(conn net.Conn, cfg ServerHandshakeConfig) (PeerInfo, []byte, error) {
	if err := validateIdentity(cfg.Identity); err != nil {
		return PeerInfo{}, nil, err
	}
	if len(cfg.ExpectedPicoPublicKey) != ed25519.PublicKeySize {
		return PeerInfo{}, nil, fmt.Errorf("invalid expected pico public key")
	}

	frame, err := ReadPlainFrame(conn, cfg.MaxFrameSize)
	if err != nil {
		return PeerInfo{}, nil, err
	}
	if frame.Kind != KindHandshake {
		return PeerInfo{}, nil, fmt.Errorf("expected handshake frame, got %d", frame.Kind)
	}

	var hello clientHello
	if err := json.Unmarshal(frame.Payload, &hello); err != nil {
		return PeerInfo{}, nil, fmt.Errorf("unmarshal client hello: %w", err)
	}
	if hello.Version != handshakeVersion {
		return PeerInfo{}, nil, fmt.Errorf("unsupported handshake version: %d", hello.Version)
	}

	clientPub, err := decodeHexSized(hello.StaticPub, ed25519.PublicKeySize)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("client static key: %w", err)
	}
	clientSig, err := decodeHexSized(hello.Signature, ed25519.SignatureSize)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("client signature: %w", err)
	}
	if !ed25519.Verify(clientPub, clientHelloMessage(hello), clientSig) {
		return PeerInfo{}, nil, fmt.Errorf("invalid client handshake signature")
	}

	if err := validateClientPolicy(strings.ToLower(hello.Role), clientPub, cfg.AllowedClients, cfg.ExpectedPicoPublicKey); err != nil {
		return PeerInfo{}, nil, err
	}

	serverPriv, serverPub, err := generateX25519KeyPair()
	if err != nil {
		return PeerInfo{}, nil, err
	}
	serverNonce := randomHex(16)

	reply := serverHello{
		Version:     handshakeVersion,
		ServerPub:   hex.EncodeToString(cfg.Identity.PublicKey),
		EphPub:      hex.EncodeToString(serverPub[:]),
		Nonce:       serverNonce,
		ClientEph:   hello.EphPub,
		ClientNonce: hello.Nonce,
	}
	reply.Signature = signHex(cfg.Identity.PrivateKey, serverHelloMessage(reply))

	payload, err := json.Marshal(reply)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("marshal server hello: %w", err)
	}
	if err := WritePlainFrame(conn, KindHandshake, 0, payload); err != nil {
		return PeerInfo{}, nil, err
	}

	clientEph, err := decodeHexSized(hello.EphPub, 32)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("client ephemeral key: %w", err)
	}
	shared, err := curve25519.X25519(serverPriv[:], clientEph)
	if err != nil {
		return PeerInfo{}, nil, fmt.Errorf("derive shared secret: %w", err)
	}

	sessionKey, err := deriveSessionKey(shared, hello.Nonce, reply.Nonce, hello.EphPub, reply.EphPub)
	if err != nil {
		return PeerInfo{}, nil, err
	}

	peer := PeerInfo{Role: strings.ToLower(hello.Role), NodeID: hello.NodeID, PublicKey: clientPub}
	return peer, sessionKey, nil
}

func validateClientPolicy(role string, pub ed25519.PublicKey, allow map[string]map[string]struct{}, expectedPico ed25519.PublicKey) error {
	if role == "" {
		return fmt.Errorf("client role is required")
	}
	if role == "pico" {
		if !bytes.Equal(pub, expectedPico) {
			return fmt.Errorf("pico public key mismatch")
		}
		return nil
	}
	allowedForRole, exists := allow[role]
	if !exists || len(allowedForRole) == 0 {
		return nil
	}
	pubHex := strings.ToLower(hex.EncodeToString(pub))
	if _, ok := allowedForRole[pubHex]; !ok {
		return fmt.Errorf("client key not allowed for role %s", role)
	}
	return nil
}

func deriveSessionKey(shared []byte, clientNonce string, serverNonce string, clientEph string, serverEph string) ([]byte, error) {
	salt := []byte(clientNonce + ":" + serverNonce)
	info := []byte("ForgeSentinel-FSP-v1|" + clientEph + "|" + serverEph)
	reader := hkdf.New(sha256.New, shared, salt, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive session key: %w", err)
	}
	return key, nil
}

func clientHelloMessage(h clientHello) []byte {
	raw := fmt.Sprintf("client_hello|%d|%s|%s|%s|%s|%s", h.Version, h.Role, h.NodeID, h.StaticPub, h.EphPub, h.Nonce)
	hash := sha256.Sum256([]byte(raw))
	return hash[:]
}

func serverHelloMessage(h serverHello) []byte {
	raw := fmt.Sprintf("server_hello|%d|%s|%s|%s|%s|%s", h.Version, h.ServerPub, h.EphPub, h.Nonce, h.ClientEph, h.ClientNonce)
	hash := sha256.Sum256([]byte(raw))
	return hash[:]
}

func signHex(priv ed25519.PrivateKey, msg []byte) string {
	sig := ed25519.Sign(priv, msg)
	return hex.EncodeToString(sig)
}

func decodeHexSized(value string, expectedLen int) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if len(decoded) != expectedLen {
		return nil, fmt.Errorf("invalid length: got %d, want %d", len(decoded), expectedLen)
	}
	return decoded, nil
}

func validateIdentity(identity Identity) error {
	if identity.Role == "" {
		return fmt.Errorf("identity role is required")
	}
	if identity.NodeID == "" {
		return fmt.Errorf("identity node id is required")
	}
	if len(identity.PrivateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid identity private key length")
	}
	if len(identity.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid identity public key length")
	}
	return nil
}

func generateX25519KeyPair() ([32]byte, [32]byte, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("generate ephemeral private key: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return [32]byte{}, [32]byte{}, fmt.Errorf("generate ephemeral public key: %w", err)
	}

	var pub [32]byte
	copy(pub[:], pubSlice)
	return priv, pub, nil
}

func randomHex(size int) string {
	buf := make([]byte, size)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}
