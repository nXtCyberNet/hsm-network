package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/config"
	"github.com/nxcybernet/forgesentinel/internal/keys"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
	"github.com/nxcybernet/forgesentinel/internal/store"
	"github.com/nxcybernet/forgesentinel/internal/ws"
)

type App struct {
	cfg            config.Config
	store          *store.SQLiteStore
	hub            *ws.Hub
	mqttBridge     *MQTTBridge
	identity       protocol.Identity
	picoPublicKey  ed25519.PublicKey
	allowedClients map[string]map[string]struct{}

	maxFrameSize int
	signTimeout  time.Duration

	reqCounter atomic.Uint64

	e2eKeysMu sync.RWMutex
	e2eKeys   map[string]string

	picoMu      sync.RWMutex
	picoSession *PicoSession

	listener   net.Listener
	httpServer *httpServerRuntime
}

type httpServerRuntime struct {
	serve func() error
	stop  func(context.Context) error
}

func New(cfg config.Config) (*App, error) {
	serverPriv, err := keys.ParseEd25519PrivateHex(cfg.Security.ServerPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("server private key: %w", err)
	}
	serverPub := serverPriv.Public().(ed25519.PublicKey)

	picoPub, err := keys.ParseEd25519PublicHex(cfg.Security.PicoPublicKey)
	if err != nil {
		return nil, fmt.Errorf("pico public key: %w", err)
	}

	db, err := store.NewSQLiteStore(cfg.Server.DatabasePath)
	if err != nil {
		return nil, err
	}

	mqttBridge, err := NewMQTTBridge(cfg.MQTT)
	if err != nil {
		log.Printf("Warning: failed to initialize MQTT bridge: %v", err)
	}

	app := &App{
		cfg:           cfg,
		store:         db,
		hub:           ws.NewHub(),
		mqttBridge:    mqttBridge,
		identity:      protocol.Identity{Role: "server", NodeID: "forgesentinel-server", PrivateKey: serverPriv, PublicKey: serverPub},
		picoPublicKey: picoPub,
		e2eKeys:       map[string]string{},

		allowedClients: protocol.BuildAllowlist(cfg.Security.AllowedClientPublicKey),
		maxFrameSize:   cfg.Runtime.MaxFrameSize,
		signTimeout:    cfg.SignTimeoutDuration(),
	}
	return app, nil
}

func (a *App) Run(ctx context.Context) error {
	errCh := make(chan error, 2)

	go func() {
		errCh <- a.runFSP()
	}()
	go func() {
		errCh <- a.runHTTP()
	}()

	select {
	case <-ctx.Done():
		return a.Shutdown(context.Background())
	case err := <-errCh:
		_ = a.Shutdown(context.Background())
		return err
	}
}

func (a *App) Shutdown(ctx context.Context) error {
	if a.mqttBridge != nil {
		a.mqttBridge.Close()
	}
	if a.listener != nil {
		_ = a.listener.Close()
	}
	if a.httpServer != nil && a.httpServer.stop != nil {
		_ = a.httpServer.stop(ctx)
	}
	if pico := a.getPico(); pico != nil {
		pico.Close()
	}
	if a.store != nil {
		_ = a.store.Close()
	}
	return nil
}

func (a *App) runFSP() error {
	listener, err := net.Listen("tcp", a.cfg.Server.FSPListen)
	if err != nil {
		return fmt.Errorf("listen FSP: %w", err)
	}
	a.listener = listener
	log.Printf("FSP listener started on %s", a.cfg.Server.FSPListen)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "closed") {
				return nil
			}
			log.Printf("accept connection error: %v", err)
			continue
		}
		go a.handleConnection(conn)
	}
}

func (a *App) handleConnection(conn net.Conn) {
	handshakeCfg := protocol.ServerHandshakeConfig{
		Identity:              a.identity,
		ExpectedPicoPublicKey: a.picoPublicKey,
		AllowedClients:        a.allowedClients,
		MaxFrameSize:          a.maxFrameSize,
	}

	peer, sessionKey, err := protocol.ServerHandshake(conn, handshakeCfg)
	if err != nil {
		log.Printf("handshake failed from %s: %v", conn.RemoteAddr(), err)
		_ = conn.Close()
		return
	}

	secureConn, err := protocol.NewSecureConn(conn, sessionKey, a.maxFrameSize)
	if err != nil {
		log.Printf("secure channel setup failed: %v", err)
		_ = conn.Close()
		return
	}

	log.Printf("accepted %s/%s from %s", peer.Role, peer.NodeID, conn.RemoteAddr())
	if peer.Role == "pico" {
		a.attachPico(peer, secureConn)
		return
	}
	a.handleEventClient(peer, secureConn)
}

func (a *App) handleEventClient(peer protocol.PeerInfo, conn *protocol.SecureConn) {
	defer conn.Close()

	for {
		frame, err := conn.ReadFrame()
		if err != nil {
			log.Printf("client %s read error: %v", peer.NodeID, err)
			return
		}
		if frame.Kind != protocol.KindData {
			continue
		}

		var event chain.Event
		if err := json.Unmarshal(frame.Payload, &event); err != nil {
			a.sendAck(conn, frame.StreamID, clientAck{OK: false, Error: "invalid event payload", Timestamp: time.Now().Unix()})
			continue
		}
		if event.From == "" {
			event.From = peer.Role
		}
		if event.SensorID == "" {
			event.SensorID = peer.NodeID
		}
		normalizeEvent(&event)
		if err := validateEvent(event); err != nil {
			a.sendAck(conn, frame.StreamID, clientAck{OK: false, Error: err.Error(), Timestamp: time.Now().Unix()})
			continue
		}

		block, err := a.processEvent(context.Background(), event)
		if err != nil {
			frozen := strings.Contains(strings.ToLower(err.Error()), "frozen")
			a.sendAck(conn, frame.StreamID, clientAck{OK: false, Error: err.Error(), Frozen: frozen, Timestamp: time.Now().Unix()})
			continue
		}

		a.sendAck(conn, frame.StreamID, clientAck{OK: true, Block: block.Index, Timestamp: time.Now().Unix()})
	}
}

func (a *App) processEvent(ctx context.Context, event chain.Event) (chain.Block, error) {
	status, err := a.store.GetStatus(ctx)
	if err != nil {
		return chain.Block{}, err
	}
	if status == "FROZEN" {
		return chain.Block{}, fmt.Errorf("chain is frozen")
	}

	pico := a.getPico()
	if pico == nil {
		return chain.Block{}, fmt.Errorf("no pico signer connected")
	}

	eventHash, err := chain.EventHashHex(event)
	if err != nil {
		return chain.Block{}, fmt.Errorf("hash event: %w", err)
	}
	index, err := a.store.NextIndex(ctx)
	if err != nil {
		return chain.Block{}, err
	}
	prevHash, err := a.store.LastHash(ctx)
	if err != nil {
		return chain.Block{}, err
	}

	counter := a.reqCounter.Add(1)
	nonce := randomHex(12)
	req := chain.SignRequest{
		Version:    1,
		RequestID:  uint32(counter),
		Index:      index,
		TS:         time.Now().Unix(),
		EventHash:  eventHash,
		PrevHash:   prevHash,
		SignerID:   "pico",
		ReqCounter: counter,
		Nonce:      nonce,
	}

	resp, err := pico.RequestSignature(req, a.signTimeout)
	if err != nil {
		return chain.Block{}, fmt.Errorf("pico signing request failed: %w", err)
	}
	if !resp.Approved {
		if resp.Reason == "" {
			resp.Reason = "pico rejected signing request"
		}
		return chain.Block{}, fmt.Errorf("%s", resp.Reason)
	}

	digest, err := chain.SigningDigest(req)
	if err != nil {
		return chain.Block{}, fmt.Errorf("digest for verification: %w", err)
	}
	sig, err := hex.DecodeString(resp.Signature)
	if err != nil {
		return chain.Block{}, fmt.Errorf("decode pico signature: %w", err)
	}
	if !ed25519.Verify(a.picoPublicKey, digest, sig) {
		return chain.Block{}, fmt.Errorf("invalid pico signature")
	}

	block := chain.Block{
		Index:      req.Index,
		TS:         req.TS,
		Event:      event,
		EventHash:  req.EventHash,
		PrevHash:   req.PrevHash,
		ReqCounter: req.ReqCounter,
		Nonce:      req.Nonce,
		Signature:  resp.Signature,
		Signer:     "pico",
		Verified:   true,
	}
	blockHash, err := chain.BlockHashHex(block)
	if err != nil {
		return chain.Block{}, fmt.Errorf("compute block hash: %w", err)
	}
	block.BlockHash = blockHash

	if err := a.store.AppendBlock(ctx, block); err != nil {
		return chain.Block{}, err
	}

	a.broadcast("block", block)
	return block, nil
}

func (a *App) handlePicoControl(msg controlMessage) {
	if strings.EqualFold(msg.Type, "COMPROMISED") {
		reason := msg.Reason
		if reason == "" {
			reason = "tamper switch triggered"
		}
		if err := a.freeze(reason); err != nil {
			log.Printf("freeze chain error: %v", err)
		}
	}
}

func (a *App) freeze(reason string) error {
	if err := a.store.SetStatus(context.Background(), "FROZEN"); err != nil {
		return err
	}
	payload := map[string]any{
		"status": "FROZEN",
		"reason": reason,
		"ts":     time.Now().Unix(),
	}
	a.broadcast("compromised", payload)
	return nil
}

func (a *App) attachPico(peer protocol.PeerInfo, conn *protocol.SecureConn) {
	session := NewPicoSession(peer, conn, a.handlePicoControl, a.onPicoDisconnect)
	old := a.replacePico(session)
	if old != nil {
		old.Close()
	}
	session.Start()

	payload := map[string]any{
		"connected": true,
		"node":      peer.NodeID,
		"ts":        time.Now().Unix(),
	}
	a.broadcast("signer_status", payload)
}

func (a *App) onPicoDisconnect() {
	payload := map[string]any{
		"connected": false,
		"ts":        time.Now().Unix(),
	}
	a.broadcast("signer_status", payload)
}

func (a *App) replacePico(session *PicoSession) *PicoSession {
	a.picoMu.Lock()
	defer a.picoMu.Unlock()
	old := a.picoSession
	a.picoSession = session
	return old
}

func (a *App) getPico() *PicoSession {
	a.picoMu.RLock()
	defer a.picoMu.RUnlock()
	return a.picoSession
}

func (a *App) sendAck(conn *protocol.SecureConn, streamID uint32, ack clientAck) {
	body, err := json.Marshal(ack)
	if err != nil {
		return
	}
	_ = conn.WriteFrame(protocol.Frame{Kind: protocol.KindControl, StreamID: streamID, Payload: body})
}

func (a *App) broadcast(kind string, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	a.hub.BroadcastJSON(wsEnvelope{Type: kind, Data: body})

	if a.mqttBridge != nil {
		if kind == "block" {
			if block, ok := payload.(chain.Block); ok {
				a.mqttBridge.PublishBlock(block)
			}
		} else {
			a.mqttBridge.PublishEvent(kind, payload)
		}
	}
}

func randomHex(size int) string {
	buf := make([]byte, size)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func normalizeEvent(event *chain.Event) {
	if event == nil {
		return
	}
	if event.Encrypted {
		if event.E2EAlgorithm == "" {
			event.E2EAlgorithm = "X25519-AES256-GCM"
		}
		if strings.TrimSpace(event.Desc) == "" {
			event.Desc = "[ENCRYPTED_PAYLOAD]"
		}
	}
}

func validateEvent(event chain.Event) error {
	if strings.TrimSpace(event.Type) == "" {
		return fmt.Errorf("event type is required")
	}
	if strings.TrimSpace(event.SensorID) == "" {
		return fmt.Errorf("sensor_id is required")
	}

	if !event.Encrypted {
		if strings.TrimSpace(event.Desc) == "" {
			return fmt.Errorf("desc is required for non-encrypted events")
		}
		return nil
	}

	if strings.TrimSpace(event.RecipientID) == "" {
		return fmt.Errorf("recipient_id is required for encrypted events")
	}
	if strings.TrimSpace(event.E2EEphemeralPub) == "" {
		return fmt.Errorf("e2e_ephemeral_pub is required for encrypted events")
	}
	if strings.TrimSpace(event.E2ENonce) == "" {
		return fmt.Errorf("e2e_nonce is required for encrypted events")
	}
	if strings.TrimSpace(event.Ciphertext) == "" {
		return fmt.Errorf("ciphertext is required for encrypted events")
	}
	if strings.TrimSpace(event.E2EAlgorithm) == "" {
		return fmt.Errorf("e2e_alg is required for encrypted events")
	}

	return nil
}

func (a *App) registerE2EPublicKey(nodeID string, publicKeyHex string) error {
	nodeID = strings.TrimSpace(nodeID)
	publicKeyHex = strings.ToLower(strings.TrimSpace(publicKeyHex))
	if nodeID == "" {
		return fmt.Errorf("node_id is required")
	}
	if publicKeyHex == "" {
		return fmt.Errorf("public_key is required")
	}
	decoded, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return fmt.Errorf("public_key is not valid hex")
	}
	if len(decoded) != 32 {
		return fmt.Errorf("public_key must be 32 bytes (x25519)")
	}

	a.e2eKeysMu.Lock()
	defer a.e2eKeysMu.Unlock()
	a.e2eKeys[nodeID] = publicKeyHex
	return nil
}

func (a *App) getE2EPublicKey(nodeID string) (string, bool) {
	nodeID = strings.TrimSpace(nodeID)
	a.e2eKeysMu.RLock()
	defer a.e2eKeysMu.RUnlock()
	value, ok := a.e2eKeys[nodeID]
	return value, ok
}

func (a *App) listE2EPublicKeys() map[string]string {
	a.e2eKeysMu.RLock()
	defer a.e2eKeysMu.RUnlock()
	out := make(map[string]string, len(a.e2eKeys))
	for k, v := range a.e2eKeys {
		out[k] = v
	}
	return out
}
