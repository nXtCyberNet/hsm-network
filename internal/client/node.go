package client

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
)

type EventAck struct {
	OK        bool   `json:"ok"`
	Block     uint64 `json:"block,omitempty"`
	Error     string `json:"error,omitempty"`
	Frozen    bool   `json:"frozen"`
	Timestamp int64  `json:"timestamp"`
}

type Node struct {
	secureConn *protocol.SecureConn
	streamID   atomic.Uint32
}

func Dial(address string, identity protocol.Identity, serverPub ed25519.PublicKey, maxFrameSize int) (*Node, error) {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}

	_, key, err := protocol.ClientHandshake(conn, protocol.ClientHandshakeConfig{
		Identity:        identity,
		ServerPublicKey: serverPub,
		MaxFrameSize:    maxFrameSize,
	})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("handshake: %w", err)
	}

	secureConn, err := protocol.NewSecureConn(conn, key, maxFrameSize)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("secure channel setup: %w", err)
	}

	node := &Node{secureConn: secureConn}
	node.streamID.Store(1)
	return node, nil
}

func (n *Node) Close() error {
	return n.secureConn.Close()
}

func (n *Node) SendEvent(event chain.Event) (EventAck, error) {
	streamID := n.streamID.Add(1)
	body, err := json.Marshal(event)
	if err != nil {
		return EventAck{}, fmt.Errorf("marshal event: %w", err)
	}
	if err := n.secureConn.WriteFrame(protocol.Frame{Kind: protocol.KindData, StreamID: streamID, Payload: body}); err != nil {
		return EventAck{}, fmt.Errorf("send event frame: %w", err)
	}

	frame, err := n.secureConn.ReadFrame()
	if err != nil {
		return EventAck{}, fmt.Errorf("read ack frame: %w", err)
	}
	if frame.Kind != protocol.KindControl {
		return EventAck{}, fmt.Errorf("expected control ack, got kind=%d", frame.Kind)
	}

	var ack EventAck
	if err := json.Unmarshal(frame.Payload, &ack); err != nil {
		return EventAck{}, fmt.Errorf("decode ack payload: %w", err)
	}
	return ack, nil
}

func (n *Node) ReadFrame() (protocol.Frame, error) {
	return n.secureConn.ReadFrame()
}

func (n *Node) WriteFrame(frame protocol.Frame) error {
	return n.secureConn.WriteFrame(frame)
}
