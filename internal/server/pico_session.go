package server

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	"github.com/nxcybernet/forgesentinel/internal/protocol"
)

type PicoSession struct {
	peer         protocol.PeerInfo
	conn         *protocol.SecureConn
	onCompromise func(controlMessage)
	onClose      func()

	pending sync.Map
	closed  chan struct{}
	once    sync.Once
}

func NewPicoSession(peer protocol.PeerInfo, conn *protocol.SecureConn, onCompromise func(controlMessage), onClose func()) *PicoSession {
	return &PicoSession{
		peer:         peer,
		conn:         conn,
		onCompromise: onCompromise,
		onClose:      onClose,
		closed:       make(chan struct{}),
	}
}

func (p *PicoSession) Start() {
	go p.readLoop()
}

func (p *PicoSession) Close() {
	p.once.Do(func() {
		close(p.closed)
		_ = p.conn.Close()
		if p.onClose != nil {
			p.onClose()
		}
	})
}

func (p *PicoSession) RequestSignature(req chain.SignRequest, timeout time.Duration) (chain.SignatureResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return chain.SignatureResponse{}, fmt.Errorf("marshal sign request: %w", err)
	}

	ch := make(chan chain.SignatureResponse, 1)
	p.pending.Store(req.RequestID, ch)
	defer p.pending.Delete(req.RequestID)

	frame := protocol.Frame{Kind: protocol.KindSignReq, StreamID: req.RequestID, Payload: payload}
	if err := p.conn.WriteFrame(frame); err != nil {
		return chain.SignatureResponse{}, fmt.Errorf("send sign request: %w", err)
	}

	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		return chain.SignatureResponse{}, fmt.Errorf("timeout waiting for pico approval")
	case <-p.closed:
		return chain.SignatureResponse{}, fmt.Errorf("pico session closed")
	}
}

func (p *PicoSession) readLoop() {
	defer p.Close()

	for {
		frame, err := p.conn.ReadFrame()
		if err != nil {
			log.Printf("pico read loop stopped: %v", err)
			return
		}

		switch frame.Kind {
		case protocol.KindSignResp:
			var resp chain.SignatureResponse
			if err := json.Unmarshal(frame.Payload, &resp); err != nil {
				log.Printf("invalid pico signature response: %v", err)
				continue
			}
			pending, ok := p.pending.Load(resp.RequestID)
			if !ok {
				continue
			}
			ch, ok := pending.(chan chain.SignatureResponse)
			if !ok {
				continue
			}
			select {
			case ch <- resp:
			default:
			}
		case protocol.KindControl:
			var msg controlMessage
			if err := json.Unmarshal(frame.Payload, &msg); err != nil {
				log.Printf("invalid pico control message: %v", err)
				continue
			}
			if p.onCompromise != nil {
				p.onCompromise(msg)
			}
		default:
		}
	}
}
