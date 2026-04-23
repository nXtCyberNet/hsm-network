package server

import "encoding/json"

type controlMessage struct {
	Type      string `json:"type"`
	Reason    string `json:"reason,omitempty"`
	TS        int64  `json:"ts"`
	Signature string `json:"signature,omitempty"`
}

type clientAck struct {
	OK        bool   `json:"ok"`
	Block     uint64 `json:"block,omitempty"`
	Error     string `json:"error,omitempty"`
	Frozen    bool   `json:"frozen"`
	Timestamp int64  `json:"timestamp"`
}

type wsEnvelope struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}
