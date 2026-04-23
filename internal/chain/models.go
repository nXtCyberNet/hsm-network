package chain

import "encoding/json"

type Event struct {
	Type            string `json:"type"`
	From            string `json:"from"`
	Desc            string `json:"desc"`
	SensorID        string `json:"sensor_id"`
	Encrypted       bool   `json:"encrypted,omitempty"`
	RecipientID     string `json:"recipient_id,omitempty"`
	E2EAlgorithm    string `json:"e2e_alg,omitempty"`
	E2EEphemeralPub string `json:"e2e_ephemeral_pub,omitempty"`
	E2ENonce        string `json:"e2e_nonce,omitempty"`
	Ciphertext      string `json:"ciphertext,omitempty"`
}

type SignRequest struct {
	Version    uint8  `json:"version"`
	RequestID  uint32 `json:"request_id"`
	Index      uint64 `json:"index"`
	TS         int64  `json:"ts"`
	EventHash  string `json:"event_hash"`
	PrevHash   string `json:"prev_hash"`
	SignerID   string `json:"signer_id"`
	ReqCounter uint64 `json:"req_counter"`
	Nonce      string `json:"nonce"`
}

type SignatureResponse struct {
	Version   uint8  `json:"version"`
	RequestID uint32 `json:"request_id"`
	Approved  bool   `json:"approved"`
	Signature string `json:"signature"`
	Reason    string `json:"reason"`
}

type Block struct {
	Index      uint64 `json:"index"`
	TS         int64  `json:"ts"`
	Event      Event  `json:"event"`
	EventHash  string `json:"event_hash"`
	PrevHash   string `json:"prev_hash"`
	ReqCounter uint64 `json:"req_counter"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
	Signer     string `json:"signer"`
	Verified   bool   `json:"verified"`
	BlockHash  string `json:"block_hash"`
}

type VerifyReport struct {
	OK         bool     `json:"ok"`
	Checked    int      `json:"checked"`
	Status     string   `json:"status"`
	Violations []string `json:"violations"`
}

func (b Block) EventJSON() (string, error) {
	data, err := json.Marshal(b.Event)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
