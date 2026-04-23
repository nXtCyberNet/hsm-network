package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type signingContext struct {
	Version    uint8  `json:"version"`
	Index      uint64 `json:"index"`
	TS         int64  `json:"ts"`
	EventHash  string `json:"event_hash"`
	PrevHash   string `json:"prev_hash"`
	SignerID   string `json:"signer_id"`
	ReqCounter uint64 `json:"req_counter"`
	Nonce      string `json:"nonce"`
}

type blockContext struct {
	Index      uint64 `json:"index"`
	TS         int64  `json:"ts"`
	EventHash  string `json:"event_hash"`
	PrevHash   string `json:"prev_hash"`
	ReqCounter uint64 `json:"req_counter"`
	Nonce      string `json:"nonce"`
	Signature  string `json:"signature"`
	Signer     string `json:"signer"`
}

func EventHashHex(event Event) (string, error) {
	body, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func SigningDigest(req SignRequest) ([]byte, error) {
	ctx := signingContext{
		Version:    req.Version,
		Index:      req.Index,
		TS:         req.TS,
		EventHash:  req.EventHash,
		PrevHash:   req.PrevHash,
		SignerID:   req.SignerID,
		ReqCounter: req.ReqCounter,
		Nonce:      req.Nonce,
	}
	body, err := json.Marshal(ctx)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return sum[:], nil
}

func BlockHashHex(block Block) (string, error) {
	ctx := blockContext{
		Index:      block.Index,
		TS:         block.TS,
		EventHash:  block.EventHash,
		PrevHash:   block.PrevHash,
		ReqCounter: block.ReqCounter,
		Nonce:      block.Nonce,
		Signature:  block.Signature,
		Signer:     block.Signer,
	}
	body, err := json.Marshal(ctx)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}
