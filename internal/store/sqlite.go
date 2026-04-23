package store

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nxcybernet/forgesentinel/internal/chain"
	_ "modernc.org/sqlite"
)

const (
	statusNormal = "NORMAL"
	statusFrozen = "FROZEN"
)

type SQLiteStore struct {
	db *sql.DB
	mu sync.Mutex
}

func NewSQLiteStore(path string) (*SQLiteStore, error) {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}

	store := &SQLiteStore{db: db}
	if err := store.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func (s *SQLiteStore) initSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS blocks (
	block_index INTEGER PRIMARY KEY,
	ts INTEGER NOT NULL,
	event_json TEXT NOT NULL,
	event_hash TEXT NOT NULL,
	prev_hash TEXT NOT NULL,
	req_counter INTEGER NOT NULL,
	nonce TEXT NOT NULL,
	signature TEXT NOT NULL,
	signer TEXT NOT NULL,
	verified INTEGER NOT NULL,
	block_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

INSERT INTO meta(key, value)
VALUES('status', 'NORMAL')
ON CONFLICT(key) DO NOTHING;
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("initialize schema: %w", err)
	}
	return nil
}

func (s *SQLiteStore) GetStatus(ctx context.Context) (string, error) {
	var status string
	err := s.db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'status'").Scan(&status)
	if err != nil {
		return "", fmt.Errorf("query status: %w", err)
	}
	if status == "" {
		status = statusNormal
	}
	return strings.ToUpper(status), nil
}

func (s *SQLiteStore) SetStatus(ctx context.Context, status string) error {
	status = strings.ToUpper(strings.TrimSpace(status))
	if status != statusNormal && status != statusFrozen {
		return fmt.Errorf("invalid status %q", status)
	}
	_, err := s.db.ExecContext(ctx, "UPDATE meta SET value = ? WHERE key = 'status'", status)
	if err != nil {
		return fmt.Errorf("update status: %w", err)
	}
	return nil
}

func (s *SQLiteStore) LastHash(ctx context.Context) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, "SELECT block_hash FROM blocks ORDER BY block_index DESC LIMIT 1").Scan(&hash)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("query last hash: %w", err)
	}
	return hash, nil
}

func (s *SQLiteStore) NextIndex(ctx context.Context) (uint64, error) {
	var idx sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT MAX(block_index) FROM blocks").Scan(&idx)
	if err != nil {
		return 0, fmt.Errorf("query next index: %w", err)
	}
	if !idx.Valid {
		return 1, nil
	}
	return uint64(idx.Int64 + 1), nil
}

func (s *SQLiteStore) AppendBlock(ctx context.Context, block chain.Block) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin append transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var status string
	if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'status'").Scan(&status); err != nil {
		return fmt.Errorf("query status in append: %w", err)
	}
	if strings.ToUpper(status) == statusFrozen {
		return fmt.Errorf("chain is frozen")
	}

	eventJSON, err := block.EventJSON()
	if err != nil {
		return fmt.Errorf("marshal event json: %w", err)
	}

	query := `
INSERT INTO blocks (
	block_index, ts, event_json, event_hash, prev_hash,
	req_counter, nonce, signature, signer, verified, block_hash
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = tx.ExecContext(
		ctx,
		query,
		block.Index,
		block.TS,
		eventJSON,
		block.EventHash,
		block.PrevHash,
		block.ReqCounter,
		block.Nonce,
		block.Signature,
		block.Signer,
		boolToInt(block.Verified),
		block.BlockHash,
	)
	if err != nil {
		return fmt.Errorf("insert block: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit append transaction: %w", err)
	}

	return nil
}

func (s *SQLiteStore) ListBlocks(ctx context.Context, limit int) ([]chain.Block, error) {
	query := `
SELECT block_index, ts, event_json, event_hash, prev_hash,
       req_counter, nonce, signature, signer, verified, block_hash
FROM blocks
ORDER BY block_index DESC`
	args := []any{}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list blocks: %w", err)
	}
	defer rows.Close()

	blocks := make([]chain.Block, 0)
	for rows.Next() {
		var (
			block     chain.Block
			eventJSON string
			verified  int
		)
		if err := rows.Scan(
			&block.Index,
			&block.TS,
			&eventJSON,
			&block.EventHash,
			&block.PrevHash,
			&block.ReqCounter,
			&block.Nonce,
			&block.Signature,
			&block.Signer,
			&verified,
			&block.BlockHash,
		); err != nil {
			return nil, fmt.Errorf("scan block row: %w", err)
		}
		block.Verified = verified == 1
		if err := json.Unmarshal([]byte(eventJSON), &block.Event); err != nil {
			return nil, fmt.Errorf("unmarshal block event json: %w", err)
		}
		blocks = append(blocks, block)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate blocks: %w", err)
	}

	for i, j := 0, len(blocks)-1; i < j; i, j = i+1, j-1 {
		blocks[i], blocks[j] = blocks[j], blocks[i]
	}

	return blocks, nil
}

func (s *SQLiteStore) VerifyChain(ctx context.Context, picoPub ed25519.PublicKey) (chain.VerifyReport, error) {
	report := chain.VerifyReport{OK: true, Violations: []string{}}
	status, err := s.GetStatus(ctx)
	if err != nil {
		return report, err
	}
	report.Status = status

	blocks, err := s.ListBlocks(ctx, 0)
	if err != nil {
		return report, err
	}
	report.Checked = len(blocks)

	prevHash := ""
	for _, block := range blocks {
		eventHash, err := chain.EventHashHex(block.Event)
		if err != nil {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d event hash error: %v", block.Index, err))
			continue
		}
		if eventHash != block.EventHash {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d event hash mismatch", block.Index))
		}

		if block.PrevHash != prevHash {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d prev_hash mismatch", block.Index))
		}

		signReq := chain.SignRequest{
			Version:    1,
			Index:      block.Index,
			TS:         block.TS,
			EventHash:  block.EventHash,
			PrevHash:   block.PrevHash,
			SignerID:   block.Signer,
			ReqCounter: block.ReqCounter,
			Nonce:      block.Nonce,
		}
		digest, err := chain.SigningDigest(signReq)
		if err != nil {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d digest error: %v", block.Index, err))
		} else {
			sig, err := hex.DecodeString(block.Signature)
			if err != nil {
				report.Violations = append(report.Violations, fmt.Sprintf("block %d signature decode error", block.Index))
			} else if !ed25519.Verify(picoPub, digest, sig) {
				report.Violations = append(report.Violations, fmt.Sprintf("block %d invalid pico signature", block.Index))
			}
		}

		computedBlockHash, err := chain.BlockHashHex(block)
		if err != nil {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d block hash error: %v", block.Index, err))
		} else if computedBlockHash != block.BlockHash {
			report.Violations = append(report.Violations, fmt.Sprintf("block %d block hash mismatch", block.Index))
		}

		prevHash = block.BlockHash
	}

	if len(report.Violations) > 0 {
		report.OK = false
	}
	return report, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
