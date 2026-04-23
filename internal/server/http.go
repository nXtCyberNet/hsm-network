package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nxcybernet/forgesentinel/internal/chain"
)

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Node-ID")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) runHTTP() error {
	mux := http.NewServeMux()
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		status, err := a.store.GetStatus(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		response := map[string]any{
			"status":           status,
			"signer_connected": a.getPico() != nil,
			"watchers":         a.hub.Count(),
		}
		writeJSON(w, response)
	})

	mux.HandleFunc("/api/verify", func(w http.ResponseWriter, r *http.Request) {
		report, err := a.store.VerifyChain(r.Context(), a.picoPublicKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, report)
	})

	mux.HandleFunc("/api/blocks", func(w http.ResponseWriter, r *http.Request) {
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				limit = parsed
			}
		}
		blocks, err := a.store.ListBlocks(r.Context(), limit)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, blocks)
	})

	mux.HandleFunc("/api/event", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()

		var event chain.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}

		nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
		if event.From == "" {
			event.From = "Web"
		}
		if event.SensorID == "" {
			if nodeID != "" {
				event.SensorID = nodeID
			} else {
				event.SensorID = "web-client"
			}
		}

		normalizeEvent(&event)
		if err := validateEvent(event); err != nil {
			writeJSON(w, clientAck{OK: false, Error: err.Error(), Frozen: false, Timestamp: time.Now().Unix()})
			return
		}

		block, err := a.processEvent(r.Context(), event)
		if err != nil {
			frozen := strings.Contains(strings.ToLower(err.Error()), "frozen")
			writeJSON(w, clientAck{OK: false, Error: err.Error(), Frozen: frozen, Timestamp: time.Now().Unix()})
			return
		}

		writeJSON(w, clientAck{OK: true, Block: block.Index, Frozen: false, Timestamp: time.Now().Unix()})
	})

	type e2eRegisterRequest struct {
		NodeID    string `json:"node_id"`
		PublicKey string `json:"public_key"`
	}

	mux.HandleFunc("/api/e2e/keys/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		defer r.Body.Close()

		var req e2eRegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}

		if err := a.registerE2EPublicKey(req.NodeID, req.PublicKey); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		writeJSON(w, map[string]any{"ok": true, "node_id": req.NodeID})
	})

	mux.HandleFunc("/api/e2e/keys", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]any{"keys": a.listE2EPublicKeys()})
	})

	mux.HandleFunc("/api/e2e/keys/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		nodeID := strings.TrimPrefix(r.URL.Path, "/api/e2e/keys/")
		nodeID = strings.TrimSpace(nodeID)
		if nodeID == "" {
			http.Error(w, "node_id is required", http.StatusBadRequest)
			return
		}

		publicKey, ok := a.getE2EPublicKey(nodeID)
		if !ok {
			http.Error(w, "key not found", http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]any{"node_id": nodeID, "public_key": publicKey})
	})

	mux.HandleFunc("/ws/chain", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		a.hub.Add(conn)

		status, _ := a.store.GetStatus(r.Context())
		a.hub.BroadcastJSON(wsEnvelope{Type: "status", Data: mustJSON(map[string]any{"status": status})})

		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				a.hub.Remove(conn)
				return
			}
		}
	})

	staticDir := filepath.Join("web", "dashboard")
	mux.Handle("/", http.FileServer(http.Dir(staticDir)))

	httpServer := &http.Server{
		Addr:              a.cfg.Server.HTTPListen,
		Handler:           corsMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("HTTP dashboard/API listener started on %s", a.cfg.Server.HTTPListen)
	a.httpServer = &httpServerRuntime{serve: httpServer.ListenAndServe, stop: httpServer.Shutdown}

	err := httpServer.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(value)
}

func mustJSON(value any) json.RawMessage {
	body, _ := json.Marshal(value)
	return body
}

func (a *App) verifyNow(ctx context.Context) {
	_, _ = a.store.VerifyChain(ctx, a.picoPublicKey)
}
