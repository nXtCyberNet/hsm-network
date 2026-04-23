# ForgeSentinel v1.0

ForgeSentinel is a hardware-rooted tamper-proof private log mesh built on a ForgeTunnel-style binary transport.

Core rule: **no Pico signature, no trust**.

## What This Repository Contains

- Go backend server with FSP listener, SQLite append-only chain storage, and verification API.
- Pico signer client (Go simulation) that approves and signs `Kind=3` sign requests.
- Phone and ESP32 event clients (Go simulations) that submit `Kind=2` event data.
- Native phone protocol clients in Kotlin and Swift for Android/iOS integration.
- Live dashboard with WebSocket block stream and `/api/verify` trigger.
- Embedded firmware implementations for Pico/ESP32 in C plus a Pico MicroPython signer runtime.

## Wire Framing

FSP-style framing used in this implementation:

1. `Length` (4 bytes)
2. `Kind` (1 byte)
3. `StreamID` (4 bytes)
4. `Nonce` (12 bytes, encrypted frames)
5. `Ciphertext + GCM tag`

Plain frames are used only during handshake. Data/control frames are AES-256-GCM encrypted with AAD bound to `Kind + StreamID`.

## Security Flow

- Mutual identity signatures with Ed25519 in handshake.
- Ephemeral X25519 key exchange for per-connection session key derivation.
- AES-256-GCM for encrypted transport.
- Canonical event hashing and hash-linked block chain in SQLite.
- Every valid block requires a Pico signature generated from canonical signing context.
- `COMPROMISED` control event freezes chain writes (`status=FROZEN`).

## Project Layout

- `cmd/server`: Go server entrypoint.
- `cmd/pico-signer`: Pico signer simulation.
- `cmd/phone-client`: Phone event simulation.
- `cmd/esp32-client`: ESP32 event simulation.
- `cmd/genkeys`: Ed25519 key generation helper.
- `cmd/e2e-keygen`: X25519 user E2E key generation helper.
- `cmd/e2e-encrypt`: Build encrypted private-message event payload.
- `cmd/e2e-decrypt`: Decrypt encrypted private-message event payload.
- `mobile/android`: Kotlin FSP client implementation.
- `mobile/ios`: Swift FSP client implementation.
- `internal/protocol`: Framing, encryption, handshake.
- `internal/e2e`: Optional user-to-user X25519 + AES-GCM encryption helpers.
- `internal/server`: Event processing, Pico orchestration, HTTP APIs.
- `internal/store`: SQLite chain store + verification.
- `web/dashboard`: Static dashboard UI.
- `firmware`: Pico and ESP32 firmware (C + Pico MicroPython runtime).

## Quick Start

### 1) Generate Keys

```bash
go run ./cmd/genkeys -name SERVER
go run ./cmd/genkeys -name PICO
go run ./cmd/genkeys -name PHONE
go run ./cmd/genkeys -name ESP32
```

### 2) Configure Server

Copy `configs/sentinel.example.yaml` and set:

- `security.server_private_key` = `SERVER_PRIVATE_KEY`
- `security.pico_public_key` = `PICO_PUBLIC_KEY`
- Optional allowlists for phone/esp32 public keys.

### 3) Start Server

```bash
go run ./cmd/server -config configs/sentinel.example.yaml
```

### 4) Start Hardware Signer (e.g. Raspberry Pi 4)

```bash
go run ./cmd/pico-signer # (Runs natively on Raspberry Pi 4) \
  -addr 127.0.0.1:8080 \
  -server-pub <SERVER_PUBLIC_KEY> \
  -private-key <PICO_PRIVATE_KEY>
```

Type `tamper` then Enter in the Pi terminal to trigger global chain freeze.

### 5) Start Phone Client

```bash
go run ./cmd/phone-client \
  -addr 127.0.0.1:8080 \
  -server-pub <SERVER_PUBLIC_KEY> \
  -private-key <PHONE_PRIVATE_KEY>
```

### 6) Start ESP32 Client

```bash
go run ./cmd/esp32-client \
  -addr 127.0.0.1:8080 \
  -server-pub <SERVER_PUBLIC_KEY> \
  -private-key <ESP32_PRIVATE_KEY>
```

### 7) Open Dashboard

Open `http://localhost:8090`.

Use **Verify Chain** to validate:

- Hash-link continuity.
- Event hash integrity.
- Pico signature validity.
- Block hash integrity.

## API Endpoints

- `GET /api/status`
- `GET /api/verify`
- `GET /api/blocks?limit=200`
- `GET /ws/chain` (WebSocket)
- `POST /api/event` (web/browser event ingestion)
- `POST /api/e2e/keys/register`
- `GET /api/e2e/keys`
- `GET /api/e2e/keys/{node_id}`

## Web-Only Client Mode

If native mobile apps are overkill for your current stage, use the built-in website client.

1. Start server as usual.
2. Open dashboard in browser (`/`).
3. Set your Node ID in the Identity section.
4. Send public events directly from the page.
5. For private messages:
  - Generate X25519 key pair in browser.
  - Register public key with server.
  - Choose Private mode and recipient ID.

In private mode, the server stores and broadcasts ciphertext envelope fields; only the intended recipient can decrypt locally.

## Notes

- The embedded C files now include deterministic parsing, canonical digest construction, frame generation, and transport loop scaffolds. Plug your board crypto/GPIO drivers into those boundaries for production deployment.
- The Pico MicroPython runtime is available in `firmware/pico/micropython/` for faster bring-up on real hardware.
- Native mobile clients include protocol framing and handshake orchestration; app-level crypto providers or platform keys should be connected for private-key operations.
- For production hardening, add secure key storage, strict key allowlists, robust JSON canonicalization strategy, and signed policy updates.

