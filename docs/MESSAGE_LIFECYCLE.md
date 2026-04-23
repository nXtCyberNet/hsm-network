# ForgeSentinel Message Lifecycle (Hardware-Focused)

This document explains the full flow with hardware in the loop: how a message is accepted, signed by the Hardware Trust Anchor (e.g. Raspberry Pi 4), stored, delivered, and optionally decrypted by the intended recipient.

## Hardware Role (Core Rule)

The Hardware Signer (Raspberry Pi 4) is the trust anchor for block admission.

- No valid hardware signature means no valid block.
- Server cannot finalize a block without a hardware signer response.
- Tamper alerts from the hardware can freeze the entire chain.

Relevant runtime paths:

- internal/server/pico_session.go (Server-side handler, note: keeping legacy 'pico' names in code)
- internal/server/app.go
- internal/store/sqlite.go
- cmd/pico-signer/main.go (FSP-connected signer client — runs natively on Raspberry Pi 4)

## End-to-End Flow (Normal Hardware-Approved Path)

### 0) Hardware Session Establishment

Before any user event is accepted:

1. Hardware Signer (Raspberry Pi 4) identity connects to server as role pico (legacy identifier).
2. Server verifies the Hardware Signer public key against configured pico_public_key.
3. Server keeps this connection as active signer session.

If the Hardware Signer is not connected, event processing fails with 
o pico signer connected.

### 1) Sender Sends Event to Server

Sender can be:

- FSP client over encrypted tunnel (Kind=2 Data frame), or
- Web client via POST /api/event.

For FSP clients, transport is encrypted with AES-256-GCM after X25519 + Ed25519 handshake.

### 2) Server Validates and Normalizes Event

Server reads event payload and validates fields.

- Public mode: expects standard event fields.
- Optional private mode: validates encrypted envelope fields (ecipient_id, e2e_nonce, ciphertext, etc.).

### 3) Server Prepares Hardware Signing Request

Server computes and prepares:

1. event_hash = SHA256(event_json)
2. index = next block index
3. prev_hash = hash of last block
4. eq_counter and random 
once
5. SignRequest digest context for Hardware Signer signature

### 4) Hardware Signer Approval + Signature

Server sends SignRequest to the signer session (Kind=3).

Hardware behavior:

1. Hardware Signer receives request (e.g., Raspberry Pi 4).
2. Hardware Signer may show an alert on its display or console.
3. Physical or automated approval policy is applied.
4. Hardware Signer signs canonical digest using its private key.
5. Hardware Signer replies SignatureResponse (Kind=4) with pproved=true|false.

If user rejects (or timeout), server rejects event and no block is written.

### 5) Server Verifies Hardware Signature

Server verifies returned signature against the configured pico_public_key (the Raspberry Pi 4's public key).

- If invalid: reject event and do not append block.
- If valid: proceed to commit block.

### 6) Server Commits Signed Block to SQLite

Server builds block object and computes lock_hash.

Stored block fields include:

- event_json
- event_hash
- prev_hash
- eq_counter
- 
once
- signature
- signer
- lock_hash

This creates a hash-linked, hardware-signed append-only chain.

### 7) Server Responds + Broadcasts

After commit:

1. Sender gets ack (ok, lock, error, rozen, 	imestamp).
2. Server broadcasts block to websocket subscribers (/ws/chain).
3. Other users can also fetch via /api/blocks.

## Hardware Tamper / Compromise Flow

If a tamper event is triggered on the Hardware Signer (Raspberry Pi 4):

1. Hardware Signer sends control message COMPROMISED (Kind=1).
2. Server handles control frame and sets chain status to FROZEN.
3. Server broadcasts compromised status to viewers.
4. New event writes are rejected with chain is frozen.

Result: hardware can halt the write pipeline globally.

## Receiver-Side Read and Decryption

### Public Events

- Receivers get normal JSON event content via websocket/API.
- No application-layer decryption is required.

### Optional Private Events (E2E)

- Sender encrypts content for recipient (X25519-AES256-GCM).
- Server stores and forwards ciphertext envelope fields only.
- Intended recipient decrypts locally with private key.
- Non-recipients receive the event but cannot read content.

Important: hardware still controls block admission/signing, while recipient privacy is handled by E2E message encryption.

## Reverse Direction (Other User Sends Back)

When another user sends a message, the same hardware path runs again:

1. Event arrives at server.
2. Server builds sign request.
3. Hardware Signer approves/signs.
4. Server verifies signature.
5. Server appends signed block.
6. Server broadcasts block.

Each message requires a fresh hardware-backed block signature cycle.

## Verification and Audit

/api/verify replays chain integrity checks:

1. Event hash consistency.
2. Prev-hash linkage.
3. Hardware Signer signature validity.
4. Block hash validity.

Any tampering breaks verification.

---

In short:

- Hardware Signer (Raspberry Pi 4) decides whether a message becomes a valid block.
- Server only finalizes blocks after successful signature verification against the hardware root.
- Optional E2E mode protects message privacy for recipient while keeping hardware-signed auditability.
