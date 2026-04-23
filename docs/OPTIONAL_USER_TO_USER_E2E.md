# Optional User-to-User E2E Mode

This document describes how to solve the plaintext broadcast concern with an optional asymmetric-key mode.

## Problem

Current flow encrypts client-to-server transport (FSP AES-GCM), but server websocket broadcasts are JSON block objects.

That means everyone who can read broadcast payloads can see plaintext `event.desc` unless the app payload itself is encrypted.

## Recommended Fix

Use an **optional application-layer E2E envelope** for private user-to-user messages.

- Keep normal broadcast mode for public events.
- For private messages, sender encrypts payload with recipient public key.
- Server stores and relays only ciphertext metadata.
- Only recipient can decrypt with private key.

## Key Idea (Asymmetric Key)

Use X25519 key pairs for user message encryption.

1. User has private key (never shared).
2. User registers public key on server for discovery.
3. Sender fetches recipient public key.
4. Sender encrypts message to recipient using X25519-derived symmetric key + AES-256-GCM.
5. Server receives encrypted event and broadcasts it.
6. Non-recipients receive ciphertext but cannot decrypt.

## Optional Mode Behavior

- `encrypted=false` or absent:
  - Existing behavior (plaintext event payload).
- `encrypted=true`:
  - Requires `recipient_id`, `e2e_alg`, `e2e_ephemeral_pub`, `e2e_nonce`, `ciphertext`.
  - Server validates fields and stores/broadcasts opaque ciphertext envelope.

## Implemented Support in This Repository

### Event Fields

Optional encrypted fields in event model:

- `encrypted`
- `recipient_id`
- `e2e_alg`
- `e2e_ephemeral_pub`
- `e2e_nonce`
- `ciphertext`

### Crypto Package

`internal/e2e/x25519_aesgcm.go` provides:

- X25519 key generation
- public key derivation from private key
- encryption for recipient
- recipient-side decryption

### Server Key Registry Endpoints

- `POST /api/e2e/keys/register`
- `GET /api/e2e/keys`
- `GET /api/e2e/keys/{node_id}`

Register body example:

```json
{
  "node_id": "user-b",
  "public_key": "<32-byte-x25519-public-hex>"
}
```

### CLI Helpers

- `cmd/e2e-keygen`: generate X25519 keys
- `cmd/e2e-encrypt`: build encrypted event JSON envelope
- `cmd/e2e-decrypt`: decrypt encrypted event JSON

### Phone Client Optional E2E Mode

`cmd/phone-client` now supports:

- `--e2e`
- `--recipient-id`
- `--recipient-pub`
- `--message`

When enabled, it sends encrypted event payload fields instead of plaintext message content.

## Why Sender-Side Encryption Is Better Than Server-Side Encryption

If server encrypts plaintext for recipients, server still sees plaintext.

If sender encrypts directly for recipient, server cannot read the private message body.

This is stronger privacy and better aligned with zero-trust principles.

## Hardware Option (Pico) for Stronger Keys

You can add hardware-backed private keys for recipient decryption/signing policies.

Practical pattern:

1. Keep transport and E2E envelope as-is.
2. Move long-lived user private key operations into hardware (Pico/secure element).
3. Use software fallback only for development.

This improves key theft resistance but does not replace protocol-level encryption design.
