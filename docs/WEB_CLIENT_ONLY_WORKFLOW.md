# Web Client Only Workflow

This guide is for running ForgeSentinel without native mobile apps.

## Why this mode

For early-stage builds, a browser client is faster to iterate than Android/iOS app development.

## What was added

- Browser can submit events through `POST /api/event`.
- Dashboard includes sender controls (public + private modes).
- Dashboard includes optional X25519 key generation and key registration.
- Browser can decrypt private messages intended for its Node ID.

## Start

1. Run server.
2. Open dashboard URL.
3. Set Node ID in Identity panel.

## Public Message Flow

1. Choose `Public Event`.
2. Enter message.
3. Click `Send`.

Message is visible to all viewers by design.

## Private Message Flow (Optional)

1. Each recipient generates X25519 key pair in browser.
2. Recipient clicks `Register Public Key`.
3. Sender chooses `Private (E2E)` mode.
4. Sender enters recipient Node ID and message.
5. Sender clicks `Send`.

Server stores and relays encrypted envelope fields (`ciphertext`, nonce, ephemeral key).
Only recipient browser with matching private key can decrypt.

## Security Notes

- Transport security for browser depends on HTTPS deployment in real environments.
- E2E private mode protects message content from other users and observers.
- Keep private keys local in browser storage for development; use stronger key custody in production.
