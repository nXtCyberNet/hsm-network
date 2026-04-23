# Privacy Architecture Decision

## Question

How should we prevent other users from reading message content while still allowing server broadcast delivery?

## Recommended Answer

Use **sender-side optional E2E encryption** with recipient public keys.

Do not rely on server-side encryption for private messages, because server-side encryption still exposes plaintext to the server.

## Two Modes

1. Public/Broadcast mode (current default)
- Plain event body is visible in broadcast payload.
- Good for non-sensitive events and telemetry.

2. Private/User-to-User mode (optional)
- Sender encrypts body with recipient public key.
- Server stores and forwards only ciphertext envelope.
- Non-recipients receive the event but cannot decrypt content.

## Why This Is Better

- Preserves compatibility with existing pipeline.
- Adds privacy without redesigning transport.
- Keeps Pico chain-signing model unchanged.
- Allows per-message privacy choice.

## Hardware in the Middle

Hardware is useful, but as key protection, not as a replacement for E2E protocol.

Best practical use:
- Keep E2E encryption in protocol.
- Use Pico/secure element to protect long-lived private keys and signing approvals.

That gives both:
- cryptographic privacy (protocol)
- stronger key theft resistance (hardware)
