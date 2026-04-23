# Mobile Clients

Native phone-side protocol implementations are provided here:

- `android/FspClient.kt`: Kotlin implementation of encrypted FSP framing and event send/ack path.
- `ios/FSPClient.swift`: Swift implementation of encrypted FSP framing and event send/ack path.

Both clients now include ForgeSentinel-compatible handshake orchestration (client/server hello verification and HKDF session key derivation). They still expose `setDerivedSessionKey` for tests or external key-management flows.
