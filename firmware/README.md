# Firmware Layout

This folder contains firmware-side scaffolds that mirror the ForgeSentinel v1.0 message flow.

- `pico/pico_signer.c`: Pico trust-root signer loop in C.
- `pico/micropython/main.py`: Pico trust-root signer loop in MicroPython.
- `esp32/esp32_client.c`: ESP32 sensor event sender loop.

All firmware files are structured into standalone functions with concrete request/event processing paths. Board-specific crypto, GPIO, and transport drivers can be wired into the existing function boundaries without changing the protocol flow.
