# Pico MicroPython Firmware

This folder contains a practical Pico W firmware runtime implemented in MicroPython.

## Files

- `main.py`: signer runtime with button approval, tamper detection, OLED status, and JSON-line transport.
- `config.example.json`: runtime configuration template.

## Why this option

MicroPython is the fastest path to bring up the hardware signer loop on a real Pico W.

## Required modules

- `ssd1306.py` (optional, for OLED)
- an `ed25519` module exposing `SigningKey(seed).sign(data)`

If `ed25519` is not available, the script can run in development mode with `allow_insecure_dev_sign=true`, but that mode is not cryptographically valid for production.

## Wiring defaults

- Button: GPIO14 (active-low with pull-up)
- Tamper switch: GPIO15 (active-low with pull-up)
- OLED SSD1306 I2C: SDA GPIO0, SCL GPIO1, I2C bus 0

## Transport contract

Input expected on USB serial stdin as JSON lines:

1. Envelope mode
`{"kind":3,"payload":{...SignRequest...}}`

2. Direct mode
`{...SignRequest...}`

Output is JSON lines:

- Signature response: `kind=4`
- Compromised broadcast: `kind=1` with `type=COMPROMISED`
- Error frame: `kind=1` with `type=ERROR`

## SignRequest fields

- `version`
- `request_id`
- `index`
- `ts`
- `event_hash`
- `prev_hash`
- `req_counter`
- `nonce`
- optional `signer_id`

## Run steps

1. Copy `main.py` to Pico as `/main.py`.
2. Copy config template and fill real key as `/config.json`.
3. Reboot Pico.
4. Send SignRequest JSON lines over serial.
5. Press button to approve each signing request.

Send the text `tamper` over serial or trigger tamper GPIO to force immediate chain-compromise broadcast.
