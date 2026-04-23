import sys
import time
import json
import hashlib
import ubinascii

from machine import Pin

try:
    import uselect as select
except ImportError:
    import select

try:
    from machine import I2C
except ImportError:
    I2C = None

try:
    import ssd1306
except ImportError:
    ssd1306 = None

DEFAULT_CONFIG = {
    "node_id": "pico-01",
    "private_key_hex": "",
    "allow_insecure_dev_sign": False,
    "button_pin": 14,
    "button_active_low": True,
    "button_pull_up": True,
    "tamper_pin": 15,
    "tamper_active_low": True,
    "tamper_pull_up": True,
    "approval_timeout_ms": 30000,
    "transport_poll_ms": 100,
    "oled_enabled": True,
    "oled_sda_pin": 0,
    "oled_scl_pin": 1,
    "oled_i2c_id": 0,
    "oled_width": 128,
    "oled_height": 64,
}


def load_config(path="config.json"):
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(path, "r") as handle:
            loaded = json.load(handle)
            if isinstance(loaded, dict):
                for key in loaded:
                    cfg[key] = loaded[key]
    except OSError:
        pass
    return cfg


def json_q(value):
    return json.dumps(value)


def canonical_signing_json(req):
    return (
        "{"
        "\"version\":%d,"
        "\"index\":%d,"
        "\"ts\":%d,"
        "\"event_hash\":%s,"
        "\"prev_hash\":%s,"
        "\"signer_id\":%s,"
        "\"req_counter\":%d,"
        "\"nonce\":%s"
        "}"
        % (
            int(req["version"]),
            int(req["index"]),
            int(req["ts"]),
            json_q(req["event_hash"]),
            json_q(req["prev_hash"]),
            json_q(req["signer_id"]),
            int(req["req_counter"]),
            json_q(req["nonce"]),
        )
    )


def hex_to_bytes(value):
    return ubinascii.unhexlify(value)


def bytes_to_hex(value):
    return ubinascii.hexlify(value).decode()


def create_signer(private_key_hex, allow_insecure_dev_sign):
    key_bytes = hex_to_bytes(private_key_hex)
    if len(key_bytes) == 64:
        seed = key_bytes[:32]
    elif len(key_bytes) == 32:
        seed = key_bytes
    else:
        raise ValueError("private key must be 32 or 64 bytes in hex")

    try:
        import ed25519
    except ImportError:
        ed25519 = None

    if ed25519 is not None and hasattr(ed25519, "SigningKey"):
        return Ed25519Signer(ed25519.SigningKey(seed))

    if allow_insecure_dev_sign:
        return DevSigner(seed)

    raise RuntimeError(
        "ed25519 module not available; install one or set allow_insecure_dev_sign=true for development only"
    )


class Ed25519Signer:
    def __init__(self, signing_key):
        self._signing_key = signing_key

    def sign(self, digest):
        sig = self._signing_key.sign(digest)
        if isinstance(sig, tuple):
            sig = sig[0]
        if isinstance(sig, str):
            sig = sig.encode()
        if len(sig) < 64:
            raise ValueError("signature shorter than 64 bytes")
        return sig[:64]


class DevSigner:
    def __init__(self, seed):
        self._seed = seed

    def sign(self, digest):
        part_a = hashlib.sha256(self._seed + digest + b"A").digest()
        part_b = hashlib.sha256(self._seed + digest + b"B").digest()
        return part_a + part_b


class PicoSentinel:
    def __init__(self, cfg):
        self.cfg = cfg
        self.compromised = False
        self.compromise_sent = False
        self.poll = select.poll()
        self.poll.register(sys.stdin, select.POLLIN)

        if not cfg.get("private_key_hex"):
            raise ValueError("private_key_hex is required")
        self.signer = create_signer(
            private_key_hex=cfg["private_key_hex"],
            allow_insecure_dev_sign=bool(cfg.get("allow_insecure_dev_sign", False)),
        )

        button_pull = Pin.PULL_UP if cfg.get("button_pull_up", True) else None
        tamper_pull = Pin.PULL_UP if cfg.get("tamper_pull_up", True) else None

        self.button = Pin(int(cfg["button_pin"]), Pin.IN, button_pull)
        self.tamper = Pin(int(cfg["tamper_pin"]), Pin.IN, tamper_pull)

        trigger = Pin.IRQ_FALLING | Pin.IRQ_RISING
        self.tamper.irq(handler=self._on_tamper_irq, trigger=trigger)

        self.display = self._init_oled()
        self._show("ForgeSentinel", "Pico ready", cfg.get("node_id", "pico"))

    def _init_oled(self):
        if not self.cfg.get("oled_enabled", True):
            return None
        if I2C is None or ssd1306 is None:
            return None
        try:
            i2c = I2C(
                int(self.cfg.get("oled_i2c_id", 0)),
                sda=Pin(int(self.cfg.get("oled_sda_pin", 0))),
                scl=Pin(int(self.cfg.get("oled_scl_pin", 1))),
                freq=400000,
            )
            return ssd1306.SSD1306_I2C(
                int(self.cfg.get("oled_width", 128)),
                int(self.cfg.get("oled_height", 64)),
                i2c,
            )
        except Exception:
            return None

    def _show(self, line1, line2="", line3=""):
        if self.display is None:
            sys.stderr.write("[OLED] %s | %s | %s\n" % (line1, line2, line3))
            return
        self.display.fill(0)
        self.display.text(line1[:21], 0, 0)
        self.display.text(line2[:21], 0, 12)
        self.display.text(line3[:21], 0, 24)
        self.display.show()

    def _tamper_active(self):
        value = self.tamper.value()
        if self.cfg.get("tamper_active_low", True):
            return value == 0
        return value == 1

    def _button_active(self):
        value = self.button.value()
        if self.cfg.get("button_active_low", True):
            return value == 0
        return value == 1

    def _on_tamper_irq(self, _pin):
        if self._tamper_active():
            self.compromised = True

    def _write_json_line(self, obj):
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

    def _build_compromised_payload(self, reason):
        ts = int(time.time())
        raw = ("COMPROMISED|%d|%s" % (ts, reason)).encode()
        digest = hashlib.sha256(raw).digest()
        signature = bytes_to_hex(self.signer.sign(digest))
        return {
            "kind": 1,
            "stream_id": 0,
            "payload": {
                "type": "COMPROMISED",
                "reason": reason,
                "ts": ts,
                "signature": signature,
            },
        }

    def _send_compromised_once(self, reason):
        if self.compromise_sent:
            return
        self._show("HARDWARE ALERT", "COMPROMISED", reason)
        self._write_json_line(self._build_compromised_payload(reason))
        self.compromise_sent = True

    def _wait_for_button_approval(self):
        timeout_ms = int(self.cfg.get("approval_timeout_ms", 30000))
        started = time.ticks_ms()
        while time.ticks_diff(time.ticks_ms(), started) < timeout_ms:
            if self.compromised:
                return False, "tamper switch triggered"

            if self._button_active():
                time.sleep_ms(40)
                if self._button_active():
                    while self._button_active():
                        time.sleep_ms(10)
                    return True, "approved"

            time.sleep_ms(20)
        return False, "approval timeout"

    def _normalize_sign_request(self, payload):
        required = [
            "version",
            "request_id",
            "index",
            "ts",
            "event_hash",
            "prev_hash",
            "req_counter",
            "nonce",
        ]
        for key in required:
            if key not in payload:
                raise ValueError("missing field: %s" % key)

        return {
            "version": int(payload["version"]),
            "request_id": int(payload["request_id"]),
            "index": int(payload["index"]),
            "ts": int(payload["ts"]),
            "event_hash": str(payload["event_hash"]),
            "prev_hash": str(payload["prev_hash"]),
            "signer_id": str(payload.get("signer_id", "pico")),
            "req_counter": int(payload["req_counter"]),
            "nonce": str(payload["nonce"]),
        }

    def _signature_response(self, req, approved, reason, signature_hex):
        return {
            "kind": 4,
            "stream_id": int(req["request_id"]),
            "payload": {
                "version": 1,
                "request_id": int(req["request_id"]),
                "approved": bool(approved),
                "signature": signature_hex,
                "reason": reason,
            },
        }

    def _handle_sign_request(self, payload):
        req = self._normalize_sign_request(payload)

        if self.compromised:
            response = self._signature_response(req, False, "hardware compromised", "")
            self._write_json_line(response)
            return

        self._show("Sign Alert", "Block #%d" % req["index"], "Press button")
        approved, reason = self._wait_for_button_approval()

        if not approved:
            response = self._signature_response(req, False, reason, "")
            self._write_json_line(response)
            return

        canonical = canonical_signing_json(req).encode()
        digest = hashlib.sha256(canonical).digest()
        signature_hex = bytes_to_hex(self.signer.sign(digest))
        response = self._signature_response(req, True, "", signature_hex)

        self._show("SIGNED", "Request %d" % req["request_id"], "OK")
        self._write_json_line(response)

    def _parse_message(self, line):
        obj = json.loads(line)
        if isinstance(obj, dict) and obj.get("kind") == 3:
            payload = obj.get("payload")
            if not isinstance(payload, dict):
                raise ValueError("kind=3 payload must be object")
            return payload
        if isinstance(obj, dict) and "request_id" in obj:
            return obj
        raise ValueError("unsupported input message")

    def run(self):
        while True:
            if self.compromised:
                self._send_compromised_once("tamper switch triggered")

            events = self.poll.poll(int(self.cfg.get("transport_poll_ms", 100)))
            if not events:
                continue

            line = sys.stdin.readline()
            if line is None:
                continue
            line = line.strip()
            if not line:
                continue

            if line.lower() == "tamper":
                self.compromised = True
                continue

            try:
                payload = self._parse_message(line)
                self._handle_sign_request(payload)
            except Exception as exc:
                err = {
                    "kind": 1,
                    "stream_id": 0,
                    "payload": {
                        "type": "ERROR",
                        "reason": str(exc),
                        "ts": int(time.time()),
                    },
                }
                self._write_json_line(err)


def main():
    cfg = load_config("config.json")
    app = PicoSentinel(cfg)
    app.run()


if __name__ == "__main__":
    main()
