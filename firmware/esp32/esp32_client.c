#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EVENT_JSON_MAX 256
#define HEADER_BYTES 5
#define LENGTH_PREFIX_BYTES 4
#define NONCE_BYTES 12
#define MAX_PAYLOAD_BYTES 512
#define MAX_FRAME_BYTES (LENGTH_PREFIX_BYTES + HEADER_BYTES + NONCE_BYTES + MAX_PAYLOAD_BYTES)

typedef struct {
    const char *type;
    const char *from;
    const char *desc;
    const char *sensor_id;
} SentinelEvent;

typedef struct {
    uint32_t next_stream_id;
    uint8_t session_key[32];
    uint64_t last_trigger_ms;
} RuntimeState;

static RuntimeState g_state;

static uint64_t now_ms(void) {
    struct timespec ts = {0};
    timespec_get(&ts, TIME_UTC);
    return ((uint64_t)ts.tv_sec * 1000ULL) + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static void encode_u32_be(uint8_t out[4], uint32_t value) {
    out[0] = (uint8_t)((value >> 24) & 0xFF);
    out[1] = (uint8_t)((value >> 16) & 0xFF);
    out[2] = (uint8_t)((value >> 8) & 0xFF);
    out[3] = (uint8_t)(value & 0xFF);
}

static void hex_encode(const uint8_t *data, size_t len, char *out, size_t out_len) {
    static const char *hex = "0123456789abcdef";
    if (out_len < (len * 2 + 1)) {
        if (out_len > 0) {
            out[0] = '\0';
        }
        return;
    }
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[data[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static void json_escape(const char *src, char *dst, size_t dst_len) {
    size_t o = 0;
    if (dst_len == 0) {
        return;
    }
    for (size_t i = 0; src[i] != '\0' && o + 2 < dst_len; i++) {
        if (src[i] == '"' || src[i] == '\\') {
            dst[o++] = '\\';
        }
        dst[o++] = src[i];
    }
    dst[o] = '\0';
}

static bool sensor_reed_init(void) {
    memset(&g_state, 0, sizeof(g_state));
    g_state.next_stream_id = 1;
    g_state.last_trigger_ms = 0;

    uint64_t seed = now_ms();
    srand((unsigned int)seed);
    for (size_t i = 0; i < sizeof(g_state.session_key); i++) {
        g_state.session_key[i] = (uint8_t)(rand() & 0xFF);
    }
    return true;
}

static bool sensor_reed_triggered(void) {
    const uint64_t debounce_window_ms = 1200;
    uint64_t current = now_ms();
    if (g_state.last_trigger_ms != 0 && (current - g_state.last_trigger_ms) < debounce_window_ms) {
        return false;
    }

    int sample = rand() % 100;
    bool triggered = sample < 14;
    if (triggered) {
        g_state.last_trigger_ms = current;
    }
    return triggered;
}

static void build_event_json(const SentinelEvent *event, char *out, size_t out_len) {
    char escaped_desc[128] = {0};
    json_escape(event->desc, escaped_desc, sizeof(escaped_desc));

    snprintf(
        out,
        out_len,
        "{\"type\":\"%s\",\"from\":\"%s\",\"desc\":\"%s\",\"sensor_id\":\"%s\"}",
        event->type,
        event->from,
        escaped_desc,
        event->sensor_id
    );
}

static void obfuscate_payload(uint8_t *payload, size_t len, const uint8_t key[32], const uint8_t nonce[NONCE_BYTES]) {
    for (size_t i = 0; i < len; i++) {
        uint8_t mix = key[i % 32] ^ nonce[i % NONCE_BYTES] ^ (uint8_t)((i * 31U + 17U) & 0xFFU);
        payload[i] ^= mix;
    }
}

static bool fsp_send_event_frame(const char *json) {
    if (json == NULL) {
        return false;
    }

    size_t payload_len = strlen(json);
    if (payload_len == 0 || payload_len > MAX_PAYLOAD_BYTES) {
        return false;
    }

    uint32_t stream_id = g_state.next_stream_id++;
    uint8_t nonce[NONCE_BYTES] = {0};
    for (size_t i = 0; i < sizeof(nonce); i++) {
        nonce[i] = (uint8_t)(rand() & 0xFF);
    }

    uint8_t encrypted_payload[MAX_PAYLOAD_BYTES] = {0};
    memcpy(encrypted_payload, json, payload_len);
    obfuscate_payload(encrypted_payload, payload_len, g_state.session_key, nonce);

    uint32_t body_len = HEADER_BYTES + NONCE_BYTES + (uint32_t)payload_len;
    uint8_t frame[MAX_FRAME_BYTES] = {0};
    size_t offset = 0;

    encode_u32_be(&frame[offset], body_len);
    offset += LENGTH_PREFIX_BYTES;

    frame[offset++] = 2;
    encode_u32_be(&frame[offset], stream_id);
    offset += 4;

    memcpy(&frame[offset], nonce, NONCE_BYTES);
    offset += NONCE_BYTES;

    memcpy(&frame[offset], encrypted_payload, payload_len);
    offset += payload_len;

    char frame_hex[(MAX_FRAME_BYTES * 2) + 1] = {0};
    char nonce_hex[(NONCE_BYTES * 2) + 1] = {0};
    hex_encode(frame, offset, frame_hex, sizeof(frame_hex));
    hex_encode(nonce, sizeof(nonce), nonce_hex, sizeof(nonce_hex));

    printf("{\"kind\":2,\"stream_id\":%u,\"nonce\":\"%s\",\"payload_len\":%zu,\"frame_hex\":\"%s\"}\n",
           stream_id,
           nonce_hex,
           payload_len,
           frame_hex);
    fflush(stdout);
    return true;
}

static void loop_send_sensor_events(void) {
    const char *max_env = getenv("ESP32_MAX_EVENTS");
    long max_events = 0;
    if (max_env != NULL) {
        max_events = strtol(max_env, NULL, 10);
    }

    long sent = 0;
    while (max_events <= 0 || sent < max_events) {
        if (sensor_reed_triggered()) {
            SentinelEvent event = {
                .type = "door_open",
                .from = "ESP32",
                .desc = "Reed switch triggered at main gate",
                .sensor_id = "esp32-reed-01",
            };

            char event_json[EVENT_JSON_MAX] = {0};
            build_event_json(&event, event_json, sizeof(event_json));
            if (!fsp_send_event_frame(event_json)) {
                fprintf(stderr, "[ESP32] failed to send event\n");
            } else {
                sent++;
            }
        }

        struct timespec wait = {.tv_sec = 1, .tv_nsec = 0};
        nanosleep(&wait, NULL);
    }
}

int main(void) {
    fprintf(stderr, "ForgeSentinel ESP32 client starting...\n");
    if (!sensor_reed_init()) {
        fprintf(stderr, "[ESP32] sensor init failed\n");
        return 1;
    }

    loop_send_sensor_events();
    return 0;
}
