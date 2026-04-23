#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_EVENT_HASH_HEX 65
#define MAX_PREV_HASH_HEX 65
#define MAX_NONCE_HEX 25
#define MAX_SIGNER_ID 32
#define MAX_SIGNATURE_HEX 129
#define MAX_REASON 96
#define MAX_LINE 1024

typedef struct {
    uint8_t version;
    uint32_t request_id;
    uint64_t index;
    int64_t ts;
    char event_hash[MAX_EVENT_HASH_HEX];
    char prev_hash[MAX_PREV_HASH_HEX];
    char signer_id[MAX_SIGNER_ID];
    uint64_t req_counter;
    char nonce[MAX_NONCE_HEX];
} SignRequest;

typedef struct {
    uint8_t version;
    uint32_t request_id;
    bool approved;
    char signature[MAX_SIGNATURE_HEX];
    char reason[MAX_REASON];
} SignatureResponse;

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} Sha256Ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32U - n)); }
static uint32_t ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
static uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
static uint32_t ep0(uint32_t x) { return rotr(x, 2U) ^ rotr(x, 13U) ^ rotr(x, 22U); }
static uint32_t ep1(uint32_t x) { return rotr(x, 6U) ^ rotr(x, 11U) ^ rotr(x, 25U); }
static uint32_t sig0(uint32_t x) { return rotr(x, 7U) ^ rotr(x, 18U) ^ (x >> 3U); }
static uint32_t sig1(uint32_t x) { return rotr(x, 17U) ^ rotr(x, 19U) ^ (x >> 10U); }

static void sha256_transform(Sha256Ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64] = {0};
    for (uint32_t i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) |
               ((uint32_t)data[i * 4 + 3]);
    }
    for (uint32_t i = 16; i < 64; i++) {
        m[i] = sig1(m[i - 2]) + m[i - 7] + sig0(m[i - 15]) + m[i - 16];
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (uint32_t i = 0; i < 64; i++) {
        uint32_t t1 = h + ep1(e) + ch(e, f, g) + SHA256_K[i] + m[i];
        uint32_t t2 = ep0(a) + maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0;
        }
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; i++) {
        hash[i] = (uint8_t)((ctx->state[0] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 4] = (uint8_t)((ctx->state[1] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 8] = (uint8_t)((ctx->state[2] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 12] = (uint8_t)((ctx->state[3] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 16] = (uint8_t)((ctx->state[4] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 20] = (uint8_t)((ctx->state[5] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 24] = (uint8_t)((ctx->state[6] >> (24 - i * 8)) & 0x000000ffU);
        hash[i + 28] = (uint8_t)((ctx->state[7] >> (24 - i * 8)) & 0x000000ffU);
    }
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

static void trim_line(char *line) {
    if (line == NULL) {
        return;
    }
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
        line[len - 1] = '\0';
        len--;
    }
}

static const char *skip_ws(const char *p) {
    while (p != NULL && *p != '\0' && isspace((unsigned char)*p) != 0) {
        p++;
    }
    return p;
}

static const char *find_json_key(const char *json, const char *key) {
    static char pattern[64];
    if (json == NULL || key == NULL || strlen(key) + 3 >= sizeof(pattern)) {
        return NULL;
    }
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    return strstr(json, pattern);
}

static bool json_get_string(const char *json, const char *key, char *out, size_t out_len) {
    const char *key_pos = find_json_key(json, key);
    if (key_pos == NULL || out == NULL || out_len == 0) {
        return false;
    }

    const char *colon = strchr(key_pos, ':');
    if (colon == NULL) {
        return false;
    }
    const char *cursor = skip_ws(colon + 1);
    if (cursor == NULL || *cursor != '"') {
        return false;
    }
    cursor++;

    const char *end = cursor;
    while (*end != '\0' && *end != '"') {
        if (*end == '\\' && end[1] != '\0') {
            end++;
        }
        end++;
    }
    if (*end != '"') {
        return false;
    }

    size_t raw_len = (size_t)(end - cursor);
    if (raw_len + 1 > out_len) {
        return false;
    }

    memcpy(out, cursor, raw_len);
    out[raw_len] = '\0';
    return true;
}

static bool json_get_u64(const char *json, const char *key, uint64_t *out) {
    const char *key_pos = find_json_key(json, key);
    if (key_pos == NULL || out == NULL) {
        return false;
    }

    const char *colon = strchr(key_pos, ':');
    if (colon == NULL) {
        return false;
    }
    char *end = NULL;
    unsigned long long value = strtoull(skip_ws(colon + 1), &end, 10);
    if (end == NULL || end == skip_ws(colon + 1)) {
        return false;
    }
    *out = (uint64_t)value;
    return true;
}

static bool json_get_i64(const char *json, const char *key, int64_t *out) {
    const char *key_pos = find_json_key(json, key);
    if (key_pos == NULL || out == NULL) {
        return false;
    }

    const char *colon = strchr(key_pos, ':');
    if (colon == NULL) {
        return false;
    }
    char *end = NULL;
    long long value = strtoll(skip_ws(colon + 1), &end, 10);
    if (end == NULL || end == skip_ws(colon + 1)) {
        return false;
    }
    *out = (int64_t)value;
    return true;
}

static bool parse_sign_request_json(const char *json, SignRequest *request) {
    if (json == NULL || request == NULL) {
        return false;
    }

    memset(request, 0, sizeof(*request));
    request->version = 1;
    snprintf(request->signer_id, sizeof(request->signer_id), "pico");

    uint64_t temp_u64 = 0;
    int64_t temp_i64 = 0;

    if (!json_get_u64(json, "request_id", &temp_u64)) {
        return false;
    }
    request->request_id = (uint32_t)temp_u64;

    if (json_get_u64(json, "version", &temp_u64)) {
        request->version = (uint8_t)temp_u64;
    }
    if (json_get_u64(json, "index", &request->index) == false) {
        return false;
    }
    if (json_get_i64(json, "ts", &temp_i64) == false) {
        return false;
    }
    request->ts = temp_i64;
    if (json_get_u64(json, "req_counter", &request->req_counter) == false) {
        return false;
    }

    if (!json_get_string(json, "event_hash", request->event_hash, sizeof(request->event_hash))) {
        return false;
    }
    if (!json_get_string(json, "prev_hash", request->prev_hash, sizeof(request->prev_hash))) {
        request->prev_hash[0] = '\0';
    }
    if (!json_get_string(json, "signer_id", request->signer_id, sizeof(request->signer_id))) {
        snprintf(request->signer_id, sizeof(request->signer_id), "pico");
    }
    if (!json_get_string(json, "nonce", request->nonce, sizeof(request->nonce))) {
        return false;
    }

    return true;
}

static void oled_show_sign_alert(const SignRequest *request) {
    if (request == NULL) {
        return;
    }
    printf("[OLED] Sign Alert #%llu request=%lu signer=%s\n",
           (unsigned long long)request->index,
           (unsigned long)request->request_id,
           request->signer_id);
}

static bool wait_for_button_approval(void) {
    const char *mode = getenv("PICO_APPROVAL_MODE");
    if (mode != NULL && strcmp(mode, "deny") == 0) {
        return false;
    }
    if (mode != NULL && strcmp(mode, "prompt") == 0) {
        char buf[8] = {0};
        fprintf(stderr, "[BUTTON] approve sign request? [y/N]: ");
        if (fgets(buf, sizeof(buf), stdin) == NULL) {
            return false;
        }
        return (buf[0] == 'y' || buf[0] == 'Y');
    }
    return true;
}

static void encode_hex(const uint8_t *src, size_t len, char *dst, size_t dst_len) {
    static const char *hex = "0123456789abcdef";
    if (src == NULL || dst == NULL || dst_len < (len * 2 + 1)) {
        return;
    }
    for (size_t i = 0; i < len; i++) {
        dst[i * 2] = hex[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = hex[src[i] & 0x0F];
    }
    dst[len * 2] = '\0';
}

static bool compute_signing_digest(const SignRequest *request, uint8_t out[32]) {
    if (request == NULL || out == NULL) {
        return false;
    }

    char canonical[512] = {0};
    int written = snprintf(
        canonical,
        sizeof(canonical),
        "{\"version\":%u,\"index\":%llu,\"ts\":%lld,\"event_hash\":\"%s\",\"prev_hash\":\"%s\",\"signer_id\":\"%s\",\"req_counter\":%llu,\"nonce\":\"%s\"}",
        (unsigned int)request->version,
        (unsigned long long)request->index,
        (long long)request->ts,
        request->event_hash,
        request->prev_hash,
        request->signer_id,
        (unsigned long long)request->req_counter,
        request->nonce
    );
    if (written <= 0 || (size_t)written >= sizeof(canonical)) {
        return false;
    }

    sha256_bytes((const uint8_t *)canonical, (size_t)written, out);
    return true;
}

#ifdef FORGESENTINEL_USE_PLATFORM_SIGNER
extern bool platform_ed25519_sign(const uint8_t *digest, size_t digest_len, uint8_t *signature, size_t *signature_len);
#endif

static bool insecure_dev_sign(const uint8_t *digest, size_t digest_len, uint8_t *signature, size_t *signature_len) {
    if (digest == NULL || signature == NULL || signature_len == NULL || digest_len == 0) {
        return false;
    }

    const char *salt_a = "FORGESENTINEL_DEV_SIG_A";
    const char *salt_b = "FORGESENTINEL_DEV_SIG_B";
    uint8_t tmp[96] = {0};
    uint8_t hash_a[32] = {0};
    uint8_t hash_b[32] = {0};

    memcpy(tmp, digest, digest_len > 32 ? 32 : digest_len);
    memcpy(tmp + 32, salt_a, strlen(salt_a));
    sha256_bytes(tmp, 32 + strlen(salt_a), hash_a);

    memcpy(tmp, digest, digest_len > 32 ? 32 : digest_len);
    memcpy(tmp + 32, salt_b, strlen(salt_b));
    sha256_bytes(tmp, 32 + strlen(salt_b), hash_b);

    memcpy(signature, hash_a, 32);
    memcpy(signature + 32, hash_b, 32);
    *signature_len = 64;
    return true;
}

static bool ed25519_sign_digest(const uint8_t *digest, size_t digest_len, uint8_t *signature, size_t *signature_len) {
    if (digest == NULL || signature == NULL || signature_len == NULL || digest_len == 0) {
        return false;
    }

#ifdef FORGESENTINEL_USE_PLATFORM_SIGNER
    if (platform_ed25519_sign(digest, digest_len, signature, signature_len)) {
        return true;
    }
#endif

    return insecure_dev_sign(digest, digest_len, signature, signature_len);
}

static bool build_signature_response(const SignRequest *request, bool approved, SignatureResponse *response) {
    if (request == NULL || response == NULL) {
        return false;
    }

    memset(response, 0, sizeof(*response));
    response->version = 1;
    response->request_id = request->request_id;
    response->approved = approved;

    if (!approved) {
        snprintf(response->reason, sizeof(response->reason), "button reject");
        return true;
    }

    uint8_t digest[32] = {0};
    uint8_t signature[64] = {0};
    size_t sig_len = 0;

    if (!compute_signing_digest(request, digest)) {
        snprintf(response->reason, sizeof(response->reason), "digest error");
        response->approved = false;
        return true;
    }
    if (!ed25519_sign_digest(digest, sizeof(digest), signature, &sig_len)) {
        snprintf(response->reason, sizeof(response->reason), "sign error");
        response->approved = false;
        return true;
    }

    encode_hex(signature, sig_len, response->signature, sizeof(response->signature));
    response->reason[0] = '\0';
    return true;
}

static bool send_signature_response_fsp(const SignatureResponse *response) {
    if (response == NULL) {
        return false;
    }

    printf(
        "{\"kind\":4,\"stream_id\":%lu,\"payload\":{\"version\":%u,\"request_id\":%lu,\"approved\":%s,\"signature\":\"%s\",\"reason\":\"%s\"}}\n",
        (unsigned long)response->request_id,
        (unsigned int)response->version,
        (unsigned long)response->request_id,
        response->approved ? "true" : "false",
        response->signature,
        response->reason
    );
    fflush(stdout);
    return true;
}

static bool send_compromised_control_fsp(const char *reason) {
    if (reason == NULL) {
        reason = "tamper switch triggered";
    }

    long long ts = (long long)time(NULL);
    char sign_raw[256] = {0};
    int n = snprintf(sign_raw, sizeof(sign_raw), "COMPROMISED|%lld|%s", ts, reason);
    if (n <= 0 || (size_t)n >= sizeof(sign_raw)) {
        return false;
    }

    uint8_t digest[32] = {0};
    uint8_t signature[64] = {0};
    size_t sig_len = 0;
    char signature_hex[MAX_SIGNATURE_HEX] = {0};

    sha256_bytes((const uint8_t *)sign_raw, (size_t)n, digest);
    if (!ed25519_sign_digest(digest, sizeof(digest), signature, &sig_len)) {
        return false;
    }
    encode_hex(signature, sig_len, signature_hex, sizeof(signature_hex));

    printf(
        "{\"kind\":1,\"stream_id\":0,\"payload\":{\"type\":\"COMPROMISED\",\"reason\":\"%s\",\"ts\":%lld,\"signature\":\"%s\"}}\n",
        reason,
        ts,
        signature_hex
    );
    fflush(stdout);
    return true;
}

static bool is_tamper_message(const char *line) {
    if (line == NULL) {
        return false;
    }
    return strcmp(line, "tamper") == 0 || strstr(line, "\"COMPROMISED\"") != NULL || strstr(line, "\"tamper\"") != NULL;
}

static bool read_transport_line(char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return false;
    }
    if (fgets(out, (int)out_len, stdin) == NULL) {
        return false;
    }
    trim_line(out);
    return true;
}

void forgesentinel_pico_loop(void) {
    char line[MAX_LINE] = {0};
    while (read_transport_line(line, sizeof(line))) {
        if (line[0] == '\0') {
            continue;
        }
        if (is_tamper_message(line)) {
            if (!send_compromised_control_fsp("tamper switch triggered")) {
                fprintf(stderr, "[PICO] failed to send COMPROMISED message\n");
            }
            continue;
        }

        SignRequest request;
        if (!parse_sign_request_json(line, &request)) {
            fprintf(stderr, "[PICO] invalid SignRequest payload: %s\n", line);
            continue;
        }

        oled_show_sign_alert(&request);

        bool approved = wait_for_button_approval();
        SignatureResponse response;
        if (!build_signature_response(&request, approved, &response)) {
            fprintf(stderr, "[PICO] failed to build signature response\n");
            continue;
        }

        if (!send_signature_response_fsp(&response)) {
            send_compromised_control_fsp("response transmission failed");
        }
    }
}

int main(void) {
    fprintf(stderr, "ForgeSentinel Pico signer starting...\n");
    fprintf(stderr, "Input SignRequest JSON lines on stdin, or send 'tamper'.\n");
    forgesentinel_pico_loop();
    return 0;
}
