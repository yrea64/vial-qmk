// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#include "pm_crypto.h"
#include <avr/pgmspace.h>
#include <string.h>

/* SHA-256 ------------------------------------------------------------------ */

/* Round constants: first 32 bits of the fractional parts of the cube roots of the first 64 primes */
// clang-format off
static const uint32_t sha256_k[64] PROGMEM = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
// clang-format on

/* Initial hash value: first 32 bits of the fractional parts of the square roots of the first 8 primes */
static const uint32_t sha256_iv[8] PROGMEM = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static inline uint32_t rotr32(uint32_t value, uint8_t bits) {
    return (value >> bits) | (value << (32 - bits));
}

/* Compresses one 64 byte block into state. The 64 word message schedule is
 * computed in place in a 16 word ring buffer to save RAM. */
static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[16];
    for (uint8_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) | ((uint32_t)block[4 * i + 2] << 8) | block[4 * i + 3];
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (uint8_t i = 0; i < 64; i++) {
        uint32_t word;
        if (i < 16) {
            word = w[i];
        } else {
            uint32_t x  = w[(i + 1) & 15];
            uint32_t y  = w[(i + 14) & 15];
            uint32_t s0 = rotr32(x, 7) ^ rotr32(x, 18) ^ (x >> 3);
            uint32_t s1 = rotr32(y, 17) ^ rotr32(y, 19) ^ (y >> 10);
            word        = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
            w[i & 15]   = word;
        }
        uint32_t t1 = h + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + ((e & f) ^ (~e & g)) + pgm_read_dword(&sha256_k[i]) + word;
        uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h           = g;
        g           = f;
        f           = e;
        e           = d + t1;
        d           = c;
        c           = b;
        b           = a;
        a           = t1 + t2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

void sha256_init(sha256_t *ctx) {
    for (uint8_t i = 0; i < 8; i++) {
        ctx->state[i] = pgm_read_dword(&sha256_iv[i]);
    }
    ctx->block_len = 0;
    ctx->total_len = 0;
}

void sha256_update(sha256_t *ctx, const uint8_t *data, uint8_t len) {
    ctx->total_len += len;
    while (len--) {
        ctx->block[ctx->block_len++] = *data++;
        if (ctx->block_len == 64) {
            sha256_compress(ctx->state, ctx->block);
            ctx->block_len = 0;
        }
    }
}

void sha256_final(sha256_t *ctx, uint8_t digest[32]) {
    const uint32_t bit_len = ctx->total_len << 3;

    /* Padding: 0x80, zeros up to byte 56, then the 64 bit big endian bit length.
     * If the 0x80 leaves no room for the length, the padding spills into a second block. */
    ctx->block[ctx->block_len++] = 0x80;
    if (ctx->block_len > 56) {
        memset(&ctx->block[ctx->block_len], 0, 64 - ctx->block_len);
        sha256_compress(ctx->state, ctx->block);
        ctx->block_len = 0;
    }
    memset(&ctx->block[ctx->block_len], 0, 60 - ctx->block_len); /* includes the upper 32 length bits */
    ctx->block[60] = bit_len >> 24;
    ctx->block[61] = bit_len >> 16;
    ctx->block[62] = bit_len >> 8;
    ctx->block[63] = bit_len;
    sha256_compress(ctx->state, ctx->block);

    for (uint8_t i = 0; i < 8; i++) {
        digest[4 * i]     = ctx->state[i] >> 24;
        digest[4 * i + 1] = ctx->state[i] >> 16;
        digest[4 * i + 2] = ctx->state[i] >> 8;
        digest[4 * i + 3] = ctx->state[i];
    }
}

/* HMAC-SHA256 --------------------------------------------------------------- */

void hmac_sha256_init(hmac_sha256_t *ctx, const uint8_t *key, uint8_t key_len) {
    uint8_t pad[64] = {0};
    memcpy(pad, key, key_len);

    for (uint8_t i = 0; i < 64; i++) {
        pad[i] ^= 0x36; /* inner pad */
    }
    sha256_init(&ctx->inner);
    sha256_update(&ctx->inner, pad, 64);

    for (uint8_t i = 0; i < 64; i++) {
        pad[i] ^= 0x36 ^ 0x5c; /* swap the inner pad for the outer pad */
    }
    sha256_init(&ctx->outer);
    sha256_update(&ctx->outer, pad, 64);

    memset(pad, 0, sizeof(pad));
}

void hmac_sha256(const hmac_sha256_t *ctx, const uint8_t *msg, uint8_t len, uint8_t mac[32]) {
    uint8_t  inner_digest[32];
    sha256_t hash = ctx->inner;
    sha256_update(&hash, msg, len);
    sha256_final(&hash, inner_digest);

    hash = ctx->outer;
    sha256_update(&hash, inner_digest, 32);
    sha256_final(&hash, mac);
}

/* PBKDF2-HMAC-SHA256 -------------------------------------------------------- */

void pbkdf2_sha256_start(pbkdf2_sha256_t *ctx, const uint8_t *password, uint8_t password_len, const uint8_t *salt, uint8_t salt_len, uint16_t iterations) {
    uint8_t first_msg[PBKDF2_MAX_SALT_LEN + 4];

    hmac_sha256_init(&ctx->hmac, password, password_len);

    /* First iteration signs salt || block index 1 (big endian). */
    memcpy(first_msg, salt, salt_len);
    memset(&first_msg[salt_len], 0, 3);
    first_msg[salt_len + 3] = 1;
    hmac_sha256(&ctx->hmac, first_msg, salt_len + 4, ctx->u);
    memcpy(ctx->result, ctx->u, 32);
    ctx->done  = 1;
    ctx->total = iterations;
}

bool pbkdf2_sha256_step(pbkdf2_sha256_t *ctx, uint16_t max_iterations) {
    while (ctx->done < ctx->total && max_iterations--) {
        hmac_sha256(&ctx->hmac, ctx->u, 32, ctx->u);
        for (uint8_t j = 0; j < 32; j++) {
            ctx->result[j] ^= ctx->u[j];
        }
        ctx->done++;
    }
    return ctx->done >= ctx->total;
}

void pbkdf2_sha256_finish(pbkdf2_sha256_t *ctx, uint8_t out[32]) {
    memcpy(out, ctx->result, 32);
    memset(ctx, 0, sizeof(*ctx));
}

void pbkdf2_sha256(const uint8_t *password, uint8_t password_len, const uint8_t *salt, uint8_t salt_len, uint16_t iterations, uint8_t out[32]) {
    pbkdf2_sha256_t ctx;
    pbkdf2_sha256_start(&ctx, password, password_len, salt, salt_len, iterations);
    pbkdf2_sha256_step(&ctx, 0xFFFF);
    pbkdf2_sha256_finish(&ctx, out);
}

/* ChaCha20 ------------------------------------------------------------------ */

static inline uint32_t rotl32(uint32_t value, uint8_t bits) {
    return (value << bits) | (value >> (32 - bits));
}

static void chacha20_quarter_round(uint32_t x[16], uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] += x[b];
    x[d] = rotl32(x[d] ^ x[a], 8);
    x[c] += x[d];
    x[b] = rotl32(x[b] ^ x[c], 7);
}

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t input[16]; /* constants, key, counter, nonce */
    uint32_t x[16];     /* working copy */

    /* "expand 32-byte k" */
    input[0] = 0x61707865;
    input[1] = 0x3320646e;
    input[2] = 0x79622d32;
    input[3] = 0x6b206574;
    memcpy(&input[4], key, 32);
    input[12] = counter;
    memcpy(&input[13], nonce, 12);
    memcpy(x, input, sizeof(input));

    /* 10 double rounds: four column rounds followed by four diagonal rounds */
    for (uint8_t i = 0; i < 10; i++) {
        chacha20_quarter_round(x, 0, 4, 8, 12);
        chacha20_quarter_round(x, 1, 5, 9, 13);
        chacha20_quarter_round(x, 2, 6, 10, 14);
        chacha20_quarter_round(x, 3, 7, 11, 15);
        chacha20_quarter_round(x, 0, 5, 10, 15);
        chacha20_quarter_round(x, 1, 6, 11, 12);
        chacha20_quarter_round(x, 2, 7, 8, 13);
        chacha20_quarter_round(x, 3, 4, 9, 14);
    }
    for (uint8_t i = 0; i < 16; i++) {
        x[i] += input[i];
    }
    memcpy(out, x, 64); /* the AVR is little endian, as ChaCha20 requires */

    memset(x, 0, sizeof(x));
    memset(input, 0, sizeof(input));
}
