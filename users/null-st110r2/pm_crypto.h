// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Small crypto toolbox for the protected macros (see protected_macros.c).
 *
 * Everything here is written for the AVR: no heap, constants live in flash and
 * inputs are limited to what the protected macros need (documented per function).
 * The outputs match the standard test vectors: SHA-256 (FIPS 180-4), HMAC-SHA256
 * (RFC 4231), PBKDF2-HMAC-SHA256 and ChaCha20 (RFC 8439), so the on-EEPROM format
 * can be checked with any other implementation. */

/* SHA-256 ------------------------------------------------------------------ */
typedef struct {
    uint32_t state[8];  /* running hash value */
    uint8_t  block[64]; /* input collected for the next 64 byte block */
    uint8_t  block_len; /* bytes currently in block */
    uint32_t total_len; /* bytes hashed so far, must stay below 512 MiB */
} sha256_t;

void sha256_init(sha256_t *ctx);
void sha256_update(sha256_t *ctx, const uint8_t *data, uint8_t len);
void sha256_final(sha256_t *ctx, uint8_t digest[32]);

/* HMAC-SHA256 --------------------------------------------------------------- */
/* The two keyed pads are hashed once in hmac_sha256_init() so that PBKDF2 can
 * reuse them for every iteration. */
typedef struct {
    sha256_t inner;
    sha256_t outer;
} hmac_sha256_t;

void hmac_sha256_init(hmac_sha256_t *ctx, const uint8_t *key, uint8_t key_len); /* key_len <= 64 */
void hmac_sha256(const hmac_sha256_t *ctx, const uint8_t *msg, uint8_t len, uint8_t mac[32]);

/* PBKDF2-HMAC-SHA256 -------------------------------------------------------- */
#define PBKDF2_MAX_SALT_LEN 16

/* Derives one 32 byte block. salt_len <= PBKDF2_MAX_SALT_LEN, password_len <= 64. */
void pbkdf2_sha256(const uint8_t *password, uint8_t password_len, const uint8_t *salt, uint8_t salt_len, uint16_t iterations, uint8_t out[32]);

/* The same derivation in slices, so a caller can keep servicing USB between them: start, call
 * step() until it returns true, then finish() (which also wipes the state). */
typedef struct {
    hmac_sha256_t hmac;
    uint8_t       u[32];      /* current iteration */
    uint8_t       result[32]; /* XOR of all iterations so far */
    uint16_t      done;       /* iterations finished */
    uint16_t      total;
} pbkdf2_sha256_t;

void pbkdf2_sha256_start(pbkdf2_sha256_t *ctx, const uint8_t *password, uint8_t password_len, const uint8_t *salt, uint8_t salt_len, uint16_t iterations);
bool pbkdf2_sha256_step(pbkdf2_sha256_t *ctx, uint16_t max_iterations); /* true once all iterations are done */
void pbkdf2_sha256_finish(pbkdf2_sha256_t *ctx, uint8_t out[32]);

/* ChaCha20 ------------------------------------------------------------------ */
/* One 64 byte key stream block. XOR it with data to encrypt or decrypt. */
void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
