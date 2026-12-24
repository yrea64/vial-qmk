// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#include "protected_macros.h"
#include "pm_crypto.h"
#include "via.h"
#include "raw_hid.h"
#include "dynamic_keymap.h"
#include "send_string.h"
#include "timer.h"
#include <avr/io.h>
#include <string.h>

/* The stock macro buffer functions. With Vial they are linked with --wrap (see rules.mk), so inside
 * this file the unwrapped __real_ versions must be called to reach the real macro buffer. */
#ifdef VIAL_ENABLE
uint8_t  __real_dynamic_keymap_macro_get_count(void);
uint16_t __real_dynamic_keymap_macro_get_buffer_size(void);
void     __real_dynamic_keymap_macro_get_buffer(uint16_t offset, uint16_t size, uint8_t *data);
void     __real_dynamic_keymap_macro_set_buffer(uint16_t offset, uint16_t size, uint8_t *data);
#    define REAL_MACRO(fn) __real_dynamic_keymap_macro_##fn
#else
#    define REAL_MACRO(fn) dynamic_keymap_macro_##fn
#endif

_Static_assert(sizeof(user_eeprom_t) <= EECONFIG_USER_DATA_SIZE, "user EEPROM block too small");

#define PM_MAGIC 0xC3
#define PM_CLEAR_TEXT "!clear"

/* PBKDF2 iterations. Each costs two SHA-256 compressions.
 * Keyboard will stall for ~1 second at unlock. */
#if !defined(PM_KDF_ITERATIONS)
#    define PM_KDF_ITERATIONS 128
#endif
#if !defined(PM_UNLOCK_TIMEOUT_MS)
#    define PM_UNLOCK_TIMEOUT_MS (10UL * 60UL * 1000UL)
#endif

/* EEPROM offset of protected macro slot 1..PM_STORED. */
#define PM_SLOT_OFFSET(slot) (offsetof(user_eeprom_t, pm_slot) + ((slot) - 1) * sizeof(pm_slot_t))

/* ------------------------------------------------------------------------- */
/* STATE - the password data is cached in RAM, the keys only exist while unlocked  */
/* ------------------------------------------------------------------------- */
static uint8_t password_length;                // number of keys in the password, cached from EEPROM
static uint8_t password_salt[PM_SALT_LEN];     // cached from EEPROM
static uint8_t entered_keys[PM_SLOT_LEN]; // keys typed during password entry, oldest first
static uint8_t entered_count;
static bool    verify_pending; // all keys were entered, pm_task() verifies them

static bool     unlocked;
static uint32_t unlock_time; // last key press (or macro write) while unlocked
static uint8_t  enc_key[32]; // ChaCha20 key for the slots
static uint8_t  mac_key[32]; // HMAC key for the slot tags

/* Work that was asked for over the VIA/Vial macro editor is done later, from pm_task(), in small
 * steps. Vial's editor gives up on a request after 500 ms and sends it again, so the (slow) key
 * derivation and the EEPROM writes must never run inside the USB handler. */
#define PM_QUEUE_CLEAR 0xFF // queued_len value: clear the slot

typedef enum {
    JOB_NONE,
    JOB_VERIFY,    // an entered password is being checked
    JOB_PASSWORD_CHECK, // M0 was saved: is it the password that is already set?
    JOB_PASSWORD_NEW,   // M0 was saved with a different password: derive the keys for it
} job_kind_t;

static struct {
    job_kind_t      kind;
    pbkdf2_sha256_t kdf;
    uint8_t         keycodes[PM_SLOT_LEN];
    uint8_t         count;
    uint8_t         salt[PM_SALT_LEN]; // salt this derivation uses
} job;

static struct {
    bool    pending;
    uint8_t count;
    uint8_t keycodes[PM_SLOT_LEN];
} password_request; // password text received in M0

static uint8_t queued_text[PM_STORED][PM_SLOT_LEN]; // M1-M8 text waiting to be encrypted and stored
static uint8_t queued_len[PM_STORED];               // 0 = nothing queued
static uint8_t erase_slot;                          // next slot to erase after a password change (0 = none)

static bool password_work_pending(void) {
    return password_request.pending || job.kind == JOB_PASSWORD_CHECK || job.kind == JOB_PASSWORD_NEW;
}

static void wipe_queue(void) {
    memset(queued_text, 0, sizeof(queued_text));
    memset(queued_len, 0, sizeof(queued_len));
}

static void lock_macros(void) {
    unlocked = false;
    memset(enc_key, 0, sizeof(enc_key));
    memset(mac_key, 0, sizeof(mac_key));
    wipe_queue();
}

/* Restarts the auto-lock timer. */
static void extend_unlock(void) {
    unlock_time = timer_read32();
}

/* ------------------------------------------------------------------------- */
/* KEY DERIVATION                                                             */
/* ------------------------------------------------------------------------- */

__attribute__((weak)) void pm_busy(bool busy) {
    (void)busy;
}

/* One way key separation: SHA-256(label || master), so the three keys below cannot be derived from each other. */
static void derive_subkey(const char *label, const uint8_t master[32], uint8_t out[32]) {
    sha256_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)label, strlen(label));
    sha256_update(&ctx, master, 32);
    sha256_final(&ctx, out);
    memset(&ctx, 0, sizeof(ctx));
}

/* Number of PBKDF2 iterations done per pm_task() call, about 30 ms of work. */
#ifndef PM_KDF_SLICE_ITERATIONS
#    define PM_KDF_SLICE_ITERATIONS 4
#endif

/* Starts deriving the keys for a password. This is the slow part (PBKDF2), pm_task() continues it in slices
 * and pm_busy() lets the keyboard show an animation meanwhile. */
static void job_start(job_kind_t kind, const uint8_t *keycodes, uint8_t count, const uint8_t salt[PM_SALT_LEN]) {
    uint8_t copy[PM_SLOT_LEN];
    uint8_t salt_copy[PM_SALT_LEN];
    memcpy(copy, keycodes, count); // the arguments may point into job itself
    memcpy(salt_copy, salt, PM_SALT_LEN);

    job.kind  = kind;
    job.count = count;
    memcpy(job.keycodes, copy, count);
    memcpy(job.salt, salt_copy, PM_SALT_LEN);
    memset(copy, 0, sizeof(copy));
    pm_busy(true);
    pbkdf2_sha256_start(&job.kdf, job.keycodes, job.count, job.salt, PM_SALT_LEN, PM_KDF_ITERATIONS);
}

/* Cancels a running derivation. */
static void job_abort(void) {
    if (job.kind != JOB_NONE) {
        memset(&job, 0, sizeof(job));
        pm_busy(false);
    }
}

/* All iterations are done: gets the encryption key, the MAC key and the verifier out of the result. */
static void job_finish(uint8_t enc[32], uint8_t mac[32], uint8_t verifier[PM_VERIFIER_LEN]) {
    uint8_t master[32], verifier_full[32];

    pbkdf2_sha256_finish(&job.kdf, master);
    derive_subkey("enc", master, enc);
    derive_subkey("mac", master, mac);
    derive_subkey("ver", master, verifier_full);
    memcpy(verifier, verifier_full, PM_VERIFIER_LEN);
    memset(master, 0, sizeof(master));
    memset(verifier_full, 0, sizeof(verifier_full));
    memset(job.keycodes, 0, sizeof(job.keycodes));
    job.kind = JOB_NONE;
    pm_busy(false);
}

/* ------------------------------------------------------------------------- */
/* MACRO TEXT                                                                 */
/* ------------------------------------------------------------------------- */

/* Converts a password character to its keycode. Shift is ignored when matching, so 'A' and 'a' are the same key. */
static uint8_t char_to_keycode(uint8_t c) {
    if (c >= 'a' && c <= 'z') {
        return KC_A + (c - 'a');
    }
    if (c >= 'A' && c <= 'Z') {
        return KC_A + (c - 'A');
    }
    if (c >= '1' && c <= '9') {
        return KC_1 + (c - '1');
    }
    if (c == '0') {
        return KC_0;
    }
    if (c == ' ') {
        return KC_SPC;
    }
    return 0;
}

/* Macro text -> list of keycodes that type it. Returns the count.
 * VIA stores special keys as SS_QMK_PREFIX sequences: only SS_TAP_CODE contributes a key. */
static uint8_t text_to_keycodes(const uint8_t *text, uint8_t *keycodes) {
    uint8_t count = 0;
    for (uint8_t i = 0; i < PM_SLOT_LEN && text[i]; i++) {
        uint8_t keycode = 0;
        if (text[i] == SS_QMK_PREFIX) {
            const uint8_t op = text[++i];
            if (op == SS_TAP_CODE) {
                keycode = text[++i];
            } else if (op == SS_DOWN_CODE || op == SS_UP_CODE) {
                i++; // skip the key
            } else if (op == SS_DELAY_CODE) {
                while (i < PM_SLOT_LEN && text[i] && text[i] != '|') {
                    i++; // skip the delay digits
                }
            }
        } else {
            keycode = char_to_keycode(text[i]);
        }
        if (keycode && count < PM_SLOT_LEN - 1) {
            keycodes[count++] = keycode;
        }
    }
    return count;
}

/* ------------------------------------------------------------------------- */
/* MACRO SLOTS M1-M8                                                          */
/* ------------------------------------------------------------------------- */

/* Authentication tag over slot number, nonce and ciphertext, so a slot cannot be
 * swapped, replayed or modified (or read with a wrong password). */
static void slot_compute_tag(uint8_t slot, const pm_slot_t *ps, uint8_t tag[PM_TAG_LEN]) {
    hmac_sha256_t hmac;
    uint8_t       msg[1 + PM_NONCE_LEN + PM_SLOT_LEN], mac[32];

    msg[0] = slot;
    memcpy(&msg[1], ps->nonce, PM_NONCE_LEN);
    memcpy(&msg[1 + PM_NONCE_LEN], ps->data, PM_SLOT_LEN);
    hmac_sha256_init(&hmac, mac_key, 32);
    hmac_sha256(&hmac, msg, sizeof(msg), mac);
    memcpy(tag, mac, PM_TAG_LEN);
    memset(&hmac, 0, sizeof(hmac));
}

/* Encrypts or decrypts (same operation) a slot's data in place. The key stream is unique per
 * slot and per write because the nonce changes with every write. */
static void slot_crypt(uint8_t slot, const uint8_t nonce[PM_NONCE_LEN], uint8_t *data) {
    uint8_t chacha_nonce[12] = {0}, key_stream[64];

    chacha_nonce[0] = slot;
    memcpy(&chacha_nonce[4], nonce, PM_NONCE_LEN);
    chacha20_block(enc_key, 1, chacha_nonce, key_stream);
    for (uint8_t i = 0; i < PM_SLOT_LEN; i++) {
        data[i] ^= key_stream[i];
    }
    memset(key_stream, 0, sizeof(key_stream));
}

static void slot_erase(uint8_t slot) {
    pm_slot_t empty;
    memset(&empty, 0, sizeof(empty));
    eeconfig_update_user_datablock(&empty, PM_SLOT_OFFSET(slot), sizeof(empty)); // only bytes that changed are written
}

/* Encrypts and stores text. Needs unlock. len may be 0 (stores an empty macro that types nothing). */
static void slot_store(uint8_t slot, const uint8_t *text, uint8_t len) {
    pm_slot_t ps;
    uint32_t  write_counter;

    eeconfig_read_user_datablock(&write_counter, PM_SLOT_OFFSET(slot) + offsetof(pm_slot_t, nonce), PM_NONCE_LEN);
    if (++write_counter == 0) {
        write_counter = 1; // 0 means "erased"
    }
    memcpy(ps.nonce, &write_counter, PM_NONCE_LEN);

    memset(ps.data, 0, PM_SLOT_LEN);
    memcpy(ps.data, text, len > PM_SLOT_LEN - 1 ? PM_SLOT_LEN - 1 : len);
    slot_crypt(slot, ps.nonce, ps.data);
    slot_compute_tag(slot, &ps, ps.tag);
    eeconfig_update_user_datablock(&ps, PM_SLOT_OFFSET(slot), sizeof(ps));
    memset(&ps, 0, sizeof(ps));
}

/* Decrypts a slot into out (PM_SLOT_LEN bytes). Erased slots and bad tags give nothing. */
static void slot_load(uint8_t slot, uint8_t *out) {
    pm_slot_t ps;
    uint32_t  write_counter;
    uint8_t   tag[PM_TAG_LEN], tag_diff = 0;

    memset(out, 0, PM_SLOT_LEN);
    eeconfig_read_user_datablock(&ps, PM_SLOT_OFFSET(slot), sizeof(ps));
    memcpy(&write_counter, ps.nonce, PM_NONCE_LEN);
    if (write_counter == 0) {
        return; // erased
    }
    slot_compute_tag(slot, &ps, tag);
    for (uint8_t i = 0; i < PM_TAG_LEN; i++) {
        tag_diff |= tag[i] ^ ps.tag[i]; // compares every byte, no early exit
    }
    if (tag_diff) {
        return; // wrong password or damaged: types nothing
    }
    slot_crypt(slot, ps.nonce, ps.data);
    memcpy(out, ps.data, PM_SLOT_LEN);
    out[PM_SLOT_LEN - 1] = 0;
    memset(&ps, 0, sizeof(ps));
}

/* Types protected macro id (1..PM_STORED), only while unlocked. */
void pm_send(uint8_t id) {
    if (id < 1 || id > PM_STORED || !unlocked) {
        return;
    }
    uint8_t text[PM_SLOT_LEN];
    slot_load(id, text);
    extend_unlock();
    send_string((const char *)text);
    memset(text, 0, sizeof(text));
}

/* One step of the background work that follows a macro save: first the slot erase after a password
 * change, then the encryption of queued macros, one slot per call (a slot write takes ~170 ms). */
static void background_store(void) {
    if (erase_slot != 0) {
        slot_erase(erase_slot);
        erase_slot = erase_slot < PM_STORED ? erase_slot + 1 : 0;
        return;
    }
    for (uint8_t i = 0; i < PM_STORED; i++) {
        if (queued_len[i] == 0) {
            continue;
        }
        if (!unlocked) {
            if (!password_work_pending()) {
                wipe_queue(); // nothing will unlock the keyboard: forget the text
            }
            return;
        }
        const uint8_t slot = i + 1;
        uint8_t       current[PM_SLOT_LEN];
        if (queued_len[i] == PM_QUEUE_CLEAR) {
            slot_store(slot, queued_text[i], 0);
        } else {
            slot_load(slot, current);
            if (strcmp((const char *)current, (const char *)queued_text[i]) != 0) { // unchanged text is not rewritten
                slot_store(slot, queued_text[i], queued_len[i]);
            }
        }
        memset(current, 0, sizeof(current));
        memset(queued_text[i], 0, PM_SLOT_LEN);
        queued_len[i] = 0;
        extend_unlock();
        return;
    }
}

/* ------------------------------------------------------------------------- */
/* password (MACRO M0)                                                             */
/* ------------------------------------------------------------------------- */

/* Stores salt, verifier and length. The macro slots are erased afterwards (in the background): otherwise
 * someone could set a new password to gain access to the protected macros. */
static void store_password(uint8_t count, const uint8_t verifier[PM_VERIFIER_LEN]) {
    password_length = count;
    USER_EEPROM_WRITE(pm_salt, password_salt);
    USER_EEPROM_WRITE(pm_verifier, verifier);
    USER_EEPROM_WRITE(pm_password_len, &password_length);
    erase_slot = 1; // nothing stored under the old password survives
}

/* Mixes the free running timers and the old salt into a new salt (xorshift32). */
static void randomize_salt(void) {
    uint32_t seed = timer_read32() * 2654435761u;
    seed ^= ((uint32_t)TCNT0 << 24) ^ ((uint32_t)TCNT1 << 8) ^ ((uint32_t)TCNT3 << 16);
    for (uint8_t i = 0; i < PM_SALT_LEN; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        password_salt[i] ^= (uint8_t)(seed >> 8) ^ i;
    }
}

/* M0 was saved with a password. Nothing happens here: pm_task() derives the keys. If it is the password that is
 * already set (Vial's editor sends M0 again with every save) nothing changes except the unlock;
 * otherwise it becomes the new password. The keyboard stays unlocked so M1-M8 are written in the same save. */
static void request_password(const uint8_t *text) {
    password_request.count = text_to_keycodes(text, password_request.keycodes);
    password_request.pending = password_request.count > 0; // nothing typeable: ignore
}

/* Removes the password (password lock off). */
static void clear_password(void) {
    uint8_t no_verifier[PM_VERIFIER_LEN] = {0};
    job_abort();
    memset(&password_request, 0, sizeof(password_request));
    lock_macros();
    memset(password_salt, 0, sizeof(password_salt));
    store_password(0, no_verifier);
}

/* Called from the main loop: auto-locks, and does the slow work in slices so the keyboard keeps
 * answering USB: it verifies an entered password, handles a password saved in M0, and writes queued macros. */
bool pm_is_unlocked(void) {
    return unlocked;
}

void pm_lock(void) {
    lock_macros();
}

/* Any key press counts as activity: the auto-lock only triggers after PM_UNLOCK_TIMEOUT_MS without one. */
void pm_activity(void) {
    if (unlocked) {
        extend_unlock();
    }
}

pm_result_t pm_task(void) {
    if (unlocked && timer_elapsed32(unlock_time) > PM_UNLOCK_TIMEOUT_MS) {
        lock_macros();
    }

    if (job.kind == JOB_NONE) {
        if (verify_pending) {
            verify_pending = false;
            job_start(JOB_VERIFY, entered_keys, password_length, password_salt);
            pm_entry_begin(); // clear the entered keys
        } else if (password_request.pending) {
            password_request.pending = false;
            if (password_length > 0) {
                job_start(JOB_PASSWORD_CHECK, password_request.keycodes, password_request.count, password_salt);
            } else {
                randomize_salt();
                job_start(JOB_PASSWORD_NEW, password_request.keycodes, password_request.count, password_salt);
            }
            memset(&password_request, 0, sizeof(password_request));
        } else {
            background_store();
        }
        return PM_IDLE;
    }

    if (!pbkdf2_sha256_step(&job.kdf, PM_KDF_SLICE_ITERATIONS)) {
        return PM_IDLE;
    }

    uint8_t          enc[32], mac[32], verifier[PM_VERIFIER_LEN], stored_verifier[PM_VERIFIER_LEN];
    const job_kind_t kind  = job.kind;
    const uint8_t    count = job.count;
    uint8_t          keycodes[PM_SLOT_LEN];
    memcpy(keycodes, job.keycodes, sizeof(keycodes));
    job_finish(enc, mac, verifier);

    pm_result_t result = PM_IDLE;
    bool        unlock = false;
    switch (kind) {
        case JOB_VERIFY:
            USER_EEPROM_READ(pm_verifier, stored_verifier);
            unlock = memcmp(verifier, stored_verifier, PM_VERIFIER_LEN) == 0;
            result = unlock ? PM_UNLOCKED : PM_REJECTED;
            break;
        case JOB_PASSWORD_CHECK:
            USER_EEPROM_READ(pm_verifier, stored_verifier);
            if (count == password_length && memcmp(verifier, stored_verifier, PM_VERIFIER_LEN) == 0) {
                unlock = true; // same password: keep the stored macros
            } else {
                randomize_salt();
                job_start(JOB_PASSWORD_NEW, keycodes, count, password_salt); // a different password: derive the keys for it
            }
            break;
        case JOB_PASSWORD_NEW:
            store_password(count, verifier);
            unlock = true;
            break;
        default:
            break;
    }
    if (unlock) {
        memcpy(enc_key, enc, 32);
        memcpy(mac_key, mac, 32);
        unlocked = true;
        extend_unlock();
    }
    memset(enc, 0, sizeof(enc));
    memset(mac, 0, sizeof(mac));
    memset(keycodes, 0, sizeof(keycodes));
    return result;
}

void pm_init(void) {
    uint8_t magic;
    USER_EEPROM_READ(pm_magic, &magic);
    if (magic != PM_MAGIC) {
        clear_password(); // First start: also clears all macro slots, see store_password()
        magic = PM_MAGIC;
        USER_EEPROM_WRITE(pm_magic, &magic);
    }
    USER_EEPROM_READ(pm_password_len, &password_length);
    USER_EEPROM_READ(pm_salt, password_salt);
    if (password_length > PM_SLOT_LEN - 1) {
        password_length = 0; // corrupt value: password lock off
    }
}

uint8_t pm_password_length(void) {
    return password_length;
}

/* ------------------------------------------------------------------------- */
/* password ENTRY - the keycodes are not sent to the host                          */
/* ------------------------------------------------------------------------- */

void pm_entry_begin(void) {
    entered_count = 0;
    memset(entered_keys, 0, sizeof(entered_keys));
}

/* Returns true when password_length keys were entered. */
bool pm_entry_key(uint16_t keycode) {
    if (password_length == 0 || verify_pending) {
        return false;
    }
    /* The numpad digits count as the matching digit keys. */
    if (keycode >= KC_P1 && keycode <= KC_P9) {
        keycode = KC_1 + (keycode - KC_P1);
    }
    if (keycode == KC_P0) {
        keycode = KC_0;
    }
    if (keycode < KC_A || keycode > KC_SPC || keycode == KC_BSPC) {
        return false; // only keys that can be part of a password count
    }
    entered_keys[entered_count++] = keycode;
    if (entered_count < password_length) {
        return false;
    }
    verify_pending = true;
    return true;
}

/* ------------------------------------------------------------------------- */
/* VIA / VIAL MACRO EDITOR                                                    */
/*                                                                            */
/* VIA/Vial sees PM_SLOTS empty macros (one NUL each) followed by the real    */
/* macro buffer. Writes to the first PM_SLOTS entries are captured here       */
/* instead of going into the macro buffer, reads always return them empty.    */
/* ------------------------------------------------------------------------- */

/* State of the VIA/Vial save in progress. The host sends the whole macro
 * buffer in consecutive chunks, starting at offset 0. */
static struct {
    uint8_t  entry;             // protected macro being received: 0 = M0 (password), 1-8 = M1-M8, PM_SLOTS = done
    uint16_t prefix_bytes;      // bytes of the protected entries received so far, including their NULs
    uint16_t next_offset;       // offset the next chunk has to start at
    uint8_t  text[PM_SLOT_LEN]; // text of the current entry
    uint8_t  text_len;
} via_save;

/* The current entry is complete: M0 asks for a password change, M1-M8 are queued. The work itself is done
 * by pm_task(). */
static void via_finish_entry(void) {
    if (via_save.text_len > 0) {
        const bool clear = via_save.text_len == sizeof(PM_CLEAR_TEXT) - 1 && memcmp(via_save.text, PM_CLEAR_TEXT, via_save.text_len) == 0;
        if (via_save.entry == 0) {
            if (clear) {
                clear_password();
            } else {
                request_password(via_save.text);
            }
        } else if (unlocked || password_work_pending()) { // M1-M8 can only be written while unlocked
            const uint8_t i = via_save.entry - 1;
            memcpy(queued_text[i], via_save.text, PM_SLOT_LEN);
            queued_len[i] = clear ? PM_QUEUE_CLEAR : via_save.text_len;
        }
    }
    via_save.entry++;
    via_save.text_len = 0;
    memset(via_save.text, 0, sizeof(via_save.text));
}

/* Reads or writes the real macro buffer (M9+), offset is relative to its start. */
static void real_buffer_access(bool write, uint16_t offset, uint8_t size, uint8_t *data) {
    const uint16_t buffer_size = REAL_MACRO(get_buffer_size)();
    if (offset >= buffer_size) {
        return;
    }
    if (offset + size > buffer_size) {
        size = buffer_size - offset;
    }
    if (write) {
        REAL_MACRO(set_buffer)(offset, size, data);
    } else {
        REAL_MACRO(get_buffer)(offset, size, data);
    }
}

/* Handles one chunk of a macro save. The part inside the protected entries is parsed,
 * the remainder goes to the real macro buffer. */
static void via_save_chunk(uint16_t offset, uint8_t size, uint8_t *data) {
    if (offset == 0) { // start of a new save
        via_save.entry        = 0;
        via_save.prefix_bytes = 0;
        via_save.text_len     = 0;
        memset(via_save.text, 0, sizeof(via_save.text));
    } else if (offset != via_save.next_offset && via_save.entry < PM_SLOTS) {
        via_save.next_offset = offset + size; // chunk out of order: the protected entries are unreliable, skip
        return;
    }
    via_save.next_offset = offset + size;

    uint8_t i = 0;
    for (; i < size && via_save.entry < PM_SLOTS; i++) {
        via_save.prefix_bytes++;
        if (data[i] == 0) {
            via_finish_entry();
        } else if (via_save.text_len < PM_SLOT_LEN - 1) {
            via_save.text[via_save.text_len++] = data[i];
        }
    }
    if (i < size && offset + i >= via_save.prefix_bytes) {
        real_buffer_access(true, offset + i - via_save.prefix_bytes, size - i, &data[i]);
    }
}

/* Number of ordinary macros (M9 and up), without the protected ones in front. */
uint8_t pm_real_macro_count(void) {
    return REAL_MACRO(get_count)();
}

/* Shared macro-buffer helpers so VIA and Vial-side dispatchers stay in sync. */
uint8_t pm_macro_get_count(void) {
    return REAL_MACRO(get_count)() + PM_SLOTS;
}

uint16_t pm_macro_get_buffer_size(void) {
    return REAL_MACRO(get_buffer_size)() + PM_SLOTS;
}

void pm_macro_get_buffer(uint16_t offset, uint8_t size, uint8_t *out) {
    memset(out, 0, size);
    /* The first PM_SLOTS bytes (the protected entries) read back as empty. */
    const uint8_t skip = offset < PM_SLOTS ? PM_SLOTS - offset : 0;
    if (skip < size) {
        real_buffer_access(false, offset + skip - PM_SLOTS, size - skip, out + skip);
    }
}

void pm_macro_set_buffer(uint16_t offset, uint8_t size, uint8_t *data) {
    via_save_chunk(offset, size, data);
}

#ifdef VIAL_ENABLE
/* vial-qmk's via.c has no via_command_kb() hook, so the four stock macro buffer functions that its
 * raw HID handler calls are replaced at link time (rules.mk: -Wl,--wrap=...). VIA's own checks stay
 * in place around them, including Vial's rule that macros can only be written while unlocked. */
uint8_t __wrap_dynamic_keymap_macro_get_count(void) {
    return pm_macro_get_count();
}

uint16_t __wrap_dynamic_keymap_macro_get_buffer_size(void) {
    return pm_macro_get_buffer_size();
}

void __wrap_dynamic_keymap_macro_get_buffer(uint16_t offset, uint16_t size, uint8_t *data) {
    pm_macro_get_buffer(offset, size, data); // VIA only asks for <= 28 bytes
}

void __wrap_dynamic_keymap_macro_set_buffer(uint16_t offset, uint16_t size, uint8_t *data) {
    pm_macro_set_buffer(offset, size, data);
}
#else
/* Replaces VIA's macro count, buffer size, read and write commands; everything else is left to VIA. */
bool via_command_kb(uint8_t *data, uint8_t length) {
    switch (data[0]) {
        case id_dynamic_keymap_macro_get_count:
            data[1] = pm_macro_get_count();
            raw_hid_send(data, length);
            return true;
        case id_dynamic_keymap_macro_get_buffer_size: {
            const uint16_t size = pm_macro_get_buffer_size();
            data[1]             = size >> 8;
            data[2]             = size & 0xFF;
            raw_hid_send(data, length);
            return true;
        }
        case id_dynamic_keymap_macro_get_buffer: {
            const uint16_t offset = (data[1] << 8) | data[2];
            const uint8_t  size   = data[3]; // <= 28
            pm_macro_get_buffer(offset, size, &data[4]);
            raw_hid_send(data, length);
            return true;
        }
        case id_dynamic_keymap_macro_set_buffer: {
            const uint16_t offset = (data[1] << 8) | data[2];
            const uint8_t  size   = data[3]; // <= 28
            pm_macro_set_buffer(offset, size, &data[4]);
            raw_hid_send(data, length); // VIA expects the request echoed back
            return true;
        }
    }
    return false;
}
#endif
