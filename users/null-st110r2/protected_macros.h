// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include "quantum.h"
#include <stddef.h>

/* Protected macros
 *
 * VIA macros M0-M8 are "write only": they can be typed into the VIA editor but VIA can never
 * read them back (it always sees them as empty). M9 and up are ordinary VIA macros.
 *
 * M0 is the password. It is NOT stored: only a random salt and a 16-byte verifier derived with
 * PBKDF2-HMAC-SHA256 are kept.
 * M1-M8 are encrypted (ChaCha20) and authenticated (HMAC-SHA256, 8 byte tag) with keys derived
 * from the password, so they cannot be decrypted without it, even from a dump of the EEPROM.
 *
 *  - The password is entered after the password entry key (PM_ENT, FN + P): the keyboard swallows the keys
 *    typed while entering it, so nothing is sent to the computer. When all of its keys were
 *    entered it is checked; if right, layer 7 switches on (F1-F8 = M1-M8) and the keys stay in RAM
 *    until PM_UNLOCK_TIMEOUT_MS (10 minutes) pass without a key press, PM_LCK is pressed, or the
 *    keyboard is unplugged or the host goes to sleep (USB suspend). While unlocked, PM_ENT switches layer 7 on without asking for the password.
 *    M1-M8 only type while unlocked.
 *  - VIA can only change M1-M8 while the keyboard is unlocked, or in the same save that sets M0.
 *  - Setting or clearing M0 erases M1-M8 (they then type nothing).
 *  - Saving a protected macro empty in VIA keeps the stored one. Saving "!clear" in M0 removes
 *    the password (password lock off); saving "!clear" in M1-M8 clears the macro.
 *  - M0 itself cannot be typed or read back by anything.
 */

#define PM_SLOTS 9               // M0-M8 (virtual macros reserved at the start of VIA's macro list)
#define PM_STORED (PM_SLOTS - 1) // M1-M8 are stored (M0 only exists as salt/verifier)
#define PM_SLOT_LEN 40           // plaintext bytes per macro including the terminating NUL

#define PM_SALT_LEN 16     // random PBKDF2 salt
#define PM_VERIFIER_LEN 16 // proves a typed password is right without storing it
#define PM_NONCE_LEN 4     // per-slot write counter
#define PM_TAG_LEN 8       // truncated HMAC-SHA256 tag per slot

/* One encrypted macro as stored in EEPROM. */
typedef struct __attribute__((packed)) {
    uint8_t nonce[PM_NONCE_LEN]; // little endian write counter, 0 = erased slot
    uint8_t tag[PM_TAG_LEN];     // HMAC-SHA256 (truncated) over slot, nonce and ciphertext
    uint8_t data[PM_SLOT_LEN];   // ChaCha20 encrypted text
} pm_slot_t;

/* Everything kept in the user EEPROM datablock. */
typedef struct __attribute__((packed)) {
    uint8_t   led_magic;  // LED_EEPROM_MAGIC once led_level has been saved
    uint8_t   led_level;  // LED brightness step
    uint8_t   pm_magic;   // set once the protected macros are initialised
    uint8_t   pm_password_len; // number of keys in the password, 0 = no password
    uint8_t   pm_salt[PM_SALT_LEN];
    uint8_t   pm_verifier[PM_VERIFIER_LEN];
    pm_slot_t pm_slot[PM_STORED];
} user_eeprom_t;

/* Read or write one field of user_eeprom_t. dst/src must point to a variable of the field's size. */
#define USER_EEPROM_FIELD_SIZE(field) sizeof(((user_eeprom_t *)0)->field)
#define USER_EEPROM_READ(field, dst) eeconfig_read_user_datablock((dst), offsetof(user_eeprom_t, field), USER_EEPROM_FIELD_SIZE(field))
#define USER_EEPROM_WRITE(field, src) eeconfig_update_user_datablock((src), offsetof(user_eeprom_t, field), USER_EEPROM_FIELD_SIZE(field))

/* Result of verifying an entered password, returned by pm_task(). */
typedef enum {
    PM_IDLE,     // nothing to report
    PM_UNLOCKED, // password was right, M1-M8 can be typed now
    PM_REJECTED, // password was wrong
} pm_result_t;

void        pm_init(void);                  // load the stored password state, call once at startup
bool        pm_is_unlocked(void);           // true while M1-M8 can be typed
void        pm_lock(void);                  // lock now: forget the keys, the password is needed again
void        pm_activity(void);              // call on every key press: restarts the auto-lock timer
pm_result_t pm_task(void);                  // call from housekeeping: auto-lock, and verify an entered password
void        pm_send(uint8_t id);            // type protected macro id (1..PM_STORED) if unlocked
void        pm_entry_begin(void);           // start a password entry (forget keys entered so far)
bool        pm_entry_key(uint16_t keycode); // enter a key; true once all keys are in (pm_task() then verifies)
uint8_t     pm_password_length(void);       // number of keys in the password (0 = password lock disabled)
void        pm_busy(bool busy);             // hook, called around the slow key derivation (weak default does nothing)
uint8_t  pm_real_macro_count(void);   // ordinary macros only (dynamic_keymap_macro_get_count() is wrapped with Vial)
uint8_t  pm_macro_get_count(void);
uint16_t pm_macro_get_buffer_size(void);
void     pm_macro_get_buffer(uint16_t offset, uint8_t size, uint8_t *out);
void     pm_macro_set_buffer(uint16_t offset, uint8_t size, uint8_t *data);
