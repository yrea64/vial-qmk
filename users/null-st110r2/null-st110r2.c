// Copyright 2018 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#include "null-st110r2.h"
#include "led.h"
#include "dynamic_keymap.h"
#include "rn42_module.h"
#include "connection.h"

/* PASSWORD LOCK FUNCTION
 *
 * password entry mode: after PM_ENT is pressed the keyboard swallows the typed keys (nothing reaches
 * the host) and passes them to the protected macros. Esc cancels, so does PM_ENTRY_TIMEOUT_MS
 * without a key. When enough keys were typed the password is verified from housekeeping, see pm_task(). */
#define PM_ENTRY_TIMEOUT_MS 10000

typedef enum {
    PM_ENTRY_IDLE,      // normal typing
    PM_ENTRY_TYPING,    // keys are swallowed and collected
    PM_ENTRY_VERIFYING, // all keys were typed, waiting for pm_task() to check them
} pm_entry_state_t;

static pm_entry_state_t pm_entry_state = PM_ENTRY_IDLE;
static uint32_t          pm_entry_last_key_time;

static void pm_entry_stop(void) {
    pm_entry_state = PM_ENTRY_IDLE;
    null_led_pm_entry(false);
    pm_entry_begin();
}

static void pm_entry_start(void) {
    /* Release everything that is held, so the PM_ENT key itself or a held modifier does not stay down. */
    clear_keys();
    send_keyboard_report();
    pm_entry_begin();
    pm_entry_state = PM_ENTRY_TYPING;
    null_led_pm_entry(true);
    pm_entry_last_key_time = timer_read32();
}

/* Handles a key during password entry mode. Returns true if the key was swallowed.
 * Modifiers are not swallowed (keycodes from KC_LCTL up), everything else is. */
static bool process_pm_entry_key(uint16_t keycode, keyrecord_t *record) {
    if (pm_entry_state == PM_ENTRY_IDLE || keycode < KC_A || keycode >= KC_LCTL) {
        return false;
    }
    if (record->event.pressed && pm_entry_state == PM_ENTRY_TYPING) {
        pm_entry_last_key_time = timer_read32();
        if (keycode == KC_ESC) {
            pm_entry_stop();
        } else if (pm_entry_key(keycode)) {
            pm_entry_state = PM_ENTRY_VERIFYING;
        }
    }
    return true;
}

/* Plays macro keycodes: M0-M8 are the protected macros, VIA's macros start after them. */
static void process_macro_key(uint16_t keycode) {
    const uint8_t id = keycode - QK_MACRO_0;
    if (IS_LAYER_ON(L_PM)) {
        layer_off(L_PM); // the PM layer is for one macro only
    }
    if (id < PM_SLOTS) {
        pm_send(id);
    } else if (id - PM_SLOTS < pm_real_macro_count()) {
        dynamic_keymap_macro_send(id - PM_SLOTS);
    }
}

/* BLUETOOTH LOCK LEDS
 *
 * The RN42 driver cannot read the host's Num/Caps/Scroll Lock state (Android in particular does not
 * send it), so while Bluetooth is the output the lock state is tracked here by counting presses of
 * the lock keys. It starts out all off and can drift if the lock is changed on the host some other
 * way; pressing the key again resyncs it. USB mode always shows the real host state, which also
 * overwrites this copy on every update. */
static led_t bluetooth_locks;

/* The host LED state reported while Bluetooth is the output, used by host_keyboard_leds(). */
uint8_t bluetooth_keyboard_leds(void) {
    return bluetooth_locks.raw;
}

/* Returns the key a press of keycode types, looking through tap-hold and modifier wrappers. */
static uint16_t typed_keycode(uint16_t keycode, const keyrecord_t *record) {
    if (IS_QK_LAYER_TAP(keycode)) {
        return record->tap.count > 0 ? QK_LAYER_TAP_GET_TAP_KEYCODE(keycode) : KC_NO;
    }
    if (IS_QK_MODS(keycode)) {
        return QK_MODS_GET_BASIC_KEYCODE(keycode);
    }
    return keycode;
}

static void track_bluetooth_locks(uint16_t keycode, const keyrecord_t *record) {
    if (!record->event.pressed || connection_get_host() != CONNECTION_HOST_BLUETOOTH) {
        return;
    }
    switch (typed_keycode(keycode, record)) {
        case KC_NUM:
            bluetooth_locks.num_lock = !bluetooth_locks.num_lock;
            break;
        case KC_CAPS:
            bluetooth_locks.caps_lock = !bluetooth_locks.caps_lock;
            break;
        case KC_SCRL:
            bluetooth_locks.scroll_lock = !bluetooth_locks.scroll_lock;
            break;
        default:
            return;
    }
    null_led_update(host_keyboard_led_state(), layer_state);
}

/* BLUETOOTH JIS KEYS
 *
 * The RN42 module's keyboard descriptor only allows key codes up to 0x65, so Ro (0x87) and Yen
 * (0x89) never reach the host over Bluetooth. While Bluetooth is the output they are sent as two
 * unused in-range keys instead, Non-US \ (0x64) and Non-US # (0x32). */
static const struct {
    uint16_t jis_key;
    uint16_t substitute;
} jis_substitutes[] = {
    {KC_INT1, KC_NUBS}, // Ro
    {KC_INT3, KC_NUHS}, // Yen
};
static uint8_t substitutes_held; // bit i set while jis_substitutes[i].substitute is held down

/* Returns true if the key was handled here. A release is always matched to the press, even if the
 * output changed in between. */
static bool process_jis_substitute(uint16_t keycode, const keyrecord_t *record) {
    for (uint8_t i = 0; i < ARRAY_SIZE(jis_substitutes); i++) {
        if (keycode != jis_substitutes[i].jis_key) {
            continue;
        }
        if (record->event.pressed) {
            if (connection_get_host() != CONNECTION_HOST_BLUETOOTH) {
                return false;
            }
            substitutes_held |= 1 << i;
            register_code(jis_substitutes[i].substitute);
            return true;
        }
        if (substitutes_held & (1 << i)) {
            substitutes_held &= ~(1 << i);
            unregister_code(jis_substitutes[i].substitute);
            return true;
        }
        return false;
    }
    return false;
}

bool process_record_user(uint16_t keycode, keyrecord_t *record) {
    if (keycode == QK_USER_0) {
        keycode = PM_ENT; // keymaps saved by older firmware stored PM_ENT as SAFE_RANGE
    }
    if (record->event.pressed) {
        pm_activity(); // any key press restarts the auto-lock timer
    }
    if (keycode == BL_UP || keycode == BL_DOWN) {
        if (record->event.pressed) {
            null_led_brightness_step(keycode == BL_UP ? 1 : -1);
        }
        return false;
    }

    if (keycode == BT_SETUP) {
        if (record->event.pressed) {
            rn42_module_setup();
        }
        return false;
    }

    if (keycode == PM_ENT) {
        if (record->event.pressed && pm_password_length() > 0 && pm_entry_state == PM_ENTRY_IDLE) {
            if (pm_is_unlocked()) {
                layer_on(L_PM); // still unlocked from an earlier password entry
            } else {
                pm_entry_start();
            }
        }
        return false;
    }
    if (keycode == PM_LCK) {
        if (record->event.pressed) {
            pm_lock();
            layer_off(L_PM);
        }
        return false;
    }
    if (process_pm_entry_key(keycode, record)) {
        return false;
    }

    track_bluetooth_locks(keycode, record);
    if (process_jis_substitute(keycode, record)) {
        return false;
    }

    if (IS_MACRO_KEYCODE(keycode)) {
        if (record->event.pressed) {
            process_macro_key(keycode);
        }
        return false;
    }
    return true;
}

/* Called regularly from the main loop: checks an entered password and handles the entry timeout. */
void housekeeping_task_user(void) {
    /* The output can change from a key, from the USB cable being (un)plugged in auto mode, or at
     * start-up: refresh the LEDs whenever it does. */
    static bool bluetooth_was_active = false;
    const bool  bluetooth_active     = connection_get_host() == CONNECTION_HOST_BLUETOOTH;
    if (bluetooth_active != bluetooth_was_active) {
        bluetooth_was_active = bluetooth_active;
        null_led_update(host_keyboard_led_state(), layer_state);
    }

    const bool was_unlocked = pm_is_unlocked();
    const pm_result_t pm_result = pm_task();
    if (was_unlocked && !pm_is_unlocked()) {
        layer_off(L_PM); // auto-locked
    }
    switch (pm_result) {
        case PM_UNLOCKED:
            pm_entry_stop();
            layer_on(L_PM);
            break;
        case PM_REJECTED:
            pm_entry_stop();
            break;
        default:
            break;
    }
    if (pm_entry_state == PM_ENTRY_TYPING && timer_elapsed32(pm_entry_last_key_time) > PM_ENTRY_TIMEOUT_MS) {
        pm_entry_stop();
    }
}

/* The host went to sleep (USB suspend): lock the protected macros. */
void suspend_power_down_user(void) {
    pm_lock();
    layer_off(L_PM);
}

/* LED hooks: keep the indicator LEDs in sync with the host LEDs and the active layers. */
bool led_update_user(led_t led_state) {
    bluetooth_locks = led_state; // keep the Bluetooth copy in step with the real USB host
    null_led_update(led_state, layer_state);
    return false;
}

layer_state_t layer_state_set_user(layer_state_t state) {
    null_led_update(host_keyboard_led_state(), state);
    return state;
}

void keyboard_post_init_user(void) {
    null_led_init();
    pm_init();
}

/* The key derivation blocks the keyboard for about a second: show the sweeping LED animation meanwhile. */
void pm_busy(bool busy) {
    null_led_pm_busy(busy);
}
