// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#include "led.h"
#include "null-st110r2.h"
#include "connection.h"
#include <avr/io.h>
#include <avr/interrupt.h>
#include <avr/pgmspace.h>

/* User EEPROM layout: see user_eeprom_t in protected_macros.h (EECONFIG_USER_DATA_SIZE in config.h) */
#define LED_EEPROM_MAGIC 0xA6

/* ------------------------------------------------------------------------- */
/* LED PINS                                                                   */
/* ------------------------------------------------------------------------- */

// clang-format off
/* Pins are (port, bit) pairs. INDICATOR_ON() makes the pin an output driven high, INDICATOR_OFF() makes
 * it a plain input again so that the LED is dark. The two-step macros let a pin name expand first. */
#define INDICATOR_ON_(port, bit) \
    do { DDR##port |= _BV(bit); PORT##port |= _BV(bit); } while (0)
#define INDICATOR_OFF_(port, bit) \
    do { DDR##port &= ~_BV(bit); PORT##port &= ~_BV(bit); } while (0)
#define INDICATOR_ON(pin) INDICATOR_ON_(pin)
#define INDICATOR_OFF(pin) INDICATOR_OFF_(pin)
#define INDICATOR_SET_(port, bit, on) \
    do { if (on) { INDICATOR_ON_(port, bit); } else { INDICATOR_OFF_(port, bit); } } while (0)
#define INDICATOR_SET(pin, on) INDICATOR_SET_(pin, on)

/* LEDs driven by the PWM interrupt */
#define INDICATOR_LEFT B, 7   // Num Lock, keypad layers
#define INDICATOR_CENTER D, 0 // Caps Lock, function layers
#define INDICATOR_RIGHT D, 1  // Scroll Lock, game layer
#define INDICATOR_NUM B, 5    // Num Lock solid light, blinks with the HEX layer
#define INDICATOR_FN D, 4     // blinks with CENTER while FN1 is held
#define INDICATOR_CAPS D, 7   // solid with Caps Lock, blinks with CENTER while FN2 is held
#define INDICATOR_MINUS B, 4  // solid on the mouse keypad layer, off otherwise
#define INDICATOR_SUPER D, 6  // solid on the game layer
#define INDICATOR_SCROLL B, 6 // solid while Scroll Lock is on
#define INDICATOR_KANA D, 5   // solid while Bluetooth is the active output

// clang-format on

/* ------------------------------------------------------------------------- */
/* BRIGHTNESS                                                                 */
/* ------------------------------------------------------------------------- */

/* The LEDs are dimmed by gating them on for part of every 64 PWM steps. Each level is the number
 * of "on" steps out of 64, spaced roughly exponentially because the eye perceives brightness
 * logarithmically. */
#define BRIGHTNESS_LEVELS 16
#define BRIGHTNESS_DEFAULT_LEVEL 11 // 50%
// clang-format off
static const uint8_t brightness_duty_table[BRIGHTNESS_LEVELS] PROGMEM = {1, 2, 3, 5, 7, 9, 12, 15, 19, 23, 27, 32, 38, 45, 54, 64};
// clang-format on

static volatile uint8_t brightness_level = BRIGHTNESS_DEFAULT_LEVEL;
static volatile uint8_t brightness_duty  = 32; // read by the interrupt, see brightness_load()

static void brightness_load(void) {
    uint8_t magic = 0, level = 0;
    USER_EEPROM_READ(led_magic, &magic);
    USER_EEPROM_READ(led_level, &level);
    if (magic == LED_EEPROM_MAGIC && level < BRIGHTNESS_LEVELS) {
        brightness_level = level;
    }
    brightness_duty = pgm_read_byte(&brightness_duty_table[brightness_level]);
}

static void brightness_save(void) {
    const uint8_t magic = LED_EEPROM_MAGIC;
    const uint8_t level = brightness_level;
    USER_EEPROM_WRITE(led_magic, &magic);
    USER_EEPROM_WRITE(led_level, &level);
}

void null_led_brightness_step(int8_t step) {
    int8_t level = (int8_t)brightness_level + step;
    if (level > BRIGHTNESS_LEVELS - 1) {
        level = BRIGHTNESS_LEVELS - 1;
    }
    if (level < 0) {
        level = 0;
    }
    if (level != brightness_level) {
        brightness_level = level;
        brightness_duty  = pgm_read_byte(&brightness_duty_table[level]);
        brightness_save();
    }
}

/* ------------------------------------------------------------------------- */
/* ANIMATION STATE                                                            */
/* ------------------------------------------------------------------------- */

/* Set by null_led_update() from the layers and host LEDs: solid or blinking */
static bool left_static;
static bool center_static;
static bool right_static;
static bool num_static;
static bool keypad_blink;      // left LED blinks: HEX or mouse keypad layer
static bool hex_blink;         // NUM LED blinks: HEX layer (keypad Enter held)
static bool mouse_static;      // MINUS LED solid: mouse keypad layer
static bool function_blink;    // center LED blinks: function layers 1-3
static bool fn1_blink;         // FN LED blinks with center: function layer 1
static bool fn2_blink;         // CAPS LED blinks with center: function layers 2-3
static bool game_static;       // SUPER LED solid: game layer
static bool scroll_static;     // SCROLL LED solid: Scroll Lock on
static bool bluetooth_static;  // KANA LED solid: Bluetooth is the active output
static bool caps_static;       // CAPS LED solid: Caps Lock on
static bool game_blink;        // right LED blinks: game layer
static bool startup_animation; // startup sweep is playing, it overrides everything

/* Set by the password lock */
static volatile bool pm_busy_animation; // key derivation is running: one LED at a time
static volatile bool pm_entry_lit;      // password entry mode: all LEDs lit

/* Animation tables, one entry per step of 64. A step lasts 512 PWM ticks (~31 ms); a value is the
 * brightness (0-255) of the LED in that step: blink: slow fade out, startup: a sweep from left to right. */
// clang-format off
static const uint8_t blink_table[64] PROGMEM = {
    255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0,   0,
    255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0,   0,
    255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0,   0,
    255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0,   0
};
static const uint8_t startup_left_table[64] PROGMEM = {
    0,   0,   0,   0,   0,   0,   5,   10,  25,  50,  75,  100, 150, 200, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0
};
static const uint8_t startup_center_table[64] PROGMEM = {
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   5,   10,  25,  50,  75,  100, 150, 200, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0
};
static const uint8_t startup_right_table[64] PROGMEM = {
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   5,   10,  25,  50,  75,  100, 150, 200, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 200, 100, 75,  50,  25,  10,  5,   0
};
// clang-format on

/* ------------------------------------------------------------------------- */
/* PWM INTERRUPT                                                              */
/* ------------------------------------------------------------------------- */

#define PWM_TIMER_TOP (F_CPU / (256 * 64)) // interrupt rate ~16.4 kHz
#define STARTUP_ANIMATION_TICKS 32500      // ~2 s
#define PM_BUSY_STEP_TICKS 2048           // time per LED while the password is derived (~125 ms)

static void pwm_timer_start(void) {
    TCCR1B |= _BV(WGM12); // CTC mode
    TCCR1B |= _BV(CS10);  // no prescaler
    const uint8_t sreg = SREG;
    cli(); // the 16 bit compare register must be written atomically
    OCR1AH = (PWM_TIMER_TOP >> 8) & 0xff;
    OCR1AL = PWM_TIMER_TOP & 0xff;
    SREG   = sreg;
    TIMSK1 |= _BV(OCIE1A);
}

/* Reverses the lowest 6 bits. Comparing the reversed counter with the duty spreads the "on" steps
 * evenly over the 64 steps, so a dimmed LED does not flicker visibly. */
static inline uint8_t reverse_6_bits(uint8_t c) {
    return ((c & 1) << 5) | ((c & 2) << 3) | ((c & 4) << 1) | ((c & 8) >> 1) | ((c & 16) >> 3) | ((c & 32) >> 5);
}

ISR(TIMER1_COMPA_vect) {
    static union {
        uint16_t ticks;
        struct {
            uint8_t count : 8; // fine position inside one animation step
            uint8_t skip : 1;  // unused bit, it makes an animation step last 512 instead of 256 ticks
            uint8_t step : 6;  // position inside the 64 step animation tables
        } pwm;
    } timer = {.ticks = 0};
    static uint16_t startup_ticks;
    static uint16_t busy_ticks;

    timer.ticks++;
    const bool gate = reverse_6_bits(timer.pwm.count) < brightness_duty;
    bool       left = false, center = false, right = false, num = false;
    bool       fn = false, caps = false, minus = false, super = false, scroll = false, kana = false;

    if (pm_busy_animation) {
        /* Light left, center, right one after the other. */
        if (++busy_ticks >= 3 * PM_BUSY_STEP_TICKS) {
            busy_ticks = 0;
        }
        const uint8_t lit = busy_ticks / PM_BUSY_STEP_TICKS;
        left              = lit == 0;
        center            = lit == 1;
        right             = lit == 2;
    } else if (startup_animation) {
        keypad_blink   = false;
        hex_blink      = false;
        function_blink = false;
        game_blink     = false;
        if (startup_ticks == 0) {
            timer.ticks = 0; // always start the sweep at its first step
        }
        left   = timer.pwm.count < pgm_read_byte(&startup_left_table[timer.pwm.step]);
        center = timer.pwm.count < pgm_read_byte(&startup_center_table[timer.pwm.step]);
        right  = timer.pwm.count < pgm_read_byte(&startup_right_table[timer.pwm.step]);
        if (++startup_ticks >= STARTUP_ANIMATION_TICKS) {
            startup_ticks     = 0;
            startup_animation = false;
        }
    } else {
        const bool blink = timer.pwm.count < pgm_read_byte(&blink_table[timer.pwm.step]);
        left             = left_static || (keypad_blink && blink);
        center           = center_static || (function_blink && blink);
        right            = right_static || (game_blink && blink);
        num              = num_static || (hex_blink && blink);
        fn               = fn1_blink && blink;
        caps             = caps_static || (fn2_blink && blink);
        minus            = mouse_static;
        super            = game_static;
        scroll           = scroll_static;
        kana             = bluetooth_static;
        if (pm_entry_lit) {
            left = center = right = true;
        }
    }
    INDICATOR_SET(INDICATOR_LEFT, left && gate);
    INDICATOR_SET(INDICATOR_CENTER, center && gate);
    INDICATOR_SET(INDICATOR_RIGHT, right && gate);
    INDICATOR_SET(INDICATOR_NUM, num && gate);
    INDICATOR_SET(INDICATOR_FN, fn && gate);
    INDICATOR_SET(INDICATOR_CAPS, caps && gate);
    INDICATOR_SET(INDICATOR_MINUS, minus && gate);
    INDICATOR_SET(INDICATOR_SUPER, super && gate);
    INDICATOR_SET(INDICATOR_SCROLL, scroll && gate);
    INDICATOR_SET(INDICATOR_KANA, kana && gate);
}

/* ------------------------------------------------------------------------- */
/* PUBLIC FUNCTIONS                                                           */
/* ------------------------------------------------------------------------- */

void null_led_init(void) {
    brightness_load();
    pwm_timer_start();
    startup_animation = true;
}

void null_led_pm_entry(bool active) {
    pm_entry_lit = active;
}

void null_led_pm_busy(bool busy) {
    pm_busy_animation = busy;
}

/* Sets what the LEDs show from the host LED state (Num/Caps/Scroll Lock) and the active layers. */
void null_led_update(led_t host, layer_state_t state) {
    const bool game      = layer_state_cmp(state, L_GAME);
    const bool function1 = layer_state_cmp(state, L_FN1);
    const bool function2 = layer_state_cmp(state, L_FN2) || layer_state_cmp(state, L_FN3);
    const bool hex       = layer_state_cmp(state, L_HEX);
    const bool mouse     = layer_state_cmp(state, L_MOUSE);
    const bool keypad    = hex || mouse;

    /* Right: Scroll Lock is solid, the game layer blinks. SCROLL mirrors Scroll Lock, SUPER the game layer. */
    right_static  = host.scroll_lock && !game;
    game_blink    = game;
    scroll_static = host.scroll_lock;

    /* KANA: lit while keys go out over Bluetooth instead of USB */
    bluetooth_static = connection_get_host() == CONNECTION_HOST_BLUETOOTH;
    game_static   = game;

    /* Center: Caps Lock is solid, the function layers blink. FN blinks with it on FN1, CAPS on FN2/FN3. */
    function_blink = function1 || function2;
    center_static  = host.caps_lock && !function2;
    fn1_blink      = function1;
    fn2_blink      = function2;
    caps_static    = host.caps_lock;

    /* Left: Num Lock is solid except on the keypad layers, which blink instead.
     * The solid Num Lock LED is switched off together with it, so the animation is visible.
     * On the HEX layer NUM blinks too; MINUS is solid on the mouse layer only. */
    left_static  = num_static = host.num_lock && !keypad;
    keypad_blink = keypad;
    hex_blink    = hex;
    mouse_static = mouse;
}
