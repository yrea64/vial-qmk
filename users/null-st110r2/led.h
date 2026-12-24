// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

/* This file has the same name as QMK's core quantum/led.h (it defines led_t) and is found first in
 * the include path, so the core header is included explicitly. */
#include "quantum/led.h"
#include "quantum.h"

/* LED status animation and brightness control for the ST110r2 indicator LEDs (AT90USB1286, timer 1 PWM). */
void null_led_init(void);                              // load the brightness, start the PWM timer, play the startup animation
void null_led_update(led_t host, layer_state_t state); // refresh the LEDs from the host LED state and the active layers
void null_led_brightness_step(int8_t step);            // +1 / -1, clamped and saved to EEPROM
void null_led_pm_entry(bool active);                  // password entry mode: all indicator LEDs lit
void null_led_pm_busy(bool busy);                     // key derivation running: sweeping animation
