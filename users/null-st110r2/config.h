// Copyright 2026 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

// Layers available in VIA (see enum layers in null-st110r2.h)
#define DYNAMIC_KEYMAP_LAYER_COUNT 8

// User EEPROM block size
// Stores protected macros, LED brightness settings, and password salt
#define EECONFIG_USER_DATA_SIZE 456

// Regular non-protected macros
#define DYNAMIC_KEYMAP_MACRO_COUNT 7

// N-key rollover on by default (USB only; the RN42 Bluetooth module is limited to 6 keys).
// Applies on a fresh EEPROM; an existing one keeps its saved setting (toggle: both Shifts + N, or Vial QMK Settings > Magic).
#define NKRO_DEFAULT_ON true

// Key debounce time in ms
#define DEBOUNCE 5

// Magic keys
#define IS_COMMAND() (get_mods() == (MOD_BIT(KC_LSFT) | MOD_BIT(KC_RSFT)))

// Mouse keys
#define MOUSEKEY_INTERVAL 16
#define MOUSEKEY_DELAY 0
#define MOUSEKEY_TIME_TO_MAX 60
#define MOUSEKEY_MAX_SPEED 7
#define MOUSEKEY_WHEEL_DELAY 0

// Add to Magic Keys to jump to bootloader
#define MAGIC_KEY_BOOTLOADER PAUSE
