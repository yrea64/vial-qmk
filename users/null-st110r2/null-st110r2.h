// Copyright 2018 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include "quantum.h"
#include "protected_macros.h"

#define _______ KC_TRNS            // Transparent key
#define xxxxxxx KC_NO              // Disable key
#define SHFTHEX LT(L_HEX, KC_PENT) // Tap = Enter | Hold = HEX keypad layer
#define FN1_APP LT(L_FN1, KC_APP)  // Tap = App Menu | Hold = Function layer 1
#define CAPS_FN LT(L_FN2, KC_CAPS) // Tap = Caps Lock | Hold = Function layer 2
#define SAFECAP LSFT(KC_CAPS)      // Left Shift + Caps Lock to prevent IME switching

// Enumerate Layers
enum layers {
    L_BASE,  // 0: base layer
    L_HEX,   // 1: HEX keypad (hold keypad Enter)
    L_GAME,  // 2: game mode
    L_MOUSE, // 3: mouse keypad
    L_FN1,   // 4: function layer 1 (hold App key)
    L_FN2,   // 5: function layer 2 (hold Caps Lock key)
    L_FN3,   // 6: function layer 3 (hold Caps Lock on the game layer)
    L_PM,   // 7: protected macros M1-M8 on F1-F8, enabled after the password was entered
};

// CUSTOM KEYCODES
enum custom_keycodes {
    // Start password entry.
    // Set this keycode on any key you wish to be used to trigger password entry for the protected macros function.
    PM_ENT = QK_KB_0, // VIA numbers the customKeycodes of the JSON file from QK_KB_0, not SAFE_RANGE

    // Configure the RN42 Bluetooth module (factory reset, name, HID mode) and connect.
    // Switch between USB and Bluetooth with the OU_USB / OU_BT keycodes.
    BT_SETUP,

    // Lock the protected macros again (forget the keys); the password has to be entered for the next use.
    PM_LCK,
};
