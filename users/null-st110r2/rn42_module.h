// Copyright 2018 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include <stdbool.h>

/* RN42 / RN43 Bluetooth module setup.
 *
 * The HID report framing (raw mode 0xFD frames for keyboard, mouse and consumer usages) comes from
 * QMK's own RN42 driver (BLUETOOTH_DRIVER = rn42). This file only adds the one-time module
 * configuration over the UART. The module keeps these settings in its own memory. */

void rn42_module_setup(void); // factory reset, name it, select HID mode and connect (BT_SETUP key)
