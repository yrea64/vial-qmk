// Copyright 2018 Yuki Rea <yuki@null-src.com>
// SPDX-License-Identifier: GPL-2.0-or-later

#include "rn42_module.h"
#include "quantum.h"
#include "uart.h"
#include <avr/pgmspace.h>

#define RN42_NAME "SaikouType-ST110r2.1"
#define COMMAND_MODE_GUARD_MS 300 // quiet time the module needs around "$$$"
#define REBOOT_WAIT_MS 500

/* RESET (active low) is wired to the E0 pin of the expansion header. The module only accepts "$$$"
 * while connected during the first 60 seconds after power-up (the configuration timer), so the setup
 * pulses RESET to open a fresh window. Without the wire it still works right after the module is
 * powered up. The pin is released again afterwards: the module has its own 1k pull-up. */
#ifndef RN42_RESET_PIN
#    define RN42_RESET_PIN E0
#endif
#define RESET_PULSE_MS 100
#define RESET_BOOT_MS 1500

static void hardware_reset(void) {
    gpio_set_pin_output(RN42_RESET_PIN);
    gpio_write_pin_low(RN42_RESET_PIN);
    wait_ms(RESET_PULSE_MS);
    gpio_set_pin_input(RN42_RESET_PIN);
    wait_ms(RESET_BOOT_MS);
}

#define REPLY_WAIT_MS 250 // time the module needs to process a command and answer

/* Sends a command from flash, followed by CR when line_end is set, then gives the module time to
 * answer. The replies are not read. The "$$$" that enters command mode is sent bare. */
static void send_command_P(const char *command, bool line_end) {
    for (char c = pgm_read_byte(command); c != '\0'; c = pgm_read_byte(++command)) {
        uart_write(c);
    }
    if (line_end) {
        uart_write('\r');
    }
    wait_ms(REPLY_WAIT_MS);
}
#define SEND(command) send_command_P(PSTR(command), true)

static void enter_command_mode(void) {
    wait_ms(COMMAND_MODE_GUARD_MS);
    send_command_P(PSTR("$$$"), false);
}

/* Reboots the module (settings are applied on reboot) and returns to command mode. */
static void reboot_and_reenter(void) {
    SEND("R,1");
    wait_ms(REBOOT_WAIT_MS);
    enter_command_mode();
}

void rn42_module_setup(void) {
    hardware_reset();
    enter_command_mode();
    SEND("SF,1"); // factory defaults
    reboot_and_reenter();

    SEND("ST,253"); // accept "$$$" at any time from the keyboard, not just after power-up
    SEND("SN," RN42_NAME);
    SEND("S~,6");              // HID profile
    SEND("SH,0030");           // HID descriptor type: combo (keyboard + mouse)
    SEND("SS,Keyboard/Mouse"); // service name
    SEND("SW,0000");           // sniff mode off
    SEND("SY,0010");           // transmit power
    SEND("SQ,16");             // pairing/discovery mode
    SEND("R,1");               // reboot into normal data mode, discoverable and ready to pair
}
